// SPDX-License-Identifier: Apache-2.0

//! The two authored halves of one HTTP provider and their checks.
//!
//! [`HttpProviderPackage`] is package material: the scripts that shape a
//! request and read a response, the request headers a script may set, the
//! response headers it may read, and what the provider can do. It carries no
//! endpoint and no credential. [`HttpProviderSettings`] is runtime
//! configuration: the connection, the authentication, and the callback
//! verifier. Every credential is a `secret:env/` or `secret:file/` reference in
//! a member ending in `Ref`.
//!
//! The authentication grammar mirrors Evidence's fixed-source
//! `SourceAuthentication` member for member where the substrate can honour
//! it, and adds `static-api-key-query`. It is a copy, not a dependency:
//! Notifications may not depend on the Evidence runtime crate, and a shared
//! platform grammar is a later extraction.

use std::fmt;
use std::time::Duration;

use ipnet::IpNet;
use registry_notifications_core::{
    typed, valid_header_name, FindingReason, NotificationsFinding,
    NOTIFICATIONS_PROVIDER_API_VERSION, NOTIFICATIONS_PROVIDER_KIND,
    PREDECESSOR_PROVIDER_API_VERSION,
};
use registry_platform_config::{ProtectedSecret, SecretReference, SecretResolver};
use registry_platform_httputil::destination::{
    is_script_visible_response_header_name, is_script_writable_request_header_name,
    MAX_DESTINATION_OPERATION_TIMEOUT, MAX_DESTINATION_PRIVATE_CIDRS,
};
use registry_platform_httputil::select::{
    select_destination, DestinationSelectionError, TransportClass,
};
use registry_platform_yaml::{
    ApiVersion, Decoded, EnvelopeRule, Expect, FormatSpec, Invalid, Reader, RemovedKey, Report,
    RetiredApiVersion, UniqueList,
};
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use super::CallbackVerifierConfig;
use crate::config::{describe_secret_failure, optional_secret_reference, secret_reference};

/// The longest script artifact path a package may name.
pub const MAXIMUM_SCRIPT_PATH_BYTES: usize = 256;

/// The most request headers a prepare script may set, and the most response
/// headers an interpret script may read.
pub const MAXIMUM_SCRIPT_HEADERS: usize = 16;

/// The most sends one provider may have in flight.
pub const MAXIMUM_CONCURRENT_REQUESTS: u16 = 64;

/// The longest one HTTP send may take, in milliseconds: the destination
/// substrate's whole-operation bound.
pub const MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS: u64 = 10_000;
const _: () = assert!(
    MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS == MAX_DESTINATION_OPERATION_TIMEOUT.as_millis() as u64
);

/// The highest declared send rate.
pub const MAXIMUM_RATE_PER_SECOND: u32 = 1_000;

/// The largest provider response body a send reads.
pub const MAXIMUM_RESPONSE_BYTES: u64 = 1_048_576;

/// The longest OAuth token cache lifetime an operator may configure.
pub const MAXIMUM_TOKEN_CACHE_SECONDS: u64 = 86_400;

/// The shortest OAuth token cache lifetime an operator may configure; a
/// shorter lifetime would not survive the expiry safety skew.
pub const MINIMUM_TOKEN_CACHE_SECONDS: u64 = 10;

/// The longest static credential value placed in a header or a query
/// parameter.
pub(crate) const MAXIMUM_CREDENTIAL_VALUE_BYTES: usize = 4_096;

/// `providers/<id>/provider.yaml`: the package half of one HTTP provider.
pub const NOTIFICATIONS_PROVIDER_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: NOTIFICATIONS_PROVIDER_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(NOTIFICATIONS_PROVIDER_API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: PREDECESSOR_PROVIDER_API_VERSION,
            replacement: "Write apiVersion: id.registrystack.org/formats/notifications/provider/v1alpha1 and kind: NotificationsProvider in provider.yaml.",
        }],
    },
    removed_keys: &[RemovedKey {
        pointer: "/capabilities/concurrencyLimit",
        replacement: "Write maximumConcurrentRequests.",
    }],
};

/// Package material for one HTTP provider.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpProviderPackage {
    pub api_version: String,
    pub kind: String,
    /// Package path of the script whose `prepare(message, profile)` returns
    /// the request.
    #[serde(deserialize_with = "script_path")]
    #[cfg_attr(feature = "schema", schemars(with = "ScriptPath"))]
    pub prepare_script: String,
    /// Package path of the script whose `interpret(response)` classifies the
    /// response. Without one, the status code decides.
    #[serde(default, deserialize_with = "optional_script_path")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ScriptPath>"))]
    pub interpret_script: Option<String>,
    /// Package path of the script whose `receipt(request)` reads a verified
    /// delivery callback. Required exactly when `capabilities.receipts` is
    /// `callback`.
    #[serde(default, deserialize_with = "optional_script_path")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<ScriptPath>"))]
    pub receipt_script: Option<String>,
    pub request: HttpProviderRequest,
    /// Response headers the interpret script may read, lowercase, at most
    /// 16. Omitted, a script reads none.
    #[serde(default, deserialize_with = "response_headers")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "UniqueList<ResponseHeaderName>",
            length(max = MAXIMUM_SCRIPT_HEADERS)
        )
    )]
    pub response_headers: Vec<String>,
    pub capabilities: HttpProviderCapabilities,
}

/// The request shape a prepare script fills.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpProviderRequest {
    pub method: HttpSendMethod,
    /// Request headers the prepare script may set, lowercase, at most 16.
    /// The authorization, host, content, cookie, and forwarding headers are
    /// never script-writable. Omitted, a script sets none.
    #[serde(default, deserialize_with = "request_headers")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "UniqueList<RequestHeaderName>",
            length(max = MAXIMUM_SCRIPT_HEADERS)
        )
    )]
    pub headers: Vec<String>,
}

/// The method one send uses.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HttpSendMethod {
    /// A JSON or form body.
    Post,
    /// The message in the query string, for gateways that accept nothing
    /// else. The runtime settings must acknowledge that the content reaches
    /// the provider's access logs.
    Get,
}

/// What a provider can do, declared by the package. Whether it
/// deduplicates submissions is declared once, as `idempotentSubmit` on the
/// provider in `notifications.yaml`, where the sender profile checks read it.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpProviderCapabilities {
    pub receipts: ReceiptCapability,
    /// The most sends the provider accepts at once, 1 to 64. A deployment's
    /// `maximumConcurrentRequests` for the provider is at most this.
    #[serde(
        deserialize_with = "typed::bounded_u16::<_, 1, { MAXIMUM_CONCURRENT_REQUESTS as u32 }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = MAXIMUM_CONCURRENT_REQUESTS))
    )]
    pub maximum_concurrent_requests: u16,
    /// The provider's documented send rate, 1 to 1000. The worker enforces
    /// it at claim time; this module only checks it.
    #[serde(
        default,
        deserialize_with = "typed::optional_bounded_u32::<_, 1, MAXIMUM_RATE_PER_SECOND>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = MAXIMUM_RATE_PER_SECOND))
    )]
    pub rate_per_second: Option<u32>,
}

/// A script's path relative to the provider directory: lowercase segments
/// that do not start with a dot, ending in `.rhai`, at most 256 bytes.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ScriptPath(String);

const SCRIPT_PATH_EXPECTED: &str =
    "a relative path of lowercase segments ending in .rhai, at most 256 bytes";
const SCRIPT_PATH_ACTION: &str = "Write a path such as scripts/prepare.rhai.";

impl<'de> Deserialize<'de> for ScriptPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let path = String::deserialize(deserializer)?;
        if valid_script_path(&path) {
            Ok(Self(path))
        } else {
            Err(Invalid::expected(SCRIPT_PATH_EXPECTED, SCRIPT_PATH_ACTION).into_error())
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ScriptPath {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ScriptPath".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "maxLength": MAXIMUM_SCRIPT_PATH_BYTES,
            "pattern": "^([a-z0-9_-][a-z0-9._-]*/)*[a-z0-9_-][a-z0-9._-]*\\.rhai$",
        })
    }
}

fn script_path<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    ScriptPath::deserialize(deserializer).map(|path| path.0)
}

fn optional_script_path<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    script_path(deserializer).map(Some)
}

/// A request header a prepare script may set.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct RequestHeaderName(String);

impl<'de> Deserialize<'de> for RequestHeaderName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = lowercase_header_name(deserializer)?;
        if script_may_set(&name) {
            Ok(Self(name))
        } else {
            Err(Invalid::expected(
                "a header a script may set, not one the runtime sets: authorization, host, \
                 content, cookie, and forwarding headers are the runtime's",
                "Remove the header from request.headers; the runtime sets it.",
            )
            .into_error())
        }
    }
}

/// A response header an interpret script may read.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ResponseHeaderName(String);

impl<'de> Deserialize<'de> for ResponseHeaderName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = lowercase_header_name(deserializer)?;
        if is_script_visible_response_header_name(&name) {
            Ok(Self(name))
        } else {
            Err(Invalid::expected(
                "a response header scripts may read, not one the runtime withholds",
                "Remove the header from responseHeaders; scripts cannot read it.",
            )
            .into_error())
        }
    }
}

#[cfg(feature = "schema")]
fn header_name_schema() -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "minLength": 1,
        "maxLength": registry_notifications_core::MAXIMUM_CALLBACK_HEADER_BYTES,
        "pattern": "^[a-z0-9!#$%&'*+.^_`|~-]+$",
    })
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for RequestHeaderName {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "RequestHeaderName".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        header_name_schema()
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ResponseHeaderName {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ResponseHeaderName".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        header_name_schema()
    }
}

fn lowercase_header_name<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let name = String::deserialize(deserializer)?;
    if valid_lowercase_header_name(&name) {
        Ok(name)
    } else {
        Err(Invalid::expected(
            "a lowercase HTTP header name",
            "Write the header name in lowercase, such as x-request-id.",
        )
        .into_error())
    }
}

const HEADERS_EXPECTED: &str = "a list of at most 16 header names";
const HEADERS_ACTION: &str = "Remove the headers no script sets or reads.";

fn request_headers<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    let names = UniqueList::<RequestHeaderName>::deserialize(deserializer)?.into_vec();
    if names.len() > MAXIMUM_SCRIPT_HEADERS {
        return Err(Invalid::expected(HEADERS_EXPECTED, HEADERS_ACTION).into_error());
    }
    Ok(names.into_iter().map(|name| name.0).collect())
}

fn response_headers<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    let names = UniqueList::<ResponseHeaderName>::deserialize(deserializer)?.into_vec();
    if names.len() > MAXIMUM_SCRIPT_HEADERS {
        return Err(Invalid::expected(HEADERS_EXPECTED, HEADERS_ACTION).into_error());
    }
    Ok(names.into_iter().map(|name| name.0).collect())
}

/// How a provider reports delivery after accepting a message.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReceiptCapability {
    None,
    Callback,
    Reconcile,
}

/// Runtime settings for one HTTP provider.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpProviderSettings {
    /// The provider's origin and path prefix, ending in `/`. Every request
    /// target a script returns is relative to it and stays under it.
    /// `https` in production; `http` only to a loopback host.
    #[serde(deserialize_with = "typed::url")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub base_url: String,
    /// The operator-declared trust bundle the provider's certificate may
    /// chain to, by its name under `tlsTrustProfiles`. Its roots are trusted
    /// in addition to the system roots, not instead of them. The runtime
    /// resolves the name to PEM and passes it to
    /// [`HttpProviderSettings::activate`].
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::LocalId>")
    )]
    pub tls_trust_profile: Option<String>,
    /// One send's whole budget in milliseconds: resolution, connection,
    /// request, and response.
    #[serde(deserialize_with = "typed::bounded_u64::<_, 1, MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS>")]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS))
    )]
    pub attempt_timeout_milliseconds: u64,
    /// The largest response body read, at most 1 MiB.
    #[serde(deserialize_with = "typed::bounded_u64::<_, 1, MAXIMUM_RESPONSE_BYTES>")]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = MAXIMUM_RESPONSE_BYTES))
    )]
    pub maximum_response_bytes: u64,
    /// The most sends this deployment has in flight to the provider, at most
    /// the package's declared `capabilities.maximumConcurrentRequests`.
    #[serde(
        deserialize_with = "typed::bounded_u16::<_, 1, { MAXIMUM_CONCURRENT_REQUESTS as u32 }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = MAXIMUM_CONCURRENT_REQUESTS))
    )]
    pub maximum_concurrent_requests: u16,
    pub redirects: RedirectPolicy,
    /// Exact RFC 1918, CGNAT, or unique-local networks an `https` provider may
    /// resolve into, for an in-country gateway on a private network. Every
    /// other non-public address is refused. Omitted, the provider may resolve
    /// only to public addresses.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(length(max = MAX_DESTINATION_PRIVATE_CIDRS))
    )]
    pub allowed_private_cidrs: Vec<String>,
    /// Required, and only allowed, when the package sends with `get`: the
    /// message content travels in the query string, where provider access
    /// logs keep it.
    #[serde(default)]
    pub acknowledge_query_string_content: bool,
    pub authentication: HttpProviderAuthentication,
    /// How the provider's delivery callbacks are authenticated. Required
    /// exactly when the package declares `receipts: callback`.
    #[serde(default)]
    pub callback_verifier: Option<CallbackVerifierConfig>,
}

impl fmt::Debug for HttpProviderSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpProviderSettings")
            .field("base_url", &self.base_url)
            .field("tls_trust_profile", &self.tls_trust_profile)
            .field(
                "attempt_timeout_milliseconds",
                &self.attempt_timeout_milliseconds,
            )
            .field("maximum_response_bytes", &self.maximum_response_bytes)
            .field(
                "maximum_concurrent_requests",
                &self.maximum_concurrent_requests,
            )
            .field("allowed_private_cidrs", &self.allowed_private_cidrs)
            .field(
                "acknowledge_query_string_content",
                &self.acknowledge_query_string_content,
            )
            .field("authentication", &self.authentication)
            .field("callback_verifier", &self.callback_verifier.is_some())
            .finish()
    }
}

/// Redirect handling. A provider redirect is never followed.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RedirectPolicy {
    Deny,
}

/// How a send authenticates to the provider, chosen by `type`. The
/// credential is added by Rust after the prepare script returns; no script
/// ever sees it.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum HttpProviderAuthentication {
    /// No credential. Only for a loopback development provider.
    None {},
    /// `Authorization: Basic` over the two resolved values.
    Basic {
        #[serde(deserialize_with = "secret_reference")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "registry_platform_config::SecretReference")
        )]
        username_ref: String,
        #[serde(deserialize_with = "secret_reference")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "registry_platform_config::SecretReference")
        )]
        password_ref: String,
    },
    /// `Authorization: <scheme> <token>`. Absent, the scheme is `Bearer`,
    /// the only one the destination substrate presents today.
    StaticAuthorization {
        #[serde(deserialize_with = "secret_reference")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "registry_platform_config::SecretReference")
        )]
        token_ref: String,
        #[serde(default)]
        scheme: Option<String>,
    },
    /// The resolved value in the named request header.
    StaticApiKey {
        header_name: String,
        #[serde(deserialize_with = "secret_reference")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "registry_platform_config::SecretReference")
        )]
        value_ref: String,
    },
    /// The resolved value in the named query parameter, appended after the
    /// script's own target.
    StaticApiKeyQuery {
        parameter_name: String,
        #[serde(deserialize_with = "secret_reference")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "registry_platform_config::SecretReference")
        )]
        value_ref: String,
    },
    /// AWS Signature Version 4 for a JSON API. Rust signs the final request;
    /// credentials are never exposed to provider scripts.
    AwsSigv4 {
        region: String,
        service: String,
        #[serde(deserialize_with = "secret_reference")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "registry_platform_config::SecretReference")
        )]
        access_key_id_ref: String,
        #[serde(deserialize_with = "secret_reference")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "registry_platform_config::SecretReference")
        )]
        secret_access_key_ref: String,
        /// The session token for temporary credentials. Omitted, the request
        /// is signed without one.
        #[serde(default, deserialize_with = "optional_secret_reference")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_config::SecretReference>")
        )]
        session_token_ref: Option<String>,
    },
    /// An OAuth 2.0 client-credentials bearer token, fetched from
    /// `tokenEndpoint` and cached.
    Oauth2ClientCredentials {
        #[serde(deserialize_with = "typed::url")]
        #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
        token_endpoint: String,
        #[serde(deserialize_with = "secret_reference")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "registry_platform_config::SecretReference")
        )]
        client_id_ref: String,
        #[serde(deserialize_with = "secret_reference")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "registry_platform_config::SecretReference")
        )]
        client_secret_ref: String,
        /// Where the client secret travels. The token request carries it in
        /// the form body; `basic-header` is refused until the substrate can
        /// place it there.
        #[serde(default)]
        credential_placement: Option<CredentialPlacement>,
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        audience: Option<String>,
        #[serde(default)]
        resource: Option<String>,
        /// The longest a fetched token is reused, in seconds.
        #[serde(
            deserialize_with = "typed::bounded_u64::<_, MINIMUM_TOKEN_CACHE_SECONDS, MAXIMUM_TOKEN_CACHE_SECONDS>"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(range(min = MINIMUM_TOKEN_CACHE_SECONDS, max = MAXIMUM_TOKEN_CACHE_SECONDS))
        )]
        maximum_cache_seconds: u64,
        /// The lifetime assumed, in seconds, when the token response carries
        /// no `expires_in`. Omitted, `expires_in` is required.
        #[serde(
            default,
            deserialize_with = "typed::optional_bounded_u64::<_, MINIMUM_TOKEN_CACHE_SECONDS, MAXIMUM_TOKEN_CACHE_SECONDS>"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(range(min = MINIMUM_TOKEN_CACHE_SECONDS, max = MAXIMUM_TOKEN_CACHE_SECONDS))
        )]
        assumed_lifetime_seconds: Option<u64>,
    },
}
registry_platform_yaml::tagged_union!(HttpProviderAuthentication);

impl HttpProviderAuthentication {
    /// The authentication type, as written in configuration.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::None {} => "none",
            Self::Basic { .. } => "basic",
            Self::StaticAuthorization { .. } => "static-authorization",
            Self::StaticApiKey { .. } => "static-api-key",
            Self::StaticApiKeyQuery { .. } => "static-api-key-query",
            Self::Oauth2ClientCredentials { .. } => "oauth2-client-credentials",
            Self::AwsSigv4 { .. } => "aws-sigv4",
        }
    }
}

impl fmt::Debug for HttpProviderAuthentication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpProviderAuthentication")
            .field("type", &self.kind())
            .finish_non_exhaustive()
    }
}

/// Where an OAuth client secret travels in the token request.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialPlacement {
    BasicHeader,
    FormBody,
}

/// Why an HTTP provider cannot be activated. Each message names the field and
/// never a secret value or a secret reference's name.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum HttpProviderError {
    #[error("{field}: {reason}")]
    Invalid { field: &'static str, reason: String },
    #[error("{0}")]
    Secret(String),
    #[error("{script}: {reason}")]
    Script {
        script: &'static str,
        reason: &'static str,
    },
}

pub(crate) fn invalid(field: &'static str, reason: impl Into<String>) -> HttpProviderError {
    HttpProviderError::Invalid {
        field,
        reason: reason.into(),
    }
}

impl HttpProviderPackage {
    /// Read one `provider.yaml` through `reader`, without the checks that
    /// read two members together. A refusal is the report a check prints
    /// unchanged.
    pub fn decode(reader: Reader<'_>, bytes: &[u8]) -> Result<Decoded<Self>, Report> {
        reader.decode(bytes, &Expect::one(&NOTIFICATIONS_PROVIDER_FORMAT))
    }

    /// Every finding about the file that reads two members together. What
    /// one member decides by itself the reader already refused.
    #[must_use]
    pub fn findings(&self) -> Vec<NotificationsFinding> {
        match (self.capabilities.receipts, self.receipt_script.is_some()) {
            (ReceiptCapability::Callback, false) => vec![NotificationsFinding::new(
                FindingReason::ReceiptScriptRequired,
                "/capabilities/receipts",
            )],
            (ReceiptCapability::None | ReceiptCapability::Reconcile, true) => {
                vec![NotificationsFinding::new(
                    FindingReason::ReceiptScriptNotAllowed,
                    "/receiptScript",
                )]
            }
            _ => Vec::new(),
        }
    }

    /// Check the package half on its own, as activation does with a package
    /// that was not read from a file.
    ///
    /// # Errors
    ///
    /// [`HttpProviderError::Invalid`] naming the first member that fails.
    pub fn validate(&self) -> Result<(), HttpProviderError> {
        check_script_path("prepareScript", &self.prepare_script)?;
        if let Some(path) = &self.interpret_script {
            check_script_path("interpretScript", path)?;
        }
        if let Some(path) = &self.receipt_script {
            check_script_path("receiptScript", path)?;
        }
        check_header_names(
            "request.headers",
            &self.request.headers,
            script_may_set,
            "names a header the runtime sets; scripts cannot set it",
        )?;
        check_header_names(
            "responseHeaders",
            &self.response_headers,
            is_script_visible_response_header_name,
            "names a header the runtime withholds; scripts cannot read it",
        )?;
        let capabilities = &self.capabilities;
        if !(1..=MAXIMUM_CONCURRENT_REQUESTS).contains(&capabilities.maximum_concurrent_requests) {
            return Err(invalid(
                "capabilities.maximumConcurrentRequests",
                format!("must be 1 to {MAXIMUM_CONCURRENT_REQUESTS}"),
            ));
        }
        if capabilities
            .rate_per_second
            .is_some_and(|rate| !(1..=MAXIMUM_RATE_PER_SECOND).contains(&rate))
        {
            return Err(invalid(
                "capabilities.ratePerSecond",
                format!("must be 1 to {MAXIMUM_RATE_PER_SECOND}"),
            ));
        }
        match (capabilities.receipts, self.receipt_script.is_some()) {
            (ReceiptCapability::Callback, false) => Err(invalid(
                "receiptScript",
                "is required when capabilities.receipts is callback",
            )),
            (ReceiptCapability::None | ReceiptCapability::Reconcile, true) => Err(invalid(
                "receiptScript",
                "is allowed only when capabilities.receipts is callback",
            )),
            _ => Ok(()),
        }
    }
}

/// Whether a prepare script may set the request header `name`.
fn script_may_set(name: &str) -> bool {
    is_script_writable_request_header_name(name) && name != "content-type"
}

fn valid_script_path(path: &str) -> bool {
    path.len() <= MAXIMUM_SCRIPT_PATH_BYTES
        && path.ends_with(".rhai")
        && path.split('/').all(|segment| {
            segment.bytes().next().is_some_and(|byte| byte != b'.')
                && segment.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'_' | b'-')
                })
        })
}

fn valid_lowercase_header_name(name: &str) -> bool {
    valid_header_name(name) && !name.bytes().any(|byte| byte.is_ascii_uppercase())
}

fn check_script_path(field: &'static str, path: &str) -> Result<(), HttpProviderError> {
    if valid_script_path(path) {
        Ok(())
    } else {
        Err(invalid(
            field,
            "must be a relative package path of lowercase segments ending in .rhai",
        ))
    }
}

fn check_header_names(
    field: &'static str,
    names: &[String],
    allowed: impl Fn(&str) -> bool,
    refused: &'static str,
) -> Result<(), HttpProviderError> {
    if names.len() > MAXIMUM_SCRIPT_HEADERS {
        return Err(invalid(
            field,
            format!("may name at most {MAXIMUM_SCRIPT_HEADERS} headers"),
        ));
    }
    for (index, name) in names.iter().enumerate() {
        if !valid_lowercase_header_name(name) {
            return Err(invalid(field, "every name must be a lowercase header name"));
        }
        if !allowed(name) {
            return Err(invalid(field, refused));
        }
        if names[..index].contains(name) {
            return Err(invalid(field, "names a header twice"));
        }
    }
    Ok(())
}

/// The connection an activated provider sends through, checked.
pub(crate) struct CheckedConnection {
    pub origin: String,
    pub base_path: String,
    pub development: bool,
    pub allowed_private_cidrs: Vec<IpNet>,
    pub timeout: Duration,
    pub maximum_response_bytes: usize,
}

/// A resolved credential, ready to be placed by Rust.
pub(crate) enum ResolvedAuthentication {
    None,
    /// The base64 `user:password` payload.
    Basic(Zeroizing<Vec<u8>>),
    Bearer(Zeroizing<Vec<u8>>),
    ApiKeyHeader {
        name: String,
        value: Zeroizing<Vec<u8>>,
    },
    ApiKeyQuery {
        name: String,
        value: Zeroizing<Vec<u8>>,
    },
    OAuth2(ResolvedOAuth2),
    AwsSigv4(ResolvedAwsSigv4),
}

pub(crate) struct ResolvedAwsSigv4 {
    pub region: String,
    pub service: String,
    pub access_key_id: Zeroizing<Vec<u8>>,
    pub secret_access_key: Zeroizing<Vec<u8>>,
    pub session_token: Option<Zeroizing<Vec<u8>>>,
}

pub(crate) struct ResolvedOAuth2 {
    pub origin: String,
    pub path: String,
    pub development: bool,
    pub form_body: Zeroizing<Vec<u8>>,
    pub maximum_cache_seconds: u32,
    pub assumed_lifetime_seconds: Option<u32>,
}

impl HttpProviderSettings {
    /// Every secret reference these settings name, with the member naming
    /// it, so a runtime can check its providers are enabled.
    #[must_use]
    pub fn secret_references(&self) -> Vec<(&'static str, &str)> {
        let mut references = match &self.authentication {
            HttpProviderAuthentication::None {} => Vec::new(),
            HttpProviderAuthentication::Basic {
                username_ref,
                password_ref,
            } => vec![
                ("authentication.usernameRef", username_ref.as_str()),
                ("authentication.passwordRef", password_ref.as_str()),
            ],
            HttpProviderAuthentication::StaticAuthorization { token_ref, .. } => {
                vec![("authentication.tokenRef", token_ref.as_str())]
            }
            HttpProviderAuthentication::StaticApiKey { value_ref, .. }
            | HttpProviderAuthentication::StaticApiKeyQuery { value_ref, .. } => {
                vec![("authentication.valueRef", value_ref.as_str())]
            }
            HttpProviderAuthentication::AwsSigv4 {
                access_key_id_ref,
                secret_access_key_ref,
                session_token_ref,
                ..
            } => {
                let mut references = vec![
                    ("authentication.accessKeyIdRef", access_key_id_ref.as_str()),
                    (
                        "authentication.secretAccessKeyRef",
                        secret_access_key_ref.as_str(),
                    ),
                ];
                if let Some(reference) = session_token_ref {
                    references.push(("authentication.sessionTokenRef", reference.as_str()));
                }
                references
            }
            HttpProviderAuthentication::Oauth2ClientCredentials {
                client_id_ref,
                client_secret_ref,
                ..
            } => vec![
                ("authentication.clientIdRef", client_id_ref.as_str()),
                ("authentication.clientSecretRef", client_secret_ref.as_str()),
            ],
        };
        if let Some(verifier) = &self.callback_verifier {
            references.push(verifier.secret_reference());
        }
        references
    }

    pub(crate) fn check_connection(
        &self,
        package: &HttpProviderPackage,
        trust_bundle_pem: Option<&[u8]>,
    ) -> Result<CheckedConnection, HttpProviderError> {
        let (origin, base_path, development) = split_base_url("baseUrl", &self.base_url, true)?;
        match (&self.tls_trust_profile, trust_bundle_pem) {
            (Some(name), Some(_)) if !name.is_empty() && !development => {}
            (None, None) => {}
            (Some(_), _) if development => {
                return Err(invalid(
                    "tlsTrustProfile",
                    "applies only to an https baseUrl",
                ))
            }
            _ => {
                return Err(invalid(
                    "tlsTrustProfile",
                    "names a trust bundle exactly when one is supplied for it",
                ))
            }
        }
        if !(1..=MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS).contains(&self.attempt_timeout_milliseconds)
        {
            return Err(invalid(
                "attemptTimeoutMilliseconds",
                format!("must be 1 to {MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS}"),
            ));
        }
        if !(1..=MAXIMUM_RESPONSE_BYTES).contains(&self.maximum_response_bytes) {
            return Err(invalid(
                "maximumResponseBytes",
                format!("must be 1 to {MAXIMUM_RESPONSE_BYTES}"),
            ));
        }
        if self.maximum_concurrent_requests == 0
            || self.maximum_concurrent_requests > package.capabilities.maximum_concurrent_requests
        {
            return Err(invalid(
                "maximumConcurrentRequests",
                "must be 1 to the package's capabilities.maximumConcurrentRequests",
            ));
        }
        if self.allowed_private_cidrs.len() > MAX_DESTINATION_PRIVATE_CIDRS {
            return Err(invalid(
                "allowedPrivateCidrs",
                format!("may list at most {MAX_DESTINATION_PRIVATE_CIDRS} networks"),
            ));
        }
        if development && !self.allowed_private_cidrs.is_empty() {
            return Err(invalid(
                "allowedPrivateCidrs",
                "applies only to an https baseUrl",
            ));
        }
        let allowed_private_cidrs = self
            .allowed_private_cidrs
            .iter()
            .map(|raw| {
                raw.parse::<IpNet>()
                    .map_err(|_| invalid("allowedPrivateCidrs", "every entry must be a CIDR"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        match (
            package.request.method,
            self.acknowledge_query_string_content,
        ) {
            (HttpSendMethod::Get, false) => {
                return Err(invalid(
                    "acknowledgeQueryStringContent",
                    "must be true for a provider that sends with get",
                ))
            }
            (HttpSendMethod::Post, true) => {
                return Err(invalid(
                    "acknowledgeQueryStringContent",
                    "applies only to a provider that sends with get",
                ))
            }
            _ => {}
        }
        match (
            package.capabilities.receipts,
            self.callback_verifier.as_ref(),
        ) {
            (ReceiptCapability::Callback, None) => {
                return Err(invalid(
                    "callbackVerifier",
                    "is required when the package declares receipts: callback",
                ))
            }
            (ReceiptCapability::None | ReceiptCapability::Reconcile, Some(_)) => {
                return Err(invalid(
                    "callbackVerifier",
                    "is allowed only when the package declares receipts: callback",
                ))
            }
            _ => {}
        }
        Ok(CheckedConnection {
            origin,
            base_path,
            development,
            allowed_private_cidrs,
            timeout: Duration::from_millis(self.attempt_timeout_milliseconds),
            maximum_response_bytes: usize::try_from(self.maximum_response_bytes)
                .unwrap_or(usize::MAX),
        })
    }

    pub(crate) fn resolve_authentication(
        &self,
        package: &HttpProviderPackage,
        development: bool,
        secrets: &SecretResolver,
    ) -> Result<ResolvedAuthentication, HttpProviderError> {
        match &self.authentication {
            HttpProviderAuthentication::None {} => {
                if development {
                    Ok(ResolvedAuthentication::None)
                } else {
                    Err(invalid(
                        "authentication",
                        "type none is allowed only for a loopback http baseUrl",
                    ))
                }
            }
            HttpProviderAuthentication::Basic {
                username_ref,
                password_ref,
            } => {
                let username = resolve(secrets, "authentication.usernameRef", username_ref)?;
                let password = resolve(secrets, "authentication.passwordRef", password_ref)?;
                if username.expose_secret().contains(&b':') {
                    return Err(invalid(
                        "authentication.usernameRef",
                        "the resolved username must not contain a colon",
                    ));
                }
                let mut joined =
                    Zeroizing::new(Vec::with_capacity(username.len() + 1 + password.len()));
                joined.extend_from_slice(username.expose_secret());
                joined.push(b':');
                joined.extend_from_slice(password.expose_secret());
                let encoded = encode_basic(&joined);
                if encoded.len() > MAXIMUM_CREDENTIAL_VALUE_BYTES * 2 {
                    return Err(invalid(
                        "authentication.passwordRef",
                        "the encoded username and password must be at most 8192 bytes",
                    ));
                }
                Ok(ResolvedAuthentication::Basic(encoded))
            }
            HttpProviderAuthentication::StaticAuthorization { token_ref, scheme } => {
                if scheme
                    .as_deref()
                    .is_some_and(|scheme| !scheme.eq_ignore_ascii_case("bearer"))
                {
                    return Err(invalid(
                        "authentication.scheme",
                        "only Bearer is presented today",
                    ));
                }
                Ok(ResolvedAuthentication::Bearer(resolve_bounded(
                    secrets,
                    "authentication.tokenRef",
                    token_ref,
                )?))
            }
            HttpProviderAuthentication::StaticApiKey {
                header_name,
                value_ref,
            } => {
                let name = header_name.to_ascii_lowercase();
                if !valid_header_name(&name)
                    || !is_script_writable_request_header_name(&name)
                    || name == "content-type"
                {
                    return Err(invalid(
                        "authentication.headerName",
                        "must be a header name the runtime does not own",
                    ));
                }
                if package.request.headers.contains(&name) {
                    return Err(invalid(
                        "authentication.headerName",
                        "must not also be a script-writable request header",
                    ));
                }
                Ok(ResolvedAuthentication::ApiKeyHeader {
                    name,
                    value: resolve_bounded(secrets, "authentication.valueRef", value_ref)?,
                })
            }
            HttpProviderAuthentication::StaticApiKeyQuery {
                parameter_name,
                value_ref,
            } => {
                if parameter_name.is_empty()
                    || parameter_name.len() > 64
                    || !parameter_name.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                    })
                {
                    return Err(invalid(
                        "authentication.parameterName",
                        "must be 1 to 64 ASCII letters, digits, `_`, `-`, or `.`",
                    ));
                }
                Ok(ResolvedAuthentication::ApiKeyQuery {
                    name: parameter_name.clone(),
                    value: resolve_bounded(secrets, "authentication.valueRef", value_ref)?,
                })
            }
            HttpProviderAuthentication::AwsSigv4 {
                region,
                service,
                access_key_id_ref,
                secret_access_key_ref,
                session_token_ref,
            } => {
                for (field, value) in [
                    ("authentication.region", region),
                    ("authentication.service", service),
                ] {
                    if value.is_empty()
                        || value.len() > 64
                        || !value.bytes().all(|byte| {
                            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                        })
                    {
                        return Err(invalid(
                            field,
                            "must be 1 to 64 lowercase ASCII letters, digits, or hyphens",
                        ));
                    }
                }
                if package.request.method != HttpSendMethod::Post {
                    return Err(invalid(
                        "authentication",
                        "aws-sigv4 requires a JSON POST provider",
                    ));
                }
                let access_key_id =
                    resolve_bounded(secrets, "authentication.accessKeyIdRef", access_key_id_ref)?;
                if access_key_id.len() > 128 {
                    return Err(invalid("authentication.accessKeyIdRef", "the resolved access key identifier must be 1 to 128 ASCII letters or digits"));
                }
                check_aws_credential(
                    "authentication.accessKeyIdRef",
                    access_key_id_ref,
                    &access_key_id,
                    u8::is_ascii_alphanumeric,
                    "ASCII letters or digits",
                )?;
                let secret_access_key = resolve_bounded(
                    secrets,
                    "authentication.secretAccessKeyRef",
                    secret_access_key_ref,
                )?;
                check_aws_credential(
                    "authentication.secretAccessKeyRef",
                    secret_access_key_ref,
                    &secret_access_key,
                    |byte| matches!(byte, 0x21..=0x7e),
                    "printable ASCII without spaces",
                )?;
                let session_token = session_token_ref
                    .as_deref()
                    .map(|reference| {
                        let token =
                            resolve_bounded(secrets, "authentication.sessionTokenRef", reference)?;
                        check_aws_credential(
                            "authentication.sessionTokenRef",
                            reference,
                            &token,
                            |byte| matches!(byte, 0x21..=0x7e),
                            "printable ASCII without spaces",
                        )?;
                        Ok::<_, HttpProviderError>(token)
                    })
                    .transpose()?;
                Ok(ResolvedAuthentication::AwsSigv4(ResolvedAwsSigv4 {
                    region: region.clone(),
                    service: service.clone(),
                    access_key_id,
                    secret_access_key,
                    session_token,
                }))
            }
            HttpProviderAuthentication::Oauth2ClientCredentials {
                token_endpoint,
                client_id_ref,
                client_secret_ref,
                credential_placement,
                scope,
                audience,
                resource,
                maximum_cache_seconds,
                assumed_lifetime_seconds,
            } => {
                if matches!(credential_placement, Some(CredentialPlacement::BasicHeader)) {
                    return Err(invalid(
                        "authentication.credentialPlacement",
                        "basic-header is not supported; the client secret travels in the form body",
                    ));
                }
                let (origin, path, token_development) =
                    split_base_url("authentication.tokenEndpoint", token_endpoint, false)?;
                if token_development != development {
                    return Err(invalid(
                        "authentication.tokenEndpoint",
                        "must use the same scheme as baseUrl",
                    ));
                }
                let cache_range = MINIMUM_TOKEN_CACHE_SECONDS..=MAXIMUM_TOKEN_CACHE_SECONDS;
                if !cache_range.contains(maximum_cache_seconds) {
                    return Err(invalid(
                        "authentication.maximumCacheSeconds",
                        format!(
                            "must be {MINIMUM_TOKEN_CACHE_SECONDS} to {MAXIMUM_TOKEN_CACHE_SECONDS}"
                        ),
                    ));
                }
                if assumed_lifetime_seconds.is_some_and(|value| !cache_range.contains(&value)) {
                    return Err(invalid(
                        "authentication.assumedLifetimeSeconds",
                        format!(
                            "must be {MINIMUM_TOKEN_CACHE_SECONDS} to {MAXIMUM_TOKEN_CACHE_SECONDS}"
                        ),
                    ));
                }
                for (field, value) in [
                    ("authentication.scope", scope),
                    ("authentication.audience", audience),
                    ("authentication.resource", resource),
                ] {
                    if value
                        .as_deref()
                        .is_some_and(|value| value.is_empty() || value.len() > 1_024)
                    {
                        return Err(invalid(field, "must be 1 to 1024 bytes when present"));
                    }
                }
                let client_id = resolve(secrets, "authentication.clientIdRef", client_id_ref)?;
                let client_secret =
                    resolve(secrets, "authentication.clientSecretRef", client_secret_ref)?;
                let form_body = token_form_body(
                    client_id.expose_secret(),
                    client_secret.expose_secret(),
                    [
                        ("scope", scope.as_deref()),
                        ("audience", audience.as_deref()),
                        ("resource", resource.as_deref()),
                    ],
                )
                .map_err(|()| {
                    invalid(
                        "authentication.clientIdRef",
                        "the resolved client credentials must be UTF-8",
                    )
                })?;
                Ok(ResolvedAuthentication::OAuth2(ResolvedOAuth2 {
                    origin,
                    path,
                    development: token_development,
                    form_body,
                    maximum_cache_seconds: u32::try_from(*maximum_cache_seconds)
                        .unwrap_or(u32::MAX),
                    assumed_lifetime_seconds: assumed_lifetime_seconds
                        .map(|value| u32::try_from(value).unwrap_or(u32::MAX)),
                }))
            }
        }
    }
}

/// Split a configured URL into the origin a destination policy freezes and
/// its path. A base URL's path must end in `/`, so a relative script target
/// joins it without ambiguity; a token endpoint's path is used as written.
fn split_base_url(
    field: &'static str,
    configured: &str,
    base: bool,
) -> Result<(String, String, bool), HttpProviderError> {
    let parsed = Url::parse(configured).map_err(|_| invalid(field, "must be an absolute URL"))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(invalid(
            field,
            "must not carry credentials, a query, or a fragment",
        ));
    }
    let selected = select_destination(&parsed, None, &[]).map_err(|error| {
        let message = match error {
            DestinationSelectionError::PrivateNetworkNotDeclared => {
                "http is allowed only to a loopback host; use https"
            }
            _ => "must use https, or http to a loopback host",
        };
        invalid(field, message)
    })?;
    let development = selected.transport() == TransportClass::LoopbackPlaintext;
    // The URL parser resolves dot segments and their escapes, so the
    // configured text is checked too: the path sent is the path written.
    let path = parsed.path().to_owned();
    if !path.is_ascii()
        || path.contains(['%', '\\', '*'])
        || path.contains("//")
        || configured.contains(['%', '\\'])
        || configured
            .split('/')
            .any(|segment| segment == "." || segment == "..")
    {
        return Err(invalid(
            field,
            "the path must be plain ASCII segments without escapes or wildcards",
        ));
    }
    if base && !path.ends_with('/') {
        return Err(invalid(field, "the path must end in /"));
    }
    let mut origin = parsed;
    origin.set_path("");
    Ok((origin.to_string(), path, development))
}

fn resolve(
    secrets: &SecretResolver,
    field: &'static str,
    reference: &str,
) -> Result<ProtectedSecret, HttpProviderError> {
    SecretReference::parse(reference).map_err(|error| {
        HttpProviderError::Secret(describe_secret_failure(field, reference, &error))
    })?;
    secrets.resolve(reference).map_err(|error| {
        HttpProviderError::Secret(describe_secret_failure(field, reference, &error))
    })
}

fn resolve_bounded(
    secrets: &SecretResolver,
    field: &'static str,
    reference: &str,
) -> Result<Zeroizing<Vec<u8>>, HttpProviderError> {
    let value = resolve(secrets, field, reference)?;
    if value.len() > MAXIMUM_CREDENTIAL_VALUE_BYTES {
        return Err(invalid(
            field,
            format!("the resolved value must be at most {MAXIMUM_CREDENTIAL_VALUE_BYTES} bytes"),
        ));
    }
    Ok(Zeroizing::new(value.expose_secret().to_vec()))
}

/// Refuse a resolved AWS credential with a byte the signature cannot carry,
/// naming the reference and the byte class but never the value. A secret
/// file written with `echo` ends in a line break; that is refused, not
/// trimmed, so the file on disk stays the value that is signed.
fn check_aws_credential(
    field: &'static str,
    reference: &str,
    value: &[u8],
    allowed: impl Fn(&u8) -> bool,
    rule: &str,
) -> Result<(), HttpProviderError> {
    if value.iter().all(&allowed) {
        return Ok(());
    }
    let problem = if value.iter().any(u8::is_ascii_whitespace) {
        "it contains whitespace or a line break; write the secret without a trailing newline"
    } else {
        "it contains a character outside that set"
    };
    Err(invalid(
        field,
        format!("the secret {reference} must be {rule}, but {problem}"),
    ))
}

fn encode_basic(joined: &[u8]) -> Zeroizing<Vec<u8>> {
    use base64::Engine as _;
    Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .encode(joined)
            .into_bytes(),
    )
}

fn token_form_body(
    client_id: &[u8],
    client_secret: &[u8],
    extra: [(&'static str, Option<&str>); 3],
) -> Result<Zeroizing<Vec<u8>>, ()> {
    let client_id = std::str::from_utf8(client_id).map_err(|_| ())?;
    let client_secret = std::str::from_utf8(client_secret).map_err(|_| ())?;
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer
        .append_pair("grant_type", "client_credentials")
        .append_pair("client_id", client_id)
        .append_pair("client_secret", client_secret);
    for (name, value) in extra {
        if let Some(value) = value {
            serializer.append_pair(name, value);
        }
    }
    Ok(Zeroizing::new(serializer.finish().into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_and_token_paths_keep_the_configured_https_origin() {
        let expected_origin = "https://provider.example.test:8443/".to_owned();
        let (origin, path, development) =
            split_base_url("baseUrl", "https://provider.example.test:8443/v1/", true).unwrap();
        assert_eq!(
            (origin, path, development),
            (expected_origin.clone(), "/v1/".to_owned(), false)
        );
        let (origin, path, development) = split_base_url(
            "authentication.tokenEndpoint",
            "https://provider.example.test:8443/issuer/token",
            false,
        )
        .unwrap();
        assert_eq!(
            (origin, path, development),
            (expected_origin, "/issuer/token".to_owned(), false)
        );
    }

    #[test]
    fn plain_http_is_allowed_only_to_a_loopback_host() {
        for base_url in [
            "http://127.0.0.1:9/v1/",
            "http://127.4.5.6:9/v1/",
            "http://[::1]:9/v1/",
            "http://[::ffff:127.0.0.1]:9/v1/",
            "http://localhost:9/v1/",
            "http://LOCALHOST:9/v1/",
        ] {
            let (_, _, development) = split_base_url("baseUrl", base_url, true)
                .unwrap_or_else(|error| panic!("{base_url}: {error}"));
            assert!(development, "{base_url}");
        }
        for base_url in [
            "http://localhost.:9/v1/",
            "http://gateway.localhost:9/v1/",
            "http://10.0.0.1:9/v1/",
            "http://0.0.0.0:9/v1/",
            "http://[::]:9/v1/",
            "http://[::ffff:10.0.0.1]:9/v1/",
            "http://169.254.169.254/v1/",
        ] {
            let error = split_base_url("baseUrl", base_url, true)
                .expect_err(base_url)
                .to_string();
            assert!(error.contains("loopback"), "{base_url}: {error}");
        }
    }
}
