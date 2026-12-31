// SPDX-License-Identifier: Apache-2.0

//! The generated Session function table and the runtime facts used to build it.

use std::collections::BTreeMap;

use registry_platform_yaml::{
    ApiVersion, BoundedU32, Digest, EnvelopeRule, ExternalId, FormatSpec, Identified, Invalid,
    LocalId, UniqueIdList, UniqueList,
};
use serde::{Deserialize, Serialize};

use crate::service_compiler::WebhookScheme;
use crate::{SecretProvidersConfig, SecretReference};

pub const SESSION_RUNTIME_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "PlatformSessionRuntimeConfig",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/platform/session-runtime/v1alpha1",
        )],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

/// The prefix Session keeps for its own public routes.
pub const SESSION_PREFIX: &str = "/session/";
pub const FUNCTIONS_PREFIX: &str = "/api/functions/";
pub const MACHINE_FUNCTIONS_PREFIX: &str = "/api/machine/functions/";
pub const WEBHOOK_FUNCTIONS_PREFIX: &str = "/api/webhooks/functions/";
/// The path on the internal door where a function host releases a call,
/// even if its pass has already expired.
pub const RELEASE_PATH: &str = "/registry-call-pass";
/// The longest module or page path prefix, in bytes.
pub const MAXIMUM_PREFIX_BYTES: usize = 256;

/// Whether `prefix` is a path prefix Session can match exactly: it starts
/// with `/`, holds only visible ASCII, and has no empty segment, dot segment,
/// percent sign, backslash, query, or fragment.
pub fn clean_prefix(prefix: &str) -> bool {
    prefix.len() <= MAXIMUM_PREFIX_BYTES
        && prefix.starts_with('/')
        && prefix.bytes().all(|byte| byte.is_ascii_graphic())
        && !prefix.contains(['%', '\\', '?', '#'])
        && !prefix.contains("//")
        && prefix
            .split('/')
            .all(|segment| segment != "." && segment != "..")
}

/// The generated gateway route name for a page prefix, shared by validation
/// and Envoy route generation.
pub fn page_gateway_route_name(prefix: &str) -> String {
    format!("page-{}", prefix.trim_matches('/').replace('/', "-"))
}

/// Whether `prefix` holds a path. A trailing slash requires that slash,
/// while a prefix without one holds its own path and paths below it at a
/// segment boundary.
pub fn prefix_holds(prefix: &str, path: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| prefix.ends_with('/') || rest.is_empty() || rest.starts_with('/'))
}

/// Selects how an authored Session page matches its path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum PageMatch {
    #[default]
    Prefix,
    Exact,
}

impl PageMatch {
    /// An exact page match is supported at the root only.
    pub fn valid_for_prefix(self, prefix: &str) -> bool {
        self == Self::Prefix || prefix == "/"
    }

    /// Match a request path without its query.
    pub fn holds(self, prefix: &str, path: &str) -> bool {
        match self {
            Self::Prefix => prefix_holds(prefix, path),
            Self::Exact => prefix == path,
        }
    }

    /// Compare with a reserved route namespace, including the path naming
    /// the namespace itself regardless of a trailing slash.
    pub fn overlaps_namespace(self, prefix: &str, namespace: &str) -> bool {
        let namespace = namespace.trim_end_matches('/');
        match self {
            Self::Prefix => {
                let prefix = prefix.trim_end_matches('/');
                prefix_holds(prefix, namespace) || prefix_holds(namespace, prefix)
            }
            Self::Exact => prefix_holds(namespace, prefix),
        }
    }
}

/// Maximum number of product scope lists on one service identity.
pub const MAXIMUM_SERVICE_SCOPE_PRODUCTS: usize = 64;

const MAXIMUM_FUNCTION_SECONDS: u32 = 900;
const DEFAULT_FUNCTION_SECONDS: u32 = 10;
const MAXIMUM_PASSES_PER_SESSION: u32 = 64;
const DEFAULT_PASSES_PER_SESSION: u32 = 16;
const MAXIMUM_PASSES: u32 = 1_000_000;
const DEFAULT_PASSES_PER_FUNCTION: u32 = 64;
const DEFAULT_PASSES: u32 = 1024;

fn default_function_seconds() -> BoundedU32<1, MAXIMUM_FUNCTION_SECONDS> {
    BoundedU32::new(DEFAULT_FUNCTION_SECONDS)
        .expect("the default function timeout is within its bounds")
}

fn default_passes_per_session() -> BoundedU32<1, MAXIMUM_PASSES_PER_SESSION> {
    BoundedU32::new(DEFAULT_PASSES_PER_SESSION)
        .expect("the default per-session pass bound is within its bounds")
}

fn default_passes_per_function() -> BoundedU32<1, MAXIMUM_PASSES> {
    BoundedU32::new(DEFAULT_PASSES_PER_FUNCTION)
        .expect("the default per-function pass bound is within its bounds")
}

fn default_passes() -> BoundedU32<1, MAXIMUM_PASSES> {
    BoundedU32::new(DEFAULT_PASSES).expect("the default pass bound is within its bounds")
}

/// The service's functions and the bounds on their call passes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "FunctionsConfig"))]
pub struct SessionFunctionsBlock {
    /// The id of the service the functions belong to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "LocalId", skip_serializing_if = "Option::is_none")
    )]
    pub service_id: Option<LocalId>,
    /// The digest of the service declaration the functions were built from.
    /// A swap names it in bare hex and is refused when it differs.
    pub declaration_digest: Digest,
    /// How many function calls may be in progress at once.
    #[serde(default)]
    pub passes: PassCaps,
    /// Dedicated audience for machine callers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ResourceUri", skip_serializing_if = "Option::is_none")
    )]
    pub machine_audience: Option<ResourceUri>,
    /// A person's function calls charged once on their first service-authority swap.
    #[serde(default)]
    pub service_calls_per_person: ServiceCallsPerPerson,
    /// Operator-provisioned client identity for each service authority role.
    #[serde(default)]
    pub service_identities: Vec<ServiceIdentity>,
    /// The functions, keyed by id. Their order carries no meaning: they are
    /// held sorted by id.
    #[serde(
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(feature = "schema", schemars(schema_with = "entries_schema"))]
    pub entries: Vec<SessionFunction>,
}

/// The schema of `entries`: a mapping keyed by each function's id, with at
/// least one.
#[cfg(feature = "schema")]
fn entries_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut schema = registry_platform_yaml::id_keyed_schema::<SessionFunction>(generator);
    schema.insert("minProperties".to_owned(), 1.into());
    schema
}

/// How many function calls may be in progress at once. A call over any bound
/// is refused busy at once and mints nothing. A call holds its slot until
/// release or the call deadline, even if its pass expires sooner.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "PassesConfig"))]
pub struct PassCaps {
    /// The most calls in progress for one session. Default: 16.
    #[serde(default = "default_passes_per_session")]
    pub per_session: BoundedU32<1, MAXIMUM_PASSES_PER_SESSION>,
    /// The most calls in progress for one function. Default: 64.
    #[serde(default = "default_passes_per_function")]
    pub per_function: BoundedU32<1, MAXIMUM_PASSES>,
    /// The most calls in progress across every session and function. Default:
    /// 1024.
    #[serde(default = "default_passes")]
    pub total: BoundedU32<1, MAXIMUM_PASSES>,
}

impl Default for PassCaps {
    fn default() -> Self {
        Self {
            per_session: default_passes_per_session(),
            per_function: default_passes_per_function(),
            total: default_passes(),
        }
    }
}

/// One service function.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "FunctionConfig"))]
pub struct SessionFunction {
    /// The function's id, the key it is written under. It is reached at
    /// `/api/functions/<id>` and below.
    pub id: LocalId,
    /// The path the function is reached at: `/api/functions/<id>`, without a
    /// closing `/`. It holds that path and the paths below it.
    pub prefix: String,
    /// The products the function reaches as the person who called it, each
    /// with the module of this file that reaches it. A product is named once
    /// per function, and with one module across the functions. Declaring a
    /// product never widens what the person may do: a call reaches it only
    /// when its module admits the caller's sign-in kind.
    #[serde(default)]
    pub as_caller: UniqueList<ProductModule>,
    /// Products reached with the declared service role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ServiceAuthority", skip_serializing_if = "Option::is_none")
    )]
    pub as_service: Option<ServiceAuthority>,
    /// Who may call the function.
    pub callers: FunctionCallers,
    /// Seconds until the whole answer, or its first byte for a stream.
    /// This also bounds the pass unless `stream.productCalls` is true.
    /// The gateway waits two seconds more for the answer. Default: 10.
    #[serde(default = "default_function_seconds")]
    pub timeout_seconds: BoundedU32<1, MAXIMUM_FUNCTION_SECONDS>,
    /// Write `{}` to stream with default limits. Omit for a whole answer.
    #[serde(
        default,
        deserialize_with = "present_stream",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "FunctionStream", skip_serializing_if = "Option::is_none")
    )]
    pub stream: Option<FunctionStream>,
}

/// Limits on a streaming answer.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionStream {
    /// Seconds allowed between chunks. Default: 30.
    #[serde(default = "default_stream_idle_seconds")]
    pub idle_seconds: BoundedU32<1, MAXIMUM_FUNCTION_SECONDS>,
    /// Seconds allowed for the whole answer. Default: 60.
    #[serde(default = "default_stream_maximum_seconds")]
    pub maximum_seconds: BoundedU32<1, MAXIMUM_FUNCTION_SECONDS>,
    /// Allow product calls until `maximumSeconds`. If false or omitted,
    /// the pass expires at `timeoutSeconds`.
    #[serde(default)]
    pub product_calls: bool,
}

fn present_stream<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<FunctionStream>, D::Error> {
    FunctionStream::deserialize(deserializer).map(Some)
}

fn default_stream_idle_seconds() -> BoundedU32<1, MAXIMUM_FUNCTION_SECONDS> {
    BoundedU32::new(30).expect("the default stream idle timeout is within its bounds")
}

fn default_stream_maximum_seconds() -> BoundedU32<1, MAXIMUM_FUNCTION_SECONDS> {
    BoundedU32::new(60).expect("the default stream duration is within its bounds")
}

impl Identified for SessionFunction {
    fn id(&self) -> &str {
        self.id.as_str()
    }
}

impl SessionFunction {
    /// The path the function is reached at, without a closing `/`: it holds
    /// that path and the paths below it.
    #[must_use]
    pub fn prefix(&self) -> String {
        format!("{FUNCTIONS_PREFIX}{}", self.id.as_str())
    }

    /// Whether the entry's `prefix` is its own path.
    pub fn prefix_is_its_own(&self) -> bool {
        self.prefix == self.prefix()
    }

    /// Whether a person signed in as `kind` may call the function from a
    /// page.
    #[must_use]
    pub fn admits_page(&self, kind: &str) -> bool {
        self.callers
            .page
            .as_ref()
            .is_some_and(|page| page.sign_ins.iter().any(|allowed| allowed.as_str() == kind))
    }

    /// Whether this function admits an unsigned public call.
    #[must_use]
    pub fn is_public(&self) -> bool {
        self.callers.public.is_some()
    }

    pub fn has_machine_caller(&self) -> bool {
        !self.callers.machine.is_empty()
    }

    pub fn machine_clients(&self) -> impl Iterator<Item = &ExternalId> {
        self.callers.machine.iter().map(|entry| &entry.client_id)
    }

    pub fn authorities(&self) -> impl Iterator<Item = &ProductModule> {
        self.as_caller.iter().chain(
            self.as_service
                .iter()
                .flat_map(|service| service.products.iter()),
        )
    }
}

/// A provisioned client whose key Session resolves at startup.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "ServiceIdentityConfig"))]
pub struct ServiceIdentity {
    pub role: LocalId,
    pub client_id: ExternalId,
    pub signing_key_ref: SecretReference,
    /// Generated development preview credentials by exact authored product.
    /// The deployed form uses the role's signing key for its products.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "product_signing_keys_schema")
    )]
    pub product_signing_keys: BTreeMap<LocalId, ProductSigningKey>,
    /// Scopes requested for a product, keyed by its exact authored name in
    /// the role's service authority. Omit a product to request no scopes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(feature = "schema", schemars(schema_with = "required_scopes_schema"))]
    pub required_scopes: BTreeMap<LocalId, Vec<String>>,
}

/// A signing key reserved by the run for one authored product.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProductSigningKey {
    pub signing_key_ref: SecretReference,
}

#[cfg(feature = "schema")]
fn product_signing_keys_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "maxProperties": MAXIMUM_SERVICE_SCOPE_PRODUCTS,
        "propertyNames": generator.subschema_for::<LocalId>(),
        "additionalProperties": generator.subschema_for::<ProductSigningKey>()
    })
}

#[cfg(feature = "schema")]
fn required_scopes_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "maxProperties": MAXIMUM_SERVICE_SCOPE_PRODUCTS,
        "propertyNames": generator.subschema_for::<LocalId>(),
        "additionalProperties": {
            "type": "array",
            "uniqueItems": true,
            "minItems": 1,
            "maxItems": 32,
            "items": {
                "type": "string",
                "minLength": 1,
                "maxLength": 256,
                "pattern": "^[!#-\\[\\]-~]+(?![\\s\\S])"
            }
        }
    })
}

/// The role and products a function may reach under service authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "ServiceAuthorityConfig"))]
pub struct ServiceAuthority {
    pub role: LocalId,
    pub products: UniqueList<ProductModule>,
}

/// A product a function reaches, and the module of this file that reaches
/// it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProductModule {
    /// The product's name, as the service's author wrote it. The function's
    /// host reaches it at `/products/<product>` on the internal door.
    pub product: LocalId,
    /// The id of the module that reaches the product. It declares a
    /// `product`.
    pub module: LocalId,
}

/// The callers a function admits. Each kind of caller is named once.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "FunctionCallersConfig"))]
pub struct FunctionCallers {
    /// A page of the service, with the person's session cookie.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "PageCaller", skip_serializing_if = "Option::is_none")
    )]
    pub page: Option<PageCaller>,
    /// The public, without a session or bearer identity. Write `{}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "PublicCaller", skip_serializing_if = "Option::is_none")
    )]
    pub public: Option<PublicCaller>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub machine: Vec<MachineCaller>,
    /// A webhook sender. Session verifies each delivery before the function
    /// runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "FunctionWebhook", skip_serializing_if = "Option::is_none")
    )]
    pub webhook: Option<FunctionWebhook>,
}

/// A webhook sender and the secret Session verifies its deliveries with.
/// The function never receives the secret.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "WebhookCallerConfig"))]
pub struct FunctionWebhook {
    pub scheme: WebhookScheme,
    /// `secret:file/webhook-<name>` for the authored secret name, read
    /// through Session's file provider.
    pub secret_ref: SecretReference,
    pub delivery: WebhookDelivery,
}

/// How a webhook delivery reaches the function. `inline`: during the
/// sender's request, with the function's answer going to the sender.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum WebhookDelivery {
    Inline,
}

/// A public caller supplies no identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PublicCaller {}

/// A listed bearer client and its role. Omit the role for the default client.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "MachineCallerConfig"))]
pub struct MachineCaller {
    pub client_id: ExternalId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "LocalId", skip_serializing_if = "Option::is_none")
    )]
    pub role: Option<LocalId>,
}

/// A page caller: the sign-in kinds that may call the function.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "PageCallerConfig"))]
pub struct PageCaller {
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub sign_ins: UniqueList<LocalId>,
    /// At least one of these roles must be proved. [] admits all listed sign-ins.
    pub roles: UniqueList<LocalId>,
}

impl PageCaller {
    /// Preserve the service's complete role list when binding the sign-ins
    /// that can reach it, both for a deployment and for a local preview.
    pub fn from_service(roles: &[LocalId], sign_ins: Vec<LocalId>) -> Result<Self, Invalid> {
        if sign_ins.is_empty() {
            return Err(Invalid::expected(
                "at least one sign-in for a page caller",
                "Declare a sign-in that can prove the function's roles.",
            ));
        }
        Ok(Self {
            roles: UniqueList::new(roles.to_vec())?,
            sign_ins: UniqueList::new(sign_ins)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "RateLimitConfig"))]
pub struct ServiceCallsPerPerson {
    /// Requests admitted per minute, on average.
    pub requests_per_minute: BoundedU32<1, 1_000_000>,
    /// Requests admitted at once before the average applies.
    pub burst: BoundedU32<1, 1_000_000>,
}

impl Default for ServiceCallsPerPerson {
    fn default() -> Self {
        Self {
            requests_per_minute: BoundedU32::new(120).expect("valid request rate"),
            burst: BoundedU32::new(30).expect("valid burst"),
        }
    }
}

/// A token audience written as an RFC 8707 absolute resource URI.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(transparent)]
pub struct ResourceUri(String);

impl ResourceUri {
    pub fn new(text: impl Into<String>) -> Result<Self, Invalid> {
        let text = text.into();
        if text.len() <= 512 && crate::identity_facts::valid_resource_uri(&text) {
            Ok(Self(text))
        } else {
            Err(Invalid::expected(
                "an absolute URI of at most 512 characters, without a fragment or user information",
                "Write the token audience as an absolute URI, such as a urn: name or an https URL, \
                 without a fragment or credentials.",
            ))
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for ResourceUri {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl<'de> Deserialize<'de> for ResourceUri {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(Invalid::into_error)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ResourceUri {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ResourceUri".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 1,
            "maxLength": 512,
            "pattern": "^[A-Za-z][A-Za-z0-9+.-]*:(?!//[^/?#]*@)(?:[A-Za-z0-9._~:/?\\[\\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*$"
        })
    }
}

/// A projection of the runtime document. Its remaining members are checked by
/// Session. The functions block can be absent, stale, or in an older shape.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    pub person_audience: Option<String>,
    #[serde(default)]
    pub modules: UniqueIdList<SessionModule>,
    #[serde(default)]
    pub pages: Vec<SessionPage>,
    #[serde(default)]
    pub sign_ins: BTreeMap<LocalId, SessionSignIn>,
    #[serde(default)]
    pub person_roles: BTreeMap<LocalId, crate::session_scopes::PersonRole>,
    #[serde(default)]
    pub secret_providers: SecretProvidersConfig,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionModule {
    pub id: LocalId,
    pub product: Option<LocalId>,
    pub prefix: String,
    pub audience: String,
    pub sign_ins: Option<UniqueList<LocalId>>,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

impl Identified for SessionModule {
    fn id(&self) -> &str {
        self.id.as_str()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionPage {
    pub prefix: String,
    #[serde(default, rename = "match")]
    pub match_mode: PageMatch,
    pub sign_in: Option<LocalId>,
    #[serde(default)]
    pub public: bool,
    #[serde(default, rename = "upstream")]
    _upstream: Option<serde::de::IgnoredAny>,
    /// Session checks a signed-in page's content-hashed asset prefix. It
    /// lies strictly below the page and changes no route's sign-in, so this
    /// reader only accepts it.
    #[serde(default, rename = "hashedAssetPrefix")]
    _hashed_asset_prefix: Option<serde::de::IgnoredAny>,
}

/// Reachability of a declared public page without sign-in under Session's
/// longest-prefix routing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicPageReachability {
    /// Every path the prefix matches is served without sign-in, by this page
    /// or by a longer public page listed as its own entry.
    Full,
    /// Paths under a `shadowedBy` prefix go to a module or signed page, except
    /// paths under a longer public page, which is listed as its own entry.
    /// Every other path the prefix matches is served without sign-in.
    Partial,
}

/// A longer non-public module or signed page whose prefix lies under a public
/// page prefix and intercepts requests that would otherwise reach the public
/// page.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum PublicPageShadow {
    Module {
        id: LocalId,
        prefix: String,
    },
    #[serde(rename_all = "camelCase")]
    Page {
        prefix: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        sign_in: Option<LocalId>,
    },
}

impl PublicPageShadow {
    pub fn prefix(&self) -> &str {
        match self {
            Self::Module { prefix, .. } | Self::Page { prefix, .. } => prefix,
        }
    }

    fn kind_order(&self) -> u8 {
        match self {
            Self::Module { .. } => 0,
            Self::Page { .. } => 1,
        }
    }
}

/// A declared public page and its longest-prefix reachability without sign-in.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicPage {
    pub prefix: String,
    #[serde(rename = "match")]
    pub match_mode: PageMatch,
    pub public: bool,
    pub reachable: PublicPageReachability,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shadowed_by: Vec<PublicPageShadow>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSignIn {
    pub roles: Option<UniqueList<LocalId>>,
    pub scopes: Option<crate::session_scopes::ScopeList>,
    pub client_id: Option<ExternalId>,
    pub identity_provider: Option<SessionSignInIdentityProvider>,
    pub product_tokens: Option<SessionSignInProductTokens>,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSignInIdentityProvider {
    pub id: ExternalId,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSignInProductTokens {
    pub client_id: ExternalId,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

impl SessionView {
    pub fn module_audience<'a>(&'a self, module: &'a SessionModule) -> Option<&'a str> {
        if module.audience == "person" {
            self.person_audience.as_deref()
        } else {
            Some(&module.audience)
        }
    }

    /// Return every declared `public: true` page sorted by prefix, together
    /// with any longer non-public module or signed page that shadows part of
    /// its prefix under Session's longest-prefix routing.
    ///
    /// Callers validate route prefix cleanliness, uniqueness, reserved
    /// namespaces, and page mode exclusivity before calling this method.
    pub fn public_pages(&self) -> Vec<PublicPage> {
        let mut pages = Vec::new();
        for page in self.pages.iter().filter(|page| page.public) {
            let mut shadowed_by = Vec::new();
            if page.match_mode == PageMatch::Prefix {
                for module in self.modules.iter() {
                    if module.prefix.len() > page.prefix.len()
                        && prefix_holds(&page.prefix, &module.prefix)
                    {
                        shadowed_by.push(PublicPageShadow::Module {
                            id: module.id.clone(),
                            prefix: module.prefix.clone(),
                        });
                    }
                }
                for other in &self.pages {
                    if !other.public
                        && other.prefix.len() > page.prefix.len()
                        && prefix_holds(&page.prefix, &other.prefix)
                    {
                        shadowed_by.push(PublicPageShadow::Page {
                            prefix: other.prefix.clone(),
                            sign_in: other.sign_in.clone(),
                        });
                    }
                }
                shadowed_by.sort_by(|left, right| {
                    left.prefix()
                        .cmp(right.prefix())
                        .then_with(|| left.kind_order().cmp(&right.kind_order()))
                });
            }
            let reachable = if shadowed_by.is_empty() {
                PublicPageReachability::Full
            } else {
                PublicPageReachability::Partial
            };
            pages.push(PublicPage {
                prefix: page.prefix.clone(),
                match_mode: page.match_mode,
                public: true,
                reachable,
                shadowed_by,
            });
        }
        pages.sort_by(|left, right| left.prefix.cmp(&right.prefix));
        pages
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn document(yaml: &str) -> registry_platform_yaml::Document {
        let full = format!(
            "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\nkind: PlatformSessionRuntimeConfig\n{yaml}"
        );
        registry_platform_yaml::Reader::new("session.yaml")
            .read(
                full.as_bytes(),
                &registry_platform_yaml::Expect::one(&SESSION_RUNTIME_FORMAT),
            )
            .expect("valid Session runtime fixture")
    }

    fn decode(yaml: &str) -> SessionView {
        document(yaml).decode().expect("decodes SessionView")
    }

    #[test]
    fn session_runtime_stream_is_checked_like_the_declaration() {
        let functions = |stream: &str| {
            let yaml = format!(
                "functions:
  declarationDigest: sha256:{}
  entries:
    visit:
      prefix: /api/functions/visit
      callers: {{page: {{roles: [], signIns: [staff]}}}}
      timeoutSeconds: 1
      {stream}
",
                "0".repeat(64)
            );
            document(&yaml).decode_at::<SessionFunctionsBlock>("/functions")
        };
        let plain = serde_json::to_value(functions("").unwrap()).unwrap();
        assert_eq!(
            plain["entries"]["visit"],
            json!({
                "prefix": "/api/functions/visit",
                "callers": {"page": {"roles": [], "signIns": ["staff"]}},
                "asCaller": [],
                "timeoutSeconds": 1
            })
        );
        let report = functions("stream: null").unwrap_err();
        let diagnostic = &report.diagnostics()[0];
        assert_eq!(diagnostic.path, "/functions/entries/visit/stream");
        assert_eq!(diagnostic.code, "config.null-value");
        let mut explicit_null = plain;
        explicit_null["entries"]["visit"]["stream"] = json!(null);
        assert!(serde_json::from_value::<SessionFunctionsBlock>(explicit_null).is_err());

        for (stream, idle, maximum, product_calls) in [
            ("{}", 30, 60, false),
            ("{idleSeconds: 900}", 900, 60, false),
            ("{maximumSeconds: 1}", 30, 1, false),
            (
                "{idleSeconds: 1, maximumSeconds: 900, productCalls: false}",
                1,
                900,
                false,
            ),
            ("{productCalls: true}", 30, 60, true),
        ] {
            let block = functions(&format!("stream: {stream}")).unwrap();
            let encoded = serde_json::to_value(block).unwrap();
            assert_eq!(
                encoded["entries"]["visit"]["stream"],
                json!({"idleSeconds": idle, "maximumSeconds": maximum, "productCalls": product_calls})
            );
        }

        for (key, value, code) in [
            ("idleSeconds", "0", "config.out-of-range"),
            ("idleSeconds", "901", "config.out-of-range"),
            ("maximumSeconds", "0", "config.out-of-range"),
            ("maximumSeconds", "901", "config.out-of-range"),
            ("idleSeconds", "'1'", "config.expected-integer"),
            ("maximumSeconds", "1.5", "config.expected-integer"),
            ("productCalls", "1", "config.expected-boolean"),
            ("productCalls", "null", "config.null-value"),
            ("idleSeconds", "null", "config.null-value"),
            ("maximumSeconds", "null", "config.null-value"),
            ("maxSeconds", "60", "config.unknown-key"),
            ("idleSecond", "30", "config.unknown-key"),
        ] {
            let report = functions(&format!("stream: {{{key}: {value}}}")).unwrap_err();
            let diagnostic = &report.diagnostics()[0];
            assert_eq!(
                diagnostic.path,
                format!("/functions/entries/visit/stream/{key}")
            );
            assert_eq!(diagnostic.code, code);
        }

        #[cfg(feature = "schema")]
        {
            let schema = serde_json::to_value(schemars::schema_for!(FunctionStream)).unwrap();
            let calls = &schema["properties"]["productCalls"];
            assert_eq!(calls["type"], "boolean");
            assert_eq!(calls["default"], false);
            assert!(calls.get("const").is_none());
        }
    }

    #[test]
    fn public_pages_detects_longer_non_public_shadowing_and_ignores_shorter_or_sibling_routes() {
        let view = decode(
            r#"
modules:
  - id: shorter-mod
    prefix: /app/
    audience: urn:example:app
  - id: nested-mod
    prefix: /public/api/
    audience: urn:example:api
pages:
  - prefix: /public/
    public: true
  - prefix: /public/staff/
    signIn: staff
  - prefix: /public/docs/
    public: true
  - prefix: /app/open/
    public: true
  - prefix: /
    match: exact
    public: true
  - prefix: /pub
    public: true
  - prefix: /public-only/
    signIn: staff
"#,
        );
        let pages = view.public_pages();
        assert_eq!(pages.len(), 5);
        assert_eq!(pages[0].prefix, "/");
        assert_eq!(pages[0].match_mode, PageMatch::Exact);
        assert_eq!(pages[0].reachable, PublicPageReachability::Full);
        assert!(pages[0].shadowed_by.is_empty());

        assert_eq!(pages[1].prefix, "/app/open/");
        assert_eq!(pages[1].reachable, PublicPageReachability::Full);

        assert_eq!(pages[2].prefix, "/pub");
        assert_eq!(pages[2].reachable, PublicPageReachability::Full);

        assert_eq!(pages[3].prefix, "/public/");
        assert_eq!(pages[3].reachable, PublicPageReachability::Partial);
        assert_eq!(
            pages[3].shadowed_by,
            vec![
                PublicPageShadow::Module {
                    id: LocalId::new("nested-mod".to_owned()).unwrap(),
                    prefix: "/public/api/".to_owned(),
                },
                PublicPageShadow::Page {
                    prefix: "/public/staff/".to_owned(),
                    sign_in: Some(LocalId::new("staff".to_owned()).unwrap()),
                },
            ]
        );

        assert_eq!(pages[4].prefix, "/public/docs/");
        assert_eq!(pages[4].reachable, PublicPageReachability::Full);
    }

    #[test]
    fn public_pages_handles_segment_boundary_shadow_and_public_under_signed_under_public() {
        let view = decode(
            r#"
modules:
  - id: pub-api
    prefix: /pub/api/
    audience: urn:example:api
pages:
  - prefix: /pub
    public: true
  - prefix: /pub/staff
    signIn: staff
  - prefix: /a/
    public: true
  - prefix: /a/b/
    signIn: staff
  - prefix: /a/b/c/
    public: true
"#,
        );
        let pages = view.public_pages();
        assert_eq!(pages.len(), 3);
        assert_eq!(pages[0].prefix, "/a/");
        assert_eq!(pages[0].reachable, PublicPageReachability::Partial);
        assert_eq!(
            pages[0].shadowed_by,
            vec![PublicPageShadow::Page {
                prefix: "/a/b/".to_owned(),
                sign_in: Some(LocalId::new("staff".to_owned()).unwrap()),
            }]
        );
        assert_eq!(pages[1].prefix, "/a/b/c/");
        assert_eq!(pages[1].reachable, PublicPageReachability::Full);
        assert_eq!(pages[2].prefix, "/pub");
        assert_eq!(pages[2].reachable, PublicPageReachability::Partial);
        assert_eq!(
            pages[2].shadowed_by,
            vec![
                PublicPageShadow::Module {
                    id: LocalId::new("pub-api".to_owned()).unwrap(),
                    prefix: "/pub/api/".to_owned(),
                },
                PublicPageShadow::Page {
                    prefix: "/pub/staff".to_owned(),
                    sign_in: Some(LocalId::new("staff".to_owned()).unwrap()),
                },
            ]
        );
    }

    #[test]
    fn session_view_refuses_duplicate_module_ids_and_unknown_page_fields() {
        let duplicate_module = "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\nkind: PlatformSessionRuntimeConfig\nmodules:\n  - id: api\n    prefix: /a/\n    audience: urn:example:a\n  - id: api\n    prefix: /b/\n    audience: urn:example:b\n";
        let report = registry_platform_yaml::Reader::new("session.yaml")
            .read(
                duplicate_module.as_bytes(),
                &registry_platform_yaml::Expect::one(&SESSION_RUNTIME_FORMAT),
            )
            .unwrap()
            .decode::<SessionView>()
            .unwrap_err();
        assert_eq!(report.diagnostics()[0].code, "config.duplicate-id");

        let unknown_page_key = "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\nkind: PlatformSessionRuntimeConfig\npages:\n  - prefix: /public/\n    public: true\n    sign_in: staff\n";
        let report = registry_platform_yaml::Reader::new("session.yaml")
            .read(
                unknown_page_key.as_bytes(),
                &registry_platform_yaml::Expect::one(&SESSION_RUNTIME_FORMAT),
            )
            .unwrap()
            .decode::<SessionView>()
            .unwrap_err();
        assert_eq!(report.diagnostics()[0].code, "config.unknown-key");
    }

    /// Session's own reader accepts a signed-in page's hashed asset prefix,
    /// so this reader of the same file must too.
    #[test]
    fn session_view_reads_a_page_with_a_hashed_asset_prefix() {
        let text = "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\nkind: PlatformSessionRuntimeConfig\npages:\n  - prefix: /apply/\n    signIn: citizen\n    hashedAssetPrefix: /apply/assets/\n    upstream: {cluster: pages}\n";
        let view = registry_platform_yaml::Reader::new("session.yaml")
            .read(
                text.as_bytes(),
                &registry_platform_yaml::Expect::one(&SESSION_RUNTIME_FORMAT),
            )
            .unwrap()
            .decode::<SessionView>()
            .expect("a page with a hashed asset prefix decodes");
        assert_eq!(view.pages.len(), 1);
        assert_eq!(view.pages[0].prefix, "/apply/");
    }

    #[test]
    fn clean_prefix_enforces_length_and_path_rules() {
        assert!(clean_prefix("/"));
        assert!(clean_prefix("/public/"));
        assert!(clean_prefix("/public"));
        assert!(!clean_prefix("public/"));
        assert!(!clean_prefix("/public//sub/"));
        assert!(!clean_prefix("/public/../secret/"));
        assert!(!clean_prefix("/public/./sub/"));
        assert!(!clean_prefix("/public?a=1"));
        assert!(!clean_prefix("/public#top"));
        assert!(!clean_prefix("/public%20x"));
        assert!(!clean_prefix(&format!(
            "/{}",
            "a".repeat(MAXIMUM_PREFIX_BYTES)
        )));
    }
}
