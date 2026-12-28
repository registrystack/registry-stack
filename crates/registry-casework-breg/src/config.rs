// SPDX-License-Identifier: Apache-2.0
//! Operator transport binding and inert producer export. Never a source action bridge.
use registry_breg_client::{BaseRegistryClientConfig, PeerPolicy};
use registry_casework_core::{ReviewContextContract, ReviewContextError};
use registry_platform_config::{sha256_uri, Posture, VerifiedPackage};
use registry_platform_httputil::client::{
    PrivateServiceRelay, PrivateServiceRelayError, ServiceBaseUrl,
};
use registry_platform_yaml::{ApiVersion, EnvelopeRule, FormatSpec, RetiredApiVersion};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

const READ_URL_MEMBER: &str = "/humanSourceReads/readUrl";
const READ_URL_FIELD: &str = "humanSourceReads.readUrl";
const SOURCE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub const DESCRIPTION_API_VERSION: &str =
    "id.registrystack.org/formats/casework/breg-context-export/v1";
pub const DESCRIPTION_KIND: &str = "CaseworkBregContextExport";
const SEALED_V052_EXPORT_API_VERSION: &str =
    "id.registrystack.org/formats/casework/breg-context-export/v1alpha1";
pub const CONTEXT_EXPORT_REPLACEMENT: &str = concat!(
    "Run `caseworkctl provider pair --apply` against a checked package from the matching BReg release ",
    "to produce an id.registrystack.org/formats/casework/breg-context-export/v1 export."
);

const RETIRED_CONTEXT_EXPORT_VERSIONS: &[RetiredApiVersion<'static>] = &[
    RetiredApiVersion {
        api_version: SEALED_V052_EXPORT_API_VERSION,
        replacement: CONTEXT_EXPORT_REPLACEMENT,
    },
    RetiredApiVersion {
        api_version: "id.registrystack.org/formats/casework/breg-source-description/v1alpha1",
        replacement: CONTEXT_EXPORT_REPLACEMENT,
    },
    RetiredApiVersion {
        api_version: "registry.registrystack.org/casework-source-description/v1alpha1",
        replacement: CONTEXT_EXPORT_REPLACEMENT,
    },
    RetiredApiVersion {
        api_version: "registry.registrystack.org/casework-source-description/v1alpha2",
        replacement: CONTEXT_EXPORT_REPLACEMENT,
    },
];

pub const CONTEXT_EXPORT_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: DESCRIPTION_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(DESCRIPTION_API_VERSION)],
        retired_api_versions: RETIRED_CONTEXT_EXPORT_VERSIONS,
    },
    removed_keys: &[],
};

pub enum PackageContextExportError {
    FileChanged,
    RetiredVersion,
    Invalid,
}

/// The schema bytes are exported by BReg before the consumer policy is compiled.
/// Its contract revision covers the exact source, projection meaning and field semantics.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BregContextExport {
    pub api_version: String,
    pub kind: String,
    pub source_namespace: String,
    pub action_id: String,
    pub context_id: String,
    pub contract: ReviewContextContract,
    pub schema: Value,
    /// Exact UTF-8 file bytes whose digest is pinned by the consumer closure.
    pub schema_bytes: String,
}
impl BregContextExport {
    /// Read a current native context export using the runtime JSON grammar.
    pub fn read_current(description: &[u8]) -> Result<Self, PackageContextExportError> {
        Self::decode(description, false)
    }

    /// Decode the exact export captured from a verified package. The v0.52
    /// envelope is understood only with the verified v0.52 project format.
    pub fn read_verified(
        description: &[u8],
        verified: &VerifiedPackage,
        path: &str,
        predecessor: bool,
    ) -> Result<Self, PackageContextExportError> {
        if verified.file_digest(path).as_deref() != Some(sha256_uri(description).as_str()) {
            return Err(PackageContextExportError::FileChanged);
        }
        Self::decode(description, predecessor)
    }

    fn decode(description: &[u8], predecessor: bool) -> Result<Self, PackageContextExportError> {
        let value = registry_breg_client::decode_exact_json(description)
            .map_err(|_| PackageContextExportError::Invalid)?;
        let version = value.get("apiVersion").and_then(Value::as_str);
        let retained = predecessor && version == Some(SEALED_V052_EXPORT_API_VERSION);
        if !retained
            && RETIRED_CONTEXT_EXPORT_VERSIONS
                .iter()
                .any(|retired| version == Some(retired.api_version))
        {
            return Err(PackageContextExportError::RetiredVersion);
        }
        let mut export: Self =
            serde_json::from_value(value).map_err(|_| PackageContextExportError::Invalid)?;
        if retained {
            export.api_version = DESCRIPTION_API_VERSION.to_owned();
        }
        export
            .check()
            .map_err(|_| PackageContextExportError::Invalid)?;
        Ok(export)
    }

    pub fn check(&self) -> Result<(), ReviewContextError> {
        let bytes = self.schema_bytes.as_bytes();
        let mut revision_schema = self.schema.clone();
        let observed_revision = revision_schema
            .as_object_mut()
            .and_then(|object| object.remove("x-registry-definition-revision"));
        let canonical = registry_platform_canonical_json::canonicalize_json(&revision_schema)
            .map_err(|_| ReviewContextError::Invalid)?;
        if self.api_version != DESCRIPTION_API_VERSION
            || self.kind != DESCRIPTION_KIND
            || self.source_namespace.is_empty()
            || self.action_id.is_empty()
            || self.context_id.is_empty()
            || bytes.len() > 1024 * 1024
            || sha256_uri(bytes) != self.contract.schema_digest.as_str()
            || serde_json::from_slice::<Value>(bytes).ok().as_ref() != Some(&self.schema)
            || self.schema.get("$id").and_then(Value::as_str) != Some(self.contract.id.as_str())
            || self
                .schema
                .get("x-registry-definition-revision")
                .and_then(Value::as_str)
                != Some(self.contract.revision.as_str())
            || observed_revision.as_ref().and_then(Value::as_str)
                != Some(self.contract.revision.as_str())
            || sha256_uri(&canonical) != self.contract.revision.as_str()
            || self.schema["x-registry-review-context"]["sourceNamespace"].as_str()
                != Some(self.source_namespace.as_str())
            || self.schema["x-registry-review-context"]["actionId"].as_str()
                != Some(self.action_id.as_str())
            || self.schema["x-registry-review-context"]["contextId"].as_str()
                != Some(self.context_id.as_str())
        {
            return Err(ReviewContextError::Invalid);
        }
        Ok(())
    }
}

/// Environment-specific transport and reader identity. Human display always replaces it.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BregBinding {
    /// Independently verified, same-human source credential audience.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_source_authentication: Option<HumanSourceAuthentication>,
    /// Operator-selected human transport. Omission uses the source pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_source_reads: Option<HumanSourceReads>,
    #[serde(deserialize_with = "registry_casework_core::typed::url")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub base_url: String,
    pub status_profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_grant_profile: Option<String>,
    #[serde(deserialize_with = "registry_casework_core::typed::url")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub token_endpoint: String,
    #[serde(deserialize_with = "secret_reference")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_config::SecretReference")
    )]
    pub client_id_ref: String,
    #[serde(deserialize_with = "secret_reference")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_config::SecretReference")
    )]
    pub client_assertion_key_ref: String,
    /// The authorization server's issuer identifier: the client assertion's
    /// sole audience. It has no default.
    pub client_assertion_audience: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_display_exchange: Option<DelegatedDisplayExchangeBinding>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HumanSourceAuthentication {
    pub audience: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HumanSourceReads {
    mode: HumanSourceReadMode,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_relay_address"
    )]
    #[cfg_attr(feature = "schema", schemars(schema_with = "relay_address_schema"))]
    read_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    access_profile: Option<String>,
}

fn optional_relay_address<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let address = String::deserialize(deserializer)?;
    if address.starts_with("unix:") {
        return Ok(Some(address));
    }
    registry_platform_yaml::Url::new(address)
        .map(|url| Some(url.into_string()))
        .map_err(registry_platform_yaml::Invalid::into_error)
}

#[cfg(feature = "schema")]
fn relay_address_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    serde_json::from_value(serde_json::json!({
        "description": "Private HTTP(S) relay URL or an absolute Unix socket path prefixed with unix:.",
        "anyOf": [
            generator.subschema_for::<registry_platform_yaml::Url>(),
            {"type": "string", "maxLength": 105, "pattern": r"^unix:(?:/(?!\.\.?(?:/|$))[!-\x22\x24-\x2e0-\x3e@-~]+)+$"}
        ]
    }))
    .expect("relay address schema")
}

fn read_relay(value: &str) -> Result<PrivateServiceRelay, BindingRefusal> {
    let parsed = (|| {
        #[cfg(unix)]
        if let Some(socket) = value.strip_prefix("unix:") {
            let base_url = ServiceBaseUrl::new(
                url::Url::parse("http://localhost/source/").expect("review door path"),
            )?;
            return PrivateServiceRelay::unix(socket, base_url);
        }
        let url =
            url::Url::parse(value).map_err(|_| PrivateServiceRelayError::InvalidDestination)?;
        PrivateServiceRelay::network(url)
    })();
    parsed.map_err(|error| BindingRefusal::new(READ_URL_MEMBER, error.to_string()))
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
enum HumanSourceReadMode {
    Pair,
    Session,
}
/// The member of a context-provider binding that provider construction would
/// refuse, and the rule it breaks. The reason names the rule and never the
/// configured value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingRefusal {
    /// JSON pointer to the refused member, relative to the binding.
    pub member: String,
    pub reason: String,
}

impl BindingRefusal {
    fn new(member: &str, reason: impl Into<String>) -> Self {
        Self {
            member: member.to_owned(),
            reason: reason.into(),
        }
    }

    fn within(mut self, parent: &str) -> Self {
        self.member.insert_str(0, parent);
        self
    }
}

const PROFILE_IDENTIFIER_RULE: &str =
    "the profile identifier must be 1..=128 bytes of ASCII letters, digits, `-`, `_`, `.`, or `:`";
const RESOURCE_URI_RULE: &str =
    "the resource must be one absolute URI without a fragment or userinfo";

impl BregBinding {
    /// The profile chosen by session transport, if the operator fixed one.
    pub fn session_profile(&self) -> Option<&str> {
        let reads = self.human_source_reads.as_ref()?;
        match reads.mode {
            HumanSourceReadMode::Session => reads.access_profile.as_deref(),
            HumanSourceReadMode::Pair => None,
        }
    }

    fn session_read_settings(&self) -> Result<Option<(&str, &str)>, BindingRefusal> {
        let Some(reads) = &self.human_source_reads else {
            return Ok(None);
        };
        match reads.mode {
            HumanSourceReadMode::Session => {
                let read_url = reads.read_url.as_deref().ok_or_else(|| {
                    BindingRefusal::new(
                        "/humanSourceReads/readUrl",
                        "this member is required in session mode",
                    )
                })?;
                let profile = reads.access_profile.as_deref().ok_or_else(|| {
                    BindingRefusal::new(
                        "/humanSourceReads/accessProfile",
                        "this member is required in session mode",
                    )
                })?;
                Ok(Some((read_url, profile)))
            }
            HumanSourceReadMode::Pair => {
                if reads.read_url.is_some() {
                    return Err(BindingRefusal::new(
                        "/humanSourceReads/readUrl",
                        "remove this member in pair mode",
                    ));
                }
                if reads.access_profile.is_some() {
                    return Err(BindingRefusal::new(
                        "/humanSourceReads/accessProfile",
                        "remove this member in pair mode",
                    ));
                }
                Ok(None)
            }
        }
    }

    fn client_config(
        &self,
        posture: Posture,
    ) -> Result<BaseRegistryClientConfig, ReviewContextError> {
        Self::client_config_for_url(&self.base_url, posture)
    }

    pub(crate) fn client_config_for_url(
        url: &str,
        posture: Posture,
    ) -> Result<BaseRegistryClientConfig, ReviewContextError> {
        let base_url = url::Url::parse(url).map_err(|_| ReviewContextError::Invalid)?;
        // Keep the SDK receive budget aligned with BReg's context batch framing.
        Ok(
            BaseRegistryClientConfig::new(base_url, PeerPolicy::from_posture(posture))
                .with_attempt_timeout(Duration::from_secs(30))
                .with_connect_timeout(SOURCE_CONNECT_TIMEOUT),
        )
    }

    /// Probe the session relay's name at startup. Offline checks use only the
    /// URL form and the runtime client checks each new connection.
    pub async fn check_read_url_at_startup(&self, field: &str) -> Result<(), BindingRefusal> {
        if let Some((read_url, _)) = self.session_read_settings()? {
            let relay = read_relay(read_url)?;
            let available = relay
                .check_startup(SOURCE_CONNECT_TIMEOUT)
                .await
                .map_err(|error| BindingRefusal::new(READ_URL_MEMBER, error.to_string()))?;
            if !available {
                tracing::warn!(
                    field,
                    host = relay.base_url().host_str(),
                    "private relay name could not be resolved at startup"
                );
            }
        }
        Ok(())
    }

    /// Checks the binding as provider construction reads it, without
    /// resolving a secret or reading a context export. The client identifier
    /// is a secret, so the identity check runs with a stand-in; the key and
    /// the identifier themselves are checked when the provider is built.
    pub fn check_offline(&self) -> Result<(), BindingRefusal> {
        use registry_platform_httputil::{valid_resource_uri, validate_requested_scopes};
        let session_reads = self.session_read_settings()?;
        match (session_reads, &self.human_source_authentication) {
            (Some(_), Some(_)) => {
                return Err(BindingRefusal::new(
                    "/humanSourceAuthentication",
                    "remove this member when humanSourceReads.mode is session",
                ));
            }
            (Some(_), None) => {}
            (_, None) => {
                return Err(BindingRefusal::new(
                    "/humanSourceAuthentication",
                    "this member is required in pair mode",
                ));
            }
            (_, Some(authentication)) if !valid_resource_uri(&authentication.audience) => {
                return Err(BindingRefusal::new(
                    "/humanSourceAuthentication/audience",
                    RESOURCE_URI_RULE,
                ));
            }
            _ => {}
        }
        if !registry_casework_core::valid_profile_identifier(&self.status_profile) {
            return Err(BindingRefusal::new(
                "/statusProfile",
                PROFILE_IDENTIFIER_RULE,
            ));
        }
        if let Some(profile) = &self.task_grant_profile {
            if !registry_casework_core::valid_profile_identifier(profile) {
                return Err(BindingRefusal::new(
                    "/taskGrantProfile",
                    PROFILE_IDENTIFIER_RULE,
                ));
            }
            if profile == &self.status_profile {
                return Err(BindingRefusal::new(
                    "/taskGrantProfile",
                    "the task grant profile must differ from the status profile",
                ));
            }
        }
        check_client(&self.token_endpoint, &self.client_assertion_audience)?;
        if self
            .resource
            .as_deref()
            .is_some_and(|resource| !valid_resource_uri(resource))
        {
            return Err(BindingRefusal::new("/resource", RESOURCE_URI_RULE));
        }
        if let Some(scopes) = &self.scopes {
            validate_requested_scopes(scopes)
                .map_err(|error| BindingRefusal::new("/scopes", token_rule(error)))?;
        }
        let base_url = url::Url::parse(&self.base_url)
            .map_err(|_| BindingRefusal::new("/baseUrl", "the service base URL must be a URL"))?;
        let base_url = registry_platform_httputil::ServiceBaseUrl::new(base_url)
            .map_err(|error| BindingRefusal::new("/baseUrl", error.to_string()))?;
        if let Some((read_url, access_profile)) = session_reads {
            let relay = read_relay(read_url)?;
            if !relay.uses_socket() && relay.base_url().origin() == base_url.origin() {
                return Err(BindingRefusal::new(
                    READ_URL_MEMBER,
                    "the read URL must have a different origin (scheme, host or port) from baseUrl",
                ));
            }
            if !registry_casework_core::valid_profile_identifier(access_profile) {
                return Err(BindingRefusal::new(
                    "/humanSourceReads/accessProfile",
                    PROFILE_IDENTIFIER_RULE,
                ));
            }
        }
        if let Some(delegated) = &self.delegated_display_exchange {
            delegated
                .check_offline()
                .map_err(|refusal| refusal.within("/delegatedDisplayExchange"))?;
        }
        Ok(())
    }
}

/// The identity and transport checks a private-key JWT client runs before it
/// holds a key. The client identifier is a secret, so a stand-in takes its place.
/// The endpoint is checked first with a stand-in audience, so each refusal
/// names its own member.
fn check_client(token_endpoint: &str, audience: &str) -> Result<(), BindingRefusal> {
    use registry_platform_httputil::PrivateKeyJwtConfig;
    let token_endpoint = url::Url::parse(token_endpoint)
        .map_err(|_| BindingRefusal::new("/tokenEndpoint", "the token endpoint must be a URL"))?;
    PrivateKeyJwtConfig::check_identity(&token_endpoint, "offline-check", "offline-check")
        .map_err(|error| BindingRefusal::new("/tokenEndpoint", token_rule(error)))?;
    PrivateKeyJwtConfig::check_identity(&token_endpoint, "offline-check", audience)
        .map_err(|error| BindingRefusal::new("/clientAssertionAudience", token_rule(error)))
}

fn token_rule(error: registry_platform_httputil::TokenError) -> String {
    match error {
        registry_platform_httputil::TokenError::Configuration { reason } => reason.to_owned(),
        other => other.to_string(),
    }
}

/// The value rules a delegated display exchange enforces on its resource,
/// scopes and generation before it builds a token client.
pub(crate) fn check_exchange_values(
    resource: &str,
    scopes: &[String],
    generation: &str,
) -> Result<(), BindingRefusal> {
    let valid_token = |value: &str, maximum| {
        !value.is_empty()
            && value.len() <= maximum
            && !value
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    };
    if !valid_token(resource, 2048) {
        return Err(BindingRefusal::new(
            "/resource",
            "the resource must be 1..=2048 bytes without control or whitespace characters",
        ));
    }
    if scopes.is_empty()
        || scopes.len() > 128
        || scopes.iter().any(|scope| !valid_token(scope, 512))
        || scopes
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != scopes.len()
    {
        return Err(BindingRefusal::new(
            "/scopes",
            "the scopes must be 1..=128 distinct values of 1..=512 bytes without control or whitespace characters",
        ));
    }
    if !valid_token(generation, 512) {
        return Err(BindingRefusal::new(
            "/generation",
            "the generation must be 1..=512 bytes without control or whitespace characters",
        ));
    }
    Ok(())
}

impl std::fmt::Debug for BregBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BregBinding(<operator transport and secret references>)")
    }
}

/// Dedicated per-call delegation for staff-subject source disclosure. This is
/// separate from the provider's status and task-context service credential.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DelegatedDisplayExchangeBinding {
    #[serde(deserialize_with = "registry_casework_core::typed::url")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub token_endpoint: String,
    #[serde(deserialize_with = "secret_reference")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_config::SecretReference")
    )]
    pub client_id_ref: String,
    #[serde(deserialize_with = "secret_reference")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_config::SecretReference")
    )]
    pub client_assertion_key_ref: String,
    /// The authorization server's issuer identifier: the client assertion's
    /// sole audience. It has no default.
    pub client_assertion_audience: String,
    pub resource: String,
    pub scopes: Vec<String>,
    pub generation: String,
}

impl std::fmt::Debug for DelegatedDisplayExchangeBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DelegatedDisplayExchangeBinding")
            .field("resource", &"<configured>")
            .field("scopes", &self.scopes.len())
            .field("generation", &"<configured>")
            .finish_non_exhaustive()
    }
}

impl DelegatedDisplayExchangeBinding {
    /// Checks the exchange as provider construction reads it, without
    /// resolving its client identifier or key.
    pub fn check_offline(&self) -> Result<(), BindingRefusal> {
        use registry_platform_httputil::{valid_resource_uri, validate_requested_scopes};
        check_exchange_values(&self.resource, &self.scopes, &self.generation)?;
        check_client(&self.token_endpoint, &self.client_assertion_audience)?;
        if !valid_resource_uri(&self.resource) {
            return Err(BindingRefusal::new("/resource", RESOURCE_URI_RULE));
        }
        validate_requested_scopes(&self.scopes)
            .map_err(|error| BindingRefusal::new("/scopes", token_rule(error)))
    }
}

pub fn build_provider(
    binding: &BregBinding,
    policy: &registry_casework_core::ReviewContextProviderPolicy,
    export: &BregContextExport,
    secrets: &registry_platform_config::SecretResolver,
    posture: Posture,
) -> Result<crate::BregContextProvider, ReviewContextError> {
    use registry_breg_client::{BaseRegistryClient, PrivateKeyJwt, PrivateKeyJwtConfig};
    use registry_platform_crypto::PrivateJwk;
    use std::sync::Arc;
    binding
        .check_offline()
        .map_err(|_| ReviewContextError::Invalid)?;
    export.check()?;
    let task_capability = policy
        .capabilities
        .contains(&registry_casework_core::ReviewContextCapability::TaskGrantContext);
    let task_profile = policy
        .service_profiles
        .get(&registry_casework_core::ReviewContextCapability::TaskGrantContext);
    if export.source_namespace != policy.source_namespace
        || policy
            .service_profiles
            .get(&registry_casework_core::ReviewContextCapability::ServiceStatus)
            != Some(&binding.status_profile)
        || task_capability != binding.task_grant_profile.is_some()
        || task_profile != binding.task_grant_profile.as_ref()
        || policy
            .capabilities
            .iter()
            .any(|cap| !crate::SERVED_CAPABILITIES.contains(cap))
    {
        return Err(ReviewContextError::Unsupported);
    }
    let client_id = secrets
        .resolve(&binding.client_id_ref)
        .map_err(|_| ReviewContextError::Unavailable)?;
    let client_id =
        std::str::from_utf8(client_id.expose_secret()).map_err(|_| ReviewContextError::Invalid)?;
    if client_id.is_empty() || client_id.len() > 512 {
        return Err(ReviewContextError::Invalid);
    }
    let key = secrets
        .resolve(&binding.client_assertion_key_ref)
        .map_err(|_| ReviewContextError::Unavailable)?;
    let key = PrivateJwk::parse(
        std::str::from_utf8(key.expose_secret()).map_err(|_| ReviewContextError::Invalid)?,
    )
    .map_err(|_| ReviewContextError::Invalid)?;
    let endpoint =
        url::Url::parse(&binding.token_endpoint).map_err(|_| ReviewContextError::Invalid)?;
    let mut token = PrivateKeyJwtConfig::new(endpoint, client_id, key)
        .with_attempt_timeout(Duration::from_secs(30))
        .with_connect_timeout(Duration::from_secs(10))
        .with_audience(&binding.client_assertion_audience);
    if let Some(resource) = &binding.resource {
        token = token.with_resource(resource);
    }
    if let Some(scopes) = &binding.scopes {
        token = token.with_scopes(scopes.clone());
    }
    let token = PrivateKeyJwt::new(token).map_err(|_| ReviewContextError::Invalid)?;
    let config = binding
        .client_config(posture)?
        .with_token_provider(Arc::new(token));
    let client = BaseRegistryClient::new(config).map_err(|_| ReviewContextError::Invalid)?;
    let mut provider = crate::BregContextProvider::new(
        policy.id.clone(),
        export.clone(),
        client,
        binding.status_profile.clone(),
    )?;
    if let Some((read_url, access_profile)) = binding
        .session_read_settings()
        .map_err(|_| ReviewContextError::Invalid)?
    {
        let client = BaseRegistryClient::new(
            BaseRegistryClientConfig::new_for_private_relay(
                read_relay(read_url).map_err(|_| ReviewContextError::Invalid)?,
                PeerPolicy::from_posture(posture),
                |host| {
                    tracing::warn!(
                        field = READ_URL_FIELD,
                        host,
                        "private relay connection refused"
                    )
                },
            )
            .with_attempt_timeout(Duration::from_secs(30))
            .with_connect_timeout(SOURCE_CONNECT_TIMEOUT)
            .with_gateway_answer_detection(),
        )
        .map_err(|_| ReviewContextError::Invalid)?;
        provider = provider.with_session_reads(client, access_profile.to_owned());
    }
    if let Some(delegated) = &binding.delegated_display_exchange {
        let delegated_client_id = secrets
            .resolve(&delegated.client_id_ref)
            .map_err(|_| ReviewContextError::Unavailable)?;
        let delegated_client_id = std::str::from_utf8(delegated_client_id.expose_secret())
            .map_err(|_| ReviewContextError::Invalid)?;
        // Keep the OAuth clients distinct so the authorization server can
        // grant subject delegation without granting it to the unattended
        // service-status identity. This is policy separation, not a claim
        // that the configured key material is necessarily different.
        if delegated_client_id.is_empty()
            || delegated_client_id.len() > 512
            || delegated_client_id == client_id
        {
            return Err(ReviewContextError::Invalid);
        }
        let delegated_key = secrets
            .resolve(&delegated.client_assertion_key_ref)
            .map_err(|_| ReviewContextError::Unavailable)?;
        let delegated_key = PrivateJwk::parse(
            std::str::from_utf8(delegated_key.expose_secret())
                .map_err(|_| ReviewContextError::Invalid)?,
        )
        .map_err(|_| ReviewContextError::Invalid)?;
        let exchange = crate::DelegatedDisplayExchange::new(
            url::Url::parse(&delegated.token_endpoint).map_err(|_| ReviewContextError::Invalid)?,
            delegated_client_id.to_owned(),
            delegated_key,
            delegated.client_assertion_audience.clone(),
            delegated.resource.clone(),
            delegated.scopes.clone(),
            delegated.generation.clone(),
        )?;
        provider = provider.with_delegated_display_exchange(exchange);
    }
    match &binding.task_grant_profile {
        Some(profile) => provider.with_task_grant_profile(profile.clone()),
        None => Ok(provider),
    }
}

fn secret_reference<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    registry_platform_config::SecretReference::deserialize(deserializer)
        .map(|reference| reference.as_str().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn offline_binding() -> serde_json::Value {
        json!({
            "humanSourceAuthentication": {"audience": "urn:example:registry"},
            "baseUrl": "http://127.0.0.1:31001",
            "statusProfile": "casework-review-status",
            "tokenEndpoint": "http://127.0.0.1:31003/oauth2/token",
            "clientIdRef": "secret:file/status-client-id",
            "clientAssertionKeyRef": "secret:file/status-client-key",
            "clientAssertionAudience": "https://idp.example.test",
            "resource": "urn:example:registry",
            "scopes": ["registry:read"]
        })
    }

    fn offline_check(value: serde_json::Value) -> Result<(), BindingRefusal> {
        serde_json::from_value::<BregBinding>(value)
            .expect("the binding parses")
            .check_offline()
    }

    fn delegated_exchange() -> serde_json::Value {
        json!({
            "tokenEndpoint": "http://127.0.0.1:31003/oauth2/token",
            "clientIdRef": "secret:file/source-client-id",
            "clientAssertionKeyRef": "secret:file/source-client-key",
            "clientAssertionAudience": "https://idp.example.test",
            "resource": "urn:example:registry",
            "scopes": ["registry:proposal:review"],
            "generation": "casework-source-v1"
        })
    }

    #[test]
    fn provider_client_config_keeps_the_sdk_response_budget() {
        use registry_breg_client::DEFAULT_MAXIMUM_RESPONSE_BYTES;

        let binding: BregBinding = serde_json::from_value(offline_binding()).unwrap();
        let config = binding.client_config(Posture::Development).unwrap();
        let rendered = format!("{config:?}");
        let field = format!("maximum_response_bytes: {DEFAULT_MAXIMUM_RESPONSE_BYTES},");
        assert!(rendered.contains(&field), "expected {field} in {rendered}");
    }

    #[test]
    fn offline_check_accepts_a_binding_without_resolving_secrets() {
        offline_check(offline_binding()).expect("the binding is acceptable");
        let mut binding = offline_binding();
        binding["delegatedDisplayExchange"] = delegated_exchange();
        offline_check(binding).expect("the delegated exchange is acceptable");
    }

    #[test]
    fn offline_check_names_the_member_and_rule_provider_construction_refuses() {
        for (member, value, rule) in [
            (
                "/statusProfile",
                json!("not a profile"),
                "profile identifier",
            ),
            (
                "/taskGrantProfile",
                json!("casework-review-status"),
                "differ from the status profile",
            ),
            (
                "/taskGrantProfile",
                json!("not a profile"),
                "profile identifier",
            ),
            ("/resource", json!("registry"), "absolute URI"),
            (
                "/resource",
                json!("urn:example:registry#fragment"),
                "absolute URI",
            ),
            ("/scopes", json!([]), "at least one scope"),
            (
                "/scopes",
                json!(["registry:read", "registry:read"]),
                "repeat",
            ),
            ("/scopes", json!(["has space"]), "scope-tokens"),
            (
                "/clientAssertionAudience",
                json!(" "),
                "audience must not be empty",
            ),
            (
                "/tokenEndpoint",
                json!("http://idp.example.test/token"),
                "HTTPS",
            ),
            (
                "/tokenEndpoint",
                json!("https://idp.example.test/token#top"),
                "fragment",
            ),
            ("/baseUrl", json!("http://breg.example.test"), "HTTPS"),
            (
                "/baseUrl",
                json!("https://breg.example.test/?view=all"),
                "query",
            ),
            (
                "/baseUrl",
                json!("https://breg.example.test/#top"),
                "fragment",
            ),
            (
                "/baseUrl",
                json!("https://breg.example.test//api"),
                "empty segment",
            ),
            (
                "/delegatedDisplayExchange/tokenEndpoint",
                json!("http://idp.example.test/token"),
                "HTTPS",
            ),
            (
                "/delegatedDisplayExchange/clientAssertionAudience",
                json!(""),
                "audience must not be empty",
            ),
            (
                "/delegatedDisplayExchange/resource",
                json!("registry"),
                "absolute URI",
            ),
            (
                "/delegatedDisplayExchange/resource",
                json!("urn:example:registry two"),
                "whitespace",
            ),
            ("/delegatedDisplayExchange/scopes", json!([]), "1..=128"),
            (
                "/delegatedDisplayExchange/scopes",
                json!(["registry:\"quoted\""]),
                "scope-tokens",
            ),
            (
                "/delegatedDisplayExchange/generation",
                json!(""),
                "generation",
            ),
        ] {
            let mut binding = offline_binding();
            binding["delegatedDisplayExchange"] = delegated_exchange();
            let mut target = &mut binding;
            for segment in member.split('/').skip(1) {
                target = &mut target[segment];
            }
            *target = value.clone();
            let refusal =
                offline_check(binding).expect_err(&format!("{member} {value} was accepted"));
            assert_eq!(refusal.member, member, "{value}: {refusal:?}");
            assert!(
                refusal.reason.contains(rule),
                "{member} {value}: {refusal:?}"
            );
            if let Some(text) = value.as_str().filter(|text| text.trim().len() > 1) {
                assert!(!refusal.reason.contains(text), "{member}: {refusal:?}");
            }
        }
    }

    #[test]
    fn the_client_assertion_audience_is_required_with_no_default() {
        let mut binding = offline_binding();
        binding
            .as_object_mut()
            .unwrap()
            .remove("clientAssertionAudience");
        let error = serde_json::from_value::<BregBinding>(binding)
            .expect_err("a binding without an assertion audience was accepted");
        assert!(
            error.to_string().contains("`clientAssertionAudience`"),
            "{error}"
        );

        let mut exchange = delegated_exchange();
        exchange
            .as_object_mut()
            .unwrap()
            .remove("clientAssertionAudience");
        let mut binding = offline_binding();
        binding["delegatedDisplayExchange"] = exchange;
        let error = serde_json::from_value::<BregBinding>(binding)
            .expect_err("an exchange without an assertion audience was accepted");
        assert!(
            error.to_string().contains("`clientAssertionAudience`"),
            "{error}"
        );
    }

    #[test]
    fn human_source_mode_is_explicit_and_validated_at_the_member() {
        let session = json!({
            "mode": "session",
            "readUrl": "http://127.0.0.1:8601/source/",
            "accessProfile": "reviewer"
        });
        let mut binding = offline_binding();
        binding["humanSourceReads"] = json!({"mode": "pair"});
        offline_check(binding.clone()).expect("an explicit pair is accepted");
        binding["humanSourceReads"] = session.clone();
        assert_eq!(
            offline_check(binding.clone()).unwrap_err().member,
            "/humanSourceAuthentication"
        );
        binding
            .as_object_mut()
            .unwrap()
            .remove("humanSourceAuthentication");
        offline_check(binding.clone()).expect("session does not require source authentication");
        binding["humanSourceReads"]["readUrl"] = binding["baseUrl"].clone();
        assert_eq!(
            offline_check(binding.clone()).unwrap_err().member,
            "/humanSourceReads/readUrl"
        );
        binding["humanSourceReads"] = json!({"mode": "pair"});
        assert_eq!(
            offline_check(binding.clone()).unwrap_err().member,
            "/humanSourceAuthentication"
        );
        for key in ["readUrl", "accessProfile"] {
            binding["humanSourceReads"] = session.clone();
            binding["humanSourceReads"]
                .as_object_mut()
                .unwrap()
                .remove(key);
            assert_eq!(
                offline_check(binding.clone()).unwrap_err().member,
                format!("/humanSourceReads/{key}")
            );
        }
        binding["humanSourceReads"] = session;
        binding["humanSourceReads"]
            .as_object_mut()
            .unwrap()
            .remove("mode");
        let error = serde_json::from_value::<BregBinding>(binding).unwrap_err();
        assert!(error.to_string().contains("mode"));
    }

    #[test]
    fn session_read_url_refuses_a_public_origin_without_naming_it() {
        let mut binding = offline_binding();
        binding
            .as_object_mut()
            .unwrap()
            .remove("humanSourceAuthentication");
        binding["humanSourceReads"] = json!({
            "mode": "session",
            "readUrl": "https://192.0.2.1/source/",
            "accessProfile": "reviewer"
        });
        for url in [
            "https://192.0.2.1/source/",
            "http://192.0.2.1/source/",
            "http://169.254.169.254/source/",
            "https://100.100.100.200/source/",
            "https://[fd00:ec2::254]/source/",
            "http://[fe80::1]/source/",
            "http://0.0.0.0/source/",
        ] {
            binding["humanSourceReads"]["readUrl"] = json!(url);
            let refusal =
                offline_check(binding.clone()).expect_err("a public relay must be refused");
            assert_eq!(refusal.member, "/humanSourceReads/readUrl");
            for form in ["loopback", "private", "Unix socket"] {
                assert!(refusal.reason.contains(form));
            }
            assert!(!refusal.reason.contains(url));
        }
    }

    #[test]
    fn session_read_url_accepts_local_and_private_relay_bindings() {
        let mut binding = offline_binding();
        binding
            .as_object_mut()
            .unwrap()
            .remove("humanSourceAuthentication");
        binding["humanSourceReads"] = json!({"mode": "session", "accessProfile": "reviewer"});
        for url in [
            "http://127.0.0.1:8601/source/",
            "http://[::1]:8601/source/",
            "http://10.0.0.7:8601/source/",
            "http://100.64.0.7:8601/source/",
            "https://[fd00::7]:8601/source/",
            "http://gateway.example.test:8601/source/",
            #[cfg(unix)]
            "unix:/run/registry/review.sock",
        ] {
            binding["humanSourceReads"]["readUrl"] = json!(url);
            offline_check(binding.clone())
                .unwrap_or_else(|error| panic!("{url}: {}", error.reason));
        }
    }

    #[test]
    fn session_read_url_uses_a_distinct_origin() {
        let mut binding = offline_binding();
        binding
            .as_object_mut()
            .unwrap()
            .remove("humanSourceAuthentication");
        binding["baseUrl"] = json!("http://127.0.0.1:80/registry/");
        binding["humanSourceReads"] = json!({
            "mode": "session",
            "readUrl": "http://127.0.0.1/source/",
            "accessProfile": "reviewer"
        });
        let refusal =
            offline_check(binding.clone()).expect_err("a path on the BReg origin is refused");
        assert_eq!(refusal.member, "/humanSourceReads/readUrl");
        assert!(refusal.reason.contains("origin"));
        for distinct in [
            "https://127.0.0.1:80/source/",
            "http://127.0.0.1:8081/source/",
            "http://127.0.0.2/source/",
        ] {
            binding["humanSourceReads"]["readUrl"] = json!(distinct);
            offline_check(binding.clone()).expect("a distinct scheme, port or host is accepted");
        }
    }

    #[test]
    fn pair_refuses_session_members_and_session_refuses_an_invalid_profile() {
        for (member, value) in [
            ("readUrl", json!("https://gateway.example.test/source/")),
            ("accessProfile", json!("reviewer")),
        ] {
            let mut binding = offline_binding();
            binding["humanSourceReads"] = json!({"mode": "pair"});
            binding["humanSourceReads"][member] = value;
            let refusal = offline_check(binding).expect_err("pair refuses session settings");
            assert_eq!(refusal.member, format!("/humanSourceReads/{member}"));
        }

        let mut binding = offline_binding();
        binding
            .as_object_mut()
            .unwrap()
            .remove("humanSourceAuthentication");
        binding["humanSourceReads"] = json!({
            "mode": "session",
            "readUrl": "http://127.0.0.1:8601/source/",
            "accessProfile": "invalid profile"
        });
        let refusal =
            offline_check(binding).expect_err("the session profile identifier is invalid");
        assert_eq!(refusal.member, "/humanSourceReads/accessProfile");
        assert!(refusal.reason.contains("profile identifier"));
    }

    #[test]
    fn human_source_authentication_is_required_with_no_default() {
        let mut binding = offline_binding();
        binding
            .as_object_mut()
            .unwrap()
            .remove("humanSourceAuthentication");
        let error =
            offline_check(binding).expect_err("pair mode requires humanSourceAuthentication");
        assert_eq!(error.member, "/humanSourceAuthentication");
    }

    #[test]
    fn delegated_display_exchange_is_explicit_and_redacted() {
        let binding: BregBinding = serde_json::from_value(json!({
            "humanSourceAuthentication": {"audience": "urn:casework:facility-breg"},
            "baseUrl": "https://breg.example.test",
            "statusProfile": "casework-review-status",
            "tokenEndpoint": "https://idp.example.test/token",
            "clientIdRef": "secret:file/status-client-id",
            "clientAssertionKeyRef": "secret:file/status-client-key",
            "clientAssertionAudience": "https://idp.example.test",
            "delegatedDisplayExchange": {
                "tokenEndpoint": "https://idp.example.test/token",
                "clientIdRef": "secret:file/source-client-id",
                "clientAssertionKeyRef": "secret:file/source-client-key",
                "clientAssertionAudience": "https://idp.example.test",
                "resource": "urn:casework:facility-breg",
                "scopes": ["registry:proposal:review"],
                "generation": "casework-source-v1"
            }
        }))
        .expect("the dedicated source exchange binding parses");
        let delegated = binding
            .delegated_display_exchange
            .as_ref()
            .expect("delegated exchange is opt in");
        assert_eq!(delegated.client_id_ref, "secret:file/source-client-id");
        assert_eq!(delegated.resource, "urn:casework:facility-breg");
        assert_eq!(delegated.scopes, ["registry:proposal:review"]);
        let debug = format!("{binding:?} {delegated:?}");
        for hidden in [
            "source-client-id",
            "source-client-key",
            "idp.example.test",
            "urn:casework:facility-breg",
            "casework-source-v1",
        ] {
            assert!(!debug.contains(hidden), "Debug exposed {hidden}");
        }
    }
}
