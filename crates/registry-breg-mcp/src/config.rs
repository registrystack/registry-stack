// SPDX-License-Identifier: Apache-2.0

//! The operator runtime configuration document.
//!
//! The inbound resource server and the outbound registry exchange are two
//! sections that share no field: nothing the gateway accepts from a chat host
//! is configured by the same key as anything it presents to the registry.
//! Every credential is a `secret:env/` or `secret:file/` reference, never
//! inline text.
//!
//! The file is read through the shared Registry Stack runtime configuration
//! loader, so its envelope, size bound, path rules, `${VAR}` substitution,
//! and secret provider declarations match every other runtime.

use std::{fmt, path::Path};

use registry_mcp_edge::config::{
    bounded_restricting_list, record_development_settings, ResourceServerConfigError,
    RESOURCE_SERVER_ISSUERS_POINTER,
};
pub use registry_mcp_edge::config::{
    AccessTokenAlgorithm, AuditConfig, ExchangeConfig, LimitsConfig, LogLevel, RateLimitConfig,
    ResourceServerConfig, ResourceServerIssuerConfig, ResourceUri, ScopeToken,
};
use registry_platform_audit::AuditDestinationError;
pub(crate) use registry_platform_config::describe_secret_failure;
use registry_platform_config::{
    ConfigBlockError, ConfigBlockErrorKind, DeclaredPosture, DevelopmentClass,
    DevelopmentOnlyRefused, DevelopmentSetting, DevelopmentWitness, FoundSetting, Gated,
    LoadedRuntimeConfig, Posture, PostureSource, PrivateListenerConfig, RemovedKey,
    RuntimeConfigLoader, RuntimeEnvelope, SecretProvidersConfig, SettingOrigin, TlsTermination,
};
use registry_platform_httputil::client::transport_protects_the_credential;
use registry_platform_yaml::{
    escape_pointer_segment, BoundedU64, Diagnostic, Invalid, LocalId, Report, RetiredApiVersion,
    UniqueList, Url,
};
use serde::{Deserialize, Deserializer};

/// apiVersion of the gateway runtime configuration document.
pub const RUNTIME_API_VERSION: &str = "id.registrystack.org/formats/breg/mcp-runtime/v1alpha1";
/// Kind of the gateway runtime configuration document.
pub const RUNTIME_KIND: &str = "BRegMcpRuntimeConfig";
/// The single path the MCP endpoint is served at.
pub const MCP_PATH: &str = "/mcp";

const fn default_log_level() -> LogLevel {
    LogLevel::Info
}

/// The most characters a citizen-facing service text may hold.
const MAXIMUM_SERVICE_TEXT_CHARS: usize = 4096;
/// The shortest and longest wait for one registry call.
const MINIMUM_ATTEMPT_TIMEOUT_MILLISECONDS: u64 = 100;
const MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS: u64 = 120_000;

const RUNTIME_ENVELOPE: RuntimeEnvelope = RuntimeEnvelope {
    api_version: RUNTIME_API_VERSION,
    kind: RUNTIME_KIND,
};

/// The apiVersion a runtime file carried before its members took their
/// shared names, refused with the renames it needs.
const RETIRED_RUNTIME_API_VERSIONS: &[RetiredApiVersion<'static>] = &[RetiredApiVersion {
    api_version: "registry.registrystack.org/breg-mcp-runtime/v1alpha1",
    replacement: "Write apiVersion id.registrystack.org/formats/breg/mcp-runtime/v1alpha1, move \
                  resourceServer issuer settings under resourceServer.issuers.ISSUER_ID with \
                  audience and maximumTokenLifetimeSeconds, and rename \
                  registry.requestTimeoutMilliseconds to registry.attemptTimeoutMilliseconds, \
                  limits.maxRequestBodyBytes to limits.maximumRequestBytes, and \
                  audit.retainDays to audit.retentionDays.",
}];

/// Keys an earlier runtime file carried, each refused with its replacement.
const REMOVED_KEYS: &[RemovedKey] = &[
    RemovedKey {
        path: "resourceServer.issuer",
        replacement: "declare it under resourceServer.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "resourceServer.jwksSource",
        replacement: "declare it under resourceServer.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "resourceServer.allowInsecureHttp",
        replacement: "declare it under resourceServer.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "resourceServer.algorithms",
        replacement: "declare it under resourceServer.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "resourceServer.allowedClients",
        replacement: "declare it under resourceServer.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "resourceServer.scopeClaim",
        replacement: "declare it under resourceServer.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "resourceServer.maximumTokenLifetimeSeconds",
        replacement: "declare it under resourceServer.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "resourceServer.maxTokenLifetimeSeconds",
        replacement: "declare resourceServer.issuers.ISSUER_ID.maximumTokenLifetimeSeconds instead",
    },
    RemovedKey {
        path: "resourceServer.issuers.*.maxTokenLifetimeSeconds",
        replacement: "declare resourceServer.issuers.ISSUER_ID.maximumTokenLifetimeSeconds instead",
    },
    RemovedKey {
        path: "resourceServer.issuers.*.jwksSource.kind",
        replacement:
            "declare resourceServer.issuers.ISSUER_ID.jwksSource.type with the same value instead",
    },
    RemovedKey {
        path: "registry.requestTimeoutMilliseconds",
        replacement: "declare registry.attemptTimeoutMilliseconds instead",
    },
    RemovedKey {
        path: "limits.maxRequestBodyBytes",
        replacement: "declare limits.maximumRequestBytes instead",
    },
    RemovedKey {
        path: "audit.retainDays",
        replacement: "declare audit.retentionDays instead",
    },
];

/// The operator runtime configuration document.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeConfig {
    pub api_version: String,
    pub kind: String,
    /// Operational log level when `BREG_MCP_LOG` is not set. Defaults to
    /// `info`; accepted values are `error`, `warn`, and `info`.
    #[serde(default = "default_log_level")]
    #[cfg_attr(feature = "schema", schemars(default))]
    pub log_level: LogLevel,
    pub listener: PrivateListenerConfig,
    pub secret_providers: SecretProvidersConfig,
    /// Who may call the gateway: the chat hosts' authorization server.
    pub resource_server: ResourceServerConfig,
    /// The one registry deployment and access profile the gateway acts on.
    pub registry: RegistryConfig,
    /// The gateway's own client identity at the authorization server.
    pub exchange: ExchangeConfig,
    pub service: ServiceConfig,
    pub audit: AuditConfig,
    pub rate_limits: RateLimitsConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
}

/// The outbound half: the registry the gateway acts on.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistryConfig {
    /// The registry deployment's base URL. An https URL with no query or
    /// fragment; plain HTTP is accepted on loopback in both postures.
    pub base_url: Url,
    /// The standing agent access profile every call names.
    pub access_profile: LocalId,
    /// The registry's token audience, requested as the exchange resource.
    pub audience: ResourceUri,
    /// The scopes requested for the delegated registry token.
    #[serde(deserialize_with = "bounded_restricting_list")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
    pub scopes: UniqueList<ScopeToken>,
    /// How long one registry call may take before it is abandoned, in
    /// milliseconds.
    #[serde(default = "default_attempt_timeout")]
    pub attempt_timeout_milliseconds:
        BoundedU64<MINIMUM_ATTEMPT_TIMEOUT_MILLISECONDS, MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS>,
}

fn default_attempt_timeout(
) -> BoundedU64<MINIMUM_ATTEMPT_TIMEOUT_MILLISECONDS, MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS> {
    BoundedU64::new(10_000).expect("the default attempt timeout is within its bounds")
}

/// The authored service a citizen is told about, and the registry entities
/// its tools work over.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceConfig {
    pub name: ServiceText,
    pub description: ServiceText,
    /// What the citizen is told about the data the chat host will see.
    pub disclosure: ServiceText,
    pub details: DetailsConfig,
    pub application: ApplicationConfig,
    /// The citizen-facing review page; an application is reviewed and
    /// submitted there, never through the chat host. The review page's
    /// `publicOrigin`, with no path, query, or fragment. Plain HTTP requires
    /// declared development posture.
    #[cfg_attr(feature = "schema", schemars(extend("x-registry-development-only" = ["breg.posture.review-http-public-origin"])))]
    #[cfg_attr(feature = "schema", schemars(with = "Url"))]
    review_base_url: CheckedReviewOrigin,
}

static HTTP_REVIEW_ORIGIN: DevelopmentSetting = DevelopmentSetting {
    code: "breg.posture.review-http-public-origin",
    key: "reviewBaseUrl",
    summary: "The review base URL is plain http",
    production: "Use an https review base URL.",
};

/// The review page origin published in review links. Plain http is
/// development-only on every host.
#[derive(Clone, Debug, Deserialize)]
#[serde(transparent)]
struct ReviewOrigin(Url);

impl DevelopmentClass for ReviewOrigin {
    const SETTINGS: &'static [&'static DevelopmentSetting] = &[&HTTP_REVIEW_ORIGIN];

    fn development_setting(&self) -> Option<&'static DevelopmentSetting> {
        (self.0.to_url().scheme() == "http").then_some(&HTTP_REVIEW_ORIGIN)
    }
}

/// The URL stays gated for outbound use. Offline validation needs only
/// whether its path, query, and fragment have the shape of an origin.
#[derive(Clone, Debug)]
struct CheckedReviewOrigin {
    url: Gated<ReviewOrigin>,
    has_path: bool,
    has_query_or_fragment: bool,
}

impl<'de> Deserialize<'de> for CheckedReviewOrigin {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ReadOrigin;

        impl<'de> serde::de::Visitor<'de> for ReadOrigin {
            type Value = CheckedReviewOrigin;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a review URL")
            }

            fn visit_newtype_struct<D: serde::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                let authored = Url::deserialize(deserializer)?;
                let parsed = authored.to_url();
                // Keep the loader's source location active while decoding the gate.
                let url =
                    Gated::deserialize(serde_json::Value::String(authored.as_str().to_owned()))
                        .map_err(serde::de::Error::custom)?;
                Ok(CheckedReviewOrigin {
                    url,
                    has_path: parsed.path() != "/",
                    has_query_or_fragment: parsed.query().is_some() || parsed.fragment().is_some(),
                })
            }
        }

        deserializer
            .deserialize_newtype_struct(registry_platform_yaml::DEVELOPMENT_ONLY, ReadOrigin)
    }
}

impl ServiceConfig {
    /// The review page origin, which only a development process may read when
    /// it is plain http.
    pub fn review_base_url(
        &self,
        development: Option<&DevelopmentWitness>,
    ) -> Result<&Url, DevelopmentOnlyRefused> {
        self.review_base_url
            .url
            .get(development)
            .map(|value| &value.0)
    }

    /// Whether the review URL has the path, query, and fragment of an origin.
    #[must_use]
    pub fn review_base_url_is_origin(&self) -> bool {
        !self.review_base_url.has_path && !self.review_base_url.has_query_or_fragment
    }

    /// The development-only setting this block holds, with its pointer under
    /// `service`, the pointer of this block in its runtime file.
    #[must_use]
    pub fn development_settings(&self, service: &str) -> Vec<FoundSetting> {
        self.review_base_url
            .url
            .development_setting()
            .map(|setting| FoundSetting {
                setting,
                pointer: Some(format!("{service}/reviewBaseUrl")),
                position: None,
                origin: SettingOrigin::RuntimeFile,
            })
            .into_iter()
            .collect()
    }
}

/// The Record type holding the citizen's own record, found through the agent
/// profile's linked lookup.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DetailsConfig {
    pub record_type: LocalId,
}

/// The proposal-mode Action and its target input, resolved by the gateway.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplicationConfig {
    pub action: LocalId,
    /// The input identifier of the input that references the citizen's own
    /// record.
    pub target_input: LocalId,
}

#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimitsConfig {
    /// The limit each citizen's requests share.
    pub per_citizen: RateLimitConfig,
    /// The limit each chat-host client's requests share.
    pub per_client: RateLimitConfig,
}

/// Text checked by one rule, refused with one [`Invalid`] that names the
/// rule and never the value.
macro_rules! checked_text {
    ($(#[$meta:meta])* $name:ident, $valid:expr, $invalid:expr) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(text: impl Into<String>) -> Result<Self, Invalid> {
                let text = text.into();
                let valid: fn(&str) -> bool = $valid;
                if valid(&text) {
                    Ok(Self(text))
                } else {
                    Err($invalid)
                }
            }

            /// The value as written.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl std::ops::Deref for $name {
            type Target = str;

            fn deref(&self) -> &str {
                &self.0
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::new(text).map_err(Invalid::into_error)
            }
        }
    };
}

checked_text!(
    /// Text a citizen reads: not blank, at most 4096 characters.
    ServiceText,
    |text| !text.trim().is_empty() && text.chars().count() <= MAXIMUM_SERVICE_TEXT_CHARS,
    Invalid::expected(
        "text of at most 4096 characters that is not blank",
        "Write the sentence the citizen reads, in at most 4096 characters."
    )
);

/// Why the runtime configuration was refused: every finding, each
/// positioned in the file and naming its fix, never a value from it.
#[derive(Debug)]
pub struct RuntimeConfigError {
    pub diagnostics: Vec<Diagnostic>,
    /// The file could not be read at all, as opposed to read and refused.
    pub unavailable: bool,
}

impl RuntimeConfigError {
    /// The findings in the shared human shape (CFG-DIAG-2).
    #[must_use]
    pub fn render_human(&self) -> String {
        Report::new(self.diagnostics.clone()).render_human()
    }
}

impl fmt::Display for RuntimeConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headline = if self.unavailable {
            "the runtime configuration could not be read"
        } else {
            "the runtime configuration was refused"
        };
        write!(formatter, "{headline}\n{}", self.render_human())
    }
}

impl std::error::Error for RuntimeConfigError {}

/// What an offline check of one runtime file found.
#[derive(Debug)]
pub struct RuntimeCheck {
    /// Every finding, each naming the file as `path` was given.
    pub diagnostics: Vec<Diagnostic>,
    /// The file could not be read at all, as opposed to read and refused.
    pub unavailable: bool,
}

impl RuntimeConfig {
    /// Load and validate the operator document through the shared loader,
    /// with the process environment, as `serve` does at startup.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, RuntimeConfigError> {
        Self::load_with_posture(path, default_posture()).map(|loaded| loaded.config)
    }

    pub fn load_with_posture(
        path: impl AsRef<Path>,
        declared: DeclaredPosture,
    ) -> Result<LoadedRuntimeConfig<Self>, RuntimeConfigError> {
        match read_runtime(path.as_ref(), true, declared) {
            (Some(loaded), _) => {
                loaded
                    .posture
                    .decide(path.as_ref())
                    .map_err(|error| RuntimeConfigError {
                        diagnostics: error.diagnostics().to_vec(),
                        unavailable: false,
                    })?;
                Ok(loaded)
            }
            (None, check) => Err(RuntimeConfigError {
                diagnostics: check.diagnostics,
                unavailable: check.unavailable,
            }),
        }
    }

    /// The loader for the gateway runtime file, with its removed keys and
    /// its retired apiVersion.
    #[must_use]
    pub const fn loader(declared: DeclaredPosture) -> RuntimeConfigLoader {
        RuntimeConfigLoader::new(RUNTIME_ENVELOPE, declared)
            .removed_keys(REMOVED_KEYS)
            .retired_api_versions(RETIRED_RUNTIME_API_VERSIONS)
    }

    /// Whether TLS termination is confined to a loopback listener.
    #[must_use]
    pub fn loopback_listener(&self) -> bool {
        matches!(
            self.listener.tls_termination,
            TlsTermination::DevelopmentLoopback | TlsTermination::LoopbackPlaintext
        )
    }

    /// Every development-only setting in the file, each with its pointer.
    /// The reader records them, and a production gateway refuses to build
    /// while the list is not empty.
    #[must_use]
    pub fn development_settings(&self) -> Vec<FoundSetting> {
        let mut settings = self.resource_server.development_settings();
        settings.extend(self.service.development_settings("/service"));
        settings.extend(self.audit.development_settings());
        settings
    }
}

/// Check the runtime file at the absolute `path` as `breg-mcp serve` reads
/// it, with no secret material, network, or listener (CFG-CHECK-1).
///
/// With `substitute` set, `${NAME}` expressions are filled from the process
/// environment and every value is checked. Without it, each expression is
/// checked by syntax and position only: the value checks of a member that
/// holds one are skipped, because they need the substituted text.
#[must_use]
pub fn check_runtime(path: &Path, substitute: bool) -> RuntimeCheck {
    check_runtime_with_posture(path, substitute, default_posture())
}

pub(crate) const fn default_posture() -> DeclaredPosture {
    DeclaredPosture {
        posture: Posture::Production,
        source: PostureSource::Default,
    }
}

pub fn check_runtime_with_posture(
    path: &Path,
    substitute: bool,
    declared: DeclaredPosture,
) -> RuntimeCheck {
    read_runtime(path, substitute, declared).1
}

/// The file read by the shared loader, then the members the loader cannot
/// judge checked: the listener, the secret provider block and references,
/// the endpoints, the cross-member rules, and the audit destination. The
/// configuration is returned only when nothing was found.
fn read_runtime(
    path: &Path,
    substitute: bool,
    declared: DeclaredPosture,
) -> (Option<LoadedRuntimeConfig<RuntimeConfig>>, RuntimeCheck) {
    let mut check = RuntimeConfig::loader(declared)
        .require_trusted_ownership()
        .check_offline::<RuntimeConfig>(path, substitute, stand_in_for);
    if let Some(loaded) = check.loaded.as_mut() {
        record_development_settings(&mut loaded.posture, loaded.config.development_settings());
    }
    let mut diagnostics = check.loaded.as_ref().map_or_else(
        || check.diagnostics.clone(),
        |loaded| loaded.posture.diagnostics(path),
    );
    if let Some(loaded) = &check.loaded {
        diagnostics.extend(loaded.config.resource_server.issuers.check_file(
            RESOURCE_SERVER_ISSUERS_POINTER,
            &check,
            RUNTIME_KIND,
        ));
        let defers = |pointer: &str| check.defers(pointer);
        for finding in findings(&loaded.config, &defers, loaded.development.as_ref()) {
            let audit_deferred =
                finding.pointer.starts_with("/audit") && check.defers("/audit/destination");
            if !check.defers(&finding.pointer) && !audit_deferred {
                diagnostics.push(check.error_at(
                    RUNTIME_KIND,
                    finding.code,
                    &finding.pointer,
                    finding.message,
                    finding.action,
                ));
            }
        }
    }
    let unavailable = check.unavailable;
    let loaded = check.loaded.filter(|_| {
        !diagnostics
            .iter()
            .any(|finding| finding.severity == registry_platform_yaml::Severity::Error)
    });
    (
        loaded,
        RuntimeCheck {
            diagnostics,
            unavailable,
        },
    )
}

/// One refusal of a member the shared loader accepted.
struct Finding {
    code: &'static str,
    pointer: String,
    message: String,
    action: String,
}

impl Finding {
    fn new(code: &'static str, pointer: &str, message: &str, action: &str) -> Self {
        Self {
            code,
            pointer: pointer.to_owned(),
            message: message.to_owned(),
            action: action.to_owned(),
        }
    }
}

/// Every refusal of a decoded file. A rule that compares two members is
/// skipped when either holds an expression the check did not substitute.
fn findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    development: Option<&DevelopmentWitness>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !config.listener.is_valid() {
        findings.push(Finding::new(
            "breg.mcp-runtime.public-bind",
            "/listener/bind",
            "listener.bind is not a loopback or private address its tlsTermination and \
             networkExposure allow",
            "Bind a loopback address, or a private address behind the proxy that terminates TLS \
             with tlsTermination operator-controlled-upstream.",
        ));
    }
    let blocks = [
        config.secret_providers.check(),
        config.audit.key.check(&config.secret_providers),
        config.secret_providers.check_reference(
            "exchange.privateKeyRef",
            config.exchange.private_key_ref.as_str(),
        ),
    ];
    findings.extend(
        blocks
            .iter()
            .filter_map(|result| result.as_ref().err())
            .map(block_finding),
    );
    findings.extend(
        config
            .resource_server
            .validate(true, &config.secret_providers, development)
            .iter()
            .map(resource_server_finding),
    );
    endpoint_findings(config, &mut findings);
    cross_member_findings(config, defers, development, &mut findings);
    if let Err(error) = config.audit.destination() {
        findings.push(audit_finding(&error));
    }
    findings
}

/// Every endpoint the gateway serves or calls is https with no query or
/// fragment, or plain HTTP on a loopback host.
fn endpoint_findings(config: &RuntimeConfig, findings: &mut Vec<Finding>) {
    let endpoints = [
        ("/registry/baseUrl", &config.registry.base_url),
        ("/exchange/tokenEndpoint", &config.exchange.token_endpoint),
    ];
    for (pointer, endpoint) in endpoints {
        let url = endpoint.to_url();
        if !transport_protects_the_credential(&url) {
            findings.push(Finding::new(
                "breg.mcp-runtime.plain-http-endpoint",
                pointer,
                "the endpoint uses plain http, which is accepted only on a loopback host",
                "Write an https URL or a plain http loopback URL.",
            ));
        } else if url.query().is_some() || url.fragment().is_some() {
            findings.push(Finding::new(
                "breg.mcp-runtime.endpoint-query-or-fragment",
                pointer,
                "the endpoint carries a query or a fragment",
                "Remove the query and the fragment from the URL.",
            ));
        }
    }
    let review = &config.service.review_base_url;
    if review.has_query_or_fragment {
        findings.push(Finding::new(
            "breg.mcp-runtime.endpoint-query-or-fragment",
            "/service/reviewBaseUrl",
            "the endpoint carries a query or a fragment",
            "Remove the query and the fragment from the URL.",
        ));
    }
    if review.has_path {
        findings.push(Finding::new(
            "breg.mcp-runtime.review-base-url-not-origin",
            "/service/reviewBaseUrl",
            "service.reviewBaseUrl has a path, but the review page serves its pages at the root \
             of its publicOrigin",
            "Write the review page's publicOrigin, with no path.",
        ));
    }
}

/// The rules that compare two members of the file.
fn cross_member_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    development: Option<&DevelopmentWitness>,
    findings: &mut Vec<Finding>,
) {
    let admitted = !defers("/exchange/clientId")
        && config
            .resource_server
            .admitted_clients()
            .any(|(issuer_id, index, client)| {
                let pointer = format!(
                    "{RESOURCE_SERVER_ISSUERS_POINTER}/{}/allowedClients/{index}",
                    escape_pointer_segment(issuer_id.as_str())
                );
                !defers(&pointer) && client == config.exchange.client_id.as_str()
            });
    if admitted {
        findings.push(Finding::new(
            "breg.mcp-runtime.exchange-client-admitted-inbound",
            "/exchange/clientId",
            "the gateway's own exchange client is also an accepted inbound client",
            "Give the gateway a client identifier of its own, and remove it from \
             resourceServer.issuers.ISSUER_ID.allowedClients.",
        ));
    }
    if !defers("/resourceServer/resource")
        && config
            .resource_server
            .resource_url(development)
            .is_ok_and(|resource| config.registry.audience.as_str() == resource.as_str())
    {
        findings.push(Finding::new(
            "breg.mcp-runtime.audience-reused",
            "/registry/audience",
            "the registry audience is the gateway's own resource",
            "Write the registry's own token audience, which differs from \
             resourceServer.resource.",
        ));
    }
}

/// A value that satisfies the member at `pointer`, so a deferred expression
/// never decides whether its neighbours decode.
fn stand_in_for(pointer: &str) -> &'static str {
    if let Some(rest) = pointer.strip_prefix("/resourceServer/issuers/") {
        if let Some((_, tail)) = rest.split_once('/') {
            if let Some(index) = tail.strip_prefix("algorithms/") {
                // The list is a set, so each position takes its own algorithm.
                const ALGORITHMS: [&str; 5] = ["RS256", "RS384", "ES256", "ES384", "EdDSA"];
                let index = index.parse::<usize>().unwrap_or(0);
                return ALGORITHMS[index % ALGORITHMS.len()];
            }
            match tail {
                "issuer" | "jwksSource/uri" => return "https://deferred.invalid",
                "audience" => return "https://deferred.invalid/mcp",
                "accessTokenType" => return "at+jwt",
                "actorKind" => return "human",
                _ if tail.starts_with("clientActorKinds/") => return "human",
                _ => {}
            }
        }
    }
    match pointer {
        "/listener/bind" => "127.0.0.1:8080",
        "/listener/tlsTermination" => "operator-controlled-upstream",
        "/listener/networkExposure" => "private-address",
        "/resourceServer/resource" => "https://deferred.invalid/mcp",
        "/registry/baseUrl" | "/exchange/tokenEndpoint" | "/service/reviewBaseUrl" => {
            "https://deferred.invalid"
        }
        "/registry/audience" => "urn:deferred",
        "/audit/destination" => "file",
        "/audit/path" => "/audit.jsonl",
        _ => registry_platform_config::DEFAULT_STAND_IN,
    }
}

fn pointer_of(dotted: &str) -> String {
    dotted
        .split('.')
        .map(|segment| format!("/{}", escape_pointer_segment(segment)))
        .collect()
}

/// The one remedy for a refused resource-server issuer, in both MCP runtimes.
pub const ISSUER_REMEDY: &str = "Write an https issuer URL. For plain http, start with `rstack dev` or declare development with REGISTRY_STACK_POSTURE=development or --posture development; beyond loopback, also set resourceServer.issuers.ISSUER_ID.allowInsecureHttp: true.";

fn resource_server_finding(error: &ResourceServerConfigError) -> Finding {
    match error {
        ResourceServerConfigError::InvalidResource => Finding::new(
            "breg.mcp-runtime.endpoint-query-or-fragment",
            "/resourceServer/resource",
            "the endpoint carries a query or a fragment",
            "Remove the query and the fragment from the URL.",
        ),
        ResourceServerConfigError::ResourceNotMcpEndpoint => Finding::new(
            "breg.mcp-runtime.resource-not-mcp-endpoint",
            "/resourceServer/resource",
            "resourceServer.resource does not name the /mcp endpoint this gateway serves",
            "Write the URL of this gateway's /mcp endpoint, as chat hosts reach it.",
        ),
        ResourceServerConfigError::InsecureResource => Finding::new(
            "breg.mcp-runtime.plain-http-endpoint",
            "/resourceServer/resource",
            "the endpoint uses plain http, which is accepted only on a loopback host",
            "Write an https URL or a plain http loopback URL.",
        ),
        ResourceServerConfigError::InvalidIssuer { issuer_id } => Finding::new(
            "breg.mcp-runtime.endpoint-query-or-fragment",
            &format!(
                "{RESOURCE_SERVER_ISSUERS_POINTER}/{}/issuer",
                escape_pointer_segment(issuer_id)
            ),
            "the endpoint carries a query or a fragment",
            "Remove the query and the fragment from the URL.",
        ),
        ResourceServerConfigError::InsecureIssuer { issuer_id } => Finding::new(
            "breg.mcp-runtime.plain-http-endpoint",
            &format!(
                "{RESOURCE_SERVER_ISSUERS_POINTER}/{}/issuer",
                escape_pointer_segment(issuer_id)
            ),
            "the issuer uses plain http beyond loopback without allowInsecureHttp",
            ISSUER_REMEDY,
        ),
        ResourceServerConfigError::InvalidAudience { issuer_id } => Finding::new(
            "breg.mcp-runtime.invalid-audience",
            &format!(
                "{RESOURCE_SERVER_ISSUERS_POINTER}/{}/audience",
                escape_pointer_segment(issuer_id)
            ),
            "the issuer audience is invalid",
            "Write a non-empty audience of at most 512 characters without control characters.",
        ),
        ResourceServerConfigError::JwksSource(error)
        | ResourceServerConfigError::JwksDocumentReference(error) => block_finding(error),
    }
}

/// The code and fix for a shared block refusal.
fn block_finding(error: &ConfigBlockError) -> Finding {
    let (code, action) = match error.kind() {
        ConfigBlockErrorKind::RelativePath => (
            "breg.mcp-runtime.relative-path",
            "Write the path as an absolute path with no `.` or `..` segment.",
        ),
        ConfigBlockErrorKind::NoSecretProvider => (
            "breg.mcp-runtime.no-secret-provider",
            "Declare secretProviders.file with an absolute root, \
             secretProviders.environment: {}, or both.",
        ),
        ConfigBlockErrorKind::InvalidSecretReference => (
            "breg.mcp-runtime.invalid-secret-reference",
            "Write the reference as secret:file/<name> or secret:env/<NAME>.",
        ),
        ConfigBlockErrorKind::SecretProviderDisabled => (
            "breg.mcp-runtime.undeclared-secret-provider",
            "Declare the provider the message names under secretProviders, or reference a \
             declared one.",
        ),
        ConfigBlockErrorKind::InvalidUri => (
            "breg.mcp-runtime.invalid-jwks-uri",
            "Write an https URL without credentials or a plain http loopback URL. For plain http beyond loopback, set resourceServer.issuers.ISSUER_ID.allowInsecureHttp: true and start with rstack dev, or declare development with REGISTRY_STACK_POSTURE=development or --posture development.",
        ),
        _ => (
            "breg.mcp-runtime.invalid-block",
            "Correct the member as the message describes.",
        ),
    };
    Finding {
        code,
        pointer: pointer_of(error.field()),
        message: error.to_string(),
        action: action.to_owned(),
    }
}

/// The code, position, and fix for a refusal of the audit block, under the
/// member names this file uses.
fn audit_finding(error: &AuditDestinationError) -> Finding {
    let finding = |code, pointer: &str, message: String, action: &str| Finding {
        code,
        pointer: pointer.to_owned(),
        message,
        action: action.to_owned(),
    };
    match error {
        AuditDestinationError::MissingPath => finding(
            "breg.mcp-runtime.missing-audit-path",
            "/audit",
            error.to_string(),
            "Declare audit.path as the absolute path of the active audit file, or set \
             audit.destination to stdout.",
        ),
        AuditDestinationError::MissingRetainDays => finding(
            "breg.mcp-runtime.missing-audit-retention-days",
            "/audit/retentionDays",
            error.to_string(),
            "Declare audit.retentionDays (1 to 36500), or set audit.destination to stdout.",
        ),
        AuditDestinationError::FileOnlyField { field } => {
            let member = match *field {
                "retainDays" => "retentionDays",
                other => other,
            };
            finding(
                "breg.mcp-runtime.file-only-audit-member",
                &format!("/audit/{member}"),
                format!("audit.{member} applies only when audit.destination is file"),
                "Remove the member, or set audit.destination to file.",
            )
        }
        AuditDestinationError::RelativePath
        | AuditDestinationError::InvalidPathComponent
        | AuditDestinationError::NoFileName
        | AuditDestinationError::FileNameTooLong { .. } => finding(
            "breg.mcp-runtime.invalid-audit-path",
            "/audit/path",
            error.to_string(),
            "Write audit.path as an absolute file path with no `.` or `..` segment, ending in \
             a file name.",
        ),
        AuditDestinationError::PathNamesReservedCompanion {
            suffix, companion, ..
        } => finding(
            "breg.mcp-runtime.invalid-audit-path",
            "/audit/path",
            format!(
                "audit.path ends in `{suffix}`, which names the {companion} of another audit \
                 stream"
            ),
            "Choose an audit file name without that ending.",
        ),
        AuditDestinationError::RetainDaysOutOfRange { maximum } => finding(
            "breg.mcp-runtime.invalid-audit",
            "/audit/retentionDays",
            format!("audit.retentionDays must be between 1 and {maximum}"),
            "Write a number of days within the bounds.",
        ),
        _ => finding(
            "breg.mcp-runtime.invalid-audit",
            "/audit",
            error.to_string(),
            "Correct the audit block as the message describes.",
        ),
    }
}

#[cfg(feature = "schema")]
mod schema_impls {
    use std::borrow::Cow;

    use schemars::{json_schema, JsonSchema, Schema, SchemaGenerator};

    use super::ServiceText;

    impl JsonSchema for ServiceText {
        fn schema_name() -> Cow<'static, str> {
            Cow::Borrowed("ServiceText")
        }

        fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
            json_schema!({
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "pattern": "\\S",
                "description": "Text a citizen reads: not blank, at most 4096 characters.",
            })
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{fs, path::PathBuf};

    use registry_platform_config::{JwksSource, SecretReference};
    use registry_platform_yaml::ExternalId;

    use super::*;

    pub(crate) fn document() -> String {
        r#"apiVersion: id.registrystack.org/formats/breg/mcp-runtime/v1alpha1
kind: BRegMcpRuntimeConfig
listener:
  bind: 127.0.0.1:8110
  tlsTermination: operator-controlled-upstream
secretProviders:
  file:
    root: /run/secrets/breg-mcp
resourceServer:
  resource: https://gateway.example.test/mcp
  requiredScopes: [address-correction:self]
  issuers:
    main:
      issuer: https://login.example.test
      audience: https://gateway.example.test/mcp
      jwksSource:
        type: uri
        uri: https://login.example.test/jwks.json
      algorithms: [EdDSA, ES256]
      allowedClients: [chat-host]
registry:
  baseUrl: https://registry.example.test/
  accessProfile: citizen-agent
  audience: urn:breg:citizen-address-correction
  scopes: [address-correction:self]
exchange:
  tokenEndpoint: https://login.example.test/token
  clientId: citizen-gateway
  privateKeyRef: secret:file/gateway-key
  assertionAudience: https://login.example.test
service:
  name: Address correction
  description: Correct the postal address the registry holds for you.
  disclosure: The assistant you use will see your current address and the correction you request.
  details:
    recordType: person-address
  application:
    action: correct-address
    targetInput: address
  reviewBaseUrl: https://review.example.test
audit:
  hashKeyRef: secret:file/audit-key
  destination: file
  path: /var/lib/breg-mcp/audit/audit.jsonl
  retentionDays: 90
rateLimits:
  perCitizen:
    requestsPerMinute: 30
    burst: 10
  perClient:
    requestsPerMinute: 600
    burst: 100
"#
        .to_owned()
    }

    /// The outbound sections a unit test points at its own registry and
    /// authorization server.
    pub(crate) fn outbound_sections(
        base_url: &str,
        token_endpoint: &str,
    ) -> (RegistryConfig, ExchangeConfig) {
        let registry = RegistryConfig {
            base_url: Url::new(base_url).expect("base URL"),
            access_profile: LocalId::new("citizen-agent").expect("access profile"),
            audience: ResourceUri::new("urn:breg:citizen-address-correction").expect("audience"),
            scopes: UniqueList::new(vec![
                ScopeToken::new("address-correction:self").expect("scope")
            ])
            .expect("scopes"),
            // Use the runtime budget so loaded test runners do not impose a tighter deadline.
            attempt_timeout_milliseconds: default_attempt_timeout(),
        };
        let exchange = ExchangeConfig {
            token_endpoint: Url::new(token_endpoint).expect("token endpoint"),
            client_id: ExternalId::new("citizen-gateway").expect("client"),
            private_key_ref: SecretReference::parse("secret:file/unused").expect("reference"),
            assertion_audience: ExternalId::new("https://login.example.test").expect("audience"),
        };
        (registry, exchange)
    }

    pub(crate) fn service() -> ServiceConfig {
        service_reviewed_at("https://review.example.test/")
    }

    /// The test service, with its review page at `review_base_url`.
    pub(crate) fn service_reviewed_at(review_base_url: &str) -> ServiceConfig {
        ServiceConfig {
            name: ServiceText::new("Address correction").expect("service name"),
            description: ServiceText::new("Correct the postal address the registry holds for you.")
                .expect("service description"),
            disclosure: ServiceText::new("The assistant will see your current address.")
                .expect("service disclosure"),
            details: DetailsConfig {
                record_type: LocalId::new("person-address").expect("details record type"),
            },
            application: ApplicationConfig {
                action: LocalId::new("correct-address").expect("application action"),
                target_input: LocalId::new("address").expect("application target input"),
            },
            review_base_url: serde_json::from_value(serde_json::json!(review_base_url))
                .expect("review base URL"),
        }
    }

    /// Write `text` as a runtime file in a fresh directory the loader
    /// accepts: absolute, and with no symbolic link on its path.
    pub(crate) fn written(text: &str) -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::Builder::new()
            .permissions({
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::Permissions::from_mode(0o700)
            })
            .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
            .expect("temporary directory");
        let path = directory
            .path()
            .canonicalize()
            .expect("canonical directory")
            .join("runtime.yaml");
        fs::write(&path, text).expect("runtime file is written");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        (directory, path)
    }

    fn load(text: &str) -> Result<RuntimeConfig, RuntimeConfigError> {
        let (_directory, path) = written(text);
        RuntimeConfig::load(&path)
    }

    /// The codes and paths of every finding, in report order.
    fn findings_of(text: &str) -> Vec<(String, String)> {
        let (_directory, path) = written(text);
        check_runtime(&path, true)
            .diagnostics
            .into_iter()
            .map(|diagnostic| (diagnostic.code, diagnostic.path))
            .collect()
    }

    fn refused(text: &str, code: &str, path: &str) {
        let found = findings_of(text);
        assert_eq!(
            found,
            [(code.to_owned(), path.to_owned())],
            "expected exactly {code} at {path}"
        );
    }

    #[test]
    fn default_posture_refuses_http_published_url() {
        refused(
            &document().replace(
                "resource: https://gateway.example.test/mcp",
                "resource: http://127.0.0.1:8110/mcp",
            ),
            "platform.posture.mcp-http-resource",
            "/resourceServer/resource",
        );
    }

    #[test]
    fn a_complete_document_loads() {
        let config = load(&document()).expect("document loads");
        assert_eq!(config.log_level.as_str(), "info");
        assert_eq!(config.registry.access_profile.as_str(), "citizen-agent");
        assert_eq!(config.limits.request_bytes(), 64 * 1024);
        assert_eq!(config.registry.attempt_timeout_milliseconds.get(), 10_000);
        let main = config
            .resource_server
            .issuers
            .iter()
            .find(|(id, _)| id.as_str() == "main")
            .map(|(_, entry)| entry)
            .expect("main issuer");
        assert_eq!(main.maximum_token_lifetime_seconds.get(), 3600);
        assert_eq!(main.core.scope_claim.get().as_str(), "scope");
        assert!(matches!(
            main.core.provider.jwks_source,
            JwksSource::Uri { .. }
        ));
    }

    #[test]
    fn log_level_accepts_only_the_closed_vocabulary() {
        for accepted in ["error", "warn", "info"] {
            let text = document().replacen(
                "kind: BRegMcpRuntimeConfig\n",
                &format!("kind: BRegMcpRuntimeConfig\nlogLevel: {accepted}\n"),
                1,
            );
            assert_eq!(
                load(&text).expect("level loads").log_level.as_str(),
                accepted
            );
        }
        for refused_value in ["debug", "trace", "off", "Info", ""] {
            let yaml_value = if refused_value.is_empty() {
                "''"
            } else {
                refused_value
            };
            let text = document().replacen(
                "kind: BRegMcpRuntimeConfig\n",
                &format!("kind: BRegMcpRuntimeConfig\nlogLevel: {yaml_value}\n"),
                1,
            );
            refused(&text, "config.unknown-variant", "/logLevel");
        }
    }

    #[test]
    fn the_committed_example_loads() {
        let (_directory, example) = written(include_str!(
            "../../../products/breg/examples/mcp-runtime/runtime.yaml"
        ));
        let check = check_runtime(&example, false);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
    }

    #[test]
    fn a_relative_configuration_path_is_refused() {
        let error = RuntimeConfig::load("runtime.yaml").expect_err("a relative path is refused");
        let codes: Vec<&str> = error
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect();
        assert_eq!(codes, ["platform.runtime-config.path"]);
    }

    #[test]
    fn the_retired_api_version_names_its_replacement() {
        let text = document().replace(
            "id.registrystack.org/formats/breg/mcp-runtime/v1alpha1",
            "registry.registrystack.org/breg-mcp-runtime/v1alpha1",
        );
        let error = load(&text).expect_err("the retired apiVersion is refused");
        let diagnostic = &error.diagnostics[0];
        assert_eq!(diagnostic.code, "config.retired-api-version");
        assert!(
            diagnostic
                .suggested_action
                .contains("resourceServer.issuers.ISSUER_ID"),
            "{}",
            diagnostic.suggested_action
        );
        assert!(
            !diagnostic
                .suggested_action
                .contains("resourceServer.maximumTokenLifetimeSeconds"),
            "retired apiVersion must not suggest removed key: {}",
            diagnostic.suggested_action
        );
    }

    #[test]
    fn each_removed_key_is_refused_with_its_replacement() {
        for (from, to, path) in [
            (
                "  requiredScopes: [address-correction:self]\n",
                "  requiredScopes: [address-correction:self]\n  maxTokenLifetimeSeconds: 60\n",
                "/resourceServer/maxTokenLifetimeSeconds",
            ),
            (
                "  scopes: [address-correction:self]\n",
                "  scopes: [address-correction:self]\n  requestTimeoutMilliseconds: 5000\n",
                "/registry/requestTimeoutMilliseconds",
            ),
            (
                "rateLimits:",
                "limits:\n  maxRequestBodyBytes: 65536\nrateLimits:",
                "/limits/maxRequestBodyBytes",
            ),
            (
                "  path: /var/lib/breg-mcp/audit/audit.jsonl\n",
                "  path: /var/lib/breg-mcp/audit/audit.jsonl\n  retainDays: 30\n",
                "/audit/retainDays",
            ),
            (
                "      allowedClients: [chat-host]\n",
                "      allowedClients: [chat-host]\n      maxTokenLifetimeSeconds: 60\n",
                "/resourceServer/issuers/main/maxTokenLifetimeSeconds",
            ),
            (
                "        type: uri\n",
                "        kind: uri\n",
                "/resourceServer/issuers/main/jwksSource/kind",
            ),
        ] {
            let text = document().replacen(from, to, 1);
            assert_ne!(text, document(), "{to}");
            let found = findings_of(&text);
            assert!(
                found.contains(&("config.removed-key".to_owned(), path.to_owned())),
                "{path}: {found:?}"
            );
        }
    }

    #[test]
    fn each_moved_resource_server_key_is_refused_with_its_issuer_replacement() {
        for (line, path) in [
            (
                "  issuer: https://login.example.test\n",
                "/resourceServer/issuer",
            ),
            (
                "  jwksSource:\n    type: discovery\n",
                "/resourceServer/jwksSource",
            ),
            (
                "  allowInsecureHttp: false\n",
                "/resourceServer/allowInsecureHttp",
            ),
            ("  algorithms: [EdDSA]\n", "/resourceServer/algorithms"),
            (
                "  allowedClients: [chat-host]\n",
                "/resourceServer/allowedClients",
            ),
            ("  scopeClaim: scope\n", "/resourceServer/scopeClaim"),
            (
                "  maximumTokenLifetimeSeconds: 3600\n",
                "/resourceServer/maximumTokenLifetimeSeconds",
            ),
        ] {
            let text = document().replacen(
                "  requiredScopes: [address-correction:self]\n",
                &format!("  requiredScopes: [address-correction:self]\n{line}"),
                1,
            );
            let (_directory, file) = written(&text);
            let check = check_runtime(&file, true);
            let diagnostic = check
                .diagnostics
                .iter()
                .find(|diagnostic| {
                    diagnostic.code == "config.removed-key" && diagnostic.path == path
                })
                .unwrap_or_else(|| {
                    panic!(
                        "expected config.removed-key at {path}: {:?}",
                        check.diagnostics
                    )
                });
            assert!(
                diagnostic
                    .suggested_action
                    .contains("resourceServer.issuers.ISSUER_ID"),
                "{path}: {}",
                diagnostic.suggested_action
            );
        }
    }

    /// Keys that predate the predecessor release carry no named guidance:
    /// the closed document shape refuses them as unknown keys.
    #[test]
    fn keys_older_than_the_predecessor_release_are_unknown() {
        for (from, to, path) in [
            (
                "      jwksSource:",
                "      jwks:",
                "/resourceServer/issuers/main/jwks",
            ),
            (
                "  path: /var/lib/breg-mcp/audit/audit.jsonl\n",
                "  path: /var/lib/breg-mcp/audit/audit.jsonl\n  maximumFileBytes: 1048576\n",
                "/audit/maximumFileBytes",
            ),
        ] {
            let text = document().replacen(from, to, 1);
            assert_ne!(text, document(), "{to}");
            let found = findings_of(&text);
            assert!(
                found.contains(&("config.unknown-key".to_owned(), path.to_owned())),
                "{path}: {found:?}"
            );
        }
    }

    /// The shared blocks keep their members' positions: an unknown key
    /// inside each is reported where it is written, all of them at once.
    #[test]
    fn unknown_keys_inside_each_block_are_all_reported() {
        let text = document()
            .replace(
                "  tlsTermination: operator-controlled-upstream\n",
                "  tlsTermination: operator-controlled-upstream\n  listenerTypo: x\n",
            )
            .replace(
                "  hashKeyRef: secret:file/audit-key\n",
                "  hashKeyRef: secret:file/audit-key\n  auditTypo: x\n",
            )
            .replace("  accessProfile:", "  bearerToken: x\n  accessProfile:");
        let found = findings_of(&text);
        for path in [
            "/listener/listenerTypo",
            "/audit/auditTypo",
            "/registry/bearerToken",
        ] {
            assert!(
                found.contains(&("config.unknown-key".to_owned(), path.to_owned())),
                "{path}: {found:?}"
            );
        }
    }

    #[test]
    fn an_inline_credential_is_refused_without_echoing_it() {
        const CANARY: &str = "canary-inline-private-key-material";
        for (reference, path) in [
            (
                "privateKeyRef: secret:file/gateway-key",
                "/exchange/privateKeyRef",
            ),
            ("hashKeyRef: secret:file/audit-key", "/audit/hashKeyRef"),
        ] {
            let key = reference.split(':').next().expect("key");
            let text = document().replace(reference, &format!("{key}: {CANARY}"));
            let error = load(&text).expect_err("an inline credential is refused");
            assert_eq!(error.diagnostics[0].code, "config.invalid-value");
            assert_eq!(error.diagnostics[0].path, path);
            assert!(!error.to_string().contains(CANARY), "{error}");
        }
        let text = document().replace(
            "        type: uri\n        uri: https://login.example.test/jwks.json",
            &format!("        type: static\n        documentRef: '{{\"keys\":[\"{CANARY}\"]}}'"),
        );
        let error = load(&text).expect_err("an inline key set is refused");
        assert_eq!(
            error.diagnostics[0].code,
            "breg.mcp-runtime.invalid-secret-reference"
        );
        assert_eq!(
            error.diagnostics[0].path,
            "/resourceServer/issuers/main/jwksSource/documentRef"
        );
        assert!(!error.to_string().contains(CANARY), "{error}");
    }

    #[test]
    fn runtime_loader_refuses_environment_expressions_in_secret_references() {
        for (authored, expression, path) in [
            (
                "privateKeyRef: secret:file/gateway-key",
                "privateKeyRef: ${BREG_MCP_TEST_KEY:-secret:file/gateway-key}",
                "/exchange/privateKeyRef",
            ),
            (
                "hashKeyRef: secret:file/audit-key",
                "hashKeyRef: ${BREG_MCP_TEST_AUDIT:-secret:file/audit-key}",
                "/audit/hashKeyRef",
            ),
        ] {
            refused(
                &document().replace(authored, expression),
                "config.substitution-not-allowed",
                path,
            );
        }
    }

    #[test]
    fn an_undeclared_secret_provider_is_refused() {
        refused(
            &document().replace("secret:file/gateway-key", "secret:env/GATEWAY_KEY"),
            "breg.mcp-runtime.undeclared-secret-provider",
            "/exchange/privateKeyRef",
        );
    }

    #[test]
    fn an_omitted_jwks_source_uses_discovery() {
        let text = document().replace(
            "      jwksSource:\n        type: uri\n        uri: https://login.example.test/jwks.json\n",
            "",
        );
        let config = load(&text).expect("discovery is the shared default");
        let main = config
            .resource_server
            .issuers
            .iter()
            .find(|(id, _)| id.as_str() == "main")
            .map(|(_, entry)| entry)
            .expect("main issuer");
        assert!(matches!(
            main.core.provider.jwks_source,
            JwksSource::Discovery {}
        ));
    }

    #[test]
    fn stdout_refuses_file_only_audit_settings() {
        refused(
            &document().replace("destination: file", "destination: stdout"),
            "breg.mcp-runtime.file-only-audit-member",
            "/audit/path",
        );
    }

    #[test]
    fn a_refused_value_is_not_echoed() {
        const CANARY: &str = "canary-refused-value";
        let text = document().replace("burst: 10", &format!("burst: {CANARY}"));
        let error = load(&text).expect_err("a string burst is refused");
        assert_eq!(error.diagnostics[0].code, "config.expected-integer");
        assert_eq!(error.diagnostics[0].path, "/rateLimits/perCitizen/burst");
        assert!(!error.to_string().contains(CANARY), "{error}");
    }

    #[test]
    fn every_integer_is_bounded() {
        for (from, to, path) in [
            ("burst: 10", "burst: 0", "/rateLimits/perCitizen/burst"),
            (
                "requestsPerMinute: 600",
                "requestsPerMinute: 1000001",
                "/rateLimits/perClient/requestsPerMinute",
            ),
            (
                "      allowedClients: [chat-host]\n",
                "      allowedClients: [chat-host]\n      maximumTokenLifetimeSeconds: 0\n",
                "/resourceServer/issuers/main/maximumTokenLifetimeSeconds",
            ),
            (
                "  scopes: [address-correction:self]\n",
                "  scopes: [address-correction:self]\n  attemptTimeoutMilliseconds: 99\n",
                "/registry/attemptTimeoutMilliseconds",
            ),
            (
                "rateLimits:",
                "limits:\n  maximumRequestBytes: 1048577\nrateLimits:",
                "/limits/maximumRequestBytes",
            ),
        ] {
            let text = document().replacen(from, to, 1);
            assert_ne!(text, document(), "{to}");
            refused(&text, "config.out-of-range", path);
        }
    }

    #[test]
    fn a_restricting_list_is_never_empty() {
        for (from, to, code, path) in [
            (
                "algorithms: [EdDSA, ES256]",
                "algorithms: []",
                "config.invalid-length",
                "/resourceServer/issuers/main/algorithms",
            ),
            (
                "allowedClients: [chat-host]",
                "allowedClients: []",
                "config.invalid-length",
                "/resourceServer/issuers/main/allowedClients",
            ),
            (
                "requiredScopes: [address-correction:self]",
                "requiredScopes: []",
                "config.invalid-length",
                "/resourceServer/requiredScopes",
            ),
            (
                "  scopes: [address-correction:self]",
                "  scopes: []",
                "config.invalid-length",
                "/registry/scopes",
            ),
        ] {
            let text = document().replacen(from, to, 1);
            assert_ne!(text, document(), "{to}");
            refused(&text, code, path);
        }
    }

    #[test]
    fn a_repeated_list_item_is_refused() {
        refused(
            &document().replace("[chat-host]", "[chat-host, chat-host]"),
            "config.duplicate-item",
            "/resourceServer/issuers/main/allowedClients/1",
        );
    }

    #[test]
    fn a_public_listener_is_refused() {
        refused(
            &document().replace("bind: 127.0.0.1:8110", "bind: 203.0.113.9:8110"),
            "breg.mcp-runtime.public-bind",
            "/listener/bind",
        );
        refused(
            &document()
                .replace("bind: 127.0.0.1:8110", "bind: 10.0.0.4:8110")
                .replace("operator-controlled-upstream", "loopback-plaintext"),
            "breg.mcp-runtime.public-bind",
            "/listener/bind",
        );
    }

    #[test]
    fn jwks_uri_refusal_names_both_migrations() {
        let source = document().replace(
            "uri: https://login.example.test/jwks.json",
            "uri: http://login.example.test/jwks.json",
        );
        let (_directory, path) = written(&source);
        let check = check_runtime(&path, true);
        let diagnostic = check
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "breg.mcp-runtime.invalid-jwks-uri")
            .unwrap();
        assert_eq!(diagnostic.message, "resourceServer.issuers.main.jwksSource.uri must be an absolute https URL without credentials; plain http beyond loopback needs allowInsecureHttp: true");
        assert_eq!(diagnostic.suggested_action, "Write an https URL without credentials or a plain http loopback URL. For plain http beyond loopback, set resourceServer.issuers.ISSUER_ID.allowInsecureHttp: true and start with rstack dev, or declare development with REGISTRY_STACK_POSTURE=development or --posture development.");
    }

    #[test]
    fn malformed_configuration_still_reports_http_resource() {
        let source = document().replace(
            "https://gateway.example.test/mcp",
            "http://127.0.0.1:8110/mcp",
        );
        let findings = findings_of(&format!("{source}unknown: true\n"));
        assert!(findings.contains(&("config.unknown-key".to_owned(), "/unknown".to_owned())));
        assert!(findings.contains(&(
            "platform.posture.mcp-http-resource".to_owned(),
            "/resourceServer/resource".to_owned()
        )));
    }

    #[test]
    fn production_reports_http_review_url_posture_and_structure_together() {
        let source = document().replace(
            "reviewBaseUrl: https://review.example.test",
            "reviewBaseUrl: http://review.example.test/nested?example=value#fragment",
        );
        let findings = findings_of(&source);
        for code in [
            "breg.posture.review-http-public-origin",
            "breg.mcp-runtime.review-base-url-not-origin",
            "breg.mcp-runtime.endpoint-query-or-fragment",
        ] {
            assert!(
                findings.contains(&(code.to_owned(), "/service/reviewBaseUrl".to_owned())),
                "{code}: {findings:?}"
            );
        }
    }

    #[test]
    fn malformed_configuration_still_reports_http_issuer_and_review_origin() {
        let source = document()
            .replace(
                "      issuer: https://login.example.test",
                "      issuer: http://127.0.0.1:8111",
            )
            .replace(
                "reviewBaseUrl: https://review.example.test",
                "reviewBaseUrl: http://127.0.0.1:8113",
            );
        let findings = findings_of(&format!("{source}unknown: true\n"));
        assert!(findings.contains(&("config.unknown-key".to_owned(), "/unknown".to_owned())));
        for (code, pointer) in [
            (
                "platform.posture.mcp-http-published-issuer",
                "/resourceServer/issuers/main/issuer",
            ),
            (
                "breg.posture.review-http-public-origin",
                "/service/reviewBaseUrl",
            ),
        ] {
            assert!(
                findings.contains(&(code.to_owned(), pointer.to_owned())),
                "{code}: {findings:?}"
            );
        }
    }

    /// Every gated member is recorded when the file loads, at the pointer
    /// `development_settings` names, so the runtime's own list and the
    /// loader's report cannot drift apart.
    #[test]
    fn development_settings_list_what_the_decoder_records() {
        let yaml = document()
            .replace("https://gateway.example.test/mcp", "http://10.0.0.4/mcp")
            .replace(
                "      issuer: https://login.example.test",
                "      issuer: http://login.example.test\n      allowInsecureHttp: true",
            )
            .replace(
                "        type: uri\n        uri: https://login.example.test/jwks.json",
                "        type: test-issuer\n        documentRef: secret:file/test-issuer-jwks",
            )
            .replace(
                "reviewBaseUrl: https://review.example.test",
                "reviewBaseUrl: http://review.example.test",
            )
            .replace(
                "audit:\n",
                "audit:\n  hashKeyCustody: development-generated\n",
            );
        let (_directory, path) = written(&yaml);
        let declared = DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        };
        let check = RuntimeConfig::loader(declared).check_offline::<RuntimeConfig>(
            &path,
            true,
            stand_in_for,
        );
        let loaded = check.loaded.expect("development decodes the document");
        let pairs = |settings: &[registry_platform_config::FoundSetting]| {
            let mut pairs: Vec<(&str, Option<String>)> = settings
                .iter()
                .map(|found| (found.setting.code, found.pointer.clone()))
                .collect();
            pairs.sort();
            pairs
        };
        let listed = loaded.config.development_settings();
        assert_eq!(listed.len(), 6, "{:?}", pairs(&listed));
        assert_eq!(pairs(&listed), pairs(loaded.posture.settings()));
    }

    #[test]
    fn an_http_issuer_beyond_loopback_names_its_one_remedy() {
        let source = document().replace(
            "      issuer: https://login.example.test",
            "      issuer: http://login.example.test",
        );
        let (_directory, path) = written(&source);
        let check = check_runtime_with_posture(
            &path,
            true,
            DeclaredPosture {
                posture: Posture::Development,
                source: PostureSource::Flag,
            },
        );
        let diagnostic = check
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "breg.mcp-runtime.plain-http-endpoint")
            .unwrap_or_else(|| panic!("{:?}", check.diagnostics));
        assert_eq!(diagnostic.path, "/resourceServer/issuers/main/issuer");
        assert_eq!(
            diagnostic.message,
            "the issuer uses plain http beyond loopback without allowInsecureHttp"
        );
        assert_eq!(diagnostic.suggested_action, ISSUER_REMEDY);
    }

    #[test]
    fn published_review_origin_requires_development_for_any_http_host() {
        for host in ["127.0.0.1", "review.example.test"] {
            let source =
                document().replace("https://review.example.test", &format!("http://{host}"));
            refused(
                &source,
                "breg.posture.review-http-public-origin",
                "/service/reviewBaseUrl",
            );
            let (_directory, path) = written(&source);
            let loaded = RuntimeConfig::load_with_posture(
                &path,
                DeclaredPosture {
                    posture: Posture::Development,
                    source: PostureSource::Flag,
                },
            )
            .expect("development accepts the HTTP review URL");
            assert_eq!(
                loaded.posture.ready_member()["developmentSettings"][0]["pointer"],
                "/service/reviewBaseUrl"
            );
        }
    }

    #[test]
    fn default_posture_refuses_insecure_resource_server_issuer() {
        let insecure = document().replace(
            "      issuer: https://login.example.test",
            "      issuer: http://login.example.test\n      allowInsecureHttp: true",
        );
        let actual = findings_of(&insecure);
        assert!(actual.contains(&(
            "platform.posture.insecure-issuer-http".to_owned(),
            "/resourceServer/issuers/main/allowInsecureHttp".to_owned()
        )));
        assert!(actual.contains(&(
            "platform.posture.mcp-http-published-issuer".to_owned(),
            "/resourceServer/issuers/main/issuer".to_owned()
        )));
    }

    #[test]
    fn posture_reports_all_development_members() {
        let yaml = document()
            .replace("https://gateway.example.test/mcp", "http://10.0.0.4/mcp")
            .replace(
                "      issuer: https://login.example.test",
                "      issuer: http://login.example.test\n      allowInsecureHttp: true",
            )
            .replace(
                "        type: uri\n        uri: https://login.example.test/jwks.json",
                "        type: test-issuer\n        documentRef: secret:file/test-issuer-jwks",
            )
            .replace(
                "reviewBaseUrl: https://review.example.test",
                "reviewBaseUrl: http://review.example.test",
            )
            .replace(
                "audit:\n",
                "audit:\n  hashKeyCustody: development-generated\n",
            );
        let (_directory, path) = written(&yaml);
        let expected = [
            (
                "breg.posture.review-http-public-origin",
                "/service/reviewBaseUrl",
            ),
            (
                "platform.posture.mcp-http-published-issuer",
                "/resourceServer/issuers/main/issuer",
            ),
            (
                "platform.posture.insecure-issuer-http",
                "/resourceServer/issuers/main/allowInsecureHttp",
            ),
            (
                "platform.posture.mcp-http-resource",
                "/resourceServer/resource",
            ),
            (
                "platform.posture.test-issuer",
                "/resourceServer/issuers/main/jwksSource",
            ),
            (
                "platform.posture.generated-audit-key",
                "/audit/hashKeyCustody",
            ),
        ];
        for (posture, severity) in [
            (Posture::Production, registry_platform_yaml::Severity::Error),
            (
                Posture::Development,
                registry_platform_yaml::Severity::Warning,
            ),
        ] {
            let declared = DeclaredPosture {
                posture,
                source: PostureSource::Flag,
            };
            let check = check_runtime_with_posture(&path, true, declared);
            assert_eq!(
                check.diagnostics.len(),
                expected.len(),
                "{:?}",
                check.diagnostics
            );
            for (code, pointer) in expected {
                assert!(
                    check.diagnostics.iter().any(|finding| finding.code == code
                        && finding.path == pointer
                        && finding.severity == severity),
                    "{:?}",
                    check.diagnostics
                );
            }
        }
    }

    const CREDENTIAL_ENDPOINTS: [(&str, &str); 2] = [
        ("https://registry.example.test/", "/registry/baseUrl"),
        (
            "https://login.example.test/token",
            "/exchange/tokenEndpoint",
        ),
    ];

    #[test]
    fn default_posture_accepts_loopback_http_and_private_https_credential_endpoints() {
        let source = document();
        for (original, pointer) in CREDENTIAL_ENDPOINTS {
            for url in [
                "http://127.0.0.1:8080/",
                "https://10.0.0.4:8443/nested/endpoint",
            ] {
                let config = source.replacen(original, url, 1);
                assert_ne!(config, source, "{pointer} fixture must be replaced");
                load(&config).unwrap_or_else(|_| panic!("{pointer} should accept {url}"));
            }
        }
    }

    #[test]
    fn transport_and_published_urls_follow_their_own_policies() {
        let remote = document().replace("https://registry.example.test/", "http://10.0.0.4/");
        for listener in ["loopback-plaintext", "development-loopback"] {
            refused(
                &remote.replace("operator-controlled-upstream", listener),
                "breg.mcp-runtime.plain-http-endpoint",
                "/registry/baseUrl",
            );
        }
        let insecure = document()
            .replace(
                "https://gateway.example.test/mcp",
                "http://gateway.example.test/mcp",
            )
            .replace(
                "      issuer: https://login.example.test",
                "      issuer: http://login.example.test
      allowInsecureHttp: true",
            );
        let (_directory, path) = written(&insecure);
        let declared = DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        };
        let loaded =
            RuntimeConfig::load_with_posture(&path, declared).expect("development configuration");
        let main = loaded
            .config
            .resource_server
            .issuers
            .iter()
            .find(|(id, _)| id.as_str() == "main")
            .map(|(_, entry)| entry)
            .expect("main issuer");
        assert!(main.core.provider.allow_insecure_http);
        let ready = loaded.posture.ready_member();
        assert_eq!(ready["posture"], "development");
        for code in [
            "platform.posture.insecure-issuer-http",
            "platform.posture.mcp-http-resource",
        ] {
            assert!(ready["developmentSettings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|setting| setting["code"] == code));
        }
    }

    #[test]
    fn plain_http_follows_the_shared_loopback_definition() {
        let development = document().replace("operator-controlled-upstream", "loopback-plaintext");
        for (original, pointer) in CREDENTIAL_ENDPOINTS {
            for host in ["LOCALHOST", "127.0.0.2", "[::1]", "[::ffff:127.0.0.1]"] {
                let config = development.replacen(original, &format!("http://{host}:8080/"), 1);
                load(&config).unwrap_or_else(|_| panic!("{pointer} should accept {host}"));
            }
            for host in [
                "localhost.",
                "app.localhost",
                "10.0.0.4",
                "[::ffff:10.0.0.1]",
                "remote.example.test",
            ] {
                refused(
                    &development.replacen(original, &format!("http://{host}:8080/"), 1),
                    "breg.mcp-runtime.plain-http-endpoint",
                    pointer,
                );
            }
        }
    }

    #[test]
    fn credential_endpoint_transport_refusal_precedes_query_or_fragment() {
        let source = document();
        for (original, pointer) in CREDENTIAL_ENDPOINTS {
            for (endpoint, code) in [
                (original, "breg.mcp-runtime.endpoint-query-or-fragment"),
                (
                    "http://127.0.0.1:8080/nested/endpoint",
                    "breg.mcp-runtime.endpoint-query-or-fragment",
                ),
                (
                    "http://10.0.0.4:8080/nested/endpoint",
                    "breg.mcp-runtime.plain-http-endpoint",
                ),
            ] {
                for suffix in ["?", "#", "?tenant=a", "#anchor", "?tenant=a#anchor"] {
                    let config = source.replacen(original, &format!("{endpoint}{suffix}"), 1);
                    refused(&config, code, pointer);
                }
            }
        }
    }

    #[test]
    fn an_endpoint_carries_no_query_or_fragment() {
        for (from, to, path) in [
            (
                "tokenEndpoint: https://login.example.test/token",
                "tokenEndpoint: https://login.example.test/token?tenant=a",
                "/exchange/tokenEndpoint",
            ),
            (
                "issuer: https://login.example.test",
                "issuer: https://login.example.test/#a",
                "/resourceServer/issuers/main/issuer",
            ),
        ] {
            refused(
                &document().replace(from, to),
                "breg.mcp-runtime.endpoint-query-or-fragment",
                path,
            );
        }
    }

    #[test]
    fn the_resource_must_name_the_mcp_endpoint() {
        refused(
            &document().replace(
                "https://gateway.example.test/mcp",
                "https://gateway.example.test/other",
            ),
            "breg.mcp-runtime.resource-not-mcp-endpoint",
            "/resourceServer/resource",
        );
    }

    #[test]
    fn the_gateway_client_is_never_an_inbound_client() {
        refused(
            &document().replace("[chat-host]", "[chat-host, citizen-gateway]"),
            "breg.mcp-runtime.exchange-client-admitted-inbound",
            "/exchange/clientId",
        );
    }

    /// Scopes are RFC 6749 scope tokens, checked as every platform client
    /// checks them: a byte outside the grammar is refused at load, not at
    /// the first exchange.
    #[test]
    fn a_scope_outside_the_rfc_6749_grammar_is_refused() {
        for (from, to, path) in [
            (
                "requiredScopes: [address-correction:self]",
                "requiredScopes: [address-correction:selfé]",
                "/resourceServer/requiredScopes/0",
            ),
            (
                "requiredScopes: [address-correction:self]",
                r#"requiredScopes: ['address-correction:"self"']"#,
                "/resourceServer/requiredScopes/0",
            ),
            (
                "scopes: [address-correction:self]",
                r"scopes: ['address-correction\self']",
                "/registry/scopes/0",
            ),
        ] {
            let text = document().replacen(from, to, 1);
            assert_ne!(text, document(), "{to}");
            refused(&text, "config.invalid-value", path);
        }
    }

    /// The registry audience is the RFC 8707 resource of every exchange, so
    /// it must be an absolute URI without a fragment or credentials.
    #[test]
    fn the_registry_audience_is_an_absolute_resource_uri() {
        for audience in [
            "citizen-address-correction",
            "https://registry.example.test/#fragment",
            "https://user@registry.example.test/",
        ] {
            let text = document().replace(
                "audience: urn:breg:citizen-address-correction",
                &format!("audience: '{audience}'"),
            );
            refused(&text, "config.invalid-value", "/registry/audience");
        }
    }

    /// The review page serves `/proposals/<id>` at the root of its
    /// `publicOrigin` and signs in with root-relative return paths, so a
    /// base URL with a path would hand the citizen a link the page does not
    /// serve.
    #[test]
    fn the_review_base_url_is_an_origin_without_a_path() {
        let root = document().replace(
            "reviewBaseUrl: https://review.example.test",
            "reviewBaseUrl: https://review.example.test/",
        );
        load(&root).expect("a trailing slash is the root path");
        for base in [
            "https://review.example.test/citizen",
            "https://review.example.test/citizen/",
            "https://review.example.test//",
        ] {
            let text = document().replace(
                "reviewBaseUrl: https://review.example.test",
                &format!("reviewBaseUrl: {base}"),
            );
            refused(
                &text,
                "breg.mcp-runtime.review-base-url-not-origin",
                "/service/reviewBaseUrl",
            );
        }
    }

    #[test]
    fn the_retired_owner_input_is_unknown() {
        refused(
            &document().replace(
                "    targetInput: address",
                "    targetInput: address\n    ownerInput: owner",
            ),
            "config.unknown-key",
            "/service/application/ownerInput",
        );
    }

    #[test]
    fn the_registry_audience_is_not_the_gateway_resource() {
        refused(
            &document().replace(
                "audience: urn:breg:citizen-address-correction",
                "audience: https://gateway.example.test/mcp",
            ),
            "breg.mcp-runtime.audience-reused",
            "/registry/audience",
        );
    }

    #[test]
    fn service_text_is_never_blank() {
        refused(
            &document().replace("name: Address correction", "name: '   '"),
            "config.invalid-value",
            "/service/name",
        );
    }

    /// Without the environment, an expression is checked by position only:
    /// its value checks, and the rules that compare it, wait for `serve`.
    #[test]
    fn a_deferred_expression_skips_its_value_checks() {
        let text = document()
            .replace("bind: 127.0.0.1:8110", "bind: ${BREG_MCP_TEST_UNSET_BIND}")
            .replace(
                "clientId: citizen-gateway",
                "clientId: ${BREG_MCP_TEST_UNSET_CLIENT}",
            )
            .replace(
                "[chat-host]",
                "[chat-host, '${BREG_MCP_TEST_UNSET_CLIENT}']",
            );
        let (_directory, path) = written(&text);
        let check = check_runtime(&path, false);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
    }

    /// Two items of a list that must not repeat an item, each written as its
    /// own expression, are two items: the check does not read one placeholder
    /// into both and then refuse the list as a repeat.
    #[test]
    fn distinct_deferred_items_of_one_list_are_not_a_repeat() {
        for (from, to) in [
            (
                "algorithms: [EdDSA, ES256]",
                "algorithms: ['${BREG_MCP_TEST_UNSET_FIRST}', '${BREG_MCP_TEST_UNSET_SECOND}']",
            ),
            (
                "allowedClients: [chat-host]",
                "allowedClients: ['${BREG_MCP_TEST_UNSET_FIRST}', '${BREG_MCP_TEST_UNSET_SECOND}']",
            ),
            (
                "requiredScopes: [address-correction:self]",
                "requiredScopes: ['${BREG_MCP_TEST_UNSET_FIRST}', '${BREG_MCP_TEST_UNSET_SECOND}']",
            ),
            (
                "  scopes: [address-correction:self]",
                "  scopes: ['${BREG_MCP_TEST_UNSET_FIRST}', '${BREG_MCP_TEST_UNSET_SECOND}']",
            ),
        ] {
            let text = document().replacen(from, to, 1);
            assert_ne!(text, document(), "{to}");
            let (_directory, path) = written(&text);
            let check = check_runtime(&path, false);
            assert!(
                check.diagnostics.is_empty(),
                "{to}: {:?}",
                check.diagnostics
            );
        }
    }

    /// A member the check cannot fill stops the read, and the check says so:
    /// it never answers with nothing about a document it did not decode.
    #[test]
    fn a_deferred_expression_that_stops_the_read_is_reported() {
        let text = document().replace("type: uri", "type: ${BREG_MCP_TEST_UNSET_KIND}");
        assert_ne!(text, document());
        let (_directory, path) = written(&text);
        let check = check_runtime(&path, false);
        let found: Vec<_> = check
            .diagnostics
            .iter()
            .map(|diagnostic| {
                (
                    diagnostic.code.as_str(),
                    diagnostic.path.as_str(),
                    diagnostic.severity,
                )
            })
            .collect();
        assert_eq!(
            found,
            [(
                registry_platform_config::INCOMPLETE_CODE,
                "/resourceServer/issuers/main/jwksSource/type",
                registry_platform_yaml::Severity::Warning
            )]
        );
    }
}
