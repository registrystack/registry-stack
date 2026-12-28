//! Startup-only configuration for the delivery service.
//!
//! Everything here is fixed for the lifetime of the serving process: the
//! published credential issuer identifier, the listener, the Evidence
//! deployment this service requests credentials from, the identity it
//! authenticates to the configured token issuer with, and the bounds of the in-memory store.
//!
//! The document is read whole through the shared runtime reader and validated
//! whole, so a deployment either starts on a coherent configuration or does
//! not start. `evidence-oid4vci check` runs this same validation without
//! opening a socket or reading secret material.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use registry_platform_audit::{
    AuditDestination, AuditDestinationError, AuditDestinationKind, MAX_AUDIT_RETAIN_DAYS,
    MIN_AUDIT_ROTATE_BYTES,
};
use registry_platform_config::{
    check_metrics_bind_address, check_metrics_bind_apart, Admitted, AuditKeyConfig,
    CallerIssuerCore, CallerIssuerEntry, CallerIssuers, ClientRule, ConfigBlockErrorKind,
    DeclaredPosture, DevelopmentClass, DevelopmentOnlyRefused, DevelopmentSetting,
    DevelopmentWitness, Gated, JwksSource, ListenerBind, ListenerNetworkExposure, MetricsBindError,
    PostureReport, PrivateListenerConfig, RemovedKey, RuntimeConfigLoader, RuntimeEnvelope,
    RuntimeFileCheck, SecretProvidersConfig, SecretReference, DEFAULT_STAND_IN,
};
use registry_platform_httputil::client::{
    valid_resource_uri, valid_scope_token, MAXIMUM_REQUESTED_SCOPES, MAXIMUM_REQUESTED_SCOPE_BYTES,
    MAXIMUM_SCOPE_PARAMETER_BYTES,
};
use registry_platform_httputil::select::{select_credential_destination, select_destination};
use registry_platform_yaml::{
    shape_union, BoundedU32, BoundedU64, Diagnostic, ExternalId, Invalid, Report, Severity,
    UniqueList, Url,
};
use serde::{Deserialize, Deserializer, Serialize};

/// The `apiVersion` of a delivery runtime file.
pub const OID4VCI_RUNTIME_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/oid4vci-runtime/v1alpha1";

/// The `kind` of a delivery runtime file.
pub const OID4VCI_RUNTIME_KIND: &str = "EvidenceOid4vciRuntimeConfig";

/// The `$id` of the generated JSON Schema for a delivery runtime file.
pub const OID4VCI_RUNTIME_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/evidence/oid4vci-runtime/oid4vci-runtime.v1alpha1.schema.json";

/// The file name of the generated JSON Schema for a delivery runtime file.
pub const RUNTIME_SCHEMA_FILE: &str = "oid4vci-runtime.schema.json";

/// Keys earlier releases read, each naming what replaces it.
const REMOVED_KEYS: &[RemovedKey] = &[
    RemovedKey {
        path: "version",
        replacement: "Delete version; apiVersion and kind replace it.",
    },
    RemovedKey {
        path: "mint",
        replacement: "Write tokenClient with the same members.",
    },
    RemovedKey {
        path: "listener.address",
        replacement: "Write listener.bind as host:port, such as 127.0.0.1:8090.",
    },
    RemovedKey {
        path: "listener.port",
        replacement: "Write listener.bind as host:port, such as 127.0.0.1:8090.",
    },
    RemovedKey {
        path: "metricsListener.address",
        replacement: "Write metricsListener.bind as host:port, such as 127.0.0.1:9090.",
    },
    RemovedKey {
        path: "metricsListener.port",
        replacement: "Write metricsListener.bind as host:port, such as 127.0.0.1:9090.",
    },
    RemovedKey {
        path: "offers.issuer",
        replacement: "Declare it under offers.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "offers.jwksUri",
        replacement: "Declare offers.issuers.ISSUER_ID.jwksSource with type: uri and uri: <JWKS URL>.",
    },
    RemovedKey {
        path: "offers.audiences",
        replacement: "Declare the one audience as offers.issuers.ISSUER_ID.audience.",
    },
    RemovedKey {
        path: "offers.algorithms",
        replacement: "Declare it under offers.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "offers.allowInsecureHttp",
        replacement: "Declare it under offers.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "offers.allowedClients",
        replacement: "Declare it under offers.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "offers.maximumTokenLifetimeSeconds",
        replacement: "Declare it under offers.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "offers.claims",
        replacement: "Delete offers.claims. The service refuses any task grant under the fixed names registry_actor_kind, registry_purpose, registry_grant_id, registry_grant_source_issuer, registry_grant_client, registry_grant_resource, registry_grant_exp, registry_grant_bounds and registry_approver; an issuer that writes other names must write these instead.",
    },
    RemovedKey {
        path: "tokenClient.privateKeyFile",
        replacement: "Write tokenClient.privateKeyRef as secret:file/<name> under secretProviders.file.root, or secret:env/<NAME> with secretProviders.environment enabled.",
    },
];

/// The shared runtime reader for a delivery runtime file.
#[must_use]
pub const fn loader(declared: DeclaredPosture) -> RuntimeConfigLoader {
    RuntimeConfigLoader::new(
        RuntimeEnvelope {
            api_version: OID4VCI_RUNTIME_API_VERSION,
            kind: OID4VCI_RUNTIME_KIND,
        },
        declared,
    )
    .removed_keys(REMOVED_KEYS)
    .require_trusted_ownership()
}

/// A runtime file the service refused, with every diagnostic that decided it.
#[derive(Debug)]
pub struct ConfigError {
    diagnostics: Vec<Diagnostic>,
    unavailable: bool,
}

impl ConfigError {
    /// Every finding, each naming the file as the path was given and each
    /// positioned at the member it concerns.
    #[must_use]
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// The file could not be read at all, as opposed to read and refused.
    #[must_use]
    pub fn is_unavailable(&self) -> bool {
        self.unavailable
    }

    /// The findings as the report a check prints.
    #[must_use]
    pub fn report(&self) -> Report {
        Report::new(self.diagnostics.clone())
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let deciding = self
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.severity == Severity::Error);
        match deciding {
            Some(diagnostic) if !self.unavailable => write!(
                formatter,
                "{} at {}: {}",
                diagnostic.code,
                if diagnostic.path.is_empty() {
                    "the document root"
                } else {
                    diagnostic.path.as_str()
                },
                diagnostic.message
            ),
            _ => formatter.write_str("the configuration file is unavailable"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// What an offline check of one runtime file found (CFG-CHECK-1).
#[derive(Debug, Default)]
pub struct RuntimeCheck {
    /// Every finding, each naming the file as the path was given and each
    /// positioned at the member it concerns.
    pub diagnostics: Vec<Diagnostic>,
    /// The file could not be read at all, as opposed to read and refused.
    pub unavailable: bool,
    /// Explicit production settings from fully evaluated fields.
    pub explicit_settings: Vec<registry_platform_config::FoundExplicitSetting>,
}

/// Check the runtime file at the absolute `path` as `evidence-oid4vci serve`
/// reads it, with no network, socket, or secret material, and report every
/// rule it breaks.
///
/// With `substitute` set, `${NAME}` expressions are filled from the process
/// environment and every value is checked. Without it, each expression is
/// checked by syntax and position only, and a rule that reads its value is
/// left out.
#[must_use]
pub fn check_file(path: &Path, substitute: bool, declared: DeclaredPosture) -> RuntimeCheck {
    let check = loader(declared).check_offline::<DeliveryDocument>(path, substitute, stand_in_for);
    let mut diagnostics = check
        .diagnostics
        .iter()
        .filter(|diagnostic| {
            !(diagnostic.code.split('.').nth(1) == Some("posture")
                && check.defers_within(&diagnostic.path))
        })
        .cloned()
        .collect::<Vec<_>>();
    if let Some(loaded) = &check.loaded {
        diagnostics.extend(loaded.config.offers.issuers.check_file(
            OFFER_ISSUERS,
            &check,
            OID4VCI_RUNTIME_KIND,
        ));
        diagnostics.extend(
            loaded
                .config
                .findings(loaded.development.as_ref())
                .iter()
                .filter(|finding| !reads_deferred_value(&check, finding))
                .map(|finding| positioned(&check, finding)),
        );
    }
    in_file_order(&mut diagnostics);
    RuntimeCheck {
        diagnostics,
        unavailable: check.unavailable,
        explicit_settings: check.loaded.as_ref().map_or_else(Vec::new, |loaded| {
            loaded
                .posture
                .explicit_settings()
                .iter()
                .filter(|setting| {
                    setting
                        .pointer
                        .as_deref()
                        .is_none_or(|pointer| !check.defers_within(pointer))
                })
                .cloned()
                .collect()
        }),
    }
}

/// The transport validation boundary selected for this process.
///
/// A two-axis transport vocabulary with deliberately no third assurance
/// concept: a delivery front end that graded itself on its own scale would
/// invent a security property nothing else in the stack recognizes.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValidationMode {
    /// The published credential issuer uses HTTPS.
    #[default]
    Strict,
    /// One supervised process group on loopback. An HTTP credential issuer
    /// uses a loopback origin with an explicit port matching the listener.
    /// Requires the development posture.
    SupervisedLocalDevelopment,
}

static SUPERVISED_VALIDATION: DevelopmentSetting = DevelopmentSetting {
    code: "evidence.posture.supervised-validation",
    key: "validationMode",
    summary: "Supervised validation permits a published loopback HTTP credential issuer",
    production: "Use validationMode: strict and publish an HTTPS credential issuer.",
};

impl DevelopmentClass for ValidationMode {
    const SETTINGS: &'static [&'static DevelopmentSetting] = &[&SUPERVISED_VALIDATION];

    fn development_setting(&self) -> Option<&'static DevelopmentSetting> {
        match self {
            Self::Strict => None,
            Self::SupervisedLocalDevelopment => Some(&SUPERVISED_VALIDATION),
        }
    }
}

fn strict_validation() -> Gated<ValidationMode> {
    Gated::everywhere(ValidationMode::Strict).expect("strict validation is valid in every posture")
}

/// The signature algorithms an offer token may be signed with.
///
/// The shared access-token roster, narrowed to the closed vocabulary Evidence
/// accepts on its own resource-server profile by [`admitted_algorithms`].
/// Mixing families is refused when the configuration loads rather than when
/// the first token arrives.
pub use registry_platform_oidc::AccessTokenAlgorithm;

/// The members of the shared roster an offer token may be signed with.
const ADMITTED_ALGORITHM_NAMES: [&str; 5] = ["EdDSA", "ES256", "ES384", "RS256", "RS384"];

/// One roster member, read only when this service admits it.
#[derive(Eq, Hash, PartialEq)]
struct AdmittedAlgorithm(AccessTokenAlgorithm);

impl<'de> Deserialize<'de> for AdmittedAlgorithm {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let algorithm = AccessTokenAlgorithm::deserialize(deserializer)?;
        if ADMITTED_ALGORITHM_NAMES.contains(&algorithm.jwa_name()) {
            Ok(Self(algorithm))
        } else {
            Err(serde::de::Error::unknown_variant(
                algorithm.jwa_name(),
                &ADMITTED_ALGORITHM_NAMES,
            ))
        }
    }
}

/// A list of distinct offer-token algorithms, each one this service admits.
fn admitted_algorithms<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<UniqueList<AccessTokenAlgorithm>, D::Error> {
    let admitted = Vec::<AdmittedAlgorithm>::deserialize(deserializer)?;
    UniqueList::new(admitted.into_iter().map(|admitted| admitted.0).collect())
        .map_err(serde::de::Error::custom)
}

/// The published schema of an offer-token algorithm: the admitted members of
/// the shared roster.
#[cfg(feature = "schema")]
struct AdmittedAlgorithmSchema;

#[cfg(feature = "schema")]
impl schemars::JsonSchema for AdmittedAlgorithmSchema {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "AccessTokenAlgorithm".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema = AccessTokenAlgorithm::subset_schema(&[
            AccessTokenAlgorithm::EdDSA,
            AccessTokenAlgorithm::ES256,
            AccessTokenAlgorithm::ES384,
            AccessTokenAlgorithm::RS256,
            AccessTokenAlgorithm::RS384,
        ]);
        schema.insert(
            "description".to_owned(),
            "The signature algorithms an offer token may be signed with.\n\nThe same closed vocabulary Evidence accepts on its own resource-server\nprofile. Mixing families is refused when the configuration loads rather than\nwhen the first token arrives."
                .into(),
        );
        schema
    }
}

/// The listener a wallet and an adopter reach.
#[derive(Debug, Eq, PartialEq)]
pub struct ListenerConfig {
    pub bind: SocketAddr,
    /// Where TLS ends, which decides the addresses `bind` may name.
    pub tls_termination: registry_platform_config::TlsTermination,
    /// `container-private` additionally permits the wildcard address.
    pub network_exposure: registry_platform_config::ListenerNetworkExposure,
    pub maximum_request_bytes: u32,
    pub request_timeout_milliseconds: u64,
}

/// Optional operator-only metrics listener.
///
/// Absent means no metrics endpoint exists. When present it is a distinct
/// private binding that serves no wallet or adopter route.
#[derive(Debug, Eq, PartialEq)]
pub struct MetricsListenerConfig {
    pub bind: SocketAddr,
    /// `container-private` additionally permits the wildcard address.
    pub network_exposure: registry_platform_config::ListenerNetworkExposure,
}

/// The Evidence deployment this service requests credentials from.
///
/// A base URL and nothing else. Which credentials may be requested is the
/// Evidence bundle's decision and is read from Evidence, never restated here.
#[derive(Debug, Eq, PartialEq)]
pub struct EvidenceConfig {
    pub base_url: String,
}

/// The identity this service authenticates to its token issuer with.
///
/// This is the client half of the process. It signs a private key JWT client
/// assertion with its own key and receives an access token Evidence accepts.
/// The resource-server half, which verifies tokens presented to the
/// adopter-facing offer endpoint, is a separate identity and a separate code
/// path.
#[derive(Debug, Eq, PartialEq)]
pub struct TokenClientConfig {
    pub token_endpoint: String,
    pub client_id: String,
    /// The caller's own private JWK, as a secret reference. Resolved when the
    /// outbound client is built, never logged and never rendered.
    pub private_key_ref: SecretReference,
    /// The authorization server's issuer identifier: the client assertion's
    /// sole audience.
    pub client_assertion_audience: String,
    /// The fixed RFC 8707 resource identifier of the Evidence API.
    pub resource: Option<String>,
    /// The exact scopes requested from the issuer for Evidence access.
    pub scopes: Option<Vec<String>>,
}

/// Which values a gate admits: any value, or exactly the listed ones.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Restriction {
    /// The file wrote `unrestricted`: the gate admits any value.
    Unrestricted,
    /// The file listed the admitted values; the list is never empty.
    Listed(Vec<String>),
}

impl Restriction {
    /// The listed values, empty when the gate is unrestricted.
    #[must_use]
    pub fn items(&self) -> &[String] {
        match self {
            Self::Unrestricted => &[],
            Self::Listed(items) => items,
        }
    }
}

/// The authorization boundary of the adopter-facing offer endpoint.
///
/// This is the resource-server half of the process, and it is deliberately a
/// separate document from [`TokenClientConfig`]: the identity this service
/// authenticates to the token issuer with has nothing to do with the identities it accepts
/// tokens from, and nothing here is derived from that one.
#[derive(Debug)]
pub struct OfferAuthorizationConfig {
    pub issuers: CallerIssuers<OfferIssuer>,
    /// Scopes every offer token must carry.
    pub required_scopes: Restriction,
}

/// The bounds of the in-memory store.
///
/// Every one of these is a memory bound or a window, and both are load-bearing:
/// the store fails closed on saturation rather than evicting a live entry, so
/// the capacity is what an operator sizes against the offers a deployment
/// really creates, and the lifetimes are what keeps that capacity from filling
/// with state nobody is going to claim. A redeemed offer's failure ledger stays
/// for the full offer lifetime, so sustained offer creation is bounded to about
/// `maximum_offers / offer_lifetime_seconds` per second, not merely the number
/// of offers waiting to be redeemed at one instant.
#[derive(Debug, Eq, PartialEq)]
pub struct StoreConfig {
    pub maximum_offers: usize,
    pub offer_lifetime_seconds: u64,
    pub access_token_lifetime_seconds: u64,
    pub nonce_lifetime_seconds: u64,
    /// How many wrong transaction codes an offer survives.
    ///
    /// The counter lives as long as the offer does, so exhausting it locks the
    /// offer out for the rest of its life rather than for the rest of one
    /// request.
    pub maximum_transaction_code_attempts: u32,
}

/// The durable adapter audit destination and keyed-pseudonym secret.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditConfig {
    pub key: AuditKeyConfig,
    pub destination: AuditDestinationKind,
    pub path: Option<PathBuf>,
    pub rotate_bytes: Option<u64>,
    pub retention_days: Option<u32>,
}

impl AuditConfig {
    pub fn destination(&self) -> Result<AuditDestination, AuditDestinationError> {
        AuditDestination::from_settings(
            self.destination,
            self.path.clone(),
            self.rotate_bytes,
            self.retention_days,
        )
    }
}

impl Default for StoreConfig {
    fn default() -> Self {
        StoreDocument::default().into_config()
    }
}

/// Request budgets, as token buckets.
///
/// Offers are budgeted per authorized principal (the token's client, else its
/// subject), so one adopter front end cannot spend another's budget. The
/// wallet endpoints are unauthenticated and their callers are not reliably
/// distinguishable behind a proxy, so each of the token, nonce and credential
/// endpoints has one budget shared by every wallet. Keying a bucket by anything
/// a caller chooses would let a caller fill the limiter's bounded key table.
#[derive(Debug, Eq, PartialEq)]
pub struct RateLimitsConfig {
    pub offers_per_principal_per_minute: u32,
    pub offer_burst: u32,
    pub wallet_requests_per_minute: u32,
    pub wallet_request_burst: u32,
}

impl Default for RateLimitsConfig {
    fn default() -> Self {
        RateLimitsDocument::default().into_config()
    }
}

/// The whole startup configuration.
///
/// There is deliberately no member for the credential configurations this
/// service publishes. Every entry is derived from the Evidence bundle, so
/// published metadata cannot describe a credential Evidence would refuse to
/// issue. The reader refuses an unknown key, so an attempt to write one by
/// hand is a load failure rather than a silently ignored key, and no type in
/// this crate deserializes one.
#[derive(Debug)]
pub struct DeliveryConfig {
    pub posture: PostureReport,
    development: Option<DevelopmentWitness>,
    pub validation_mode: ValidationMode,
    /// The `credential_issuer` identifier this service publishes, and the value
    /// a wallet proof must carry as its `aud`. Held without a trailing slash,
    /// so what is published and what is compared are the same bytes.
    pub credential_issuer: String,
    pub listener: ListenerConfig,
    pub metrics_listener: Option<MetricsListenerConfig>,
    pub secret_providers: SecretProvidersConfig,
    pub audit: AuditConfig,
    pub evidence: EvidenceConfig,
    pub token_client: TokenClientConfig,
    pub offers: OfferAuthorizationConfig,
    pub store: StoreConfig,
    pub rate_limits: RateLimitsConfig,
    /// Whether the OpenID4VCI Draft 13 compatibility profile is served beside
    /// the 1.0 Final profile. See [`crate::draft13`].
    pub draft13_profile: bool,
}

impl DeliveryConfig {
    #[must_use]
    pub fn development_witness(&self) -> Option<&DevelopmentWitness> {
        self.development.as_ref()
    }

    /// Load and validate the runtime file at the absolute `path`.
    pub fn load(path: &Path, declared: DeclaredPosture) -> Result<Self, ConfigError> {
        Self::load_reporting(path, declared).map(|(config, _)| config)
    }

    /// Load and validate the runtime file at the absolute `path`, returning
    /// the warnings it carries beside the configuration.
    pub fn load_reporting(
        path: &Path,
        declared: DeclaredPosture,
    ) -> Result<(Self, Vec<Diagnostic>), ConfigError> {
        let mut check =
            loader(declared).check_offline::<DeliveryDocument>(path, true, stand_in_for);
        let Some(loaded) = check.loaded.take() else {
            return Err(ConfigError {
                diagnostics: std::mem::take(&mut check.diagnostics),
                unavailable: check.unavailable,
            });
        };
        let mut diagnostics = std::mem::take(&mut check.diagnostics);
        if !loaded.config.offers.issuers.check(OFFER_ISSUERS).is_empty() {
            diagnostics.extend(loaded.config.offers.issuers.check_file(
                OFFER_ISSUERS,
                &check,
                OID4VCI_RUNTIME_KIND,
            ));
        }
        diagnostics.extend(
            loaded
                .config
                .findings(loaded.development.as_ref())
                .iter()
                .map(|finding| positioned(&check, finding)),
        );
        in_file_order(&mut diagnostics);
        if diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == Severity::Error)
        {
            return Err(ConfigError {
                diagnostics,
                unavailable: false,
            });
        }
        let config = loaded
            .config
            .into_config(loaded.posture, loaded.development.as_ref())
            .map_err(|error| ConfigError {
                diagnostics: vec![Diagnostic::error(
                    error.setting.code,
                    "",
                    error.to_string(),
                    error.setting.production,
                )],
                unavailable: false,
            })?;
        Ok((config, diagnostics))
    }

    /// The first rule the listener bindings break, as a sentence.
    ///
    /// The service checks this again immediately before binding, so a
    /// configuration assembled in code is held to the rule the file is.
    pub(crate) fn binding_fault(&self) -> Option<&'static str> {
        binding_findings(
            PrivateListenerConfig {
                bind: ListenerBind(self.listener.bind),
                tls_termination: self.listener.tls_termination,
                network_exposure: self.listener.network_exposure,
            },
            self.metrics_listener
                .as_ref()
                .map(|metrics| (metrics.bind, metrics.network_exposure)),
        )
        .first()
        .map(|finding| match &finding.message {
            std::borrow::Cow::Borrowed(message) => *message,
            std::borrow::Cow::Owned(_) => "the listener bindings are invalid",
        })
    }
}

// The document the reader decodes. Each type below is the authored shape of
// one mapping; `into_config` turns a document that passed every rule into the
// configuration the service runs on.

fn bounded_u32<const MIN: u32, const MAX: u32>(value: u32) -> BoundedU32<MIN, MAX> {
    BoundedU32::new(value).expect("a declared default is within its bounds")
}

fn bounded_u64<const MIN: u64, const MAX: u64>(value: u64) -> BoundedU64<MIN, MAX> {
    BoundedU64::new(value).expect("a declared default is within its bounds")
}

fn default_maximum_request_bytes() -> BoundedU32<1_024, 1_048_576> {
    bounded_u32(16 * 1024)
}

fn default_request_timeout_milliseconds() -> BoundedU64<1, 30_000> {
    bounded_u64(5_000)
}

fn default_offer_token_algorithms() -> UniqueList<AccessTokenAlgorithm> {
    UniqueList::new(vec![AccessTokenAlgorithm::EdDSA]).expect("one algorithm is distinct")
}

fn default_maximum_token_lifetime_seconds() -> BoundedU64<60, 3_600> {
    bounded_u64(900)
}

fn default_maximum_offers() -> BoundedU32<256, 1_048_576> {
    bounded_u32(4_096)
}

fn default_offer_lifetime_seconds() -> BoundedU64<60, 900> {
    bounded_u64(300)
}

fn default_access_token_lifetime_seconds() -> BoundedU64<60, 900> {
    bounded_u64(300)
}

fn default_nonce_lifetime_seconds() -> BoundedU64<30, 900> {
    bounded_u64(120)
}

fn default_maximum_transaction_code_attempts() -> BoundedU32<1, 10> {
    bounded_u32(3)
}

fn default_offers_per_principal_per_minute() -> BoundedU32<1, 100_000> {
    bounded_u32(600)
}

fn default_offer_burst() -> BoundedU32<1, 100_000> {
    bounded_u32(60)
}

fn default_wallet_requests_per_minute() -> BoundedU32<1, 1_000_000> {
    bounded_u32(3_000)
}

fn default_wallet_request_burst() -> BoundedU32<1, 100_000> {
    bounded_u32(300)
}

/// The wallet-delivery runtime file: one deployment of the OID4VCI delivery
/// front end for Evidence credentials.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeliveryDocument {
    /// The format version of this file.
    pub api_version: String,
    /// The document kind.
    pub kind: String,
    /// The transport validation boundary. Absent means strict.
    #[serde(default = "strict_validation")]
    pub validation_mode: Gated<ValidationMode>,
    /// The `credential_issuer` identifier this service publishes, and the
    /// value a wallet proof must carry as its `aud`: a bare origin with no
    /// path, query, or fragment. https in strict mode. A trailing slash is
    /// removed, so what is published and what is compared are the same bytes.
    pub credential_issuer: Url,
    /// The listener a wallet and an adopter reach.
    pub listener: ListenerDocument,
    /// The optional operator-only metrics listener: a loopback or private
    /// address the delivery listener does not use. Absent means no metrics
    /// endpoint exists.
    #[serde(default)]
    pub metrics_listener: Option<registry_platform_config::MetricsListenerConfig>,
    /// The secret providers `tokenClient.privateKeyRef` may name. The file provider takes no
    /// `mountPolicy`: these keys keep the strict file rule.
    // The schema publishes the shared strict block; the reader keeps the
    // runtime block so it can refuse `mountPolicy` with a positioned finding.
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_config::StrictSecretProvidersConfig")
    )]
    pub secret_providers: SecretProvidersConfig,
    /// The required durable audit journal for offer attribution and delivery
    /// outcomes. `stdout` is available for a collector-managed deployment;
    /// only a file destination supplies durability itself.
    pub audit: AuditDocument,
    /// The Evidence deployment this service requests credentials from.
    pub evidence: EvidenceDocument,
    /// The identity this service authenticates to its token issuer with.
    pub token_client: TokenClientDocument,
    /// The authorization boundary of the adopter-facing offer endpoint.
    pub offers: OffersDocument,
    /// The bounds of the in-memory store.
    #[serde(default)]
    pub store: StoreDocument,
    /// Request budgets. Absent means the defaults of each member.
    #[serde(default)]
    pub rate_limits: RateLimitsDocument,
    /// Serves the OpenID4VCI Draft 13 compatibility profile beside the 1.0
    /// Final profile, at its own issuer identifier: the `credentialIssuer`
    /// followed by `/protocol/oid4vci/draft-13`. Written as an empty mapping,
    /// `draft13Profile: {}`; absent means the profile is not served and none of
    /// its routes exist. It shares the offer store and the offer authorization
    /// with the 1.0 profile, and an offer made for one profile cannot be
    /// redeemed through the other.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(with = "Draft13ProfileDocument"))]
    pub draft13_profile: Option<Draft13ProfileDocument>,
}

/// The Draft 13 compatibility profile switch. It takes no settings.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft13ProfileDocument {}

/// The largest `audit.rotateBytes` this service accepts.
const MAXIMUM_AUDIT_ROTATE_BYTES: u64 = u32::MAX as u64;

/// The process-local audit destination and keyed-pseudonym secret.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditDocument {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/audit-key"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub key: AuditKeyConfig,
    /// The destination kind: `file` (default) or `stdout`.
    #[serde(default)]
    pub destination: AuditDestinationKind,
    /// Absolute path of the active audit file; required for `destination: file`.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = "^/")))]
    pub path: Option<PathBuf>,
    /// Size at which the active file rotates, in bytes, for `destination: file`.
    #[serde(default)]
    pub rotate_bytes: Option<BoundedU64<MIN_AUDIT_ROTATE_BYTES, MAXIMUM_AUDIT_ROTATE_BYTES>>,
    /// Days a rotated audit file is kept; required for `destination: file`.
    #[serde(default)]
    pub retention_days: Option<BoundedU32<1, MAX_AUDIT_RETAIN_DAYS>>,
}

impl AuditDocument {
    fn destination(&self) -> Result<AuditDestination, AuditDestinationError> {
        AuditDestination::from_settings(
            self.destination,
            self.path.clone(),
            self.rotate_bytes.map(u64::from),
            self.retention_days.map(u32::from),
        )
    }
}

/// The listener a wallet and an adopter reach.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListenerDocument {
    /// `bind`: the socket address the listener binds, with a fixed non-zero
    /// port: the published origin's port when the process serves it directly,
    /// or the private port the TLS proxy forwards to. `tlsTermination` and
    /// `networkExposure` decide which addresses it may name.
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/listener"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub address: PrivateListenerConfig,
    /// The largest request body accepted, in bytes. A limit no wallet request
    /// can survive leaves the service reporting itself ready while every
    /// request fails.
    #[serde(default = "default_maximum_request_bytes")]
    pub maximum_request_bytes: BoundedU32<1_024, 1_048_576>,
    /// How long one request may take, in milliseconds.
    #[serde(default = "default_request_timeout_milliseconds")]
    pub request_timeout_milliseconds: BoundedU64<1, 30_000>,
}

/// The Evidence deployment this service requests credentials from.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceDocument {
    /// The Evidence base URL, using HTTPS or loopback HTTP, with no query or fragment.
    pub base_url: Url,
}

/// The identity this service authenticates to its token issuer with.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenClientDocument {
    /// The token endpoint, using HTTPS or loopback HTTP, with no query or fragment.
    pub token_endpoint: Url,
    /// The client identifier registered with the token issuer, at most 128
    /// bytes.
    pub client_id: ExternalId,
    /// The client's own private JWK, as `secret:file/<name>` under
    /// `secretProviders.file.root` or `secret:env/<NAME>`. Resolved when the
    /// outbound client is built, never logged and never rendered.
    pub private_key_ref: SecretReference,
    /// The authorization server's issuer identifier, exactly as its metadata
    /// publishes it: the client assertion's sole audience. It has no default.
    /// Strict validation requires HTTPS. Supervised local development also
    /// accepts HTTP on 127.0.0.1 with an explicit port.
    pub client_assertion_audience: Url,
    /// The fixed RFC 8707 resource identifier of the Evidence API: an
    /// absolute URI with no fragment or user information.
    #[serde(default)]
    pub resource: Option<ExternalId>,
    /// The exact scopes requested from the issuer for Evidence access: 1 to
    /// 32 distinct RFC 6749 scope tokens. Absent requests no scope.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 32)))]
    pub scopes: Option<UniqueList<ExternalId>>,
}

/// The keyword `unrestricted`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnrestrictedKeyword;

impl<'de> Deserialize<'de> for UnrestrictedKeyword {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text == "unrestricted" {
            Ok(Self)
        } else {
            Err(Invalid::expected(
                "unrestricted, or a list of at least one value",
                "List the admitted values; unrestricted is accepted only in the development posture.",
            )
            .into_error())
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for UnrestrictedKeyword {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "UnrestrictedKeyword".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "Admit any value.",
            "type": "string",
            "const": "unrestricted",
        })
    }
}

/// A nonempty list of distinct identifiers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListedIdentifiers(UniqueList<ExternalId>);

impl<'de> Deserialize<'de> for ListedIdentifiers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let items = UniqueList::<ExternalId>::deserialize(deserializer)?;
        if items.is_empty() {
            return Err(Invalid::expected(
                "unrestricted, or a list of at least one value",
                "List the admitted values; unrestricted is accepted only in the development posture.",
            )
            .into_error());
        }
        Ok(Self(items))
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ListedIdentifiers {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ListedIdentifiers".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema = generator.subschema_for::<UniqueList<ExternalId>>();
        schema.insert(
            "description".to_owned(),
            "Admit exactly these values.".into(),
        );
        schema.insert("minItems".to_owned(), 1.into());
        schema
    }
}

/// Which values a gate admits: the keyword `unrestricted`, or a nonempty list
/// of the admitted values. An empty list is refused, because it reads as both
/// "nothing" and "anything".
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IdentifierRestriction {
    Unrestricted(UnrestrictedKeyword),
    Listed(ListedIdentifiers),
}

shape_union!(IdentifierRestriction { scalar => Unrestricted, list => Listed });

static UNRESTRICTED_OFFER_GATE: DevelopmentSetting = DevelopmentSetting {
    code: "evidence.posture.unrestricted-offer-gate",
    key: "allowedClients",
    summary: "An unrestricted offer gate admits all values vouched for by the issuer",
    production: "List the required clients and scopes explicitly.",
};

impl DevelopmentClass for IdentifierRestriction {
    const SETTINGS: &'static [&'static DevelopmentSetting] = &[&UNRESTRICTED_OFFER_GATE];

    fn development_setting(&self) -> Option<&'static DevelopmentSetting> {
        match self {
            Self::Unrestricted(_) => Some(&UNRESTRICTED_OFFER_GATE),
            Self::Listed(_) => None,
        }
    }
}

impl IdentifierRestriction {
    fn items(&self) -> &[ExternalId] {
        match self {
            Self::Unrestricted(_) => &[],
            Self::Listed(items) => &items.0,
        }
    }

    fn into_restriction(self) -> Restriction {
        match self {
            Self::Unrestricted(_) => Restriction::Unrestricted,
            Self::Listed(items) => Restriction::Listed(
                items
                    .0
                    .into_vec()
                    .into_iter()
                    .map(ExternalId::into_string)
                    .collect(),
            ),
        }
    }
}

const OFFER_ISSUERS: &str = "/offers/issuers";

#[derive(Clone, Debug)]
pub struct OfferClients {
    gate: Gated<IdentifierRestriction>,
    listed: Vec<String>,
}

impl<'de> Deserialize<'de> for OfferClients {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let gate = Gated::<IdentifierRestriction>::deserialize(deserializer)?;
        let listed = gate.get(None).map_or_else(
            |_| Vec::new(),
            |restriction| {
                restriction
                    .items()
                    .iter()
                    .map(|item| item.as_str().to_owned())
                    .collect()
            },
        );
        Ok(Self { gate, listed })
    }
}

impl ClientRule for OfferClients {
    fn admitted(&self) -> Admitted<'_> {
        if self.gate.development_setting().is_some() {
            Admitted::Unrestricted
        } else {
            Admitted::Listed(&self.listed)
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for OfferClients {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "OfferClients".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        generator.subschema_for::<Gated<IdentifierRestriction>>()
    }
}

/// One issuer whose access tokens authorize offers.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OfferIssuer {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuer-core"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub core: CallerIssuerCore<OfferClients>,
    /// The one signature algorithm an offer token may use.
    #[serde(
        default = "default_offer_token_algorithms",
        deserialize_with = "admitted_algorithms"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "UniqueList<AdmittedAlgorithmSchema>", length(min = 1, max = 1))
    )]
    pub algorithms: UniqueList<AccessTokenAlgorithm>,
    /// The longest lifetime an offer token may carry, in seconds.
    #[serde(default = "default_maximum_token_lifetime_seconds")]
    pub maximum_token_lifetime_seconds: BoundedU64<60, 3_600>,
}

impl CallerIssuerEntry for OfferIssuer {
    type Clients = OfferClients;

    fn core(&self) -> &CallerIssuerCore<Self::Clients> {
        &self.core
    }
}

/// The authorization boundary of the adopter-facing offer endpoint.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OffersDocument {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuers"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub issuers: CallerIssuers<OfferIssuer>,
    /// Scopes every offer token must carry, as RFC 6749 scope tokens of
    /// at most 256 bytes each. In development, `unrestricted` disables this
    /// gate. Generated configurations state `oid4vci:offer`.
    pub required_scopes: Gated<IdentifierRestriction>,
}

/// The bounds of the in-memory store.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoreDocument {
    /// How many offers the store holds. A store too small to hold a
    /// deployment's live offers refuses new ones rather than forgetting old
    /// ones.
    #[serde(default = "default_maximum_offers")]
    pub maximum_offers: BoundedU32<256, 1_048_576>,
    /// How long an offer lives, in seconds. Minutes, in both directions:
    /// shorter than a person can scan a code and read a message, and the flow
    /// cannot complete; longer, and a stolen offer stays useful.
    #[serde(default = "default_offer_lifetime_seconds")]
    pub offer_lifetime_seconds: BoundedU64<60, 900>,
    /// How long an access token lives, in seconds.
    #[serde(default = "default_access_token_lifetime_seconds")]
    pub access_token_lifetime_seconds: BoundedU64<60, 900>,
    /// How long a nonce lives, in seconds; at most the access token lifetime.
    #[serde(default = "default_nonce_lifetime_seconds")]
    pub nonce_lifetime_seconds: BoundedU64<30, 900>,
    /// How many wrong transaction codes an offer survives.
    #[serde(default = "default_maximum_transaction_code_attempts")]
    pub maximum_transaction_code_attempts: BoundedU32<1, 10>,
}

impl Default for StoreDocument {
    fn default() -> Self {
        Self {
            maximum_offers: default_maximum_offers(),
            offer_lifetime_seconds: default_offer_lifetime_seconds(),
            access_token_lifetime_seconds: default_access_token_lifetime_seconds(),
            nonce_lifetime_seconds: default_nonce_lifetime_seconds(),
            maximum_transaction_code_attempts: default_maximum_transaction_code_attempts(),
        }
    }
}

impl StoreDocument {
    fn into_config(self) -> StoreConfig {
        StoreConfig {
            maximum_offers: self.maximum_offers.get() as usize,
            offer_lifetime_seconds: self.offer_lifetime_seconds.get(),
            access_token_lifetime_seconds: self.access_token_lifetime_seconds.get(),
            nonce_lifetime_seconds: self.nonce_lifetime_seconds.get(),
            maximum_transaction_code_attempts: self.maximum_transaction_code_attempts.get(),
        }
    }
}

/// Request budgets. A request over its budget is answered 429 with a
/// `Retry-After` header.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimitsDocument {
    /// Offers one authorized principal may create per minute.
    #[serde(default = "default_offers_per_principal_per_minute")]
    pub offers_per_principal_per_minute: BoundedU32<1, 100_000>,
    /// The most offers one authorized principal may create in a burst.
    #[serde(default = "default_offer_burst")]
    pub offer_burst: BoundedU32<1, 100_000>,
    /// Requests per minute each of the token, nonce and credential endpoints
    /// takes from all wallets together.
    #[serde(default = "default_wallet_requests_per_minute")]
    pub wallet_requests_per_minute: BoundedU32<1, 1_000_000>,
    /// The most requests each wallet endpoint admits in a burst.
    #[serde(default = "default_wallet_request_burst")]
    pub wallet_request_burst: BoundedU32<1, 100_000>,
}

impl Default for RateLimitsDocument {
    fn default() -> Self {
        Self {
            offers_per_principal_per_minute: default_offers_per_principal_per_minute(),
            offer_burst: default_offer_burst(),
            wallet_requests_per_minute: default_wallet_requests_per_minute(),
            wallet_request_burst: default_wallet_request_burst(),
        }
    }
}

impl RateLimitsDocument {
    fn into_config(self) -> RateLimitsConfig {
        RateLimitsConfig {
            offers_per_principal_per_minute: self.offers_per_principal_per_minute.get(),
            offer_burst: self.offer_burst.get(),
            wallet_requests_per_minute: self.wallet_requests_per_minute.get(),
            wallet_request_burst: self.wallet_request_burst.get(),
        }
    }
}

/// One rule a decoded document breaks, at the member it concerns.
#[derive(Debug)]
struct Finding {
    severity: Severity,
    code: &'static str,
    pointer: String,
    message: std::borrow::Cow<'static, str>,
    action: String,
    /// Members besides `pointer` whose value decided the finding.
    reads: &'static [&'static str],
}

impl Finding {
    fn error(
        code: &'static str,
        pointer: impl Into<String>,
        message: impl Into<std::borrow::Cow<'static, str>>,
        action: impl Into<String>,
    ) -> Self {
        Self {
            severity: Severity::Error,
            code,
            pointer: pointer.into(),
            message: message.into(),
            action: action.into(),
            reads: &[],
        }
    }

    fn warning(
        code: &'static str,
        pointer: impl Into<String>,
        message: &'static str,
        action: impl Into<String>,
    ) -> Self {
        Self {
            severity: Severity::Warning,
            ..Self::error(code, pointer, message, action)
        }
    }

    fn reading(mut self, reads: &'static [&'static str]) -> Self {
        self.reads = reads;
        self
    }
}

/// Every transport finding depends on the selected validation mode.
const TRANSPORT_READS: &[&str] = &["/validationMode"];

const HTTPS_REQUIRED: &str = "evidence.oid4vci.https-required";
const URL_QUERY_OR_FRAGMENT: &str = "evidence.oid4vci.url-query-or-fragment";

impl DeliveryDocument {
    /// Every rule a decoded document breaks beyond its shape.
    fn findings(&self, witness: Option<&DevelopmentWitness>) -> Vec<Finding> {
        let mut findings = Vec::new();
        self.transport_findings(&mut findings);
        findings.extend(binding_findings(
            self.listener.address,
            self.metrics_listener
                .map(|metrics| (metrics.bind.socket_addr(), metrics.network_exposure)),
        ));
        self.secret_findings(&mut findings);
        self.audit_findings(&mut findings);
        self.token_client.findings(&mut findings);
        self.offers.findings(&mut findings, witness);
        if self.store.nonce_lifetime_seconds.get() > self.store.access_token_lifetime_seconds.get()
        {
            // A nonce that remains valid after the access token window can
            // only advertise a retry window the credential endpoint will not
            // honor.
            findings.push(
                Finding::error(
                    "evidence.oid4vci.nonce-lifetime",
                    "/store/nonceLifetimeSeconds",
                    "the nonce lifetime must not exceed the access token lifetime",
                    "Lower store.nonceLifetimeSeconds to at most store.accessTokenLifetimeSeconds.",
                )
                .reading(&["/store/accessTokenLifetimeSeconds"]),
            );
        }
        findings
    }

    /// The origins this service calls, each with the member that states it.
    fn called_origins(&self) -> Vec<(&'static str, &Url)> {
        vec![
            ("/evidence/baseUrl", &self.evidence.base_url),
            (
                "/tokenClient/tokenEndpoint",
                &self.token_client.token_endpoint,
            ),
        ]
    }

    fn transport_findings(&self, findings: &mut Vec<Finding>) {
        let issuer = normalized_credential_issuer(self.credential_issuer.as_str());
        let supervised = self.validation_mode.development_setting().is_some();
        if supervised {
            self.supervised_local_development_findings(issuer, findings);
        } else {
            credential_issuer_findings(issuer, findings);
        }
        let audience = &self.token_client.client_assertion_audience;
        let pointer = "/tokenClient/clientAssertionAudience";
        url_query_or_fragment_findings(pointer, audience, findings);
        if !(audience.is_https() || supervised && is_supervised_local_audience(audience)) {
            findings.push(Finding::error(
                HTTPS_REQUIRED,
                pointer,
                "the client assertion audience must use HTTPS unless it names a supervised local issuer",
                "Write an HTTPS audience, or a 127.0.0.1 HTTP URL with an explicit port in supervised local development.",
            ).reading(TRANSPORT_READS));
        }
        for (pointer, origin) in self.called_origins() {
            url_query_or_fragment_findings(pointer, origin, findings);
            https_origin_findings(pointer, origin, OutboundOriginRole::Credential, findings);
        }
        for (id, entry) in self.offers.issuers.iter() {
            let prefix = format!("{OFFER_ISSUERS}/{}", id.as_str());
            let provider = &entry.core.provider;
            let issuer_path = format!("{prefix}/issuer");
            url_query_or_fragment_findings(&issuer_path, &provider.issuer, findings);
            if !provider.allow_insecure_http {
                https_origin_findings(
                    &issuer_path,
                    &provider.issuer,
                    OutboundOriginRole::OfferMetadata,
                    findings,
                );
            }
            let source_path = format!("{prefix}/jwksSource");
            match &provider.jwks_source {
                JwksSource::Uri { uri } => {
                    let pointer = format!("{source_path}/uri");
                    url_query_or_fragment_findings(&pointer, uri, findings);
                    if !provider.allow_insecure_http {
                        https_origin_findings(
                            &pointer,
                            uri,
                            OutboundOriginRole::OfferMetadata,
                            findings,
                        );
                    }
                }
                _ => findings.push(Finding::error(
                    "config.invalid-value",
                    source_path,
                    "offer key sources require type uri",
                    "Write jwksSource with type uri and the issuer's key set URI.",
                )),
            }
        }
    }

    /// A supervised HTTP credential issuer must match the bound address.
    fn supervised_local_development_findings(&self, issuer: &str, findings: &mut Vec<Finding>) {
        use registry_platform_httputil::loopback::{loopback_host, LoopbackHost};

        if self.credential_issuer.is_https() {
            credential_issuer_findings(issuer, findings);
            return;
        }
        let endpoint = issuer.get("http://".len()..).and_then(|authority| {
            let (host, port) = authority.rsplit_once(':')?;
            let host = loopback_host(host)?;
            let number: u16 = port.parse().ok()?;
            (number != 0 && port == number.to_string()).then_some((host, number))
        });
        let Some((host, port)) = endpoint else {
            findings.push(
                Finding::error(
                    "evidence.oid4vci.supervised-issuer",
                    "/credentialIssuer",
                    "a supervised credential issuer must use HTTPS or a bare loopback HTTP origin with an explicit non-zero port",
                    "Write a loopback HTTP origin with the port the listener binds.",
                )
                .reading(TRANSPORT_READS),
            );
            return;
        };
        let binding = self.listener.address.bind.socket_addr();
        let host_matches = match host {
            LoopbackHost::Literal(ip) => ip == binding.ip(),
            LoopbackHost::LocalhostName => {
                binding.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST)
                    || binding.ip() == IpAddr::V6(Ipv6Addr::LOCALHOST)
            }
        };
        if !host_matches || port != binding.port() {
            findings.push(
                Finding::error(
                    "evidence.oid4vci.supervised-listener",
                    "/listener/bind",
                    "the supervised local development listener must match its loopback credential issuer origin",
                    "Bind the listener on loopback to the address and port the credential issuer names.",
                )
                .reading(&["/credentialIssuer", "/validationMode"]),
            );
        }
    }

    fn secret_findings(&self, findings: &mut Vec<Finding>) {
        if self.secret_providers.compose_native_mounts() {
            findings.push(Finding::error(
                "evidence.oid4vci.secret-providers",
                "/secretProviders/file/mountPolicy",
                "the wallet delivery service keeps the Evidence Version 1 secret file rule, so it does not accept mountPolicy",
                "Remove mountPolicy. Stage each secret file owned by the runtime user with mode 0400 or 0600, or owned by root with no bits outside 0640.",
            ));
        }
        if let Err(error) = self.secret_providers.check() {
            findings.push(match error.kind() {
                ConfigBlockErrorKind::RelativePath => Finding::error(
                    "evidence.oid4vci.secret-file-root",
                    "/secretProviders/file/root",
                    "the file secret provider root must be an absolute path",
                    "Write secretProviders.file.root as an absolute directory path.",
                ),
                _ => Finding::error(
                    "evidence.oid4vci.secret-providers",
                    "/secretProviders",
                    "secretProviders must enable the file provider, the environment provider, or both",
                    "Declare secretProviders.file with an absolute root, or secretProviders.environment as {}.",
                ),
            });
            return;
        }
        if self
            .secret_providers
            .check_reference(
                "tokenClient.privateKeyRef",
                self.token_client.private_key_ref.as_str(),
            )
            .is_err()
        {
            findings.push(
                Finding::error(
                    "evidence.oid4vci.secret-provider-disabled",
                    "/tokenClient/privateKeyRef",
                    "the client key reference names a secret provider this file does not enable",
                    "Declare the provider the reference names under secretProviders, or reference the key through an enabled provider.",
                )
                .reading(&["/secretProviders"]),
            );
        }
        if self.audit.key.check(&self.secret_providers).is_err() {
            findings.push(
                Finding::error(
                    "evidence.oid4vci.audit-secret-provider-disabled",
                    "/audit/hashKeyRef",
                    "the audit hash key reference names a secret provider this file does not enable",
                    "Declare the provider the reference names under secretProviders, or reference the audit key through an enabled provider.",
                )
                .reading(&["/secretProviders"]),
            );
        }
    }

    fn audit_findings(&self, findings: &mut Vec<Finding>) {
        if let Err(error) = self.audit.destination() {
            findings.push(Finding::error(
                "evidence.oid4vci.invalid-audit",
                error.pointer(),
                error.to_string(),
                error.suggested_action(),
            ));
        }
    }

    fn into_config(
        self,
        posture: PostureReport,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<DeliveryConfig, DevelopmentOnlyRefused> {
        let credential_issuer =
            normalized_credential_issuer(self.credential_issuer.as_str()).to_owned();
        Ok(DeliveryConfig {
            posture,
            development: witness.copied(),
            validation_mode: *self.validation_mode.get(witness)?,
            credential_issuer,
            listener: ListenerConfig {
                bind: self.listener.address.bind.socket_addr(),
                tls_termination: self.listener.address.tls_termination,
                network_exposure: self.listener.address.network_exposure,
                maximum_request_bytes: self.listener.maximum_request_bytes.get(),
                request_timeout_milliseconds: self.listener.request_timeout_milliseconds.get(),
            },
            metrics_listener: self.metrics_listener.map(|metrics| MetricsListenerConfig {
                bind: metrics.bind.socket_addr(),
                network_exposure: metrics.network_exposure,
            }),
            secret_providers: self.secret_providers,
            audit: AuditConfig {
                key: self.audit.key,
                destination: self.audit.destination,
                path: self.audit.path,
                rotate_bytes: self.audit.rotate_bytes.map(u64::from),
                retention_days: self.audit.retention_days.map(u32::from),
            },
            evidence: EvidenceConfig {
                base_url: self.evidence.base_url.into_string(),
            },
            token_client: TokenClientConfig {
                token_endpoint: self.token_client.token_endpoint.into_string(),
                client_id: self.token_client.client_id.into_string(),
                private_key_ref: self.token_client.private_key_ref,
                client_assertion_audience: self
                    .token_client
                    .client_assertion_audience
                    .into_string(),
                resource: self.token_client.resource.map(ExternalId::into_string),
                scopes: self.token_client.scopes.map(|scopes| {
                    scopes
                        .into_vec()
                        .into_iter()
                        .map(ExternalId::into_string)
                        .collect()
                }),
            },
            offers: OfferAuthorizationConfig {
                issuers: self.offers.issuers,
                required_scopes: self
                    .offers
                    .required_scopes
                    .get(witness)?
                    .clone()
                    .into_restriction(),
            },
            store: self.store.into_config(),
            rate_limits: self.rate_limits.into_config(),
            draft13_profile: self.draft13_profile.is_some(),
        })
    }
}

impl TokenClientDocument {
    fn findings(&self, findings: &mut Vec<Finding>) {
        if self.client_id.trim().is_empty() || self.client_id.len() > 128 {
            findings.push(Finding::error(
                "evidence.oid4vci.client-id",
                "/tokenClient/clientId",
                "the token client identifier must be 1 to 128 bytes and not blank",
                "Write the client identifier the token issuer registered for this service.",
            ));
        }
        if let Some(resource) = &self.resource {
            if resource.len() > 2048 || !valid_resource_uri(resource) {
                findings.push(Finding::error(
                    "evidence.oid4vci.token-resource",
                    "/tokenClient/resource",
                    "the token client resource must be an absolute URI without fragment or user information, at most 2048 bytes",
                    "Write the fixed RFC 8707 resource identifier of the Evidence API, such as urn:registry:evidence.",
                ));
            }
        }
        if let Some(scopes) = &self.scopes {
            if scopes.is_empty() || scopes.len() > MAXIMUM_REQUESTED_SCOPES {
                findings.push(Finding::error(
                    "evidence.oid4vci.token-scope-count",
                    "/tokenClient/scopes",
                    "the token client must request 1 to 32 scopes",
                    "List the scopes Evidence requires, or remove tokenClient.scopes to request none.",
                ));
            }
            for (index, scope) in scopes.iter().enumerate() {
                if scope.len() > MAXIMUM_REQUESTED_SCOPE_BYTES || !valid_scope_token(scope) {
                    findings.push(Finding::error(
                        "evidence.oid4vci.token-scope",
                        format!("/tokenClient/scopes/{index}"),
                        "each requested scope must be an RFC 6749 scope token of at most 256 bytes",
                        "Write the scope without spaces, quotes, or backslashes.",
                    ));
                }
            }
            let parameter = scopes.iter().map(ExternalId::as_str).collect::<Vec<_>>();
            if parameter.join(" ").len() > MAXIMUM_SCOPE_PARAMETER_BYTES {
                findings.push(Finding::error(
                    "evidence.oid4vci.token-scope-parameter",
                    "/tokenClient/scopes",
                    "the requested scopes must join to at most 4096 bytes",
                    "Request fewer or shorter scopes.",
                ));
            }
        }
    }
}

impl OffersDocument {
    fn findings(&self, findings: &mut Vec<Finding>, witness: Option<&DevelopmentWitness>) {
        let scopes = self
            .required_scopes
            .get(witness)
            .map_or(&[][..], IdentifierRestriction::items);
        for (id, entry) in self.issuers.iter() {
            let prefix = format!("{OFFER_ISSUERS}/{}", id.as_str());
            let audience = &entry.core.provider.audience;
            if audience.trim().is_empty() || audience.len() > 256 {
                findings.push(Finding::error(
                    "evidence.oid4vci.audience",
                    format!("{prefix}/audience"),
                    "an offer audience must be 1 to 256 bytes and not blank",
                    "Write the audience the issuer states in its offer tokens.",
                ));
            }
            if entry.algorithms.len() != 1 {
                findings.push(Finding::error(
                    "evidence.oid4vci.algorithm-count",
                    format!("{prefix}/algorithms"),
                    "an offer issuer requires one signature algorithm",
                    "List the one algorithm the issuer signs with.",
                ));
            }
            if let Admitted::Listed(clients) = entry.core.allowed_clients.admitted() {
                for (index, client) in clients.iter().enumerate() {
                    let pointer = format!("{prefix}/allowedClients/{index}");
                    if client.trim().is_empty() || client.len() > 128 {
                        findings.push(Finding::error(
                            "evidence.oid4vci.authorized-client",
                            pointer,
                            "an offer client must be 1 to 128 bytes and not blank",
                            "Write the client identifier the offer issuer states.",
                        ));
                    } else if matches!(client.as_str(), "*" | "unrestricted") {
                        findings.push(Finding::warning(
                            "evidence.oid4vci.wildcard-spelled-item",
                            pointer,
                            "this item is compared as a literal value and admits nothing else",
                            "Remove the item and list the real client names.",
                        ));
                    }
                }
            }
        }
        for (index, scope) in scopes.iter().enumerate() {
            if scope.trim().is_empty() || scope.len() > 256 || !valid_scope_token(scope) {
                findings.push(Finding::error(
                    "evidence.oid4vci.required-scope",
                    format!("/offers/requiredScopes/{index}"),
                    "every required offer scope must be an RFC 6749 scope token of at most 256 bytes",
                    "Write the scope without spaces, quotes, or backslashes, such as oid4vci:offer.",
                ));
            }
        }
        for (index, item) in scopes.iter().enumerate() {
            if matches!(item.as_str(), "*" | "unrestricted") {
                findings.push(Finding::warning(
                    "evidence.oid4vci.wildcard-spelled-item",
                    format!("/offers/requiredScopes/{index}"),
                    "this item is compared as a literal value and admits nothing else",
                    "Remove the item and list the real scope names.",
                ));
            }
        }
    }
}

/// The published identifier in the single spelling everything reads.
///
/// The metadata, the offer, and the audience a wallet proof is compared
/// against are all this one string, and the comparison is byte for byte. A
/// trailing slash is the one difference a URL parser calls equal and that
/// comparison does not, so it is removed once here rather than at each place
/// the value is read, where a site that forgot would publish an identifier no
/// conforming wallet could address.
fn normalized_credential_issuer(written: &str) -> &str {
    written.trim_end_matches('/')
}

enum OutboundOriginRole {
    Credential,
    OfferMetadata,
}

/// Require protected transport for a called origin or a strict offer key source.
/// The reader refuses URLs without a host or with embedded credentials.
fn https_origin_findings(
    pointer: &str,
    origin: &Url,
    role: OutboundOriginRole,
    findings: &mut Vec<Finding>,
) {
    let url = origin.to_url();
    let (selected, action) = match role {
        OutboundOriginRole::Credential => (
            select_credential_destination(&url, None, &[]),
            "Write an HTTPS or loopback HTTP URL.",
        ),
        OutboundOriginRole::OfferMetadata => (
            select_destination(&url, None, &[]),
            "Write an HTTPS or loopback HTTP URL, or use allowInsecureHttp: true in the issuer entry with development for HTTP beyond loopback.",
        ),
    };
    if selected.is_err() {
        findings.push(Finding::error(
            HTTPS_REQUIRED,
            pointer,
            "a called origin must use HTTPS or loopback HTTP",
            action,
        ));
    }
}

fn is_supervised_local_audience(audience: &Url) -> bool {
    let url = audience.to_url();
    url.scheme() == "http" && url.host_str() == Some("127.0.0.1") && url.port().is_some()
}

fn url_query_or_fragment_findings(pointer: &str, origin: &Url, findings: &mut Vec<Finding>) {
    let parsed = origin.to_url();
    if parsed.query().is_some() || parsed.fragment().is_some() {
        findings.push(Finding::error(
            URL_QUERY_OR_FRAGMENT,
            pointer,
            "a published or called origin must not carry a query or fragment",
            "Remove the query and fragment from the URL.",
        ));
    }
}

/// Require the credential issuer to be a bare `https` origin, with no path.
///
/// Every published endpoint is built by concatenating this issuer with an
/// absolute route path, and the service only ever registers routes at the
/// root, so an issuer carrying its own path would publish an endpoint the
/// service does not serve.
fn credential_issuer_findings(issuer: &str, findings: &mut Vec<Finding>) {
    const POINTER: &str = "/credentialIssuer";
    let is_https = issuer
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    if !is_https {
        findings.push(
            Finding::error(
                HTTPS_REQUIRED,
                POINTER,
                "this origin must use https in strict validation mode",
                "Write an HTTPS URL, or start with `rstack dev` or declare development with REGISTRY_STACK_POSTURE=development or --posture development and use validationMode: supervised-local-development for a loopback process group.",
            )
            .reading(TRANSPORT_READS),
        );
    }
    let parsed = url::Url::parse(issuer).ok();
    if parsed
        .as_ref()
        .is_some_and(|url| url.query().is_some() || url.fragment().is_some())
    {
        findings.push(Finding::error(
            URL_QUERY_OR_FRAGMENT,
            POINTER,
            "a published or called origin must not carry a query or fragment",
            "Remove the query and fragment from the URL.",
        ));
    }
    if parsed.is_none_or(|url| url.path() != "/") {
        findings.push(Finding::error(
            "evidence.oid4vci.issuer-path",
            POINTER,
            "the credential issuer must be a bare origin with no path",
            "Write the credential issuer as scheme, host, and port only, such as https://wallet.example.org.",
        ));
    }
}

/// The exposure key a wildcard metrics refusal names.
const METRICS_NETWORK_EXPOSURE_KEY: &str = "metricsListener.networkExposure";

/// The repair for a zero delivery port. A process behind a TLS proxy must not
/// bind the origin's own port, which the proxy holds.
const LISTENER_PORT_ACTION: &str = "Bind the listener to a fixed non-zero port: the origin's port when the process serves it directly, or the private port the TLS proxy forwards to.";

/// The rules the delivery and metrics listener bindings follow.
///
/// An ephemeral delivery port leaves the service running and reachable by
/// nobody, because neither the published origin nor a proxy can name it. The
/// metrics listener is a distinct private binding.
fn binding_findings(
    listener: PrivateListenerConfig,
    metrics: Option<(SocketAddr, ListenerNetworkExposure)>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if listener.bind.socket_addr().port() == 0 {
        findings.push(Finding::error(
            "evidence.oid4vci.listener-port",
            "/listener/bind",
            "the listener port must be fixed and non-zero, because wallets reach it through the published origin",
            LISTENER_PORT_ACTION,
        ));
    }
    if !listener.is_valid() {
        findings.push(
            Finding::error(
                "evidence.oid4vci.public-bind",
                "/listener/bind",
                "listener.bind is not allowed for its tlsTermination and networkExposure",
                "Bind a loopback address for loopback-plaintext or development-loopback, or a private address behind operator-controlled-upstream. A wildcard address also needs networkExposure: container-private.",
            )
            .reading(&["/listener/tlsTermination", "/listener/networkExposure"]),
        );
    }
    let Some((metrics, exposure)) = metrics else {
        return findings;
    };
    match check_metrics_bind_address(metrics, exposure) {
        Ok(()) => {}
        Err(MetricsBindError::PortZero) => findings.push(Finding::error(
            "evidence.oid4vci.metrics-port",
            "/metricsListener/bind",
            "the metrics listener port must be non-zero",
            "Bind the metrics listener to a fixed port the delivery listener does not use.",
        )),
        Err(cause) => findings.push(
            Finding::error(
                "evidence.oid4vci.metrics-address",
                "/metricsListener/bind",
                "the metrics listener must bind a loopback or private address",
                format!(
                    "The metrics bind is refused: {cause}. {}",
                    cause.remedy(METRICS_NETWORK_EXPOSURE_KEY)
                ),
            )
            .reading(&["/metricsListener/networkExposure"]),
        ),
    }
    if let Err(cause) = check_metrics_bind_apart(
        metrics,
        &[("delivery listener", listener.bind.socket_addr())],
    ) {
        findings.push(
            Finding::error(
                "evidence.oid4vci.metrics-shared-binding",
                "/metricsListener/bind",
                "the metrics listener must not share the delivery listener binding",
                format!(
                    "The metrics bind is refused: {cause}. {}",
                    cause.remedy(METRICS_NETWORK_EXPOSURE_KEY)
                ),
            )
            .reading(&["/listener/bind"]),
        );
    }
    findings
}

/// Order `diagnostics` as the shared reader orders its own: those without a
/// line first, then by line and column, keeping the order in which equal
/// positions were found.
fn in_file_order(diagnostics: &mut [Diagnostic]) {
    diagnostics.sort_by_key(|diagnostic| {
        diagnostic
            .source
            .as_ref()
            .and_then(|source| {
                source
                    .line
                    .map(|line| (1, line, source.column.unwrap_or(0)))
            })
            .unwrap_or((0, 0, 0))
    });
}

/// `finding` at the value of its member, or, for a member that is absent, at
/// the nearest mapping above it that is present.
fn positioned(check: &RuntimeFileCheck<DeliveryDocument>, finding: &Finding) -> Diagnostic {
    let mut diagnostic = check.error_at(
        OID4VCI_RUNTIME_KIND,
        finding.code,
        &finding.pointer,
        finding.message.as_ref(),
        &finding.action,
    );
    diagnostic.severity = finding.severity;
    let mut located = finding.pointer.as_str();
    while diagnostic
        .source
        .as_ref()
        .is_some_and(|source| source.line.is_none())
        && !located.is_empty()
    {
        located = &located[..located.rfind('/').unwrap_or(0)];
        diagnostic.source = check
            .error_at(OID4VCI_RUNTIME_KIND, "", located, "", "")
            .source;
    }
    diagnostic
}

/// Whether `finding` reads the value of a member the check left as an
/// expression, so the stand-in, not the operator's value, decided it.
fn reads_deferred_value(check: &RuntimeFileCheck<DeliveryDocument>, finding: &Finding) -> bool {
    check.defers_within(&finding.pointer)
        || finding
            .reads
            .iter()
            .any(|pointer| check.defers_within(pointer))
}

/// A value for an expression the offline check does not substitute, chosen
/// so the member it fills decodes and passes the rules about its value.
fn stand_in_for(pointer: &str) -> &'static str {
    let segments: Vec<&str> = pointer.split('/').skip(1).collect();
    match segments.as_slice() {
        ["credentialIssuer"]
        | ["evidence", "baseUrl"]
        | ["tokenClient", "tokenEndpoint" | "clientAssertionAudience"]
        | ["offers", "issuers", _, "issuer"]
        | ["offers", "issuers", _, "jwksSource", "uri"] => "https://deferred.invalid",
        ["listener", "bind"] => "127.0.0.1:8090",
        ["listener", "tlsTermination"] => "operator-controlled-upstream",
        ["listener", "networkExposure"] => "private-address",
        ["metricsListener", "bind"] => "127.0.0.1:9090",
        ["metricsListener", "networkExposure"] => "private-address",
        ["validationMode"] => "strict",
        // The list is a set, so each position takes its own algorithm.
        ["offers", "issuers", _, "algorithms", index] => {
            const ALGORITHMS: [&str; 5] = ["EdDSA", "ES256", "ES384", "RS256", "RS384"];
            ALGORITHMS[index.parse::<usize>().unwrap_or(0) % ALGORITHMS.len()]
        }
        ["offers", "issuers", _, "allowedClients"] | ["offers", "requiredScopes"] => "unrestricted",
        // Neutral defaults and valid enum variants so deferred issuer fields
        // decode without aborting later checks or recording explicit settings.
        ["offers", "issuers", _, "scopeClaim"] => "scope",
        ["offers", "issuers", _, "accessTokenType"] => "at+jwt",
        ["offers", "issuers", _, "actorKind"] | ["offers", "issuers", _, "clientActorKinds", _] => {
            "service"
        }
        _ => DEFAULT_STAND_IN,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    pub(crate) const VALID: &str = r#"apiVersion: id.registrystack.org/formats/evidence/oid4vci-runtime/v1alpha1
kind: EvidenceOid4vciRuntimeConfig
credentialIssuer: https://wallet.example.org
listener:
  bind: 127.0.0.1:8090
  tlsTermination: loopback-plaintext
secretProviders:
  file:
    root: /run/secrets/evidence-oid4vci
audit:
  destination: stdout
  hashKeyRef: secret:file/audit-hash-key
evidence:
  baseUrl: https://evidence.example.org
tokenClient:
  tokenEndpoint: https://mint.example.org/token
  clientId: evidence-oid4vci
  privateKeyRef: secret:file/delivery-client.jwk.json
  clientAssertionAudience: https://mint.example.org
offers:
  issuers:
    primary:
      issuer: https://mint.example.org
      jwksSource: {type: uri, uri: https://mint.example.org/.well-known/jwks.json}
      audience: "https://wallet.example.org"
      algorithms: [EdDSA]
      allowedClients: [adopter-front-end]
      maximumTokenLifetimeSeconds: 900
  requiredScopes: [oid4vci:offer]
store:
  maximumOffers: 4096
  offerLifetimeSeconds: 300
  accessTokenLifetimeSeconds: 300
  nonceLifetimeSeconds: 120
  maximumTransactionCodeAttempts: 3
"#;

    fn caller_contract_file(entries: &str) -> String {
        let start = VALID.find("offers:\n").expect("offers block");
        let end = VALID.find("store:\n").expect("store block");
        format!(
            "{}offers:\n  issuers:\n{entries}  requiredScopes: [oid4vci:offer]\n{}",
            &VALID[..start],
            &VALID[end..]
        )
    }

    fn offer_issuer(id: &str, issuer: &str, allowed: &str) -> String {
        format!(
            "    {id}:\n      issuer: {issuer}\n      audience: https://wallet.example.org\n      jwksSource: {{type: uri, uri: https://issuer.example.org/jwks}}\n      allowedClients: {allowed}\n"
        )
    }

    #[test]
    fn two_issuers_with_the_same_iss_refuse_at_startup() {
        let first = offer_issuer("first", "https://issuer.example.org", "[client-a]");
        let second = offer_issuer("second", "https://issuer.example.org", "[client-b]");
        let error = load_from(&caller_contract_file(&(first + &second))).unwrap_err();
        assert!(error.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "platform.oidc.duplicate-issuer"
                && diagnostic.path == "/offers/issuers/second/issuer"
        }));
    }

    #[test]
    fn offer_client_unrestricted_keeps_its_posture_class() {
        let entries = offer_issuer("primary", "https://issuer.example.org", "unrestricted");
        let runtime = caller_contract_file(&entries);
        let error = load_from(&runtime).unwrap_err();
        assert!(error.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "evidence.posture.unrestricted-offer-gate"
                && diagnostic.path == "/offers/issuers/primary/allowedClients"
        }));
        assert!(load_in(&runtime, registry_platform_config::Posture::Development).is_ok());
    }

    #[test]
    fn an_unfilled_issuer_does_not_defer_the_client_conflict() {
        let first = offer_issuer("first", "${UNSET_OFFER_ISSUER}", "[client-a]");
        let second = offer_issuer("second", "https://issuer.example.org", "[client-a]");
        let check = check(&caller_contract_file(&(first + &second)), false);
        assert!(check.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "platform.oidc.client-in-two-issuers"
                && diagnostic.path == "/offers/issuers/second/allowedClients/0"
                && !diagnostic.related.is_empty()
        }));
    }

    #[test]
    fn an_unfilled_listed_client_defers_the_client_conflict_only() {
        let first = offer_issuer(
            "first",
            "https://issuer.example.org",
            r#"[client-other, "${UNSET_OFFER_CLIENT}"]"#,
        );
        let second = offer_issuer("second", "https://issuer.example.org", "[client-a]");
        let third = offer_issuer("third", "https://third.example.org", "[client-a]");
        let check = check(&caller_contract_file(&(first + &second + &third)), false);
        assert!(check
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "platform.oidc.duplicate-issuer" }));
        assert!(check.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "platform.oidc.client-in-two-issuers"
                && diagnostic.path == "/offers/issuers/third/allowedClients/0"
                && diagnostic
                    .related
                    .iter()
                    .any(|related| related.path == "/offers/issuers/second/allowedClients/0")
        }));
    }

    #[test]
    fn an_unrestricted_offer_issuer_cannot_assign_a_kind_to_another_issuers_client() {
        let first = offer_issuer("first", "https://first.example.org", "[client-a]");
        let second = offer_issuer("second", "https://second.example.org", "unrestricted")
            + "      clientActorKinds:\n        client-a: human\n";
        let error = load_in(
            &caller_contract_file(&(first + &second)),
            registry_platform_config::Posture::Development,
        )
        .unwrap_err();
        assert!(
            error.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == "platform.oidc.actor-kind-for-unadmitted-client"
                    && diagnostic.path == "/offers/issuers/second/clientActorKinds/client-a"
            }),
            "{:?}",
            error.diagnostics
        );
    }

    pub(crate) fn test_issuer_set(
        issuer: &str,
        jwks_uri: &str,
        clients: &str,
    ) -> CallerIssuers<OfferIssuer> {
        let entries = format!(
            "    primary:\n      issuer: {issuer}\n      jwksSource: {{type: uri, uri: {jwks_uri}}}\n      audience: https://wallet.example.org\n      algorithms: [ES256]\n      allowedClients: {clients}\n"
        );
        load_in(
            &caller_contract_file(&entries),
            registry_platform_config::Posture::Development,
        )
        .expect("fixture issuer set loads")
        .offers
        .issuers
    }

    /// The reference deployment, for tests in other modules that need a loaded
    /// configuration rather than a configuration decision.
    pub(crate) fn valid_config() -> DeliveryConfig {
        load_from(VALID).expect("the reference configuration loads")
    }

    /// A directory whose path names no symbolic link, as the reader requires.
    pub(crate) fn canonical_tempdir() -> tempfile::TempDir {
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("the temporary directory resolves");
        tempfile::tempdir_in(base).expect("temporary directory")
    }

    fn write(text: &str) -> (tempfile::TempDir, PathBuf) {
        let root = canonical_tempdir();
        let path = root.path().join("oid4vci.yaml");
        fs::write(&path, text).expect("configuration is written");
        (root, path)
    }

    fn load_from(text: &str) -> Result<DeliveryConfig, ConfigError> {
        load_in(text, registry_platform_config::Posture::Production)
    }

    fn load_in(
        text: &str,
        posture: registry_platform_config::Posture,
    ) -> Result<DeliveryConfig, ConfigError> {
        let (_root, path) = write(text);
        DeliveryConfig::load(
            &path,
            DeclaredPosture {
                posture,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
    }

    fn codes(error: &ConfigError) -> Vec<&str> {
        error
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect()
    }

    #[cfg(unix)]
    fn assert_unsafe_runtime(error: ConfigError) {
        let diagnostic = error
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "platform.runtime-config.unsafe-file")
            .expect("the ownership refusal is reported");
        assert!(diagnostic.message.contains("is writable by its group"));
        assert!(diagnostic.suggested_action.contains("chmod g-w "));
    }

    #[cfg(unix)]
    #[test]
    fn runtime_loader_ownership_accepts_an_owner_writable_file_in_a_private_directory() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_root, path) = write(VALID);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("an owner-writable runtime in a private directory loads");
    }

    #[cfg(unix)]
    #[test]
    fn runtime_loader_ownership_refuses_a_group_writable_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_root, path) = write(VALID);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        let result = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Flag,
            },
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        assert_unsafe_runtime(result.expect_err("a group-writable runtime is refused"));
    }

    #[cfg(unix)]
    #[test]
    fn runtime_loader_ownership_refuses_a_group_writable_ancestor() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = canonical_tempdir();
        let writable = root.path().join("writable");
        fs::create_dir(&writable).unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o770)).unwrap();
        let path = writable.join("oid4vci.yaml");
        fs::write(&path, VALID).unwrap();
        let result = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Flag,
            },
        );
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o700)).unwrap();

        assert_unsafe_runtime(
            result.expect_err("a runtime below a group-writable directory is refused"),
        );
    }

    #[test]
    fn runtime_reads_the_explicit_http_issuer_opt_in() {
        let text = VALID.replace(
            "  issuer: https://mint.example.org",
            "  issuer: http://mint.example.org\n      allowInsecureHttp: true",
        );
        let load = |text: &str| {
            let (_root, path) = write(text);
            DeliveryConfig::load(
                &path,
                DeclaredPosture {
                    posture: registry_platform_config::Posture::Development,
                    source: registry_platform_config::PostureSource::Flag,
                },
            )
        };
        let config = load(&text).expect("explicit HTTP issuer opt-in");
        assert!(
            config
                .offers
                .issuers
                .iter()
                .next()
                .unwrap()
                .1
                .core
                .provider
                .allow_insecure_http
        );
        assert_eq!(
            config.posture.settings()[0].setting.code,
            "platform.posture.insecure-issuer-http"
        );

        let with_query = text.replace(
            "  issuer: http://mint.example.org",
            "  issuer: http://mint.example.org?unexpected",
        );
        let error = load(&with_query)
            .expect_err("the HTTP opt-in does not permit an issuer query")
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.path == "/offers/issuers/primary/issuer")
            .expect("issuer query refusal")
            .code
            .clone();
        assert_eq!(error, URL_QUERY_OR_FRAGMENT);
    }

    #[test]
    fn strict_http_offer_issuer_refusal_names_the_explicit_opt_in() {
        let text = VALID.replace(
            "  issuer: https://mint.example.org",
            "  issuer: http://mint.example.org",
        );
        let error = load_from(&text).expect_err("plain HTTP without an opt-in is refused");
        let refusal = error
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.path == "/offers/issuers/primary/issuer")
            .expect("offer issuer refusal");
        assert!(refusal
            .suggested_action
            .contains("allowInsecureHttp: true in the issuer entry"));
        assert!(!refusal.suggested_action.contains("mint.example.org"));
    }

    /// The codes `text` is refused with.
    fn refused(text: &str) -> Vec<String> {
        let error = load_from(text).expect_err("the configuration is refused");
        codes(&error).into_iter().map(str::to_owned).collect()
    }

    fn assert_refused_with(text: &str, code: &str) {
        let refused = refused(text);
        assert!(
            refused.iter().any(|refused| refused == code),
            "expected {code}, got {refused:?}"
        );
    }

    fn check(text: &str, substitute: bool) -> RuntimeCheck {
        let (_root, path) = write(text);
        check_file(
            &path,
            substitute,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
    }

    #[test]
    fn posture_refuses_all_development_settings_in_production() {
        let text = VALID
            .replace(
                "kind: EvidenceOid4vciRuntimeConfig",
                "kind: EvidenceOid4vciRuntimeConfig\nvalidationMode: supervised-local-development",
            )
            .replace(
                "  issuer: https://mint.example.org",
                "  issuer: http://mint.example.org\n      allowInsecureHttp: true",
            )
            .replace(
                "  allowedClients: [adopter-front-end]",
                "  allowedClients: unrestricted",
            );
        let report = check(&text, false);
        for (code, path) in [
            ("evidence.posture.supervised-validation", "/validationMode"),
            (
                "platform.posture.insecure-issuer-http",
                "/offers/issuers/primary/allowInsecureHttp",
            ),
            (
                "evidence.posture.unrestricted-offer-gate",
                "/offers/issuers/primary/allowedClients",
            ),
        ] {
            assert!(
                report
                    .diagnostics
                    .iter()
                    .any(|d| d.code == code && d.path == path && d.severity == Severity::Error),
                "{report:?}"
            );
        }
    }

    #[test]
    fn posture_strict_called_origins_allow_loopback_http_only() {
        for (original, path, suffix) in [
            ("https://evidence.example.org", "/evidence/baseUrl", ""),
            (
                "https://mint.example.org/token",
                "/tokenClient/tokenEndpoint",
                "/token",
            ),
        ] {
            for host in ["127.0.0.1", "[::1]", "localhost"] {
                let text = VALID.replace(original, &format!("http://{host}:8080{suffix}"));
                assert!(load_from(&text).is_ok(), "{path} at {host}");
                assert!(!check(&text, false)
                    .diagnostics
                    .iter()
                    .any(|d| d.severity == Severity::Error));
            }
            for host in ["10.0.0.5", "receiver.localhost"] {
                let text = VALID.replace(original, &format!("http://{host}:8080{suffix}"));
                let error = load_from(&text).expect_err("non-loopback plaintext is refused");
                let offline = check(&text, false);
                for diagnostics in [error.diagnostics(), offline.diagnostics.as_slice()] {
                    assert_eq!(diagnostics.len(), 1, "{path} at {host}");
                    assert_eq!(diagnostics[0].code, HTTPS_REQUIRED);
                    assert_eq!(diagnostics[0].path, path);
                    assert!(!diagnostics[0].message.contains(host));
                }
            }
        }
    }

    #[test]
    fn strict_offers_allow_loopback_http_without_authorizing_other_hosts() {
        let loopback = VALID
            .replace(
                "issuer: https://mint.example.org",
                "issuer: http://127.0.0.1:8080",
            )
            .replace(
                "uri: https://mint.example.org",
                "uri: http://127.0.0.1:8080",
            );
        assert!(load_from(&loopback).is_ok());
        let non_loopback = loopback.replace("127.0.0.1:8080", "local.example.invalid");
        assert_refused_with(&non_loopback, HTTPS_REQUIRED);
    }

    #[test]
    fn strict_client_assertion_audience_requires_https_even_on_loopback() {
        assert!(load_from(VALID).is_ok());
        let loopback_audience = VALID.replace(
            "clientAssertionAudience: https://mint.example.org",
            "clientAssertionAudience: http://127.0.0.1:8080",
        );
        assert_refused_with(&loopback_audience, HTTPS_REQUIRED);
    }

    #[test]
    fn a_valid_document_loads() {
        let config = load_from(VALID).expect("the configuration loads");
        assert_eq!(config.credential_issuer, "https://wallet.example.org");
        assert_eq!(config.listener.bind, "127.0.0.1:8090".parse().unwrap());
        assert_eq!(config.listener.maximum_request_bytes, 16 * 1024);
        assert_eq!(config.listener.request_timeout_milliseconds, 5_000);
        assert_eq!(config.evidence.base_url, "https://evidence.example.org");
        assert_eq!(config.token_client.client_id, "evidence-oid4vci");
        assert_eq!(
            config.token_client.private_key_ref.as_str(),
            "secret:file/delivery-client.jwk.json"
        );
        assert_eq!(config.store.maximum_transaction_code_attempts, 3);
        assert_eq!(config.validation_mode, ValidationMode::Strict);
        assert!(check(VALID, false).diagnostics.is_empty());
    }

    #[test]
    fn the_store_block_is_optional_and_defaulted() {
        let text = VALID
            .split("store:")
            .next()
            .expect("the document has a store block");
        let config = load_from(text).expect("the configuration loads");
        assert_eq!(config.store, StoreConfig::default());
        assert_eq!(config.store.maximum_offers, 4_096);
        assert_eq!(config.store.offer_lifetime_seconds, 300);
        assert_eq!(config.store.access_token_lifetime_seconds, 300);
        assert_eq!(config.store.nonce_lifetime_seconds, 120);
        assert_eq!(config.store.maximum_transaction_code_attempts, 3);
    }

    #[test]
    fn the_rate_limits_block_is_optional_and_defaulted() {
        let config = load_from(VALID).expect("the configuration loads");
        assert_eq!(config.rate_limits, RateLimitsConfig::default());
        assert_eq!(config.rate_limits.offers_per_principal_per_minute, 600);
        assert_eq!(config.rate_limits.offer_burst, 60);
        assert_eq!(config.rate_limits.wallet_requests_per_minute, 3_000);
        assert_eq!(config.rate_limits.wallet_request_burst, 300);
    }

    #[test]
    fn the_rate_limits_block_sets_each_limit_and_refuses_zero() {
        let with = |block: &str| format!("{VALID}rateLimits:\n{block}");
        let config = load_from(&with(
            "  offersPerPrincipalPerMinute: 30\n  offerBurst: 5\n  walletRequestsPerMinute: 90\n  walletRequestBurst: 9\n",
        ))
        .expect("the configuration loads");
        assert_eq!(
            config.rate_limits,
            RateLimitsConfig {
                offers_per_principal_per_minute: 30,
                offer_burst: 5,
                wallet_requests_per_minute: 90,
                wallet_request_burst: 9,
            }
        );
        for member in [
            "offersPerPrincipalPerMinute",
            "offerBurst",
            "walletRequestsPerMinute",
            "walletRequestBurst",
        ] {
            assert!(
                load_from(&with(&format!("  {member}: 0\n"))).is_err(),
                "{member}: 0 is refused"
            );
        }
        assert!(load_from(&with("  unknownLimit: 1\n")).is_err());
    }

    /// The assertion audience is the authorization server's issuer identifier
    /// as the operator writes it; nothing stands in for it when it is absent.
    #[test]
    fn the_client_assertion_audience_is_required_with_no_default() {
        let without = VALID.replace("  clientAssertionAudience: https://mint.example.org\n", "");
        assert_ne!(without, VALID, "the reference states an assertion audience");
        let error = load_from(&without)
            .expect_err("a token client without an assertion audience is refused");
        assert!(
            error.diagnostics().iter().any(|diagnostic| {
                diagnostic.code == "config.missing-key"
                    && diagnostic.path.starts_with("/tokenClient")
                    && diagnostic.message.contains("clientAssertionAudience")
            }),
            "expected a missing clientAssertionAudience: {:?}",
            error.diagnostics()
        );

        let config = load_from(VALID).expect("the configuration loads");
        assert_eq!(
            config.token_client.client_assertion_audience,
            "https://mint.example.org"
        );
    }

    #[test]
    fn the_token_client_accepts_fixed_evidence_resource_and_scopes() {
        let text = VALID.replace(
            "  clientId: evidence-oid4vci",
            "  clientId: evidence-oid4vci\n  resource: urn:registry:evidence\n  scopes: [evidence:invoke, evidence:discover]",
        );
        let config = load_from(&text).expect("the token client configuration loads");
        assert_eq!(
            config.token_client.resource.as_deref(),
            Some("urn:registry:evidence")
        );
        assert_eq!(
            config.token_client.scopes.as_deref(),
            Some(["evidence:invoke".to_owned(), "evidence:discover".to_owned()].as_slice())
        );
    }

    #[test]
    fn the_token_client_refuses_unsafe_resource_and_scope_configuration() {
        for (extra, code) in [
            ("resource: /relative", "evidence.oid4vci.token-resource"),
            (
                "resource: https://user@evidence.example.org",
                "evidence.oid4vci.token-resource",
            ),
            (
                "resource: https://evidence.example.org/#fragment",
                "evidence.oid4vci.token-resource",
            ),
            (
                "resource: https://evidence.example.org/a b",
                "evidence.oid4vci.token-resource",
            ),
            (
                "resource: https://evidence.example.org/é",
                "evidence.oid4vci.token-resource",
            ),
            (
                "resource: https://evidence.example.org/%GG",
                "evidence.oid4vci.token-resource",
            ),
            ("scopes: []", "evidence.oid4vci.token-scope-count"),
            (
                "scopes: [evidence:invoke, evidence:invoke]",
                "config.duplicate-item",
            ),
            ("scopes: [\"not a scope\"]", "evidence.oid4vci.token-scope"),
        ] {
            let text = VALID.replace(
                "  clientId: evidence-oid4vci",
                &format!("  clientId: evidence-oid4vci\n  {extra}"),
            );
            assert_refused_with(&text, code);
        }
    }

    #[test]
    fn every_removed_key_names_its_replacement() {
        for (from, to, pointer) in [
            ("tokenClient:", "mint:", "/mint"),
            (
                "kind: EvidenceOid4vciRuntimeConfig",
                "kind: EvidenceOid4vciRuntimeConfig\nversion: 1",
                "/version",
            ),
            (
                "  bind: 127.0.0.1:8090",
                "  address: 127.0.0.1\n  port: 8090",
                "/listener/address",
            ),
            (
                "  privateKeyRef: secret:file/delivery-client.jwk.json",
                "  privateKeyFile: keys/delivery-client.jwk.json",
                "/tokenClient/privateKeyFile",
            ),
        ] {
            let text = VALID.replace(from, to);
            let error = load_from(&text).expect_err("a removed key is refused");
            let removed = error
                .diagnostics()
                .iter()
                .find(|diagnostic| diagnostic.code == "config.removed-key")
                .unwrap_or_else(|| panic!("no removed-key finding for {to}: {error}"));
            assert_eq!(removed.path, pointer);
            assert!(!removed.suggested_action.is_empty());
        }
    }

    #[test]
    fn a_metrics_listener_written_with_address_and_port_names_bind() {
        let text = VALID.replace(
            "secretProviders:",
            "metricsListener:\n  address: 127.0.0.1\n  port: 9090\nsecretProviders:",
        );
        let error = load_from(&text).expect_err("the removed keys are refused");
        let pointers: Vec<&str> = error
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.code == "config.removed-key")
            .map(|diagnostic| diagnostic.path.as_str())
            .collect();
        assert!(pointers.contains(&"/metricsListener/address"), "{error}");
        assert!(pointers.contains(&"/metricsListener/port"), "{error}");
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let text = VALID.replace(
            "kind: EvidenceOid4vciRuntimeConfig",
            "kind: EvidenceOid4vciRuntimeConfig\nunexpected: true",
        );
        assert_eq!(refused(&text), ["config.unknown-key"]);
    }

    #[test]
    fn two_unknown_keys_inside_each_platform_block_are_both_reported() {
        for (from, to, block) in [
            (
                "  bind: 127.0.0.1:8090",
                "  bind: 127.0.0.1:8090\n  first: 1\n  second: 2",
                "/listener",
            ),
            (
                "secretProviders:",
                "metricsListener:\n  bind: 127.0.0.1:9090\n  first: 1\n  second: 2\nsecretProviders:",
                "/metricsListener",
            ),
            (
                "secretProviders:\n",
                "secretProviders:\n  first: 1\n  second: 2\n",
                "/secretProviders",
            ),
            (
                "    root: /run/secrets/evidence-oid4vci",
                "    root: /run/secrets/evidence-oid4vci\n    first: 1\n    second: 2",
                "/secretProviders/file",
            ),
        ] {
            let text = VALID.replace(from, to);
            let error = load_from(&text).expect_err("unknown keys are refused");
            let unknown: Vec<&str> = error
                .diagnostics()
                .iter()
                .filter(|diagnostic| diagnostic.code == "config.unknown-key")
                .map(|diagnostic| diagnostic.path.as_str())
                .collect();
            assert_eq!(
                unknown,
                [format!("{block}/first"), format!("{block}/second")],
                "{error}"
            );
        }
    }

    #[test]
    fn a_hand_written_credential_configuration_cannot_be_expressed() {
        // Published metadata is derived from the Evidence bundle. There is no
        // configuration member to write one into, so a deployment that tries
        // fails to load rather than publishing a credential description
        // Evidence never agreed to.
        for text in [
            VALID.replace(
                "kind: EvidenceOid4vciRuntimeConfig",
                "kind: EvidenceOid4vciRuntimeConfig\ncredentialConfigurationsSupported: {}",
            ),
            VALID.replace(
                "  baseUrl: https://evidence.example.org",
                "  baseUrl: https://evidence.example.org\n  credentialConfigurationsSupported: {}",
            ),
        ] {
            assert_eq!(refused(&text), ["config.unknown-key"]);
        }
    }

    /// Task-grant claim names are the fixed `registry_*` names, so the block
    /// that renamed them is refused with the edit to make, even when it
    /// spells a default.
    #[test]
    fn offer_claim_names_are_refused_as_removed() {
        let configured = VALID.replace(
            "offers:\n",
            "offers:\n  claims:\n    grantId: registry_grant_id\n",
        );
        assert_ne!(configured, VALID);
        let error = load_from(&configured).expect_err("the removed block is refused");
        let removed = error
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "config.removed-key")
            .unwrap_or_else(|| panic!("no removed-key finding: {error}"));
        assert_eq!(removed.path, "/offers/claims");
        assert!(
            removed.suggested_action.contains("registry_grant_id"),
            "{}",
            removed.suggested_action
        );
    }

    #[test]
    fn the_offer_authorization_block_is_required_and_is_not_the_client_identity() {
        // The resource-server half and the client half are separate documents.
        // A deployment that states only the client identity does not start,
        // because there would be nothing to authorize an offer against.
        let text = VALID
            .split("offers:")
            .next()
            .expect("the document has an offers block");
        assert_eq!(refused(text), ["config.missing-key"]);

        let config = load_from(VALID).expect("the configuration loads");
        let (_, issuer) = config.offers.issuers.iter().next().unwrap();
        assert_eq!(
            issuer.core.provider.issuer.as_str(),
            "https://mint.example.org"
        );
        assert_eq!(issuer.core.provider.audience, "https://wallet.example.org");
        assert_eq!(&issuer.algorithms[..], &[AccessTokenAlgorithm::EdDSA]);
        assert_eq!(
            issuer.core.allowed_clients.admitted(),
            Admitted::Listed(&["adopter-front-end".to_owned()])
        );
        assert_eq!(
            config.offers.required_scopes,
            Restriction::Listed(vec!["oid4vci:offer".to_owned()])
        );
        assert_eq!(issuer.maximum_token_lifetime_seconds.get(), 900);
        // Nothing in the offer boundary is derived from the outbound
        // token-client identity this service authenticates with.
        assert_ne!(
            issuer.core.provider.issuer.as_str(),
            config.token_client.token_endpoint
        );
    }

    #[test]
    fn offer_token_algorithms_accept_the_full_shared_roster() {
        for accepted in ["EdDSA", "ES256", "ES384", "RS256", "RS384"] {
            let text = VALID.replace("algorithms: [EdDSA]", &format!("algorithms: [{accepted}]"));
            load_from(&text).unwrap_or_else(|error| panic!("{accepted} is accepted: {error:?}"));
        }
        assert_eq!(
            ADMITTED_ALGORITHM_NAMES
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            AccessTokenAlgorithm::ALL
                .iter()
                .map(|alg| alg.jwa_name())
                .collect::<std::collections::BTreeSet<_>>(),
        );
        for rejected in ["HS256", "PS256", "none", "es256", "EDDSA"] {
            let text = VALID.replace("algorithms: [EdDSA]", &format!("algorithms: [{rejected}]"));
            assert_eq!(
                refused(&text),
                ["config.unknown-variant"],
                "{rejected} must be refused when the configuration loads"
            );
        }
    }

    #[test]
    fn an_offer_boundary_that_authorizes_nothing_is_refused() {
        for (from, to, code) in [
            (
                r#"      audience: "https://wallet.example.org""#,
                "      audience: []",
                "config.expected-string",
            ),
            (
                r#"      audience: "https://wallet.example.org""#,
                r#"      audience: " ""#,
                "evidence.oid4vci.audience",
            ),
            (
                "  algorithms: [EdDSA]",
                "  algorithms: []",
                "evidence.oid4vci.algorithm-count",
            ),
            (
                "  algorithms: [EdDSA]",
                "  algorithms: [EdDSA, RS256]",
                "evidence.oid4vci.algorithm-count",
            ),
            (
                "  maximumTokenLifetimeSeconds: 900",
                "  maximumTokenLifetimeSeconds: 0",
                "config.out-of-range",
            ),
            (
                "  maximumTokenLifetimeSeconds: 900",
                "  maximumTokenLifetimeSeconds: 86400",
                "config.out-of-range",
            ),
            (
                "  allowedClients: [adopter-front-end]",
                r#"  allowedClients: [" "]"#,
                "evidence.oid4vci.authorized-client",
            ),
            (
                "  allowedClients: [adopter-front-end]",
                "  allowedClients: []",
                "config.invalid-value",
            ),
            (
                "  requiredScopes: [oid4vci:offer]",
                "  requiredScopes: []",
                "config.invalid-value",
            ),
            (
                "  requiredScopes: [oid4vci:offer]",
                "  requiredScopes: [oid4vci:offer, oid4vci:offer]",
                "config.duplicate-item",
            ),
            (
                "  requiredScopes: [oid4vci:offer]",
                r#"  requiredScopes: ["not a scope"]"#,
                "evidence.oid4vci.required-scope",
            ),
            (
                "  requiredScopes: [oid4vci:offer]",
                "  requiredScopes: any",
                "config.invalid-value",
            ),
        ] {
            let text = VALID.replace(from, to);
            assert_refused_with(&text, code);
        }
    }

    /// Both gates are stated: an omitted gate would read as "any client" or
    /// "no scope", so the file has to say `unrestricted` to mean that.
    #[test]
    fn the_offer_gates_are_required_and_unrestricted_is_explicit() {
        for removed in [
            "      allowedClients: [adopter-front-end]\n",
            "  requiredScopes: [oid4vci:offer]\n",
        ] {
            assert_eq!(refused(&VALID.replace(removed, "")), ["config.missing-key"]);
        }
        let unrestricted = |text: &str| {
            text.replace(
                "  allowedClients: [adopter-front-end]",
                "  allowedClients: unrestricted",
            )
            .replace(
                "  requiredScopes: [oid4vci:offer]",
                "  requiredScopes: unrestricted",
            )
        };
        let text = unrestricted(&supervised());
        let config = load_in(&text, registry_platform_config::Posture::Development)
            .expect("development admits unrestricted gates");
        let (_, issuer) = config.offers.issuers.iter().next().unwrap();
        assert!(matches!(
            issuer.core.allowed_clients.admitted(),
            Admitted::Unrestricted
        ));
        assert_eq!(config.offers.required_scopes, Restriction::Unrestricted);
    }

    /// An unrestricted gate admits every client or scope the issuer vouches
    /// for, so an unrestricted gate requires the development posture.
    #[test]
    fn unrestricted_offer_gates_are_refused_in_production() {
        for (from, to, pointer) in [
            (
                "  allowedClients: [adopter-front-end]",
                "  allowedClients: unrestricted",
                "/offers/issuers/primary/allowedClients",
            ),
            (
                "  requiredScopes: [oid4vci:offer]",
                "  requiredScopes: unrestricted",
                "/offers/requiredScopes",
            ),
        ] {
            let text = VALID.replace(from, to);
            let development = load_in(&text, registry_platform_config::Posture::Development)
                .expect("development admits the gate with strict issuer validation");
            assert_eq!(development.validation_mode, ValidationMode::Strict);
            assert_eq!(
                development.posture.settings()[0].pointer.as_deref(),
                Some(pointer)
            );
            let error = load_from(&text).expect_err("a strict configuration refuses unrestricted");
            let diagnostic = error
                .diagnostics()
                .iter()
                .find(|diagnostic| diagnostic.code == "evidence.posture.unrestricted-offer-gate")
                .unwrap_or_else(|| panic!("no unrestricted finding for {pointer}"));
            assert_eq!(diagnostic.path, pointer);
            assert!(diagnostic
                .suggested_action
                .contains("REGISTRY_STACK_POSTURE=development"));
        }
    }

    #[test]
    fn a_wildcard_spelled_item_is_a_warning_that_does_not_block_startup() {
        let text = VALID.replace(
            "  allowedClients: [adopter-front-end]",
            "  allowedClients: [\"*\"]",
        );
        let (_root, path) = write(&text);
        let (_, warnings) = DeliveryConfig::load_reporting(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("a warning loads");
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, "evidence.oid4vci.wildcard-spelled-item");
        assert_eq!(warnings[0].severity, Severity::Warning);
        assert_eq!(warnings[0].path, "/offers/issuers/primary/allowedClients/0");
    }

    #[test]
    fn strict_mode_requires_https_beyond_loopback_for_the_offer_issuer_and_key_set() {
        for (from, to) in [
            (
                "  issuer: https://mint.example.org",
                "  issuer: http://mint.example.org",
            ),
            (
                "uri: https://mint.example.org/.well-known/jwks.json",
                "uri: http://mint.example.org/.well-known/jwks.json",
            ),
        ] {
            let text = VALID.replace(from, to);
            assert_eq!(
                refused(&text),
                [HTTPS_REQUIRED],
                "strict mode accepted {to}"
            );
        }
    }

    #[test]
    fn strict_mode_requires_https_for_every_published_and_called_origin() {
        for (from, to) in [
            (
                "credentialIssuer: https://wallet.example.org",
                "credentialIssuer: http://wallet.example.org",
            ),
            (
                "baseUrl: https://evidence.example.org",
                "baseUrl: http://evidence.example.org",
            ),
            (
                "tokenEndpoint: https://mint.example.org/token",
                "tokenEndpoint: http://mint.example.org/token",
            ),
        ] {
            let text = VALID.replace(from, to);
            assert_eq!(
                refused(&text),
                [HTTPS_REQUIRED],
                "strict mode accepted {to}"
            );
        }
    }

    #[test]
    fn a_credential_issuer_carrying_a_query_or_credentials_is_refused() {
        for (issuer, code) in [
            ("https://wallet.example.org?a=b", URL_QUERY_OR_FRAGMENT),
            ("https://wallet.example.org#f", URL_QUERY_OR_FRAGMENT),
            (
                "https://user:secret@wallet.example.org",
                "config.invalid-value",
            ),
        ] {
            let text = VALID.replace(
                "credentialIssuer: https://wallet.example.org",
                &format!("credentialIssuer: \"{issuer}\""),
            );
            let error = load_from(&text).expect_err("the issuer is refused");
            assert_eq!(
                codes(&error),
                [code],
                "the credential issuer accepted {issuer}"
            );
            // A diagnostic never repeats the value it refused.
            assert!(!error.report().render_human().contains("secret"));
        }
    }

    /// The metadata endpoints are built by concatenating the issuer with each
    /// endpoint's absolute route path, and the service only ever registers
    /// routes at the root, so an issuer that already carries a path would
    /// publish an endpoint the service does not serve.
    #[test]
    fn a_credential_issuer_carrying_a_path_is_refused() {
        let text = VALID.replace(
            "credentialIssuer: https://wallet.example.org",
            "credentialIssuer: https://wallet.example.org/tenant-a",
        );
        assert_eq!(refused(&text), ["evidence.oid4vci.issuer-path"]);
    }

    /// The identifier is held in one spelling, the one that is published.
    ///
    /// A trailing slash is the difference a URL parser calls equal and the
    /// byte-exact comparison a wallet proof's `aud` gets does not, so an
    /// operator who writes one must not end up serving an identifier no
    /// conforming wallet can address.
    #[test]
    fn a_credential_issuer_written_with_a_trailing_slash_is_held_as_it_is_published() {
        for written in [
            "https://wallet.example.org/",
            "https://wallet.example.org///",
        ] {
            let text = VALID.replace(
                "credentialIssuer: https://wallet.example.org",
                &format!("credentialIssuer: {written}"),
            );
            let config = load_from(&text).expect("the configuration loads");
            assert_eq!(config.credential_issuer, "https://wallet.example.org");
        }
    }

    fn supervised() -> String {
        VALID
            .replace(
                "kind: EvidenceOid4vciRuntimeConfig",
                "kind: EvidenceOid4vciRuntimeConfig\nvalidationMode: supervised-local-development",
            )
            .replace(
                "credentialIssuer: https://wallet.example.org",
                "credentialIssuer: http://127.0.0.1:8090",
            )
            .replace(
                "baseUrl: https://evidence.example.org",
                "baseUrl: http://127.0.0.1:8080",
            )
            .replace(
                "tokenEndpoint: https://mint.example.org/token",
                "tokenEndpoint: http://127.0.0.1:8081/token",
            )
    }

    #[test]
    fn supervised_local_development_pins_the_listener_to_the_issuer_origin() {
        let local = supervised();
        let config = load_in(&local, registry_platform_config::Posture::Development)
            .expect("the supervised configuration loads");
        assert_eq!(
            config.validation_mode,
            ValidationMode::SupervisedLocalDevelopment
        );

        let refused_in = |text: &str| {
            let error = load_in(text, registry_platform_config::Posture::Development)
                .expect_err("invalid supervised configuration");
            error
                .diagnostics()
                .iter()
                .filter(|diagnostic| diagnostic.severity == Severity::Error)
                .map(|diagnostic| diagnostic.code.clone())
                .collect::<Vec<_>>()
        };
        let mismatched = local.replace("bind: 127.0.0.1:8090", "bind: 127.0.0.1:8099");
        assert_eq!(
            refused_in(&mismatched),
            ["evidence.oid4vci.supervised-listener"]
        );
        for (issuer, bind) in [
            ("http://localhost:8090", "127.0.0.1:8090"),
            ("http://127.0.0.2:8090", "127.0.0.2:8090"),
            ("http://[0:0:0:0:0:0:0:1]:8090", "[::1]:8090"),
        ] {
            let text = local
                .replace(
                    "credentialIssuer: http://127.0.0.1:8090",
                    &format!("credentialIssuer: {issuer}"),
                )
                .replace("bind: 127.0.0.1:8090", &format!("bind: '{bind}'"));
            load_in(&text, registry_platform_config::Posture::Development)
                .unwrap_or_else(|error| panic!("{issuer}: {error:?}"));
        }
        for issuer in [
            "http://127.0.0.1:08090",
            "http://192.0.2.1:8090",
            "http://127.0.0.1:8090/other",
            "http://127.0.0.1",
        ] {
            let text = local.replace(
                "credentialIssuer: http://127.0.0.1:8090",
                &format!("credentialIssuer: {issuer}"),
            );
            assert_eq!(
                refused_in(&text),
                ["evidence.oid4vci.supervised-issuer"],
                "the supervised issuer accepted {issuer}"
            );
        }
        let remote = local.replace(
            "baseUrl: http://127.0.0.1:8080",
            "baseUrl: http://evidence.example.org",
        );
        assert_eq!(refused_in(&remote), ["evidence.oid4vci.https-required"]);
    }

    #[test]
    fn a_nonce_outliving_the_access_window_is_refused() {
        // A nonce that remains valid after the access token window can only
        // advertise a retry window the credential endpoint will not honor.
        let text = VALID.replace("nonceLifetimeSeconds: 120", "nonceLifetimeSeconds: 600");
        let error = load_from(&text).expect_err("the nonce lifetime is refused");
        assert_eq!(codes(&error), ["evidence.oid4vci.nonce-lifetime"]);
        let source = error.diagnostics()[0]
            .source
            .as_ref()
            .expect("the finding is positioned");
        assert_eq!(source.line, Some(34));
    }

    #[test]
    fn store_bounds_outside_their_ranges_are_refused() {
        for (from, to) in [
            ("maximumOffers: 4096", "maximumOffers: 8"),
            ("offerLifetimeSeconds: 300", "offerLifetimeSeconds: 86400"),
            (
                "accessTokenLifetimeSeconds: 300",
                "accessTokenLifetimeSeconds: 0",
            ),
            ("nonceLifetimeSeconds: 120", "nonceLifetimeSeconds: 0"),
            (
                "maximumTransactionCodeAttempts: 3",
                "maximumTransactionCodeAttempts: 0",
            ),
            (
                "maximumTransactionCodeAttempts: 3",
                "maximumTransactionCodeAttempts: 99",
            ),
        ] {
            let text = VALID.replace(from, to);
            assert_refused_with(&text, "config.out-of-range");
        }
    }

    #[test]
    fn the_listener_limits_no_request_can_survive_are_refused() {
        for limit in [
            "maximumRequestBytes: 8",
            "maximumRequestBytes: 4194304",
            "requestTimeoutMilliseconds: 0",
            "requestTimeoutMilliseconds: 120000",
        ] {
            let text = VALID.replace(
                "  bind: 127.0.0.1:8090",
                &format!("  bind: 127.0.0.1:8090\n  {limit}"),
            );
            assert_eq!(refused(&text), ["config.out-of-range"], "{limit}");
        }
    }

    fn with_metrics(listener: &str, metrics: &str) -> String {
        VALID.replace(
            "listener:\n  bind: 127.0.0.1:8090\n  tlsTermination: loopback-plaintext\n",
            &format!(
                "listener:\n  bind: \"{listener}\"\n  tlsTermination: loopback-plaintext\nmetricsListener:\n  bind: \"{metrics}\"\n"
            ),
        )
    }

    #[test]
    fn metrics_are_absent_by_default_and_the_optional_listener_is_private_and_distinct() {
        assert!(valid_config().metrics_listener.is_none());

        let config = load_from(&with_metrics("127.0.0.1:8090", "127.0.0.1:9090"))
            .expect("a distinct loopback listener loads");
        assert_eq!(
            config
                .metrics_listener
                .expect("metrics were configured")
                .bind,
            "127.0.0.1:9090".parse().unwrap()
        );

        for (metrics, code) in [
            ("0.0.0.0:9090", "evidence.oid4vci.metrics-address"),
            ("8.8.8.8:9090", "evidence.oid4vci.metrics-address"),
            ("127.0.0.1:8090", "evidence.oid4vci.metrics-shared-binding"),
            ("127.0.0.1:0", "evidence.oid4vci.metrics-port"),
        ] {
            let refused = refused(&with_metrics("127.0.0.1:8090", metrics));
            assert_eq!(refused, [code], "metrics accepted {metrics}");
        }
    }

    /// Each metrics refusal carries its own cause and remedy, and only the
    /// wildcard refusal points at `container-private`.
    #[test]
    fn a_metrics_refusal_names_its_cause_and_remedy() {
        let listener = PrivateListenerConfig {
            bind: ListenerBind("127.0.0.1:8090".parse().unwrap()),
            tls_termination: registry_platform_config::TlsTermination::LoopbackPlaintext,
            network_exposure: ListenerNetworkExposure::PrivateAddress,
        };
        for (metrics, remedy, names_container_private) in [
            ("0.0.0.0:9090", "container-private", true),
            ("[::]:9090", "container-private", true),
            ("8.8.8.8:9090", "keep metrics off public addresses", false),
            ("169.254.1.1:9090", "link-local", false),
            ("127.0.0.1:8090", "its own port", false),
        ] {
            let findings = binding_findings(
                listener,
                Some((
                    metrics.parse().unwrap(),
                    ListenerNetworkExposure::PrivateAddress,
                )),
            );
            assert_eq!(findings.len(), 1, "{metrics}");
            let action = &findings[0].action;
            assert!(action.contains(remedy), "{metrics}: {action}");
            assert_eq!(
                action.contains("container-private"),
                names_container_private,
                "{metrics}: {action}"
            );
        }
    }

    #[test]
    fn ipv4_mapped_listener_addresses_cannot_hide_a_metrics_binding_overlap() {
        let text = with_metrics("[::ffff:127.0.0.1]:8090", "127.0.0.1:8090");
        assert_eq!(refused(&text), ["evidence.oid4vci.metrics-shared-binding"]);
    }

    #[test]
    fn metrics_accept_loopback_unique_local_and_current_ipv4_private_addresses() {
        for address in [
            "127.0.0.1:9090",
            "10.0.0.1:9090",
            "172.16.0.1:9090",
            "192.168.0.1:9090",
            "[::1]:9090",
            "[fc00::1]:9090",
            "[fdff:ffff::1]:9090",
        ] {
            assert!(
                load_from(&with_metrics("127.0.0.1:8090", address)).is_ok(),
                "metrics refused {address}"
            );
        }
    }

    #[test]
    fn link_local_and_ipv4_mapped_metrics_addresses_are_refused() {
        for address in [
            "169.254.1.1:9090",
            "[::ffff:127.0.0.1]:9090",
            "[::ffff:10.0.0.1]:9090",
        ] {
            assert_eq!(
                refused(&with_metrics("127.0.0.1:8090", address)),
                ["evidence.oid4vci.metrics-address"],
                "metrics accepted {address}"
            );
        }
    }

    #[test]
    fn the_metrics_wildcard_needs_container_private_exposure() {
        let with_exposure = |bind: &str| {
            with_metrics("127.0.0.1:8090", bind).replace(
                &format!("metricsListener:\n  bind: \"{bind}\"\n"),
                &format!(
                    "metricsListener:\n  bind: \"{bind}\"\n  networkExposure: container-private\n"
                ),
            )
        };
        for wildcard in ["0.0.0.0:9090", "[::]:9090"] {
            assert_eq!(
                refused(&with_metrics("127.0.0.1:8090", wildcard)),
                ["evidence.oid4vci.metrics-address"],
                "metrics accepted {wildcard} without container-private"
            );
            let config = load_from(&with_exposure(wildcard))
                .unwrap_or_else(|_| panic!("container-private refused {wildcard}"));
            assert_eq!(
                config
                    .metrics_listener
                    .expect("configured")
                    .network_exposure,
                registry_platform_config::ListenerNetworkExposure::ContainerPrivate
            );
        }
        // Everything else stays refused, and a wildcard on the served port
        // overlaps the delivery listener.
        for (bind, code) in [
            ("8.8.8.8:9090", "evidence.oid4vci.metrics-address"),
            ("169.254.1.1:9090", "evidence.oid4vci.metrics-address"),
            ("[::ffff:10.0.0.1]:9090", "evidence.oid4vci.metrics-address"),
            ("0.0.0.0:0", "evidence.oid4vci.metrics-port"),
            ("0.0.0.0:8090", "evidence.oid4vci.metrics-shared-binding"),
        ] {
            assert_eq!(
                refused(&with_exposure(bind)),
                [code],
                "container-private metrics accepted {bind}"
            );
        }
    }

    #[test]
    fn unscoped_ipv6_unicast_link_local_metrics_addresses_are_refused() {
        for address in ["[fe80::1]:9090", "[febf:ffff::1]:9090"] {
            assert_eq!(
                refused(&with_metrics("127.0.0.1:8090", address)),
                ["evidence.oid4vci.metrics-address"],
                "metrics accepted {address}"
            );
        }
    }

    #[test]
    fn a_listener_port_no_wallet_could_be_told_about_is_refused() {
        // An ephemeral port leaves the service running and reachable by nobody,
        // because the origin it published names a port it is not on.
        let text = VALID.replace("bind: 127.0.0.1:8090", "bind: 127.0.0.1:0");
        assert_eq!(refused(&text), ["evidence.oid4vci.listener-port"]);
        // The origin's own port belongs to a TLS proxy when one is in front.
        assert!(LISTENER_PORT_ACTION.contains("the private port the TLS proxy forwards to"));
    }

    #[test]
    fn the_client_key_is_a_secret_reference_through_an_enabled_provider() {
        let environment = VALID.replace(
            "  privateKeyRef: secret:file/delivery-client.jwk.json",
            "  privateKeyRef: secret:env/DELIVERY_CLIENT_JWK",
        );
        assert_eq!(
            refused(&environment),
            ["evidence.oid4vci.secret-provider-disabled"]
        );
        let enabled = environment.replace(
            "secretProviders:\n",
            "secretProviders:\n  environment: {}\n",
        );
        let config = load_from(&enabled).expect("an enabled provider loads");
        assert_eq!(
            config.token_client.private_key_ref.as_str(),
            "secret:env/DELIVERY_CLIENT_JWK"
        );

        let relative = VALID.replace(
            "root: /run/secrets/evidence-oid4vci",
            "root: run/secrets/evidence-oid4vci",
        );
        assert_eq!(refused(&relative), ["evidence.oid4vci.secret-file-root"]);
        let none = VALID.replace(
            "secretProviders:\n  file:\n    root: /run/secrets/evidence-oid4vci\n",
            "secretProviders: {}\n",
        );
        assert_eq!(refused(&none), ["evidence.oid4vci.secret-providers"]);
    }

    #[test]
    fn the_audit_destination_and_hash_key_are_required_and_closed() {
        let without_audit = VALID.replace(
            "audit:\n  destination: stdout\n  hashKeyRef: secret:file/audit-hash-key\n",
            "",
        );
        assert_eq!(refused(&without_audit), ["config.missing-key"]);

        let file = VALID.replace(
            "  destination: stdout\n  hashKeyRef: secret:file/audit-hash-key",
            "  destination: file\n  path: /var/lib/registry-evidence-oid4vci/audit.jsonl\n  retentionDays: 90\n  hashKeyRef: secret:file/audit-hash-key",
        );
        let config = load_from(&file).expect("a durable file destination loads");
        assert_eq!(config.audit.destination, AuditDestinationKind::File);
        assert_eq!(
            config.audit.path.as_deref(),
            Some(Path::new("/var/lib/registry-evidence-oid4vci/audit.jsonl"))
        );

        for (member, pointer) in [
            (
                "path: /var/lib/registry-evidence-oid4vci/audit.jsonl",
                "/audit/path",
            ),
            ("rotateBytes: 1048576", "/audit/rotateBytes"),
            ("retentionDays: 30", "/audit/retentionDays"),
        ] {
            let stdout_with_file_member = VALID.replace(
                "  destination: stdout",
                &format!("  destination: stdout\n  {member}"),
            );
            let error = load_from(&stdout_with_file_member)
                .expect_err("stdout refuses every file-only audit member");
            let finding = error
                .diagnostics()
                .iter()
                .find(|finding| finding.code == "evidence.oid4vci.invalid-audit")
                .expect("the audit refusal is reported");
            assert_eq!(finding.path, pointer, "member {member}");
        }
    }

    #[test]
    fn legacy_audit_basename_refusals_are_positioned_and_value_free() {
        for (basename, reason) in [
            ("legacy audit canary.jsonl", "ASCII letters"),
            ("legacy-audit-canary.seq", "sequence companion"),
        ] {
            let text = VALID.replace(
                "  destination: stdout",
                &format!("  destination: file\n  path: '/var/lib/{basename}'\n  retentionDays: 90"),
            );
            let error = load_from(&text).expect_err("refuse an invalid basename");
            let found = error
                .diagnostics()
                .iter()
                .find(|finding| finding.code == "evidence.oid4vci.invalid-audit")
                .expect("audit refusal");
            assert_eq!(found.path, "/audit/path");
            assert!(found.message.contains(reason), "{}", found.message);
            assert!(found.suggested_action.contains("Choose"));
            assert!(!found.message.contains("canary"));
            assert!(!found.suggested_action.contains("canary"));
        }
    }

    #[test]
    fn the_audit_hash_key_uses_an_enabled_secret_provider() {
        let environment = VALID.replace(
            "hashKeyRef: secret:file/audit-hash-key",
            "hashKeyRef: secret:env/EVIDENCE_OID4VCI_AUDIT_HASH_KEY",
        );
        assert_eq!(
            refused(&environment),
            ["evidence.oid4vci.audit-secret-provider-disabled"]
        );

        let enabled = environment.replace(
            "secretProviders:\n",
            "secretProviders:\n  environment: {}\n",
        );
        let config = load_from(&enabled).expect("an enabled audit-key provider loads");
        assert_eq!(
            config.audit.key.hash_key_ref.as_str(),
            "secret:env/EVIDENCE_OID4VCI_AUDIT_HASH_KEY"
        );
    }

    #[test]
    fn runtime_loader_refuses_environment_expressions_in_secret_references() {
        for written in [
            "${DELIVERY_CLIENT_JWK}",
            "secret:file/${DELIVERY_CLIENT_KEY_NAME}",
        ] {
            let text = VALID.replace(
                "privateKeyRef: secret:file/delivery-client.jwk.json",
                &format!("privateKeyRef: \"{written}\""),
            );
            let error = load_from(&text).expect_err("an environment expression is refused");
            let diagnostic = error
                .diagnostics()
                .iter()
                .find(|diagnostic| diagnostic.path == "/tokenClient/privateKeyRef")
                .unwrap_or_else(|| panic!("no finding at the reference: {:?}", codes(&error)));
            assert!(!diagnostic.message.contains("DELIVERY_CLIENT"));
        }
    }

    #[test]
    fn an_empty_client_identity_is_refused() {
        for (from, to, code) in [
            (
                "clientId: evidence-oid4vci",
                "clientId: \"\"",
                "config.invalid-value",
            ),
            (
                "clientId: evidence-oid4vci",
                "clientId: \" \"",
                "evidence.oid4vci.client-id",
            ),
            (
                "privateKeyRef: secret:file/delivery-client.jwk.json",
                "privateKeyRef: \"\"",
                "config.invalid-value",
            ),
        ] {
            let text = VALID.replace(from, to);
            assert_refused_with(&text, code);
        }
    }

    #[test]
    fn a_missing_document_reports_that_it_is_unavailable() {
        let root = canonical_tempdir();
        let error = DeliveryConfig::load(
            &root.path().join("absent.yaml"),
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect_err("a missing file is refused");
        assert!(error.is_unavailable());
        assert_eq!(error.to_string(), "the configuration file is unavailable");
        assert!(
            check_file(
                &root.path().join("absent.yaml"),
                false,
                registry_platform_config::DeclaredPosture {
                    posture: registry_platform_config::Posture::Production,
                    source: registry_platform_config::PostureSource::Flag
                }
            )
            .unavailable
        );
    }

    #[test]
    fn every_finding_is_reported_at_its_member() {
        let text = VALID
            .replace(
                "credentialIssuer: https://wallet.example.org",
                "credentialIssuer: http://wallet.example.org/path",
            )
            .replace("bind: 127.0.0.1:8090", "bind: 127.0.0.1:0");
        let report = check(&text, false);
        let found: Vec<(&str, &str, Option<usize>)> = report
            .diagnostics
            .iter()
            .map(|diagnostic| {
                (
                    diagnostic.code.as_str(),
                    diagnostic.path.as_str(),
                    diagnostic.source.as_ref().and_then(|source| source.line),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                (HTTPS_REQUIRED, "/credentialIssuer", Some(3)),
                ("evidence.oid4vci.issuer-path", "/credentialIssuer", Some(3)),
                ("evidence.oid4vci.listener-port", "/listener/bind", Some(5)),
            ]
        );
        for diagnostic in &report.diagnostics {
            assert_eq!(diagnostic.artifact.as_deref(), Some(OID4VCI_RUNTIME_KIND));
        }
    }

    /// An offline check reads no environment: an expression is checked by
    /// syntax and position, and a rule about its value is left out.
    #[test]
    fn an_offline_check_skips_rules_about_a_deferred_value() {
        let text = VALID
            .replace(
                "bind: 127.0.0.1:8090",
                "bind: ${EVIDENCE_OID4VCI_TEST_UNSET_BIND}",
            )
            .replace(
                "credentialIssuer: https://wallet.example.org",
                "credentialIssuer: ${EVIDENCE_OID4VCI_TEST_UNSET_ISSUER}",
            )
            .replace(
                "  allowedClients: [adopter-front-end]",
                "  allowedClients: ${EVIDENCE_OID4VCI_TEST_UNSET_CLIENTS}",
            )
            .replace(
                "requiredScopes: [oid4vci:offer]",
                "requiredScopes: ${EVIDENCE_OID4VCI_TEST_UNSET_SCOPES}",
            );
        let offline = check(&text, false);
        assert!(offline.diagnostics.is_empty(), "{:?}", offline.diagnostics);
        assert!(
            offline.explicit_settings.is_empty(),
            "{:?}",
            offline.explicit_settings
        );
        let substituted = check(&text, true);
        assert!(
            substituted
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "config.substitution"),
            "{:?}",
            substituted.diagnostics
        );

        let with_later_error = text
            .replace(
                "      algorithms: [ES256]",
                "      algorithms: [ES256]\n      accessTokenType: \"${EVIDENCE_OID4VCI_TEST_UNSET_TYP}\"\n      actorKind: \"${EVIDENCE_OID4VCI_TEST_UNSET_KIND}\"",
            )
            .replace("  maximumOffers: 4096", "  maximumOffers: 0");
        let later = check(&with_later_error, false);
        assert!(
            later
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.path == "/store/maximumOffers"),
            "deferred issuer fields must not abort validation of later members: {:?}",
            later.diagnostics
        );
        assert!(
            !later
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == registry_platform_config::INCOMPLETE_CODE),
            "valid stand-ins must not emit check-incomplete: {:?}",
            later.diagnostics
        );
        assert!(
            later.explicit_settings.is_empty(),
            "deferred issuer fields must not emit explicit production settings: {:?}",
            later.explicit_settings
        );

        let reference = VALID.replace(
            "privateKeyRef: secret:file/delivery-client.jwk.json",
            "privateKeyRef: ${EVIDENCE_OID4VCI_TEST_UNSET_KEY}",
        );
        let refused: Vec<String> = check(&reference, false)
            .diagnostics
            .into_iter()
            .map(|diagnostic| diagnostic.code)
            .collect();
        assert_eq!(refused, ["config.substitution-not-allowed"]);
    }

    /// Two items of a list that must not repeat an item, each written as its
    /// own expression, are two items: the check does not read one stand-in
    /// into both and then refuse the list as a repeat.
    #[test]
    fn distinct_deferred_items_of_one_list_are_not_a_repeat() {
        for (from, to) in [
            (
                "  allowedClients: [adopter-front-end]",
                "  allowedClients: ['${EVIDENCE_OID4VCI_TEST_UNSET_FIRST}', '${EVIDENCE_OID4VCI_TEST_UNSET_SECOND}']",
            ),
            (
                "  requiredScopes: [oid4vci:offer]",
                "  requiredScopes: ['${EVIDENCE_OID4VCI_TEST_UNSET_FIRST}', '${EVIDENCE_OID4VCI_TEST_UNSET_SECOND}']",
            ),
        ] {
            let text = VALID.replacen(from, to, 1);
            assert_ne!(text, VALID, "{to}");
            let report = check(&text, false);
            assert!(report.diagnostics.is_empty(), "{to}: {:?}", report.diagnostics);
        }
    }

    /// The offer endpoint accepts one algorithm, so an expression in its list
    /// is read as an algorithm of the closed vocabulary, never as a value the
    /// list could not decode.
    #[test]
    fn deferred_algorithms_are_counted_not_read_as_a_repeat() {
        let text = VALID.replacen(
            "  algorithms: [EdDSA]",
            "  algorithms: ['${EVIDENCE_OID4VCI_TEST_UNSET_FIRST}', '${EVIDENCE_OID4VCI_TEST_UNSET_SECOND}']",
            1,
        );
        assert_ne!(text, VALID);
        let report = check(&text, false);
        let codes: Vec<&str> = report
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect();
        assert!(!codes.contains(&"config.duplicate-item"), "{codes:?}");
    }

    #[test]
    fn a_deferred_algorithm_decodes() {
        let text = VALID.replacen(
            "  algorithms: [EdDSA]",
            "  algorithms: ['${EVIDENCE_OID4VCI_TEST_UNSET_ALGORITHM}']",
            1,
        );
        assert_ne!(text, VALID);
        let report = check(&text, false);
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    }

    #[test]
    fn the_listener_binding_rule_is_shared_with_the_serving_path() {
        let mut config = valid_config();
        assert_eq!(config.binding_fault(), None);
        config.metrics_listener = Some(MetricsListenerConfig {
            bind: "0.0.0.0:9090".parse().unwrap(),
            network_exposure: registry_platform_config::ListenerNetworkExposure::PrivateAddress,
        });
        assert_eq!(
            config.binding_fault(),
            Some("the metrics listener must bind a loopback or private address")
        );
    }

    /// The listener block of `VALID` with these members.
    fn with_listener(members: &str) -> String {
        VALID.replace(
            "  bind: 127.0.0.1:8090\n  tlsTermination: loopback-plaintext\n",
            members,
        )
    }

    #[test]
    fn a_listener_address_its_placement_does_not_allow_is_refused() {
        const UPSTREAM: &str = "tlsTermination: operator-controlled-upstream";
        for (bind, placement) in [
            ("8.8.8.8:8090", UPSTREAM),
            ("0.0.0.0:8090", UPSTREAM),
            ("[::]:8090", UPSTREAM),
            ("10.0.0.10:8090", "tlsTermination: loopback-plaintext"),
            ("10.0.0.10:8090", "tlsTermination: development-loopback"),
            (
                "8.8.8.8:8090",
                "tlsTermination: operator-controlled-upstream\n  networkExposure: container-private",
            ),
        ] {
            let text = with_listener(&format!("  bind: \"{bind}\"\n  {placement}\n"));
            let offline = check(&text, false).diagnostics;
            let loaded = load_from(&text).expect_err("the address is refused");
            for diagnostics in [offline.as_slice(), loaded.diagnostics()] {
                let [refusal] = diagnostics else {
                    panic!("{bind} {placement}: one refusal: {diagnostics:?}");
                };
                assert_eq!(refusal.code, "evidence.oid4vci.public-bind", "{bind}");
                assert_eq!(refusal.path, "/listener/bind", "{bind}");
                assert_eq!(refusal.source.as_ref().unwrap().line, Some(5), "{bind}");
            }
        }
    }

    #[test]
    fn each_listener_placement_loads() {
        for (bind, placement) in [
            ("127.0.0.1:8090", "tlsTermination: loopback-plaintext"),
            ("127.0.0.1:8090", "tlsTermination: development-loopback"),
            (
                "10.0.0.10:8090",
                "tlsTermination: operator-controlled-upstream",
            ),
            (
                "0.0.0.0:8090",
                "tlsTermination: operator-controlled-upstream\n  networkExposure: container-private",
            ),
        ] {
            let text = with_listener(&format!("  bind: {bind}\n  {placement}\n"));
            let offline = check(&text, false).diagnostics;
            assert!(offline.is_empty(), "{bind} {placement}: {offline:?}");
            let config = load_from(&text)
                .unwrap_or_else(|error| panic!("{bind} {placement}: {error}"));
            assert_eq!(config.binding_fault(), None, "{bind} {placement}");
        }
    }

    #[test]
    fn a_listener_without_tls_termination_is_refused_where_it_stands() {
        let text = with_listener("  bind: 127.0.0.1:8090\n");
        let offline = check(&text, false).diagnostics;
        let loaded = load_from(&text).expect_err("the missing member is refused");
        for diagnostics in [offline.as_slice(), loaded.diagnostics()] {
            let [missing] = diagnostics else {
                panic!("one refusal: {diagnostics:?}");
            };
            assert_eq!(missing.code, "config.missing-key");
            assert!(missing.path.starts_with("/listener"), "{missing:?}");
            assert!(
                format!("{} {}", missing.path, missing.message).contains("tlsTermination"),
                "{missing:?}"
            );
            assert!(missing.source.as_ref().unwrap().line.is_some());
        }
    }

    #[test]
    fn an_unfilled_listener_member_defers_the_address_rule() {
        for members in [
            "  bind: ${EVIDENCE_OID4VCI_TEST_UNSET_BIND}\n  tlsTermination: loopback-plaintext\n",
            "  bind: 10.0.0.10:8090\n  tlsTermination: ${EVIDENCE_OID4VCI_TEST_UNSET_TLS}\n",
            "  bind: 8.8.8.8:8090\n  tlsTermination: ${EVIDENCE_OID4VCI_TEST_UNSET_TLS}\n",
            "  bind: 0.0.0.0:8090\n  tlsTermination: operator-controlled-upstream\n  networkExposure: ${EVIDENCE_OID4VCI_TEST_UNSET_EXPOSURE}\n",
        ] {
            let offline = check(&with_listener(members), false).diagnostics;
            assert!(offline.is_empty(), "{members}: {offline:?}");
        }
    }
}
