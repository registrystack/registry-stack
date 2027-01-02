// SPDX-License-Identifier: Apache-2.0

//! The operator runtime configuration document and the package it names.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use registry_notifications_core::{
    typed, AccessProfiles, ProviderKind, NOTIFICATIONS_RUNTIME_API_VERSION,
    NOTIFICATIONS_RUNTIME_KIND, PACKAGE_FILE, RETIRED_NOTIFICATIONS_RUNTIME_API_VERSION,
};
use registry_platform_audit::{
    AuditDestination, AuditDestinationError, AuditDestinationKind, MAX_AUDIT_RETAIN_DAYS,
    MIN_AUDIT_ROTATE_BYTES,
};
use registry_platform_config::{
    AccessTokenType, AuditKeyConfig, CallContextVerifierConfig, CallerIssuerCore,
    CallerIssuerEntry, CallerIssuers, ConfigBlockError, ConfigBlockErrorKind,
    DatabaseTransportError, DeclaredPosture, DevelopmentWitness, FoundExplicitSetting,
    MetricsBindError, OidcClientsConfig, Posture, PostureReport, PostureSource, RemovedKey,
    RuntimeConfigLoader, RuntimeEnvelope, RuntimeFileCheck, SecretReference, SecretResolver,
    DEFAULT_STAND_IN, REMOVED_DATABASE_TEST_ONLY_PLAINTEXT,
};
pub use registry_platform_config::{
    AdmittedClients, DatabaseConfig, EnvironmentSecretProviderConfig, FileSecretProviderConfig,
    JwksSource as OidcJwksSource, ListenerNetworkExposure, MetricsListenerConfig, PackageClients,
    PackageClientsError, PackageConfig as RuntimePackageConfig, PooledDatabaseConfig,
    PrivateListenerConfig as ListenerConfig, SecretProvidersConfig,
    MAX_ASSERTION_ISSUERS_PER_CLIENT as MAXIMUM_ASSERTION_ISSUERS_PER_CLIENT,
    MAX_ASSERTION_ISSUER_BYTES as MAXIMUM_ASSERTION_ISSUER_BYTES,
    MAX_ASSERTION_ISSUER_CLIENTS as MAXIMUM_ASSERTION_ISSUER_CLIENTS,
    MAX_ASSERTION_ISSUER_CLIENT_BYTES as MAXIMUM_ASSERTION_ISSUER_CLIENT_BYTES,
    UNAVAILABLE_CODE as RUNTIME_CONFIG_UNAVAILABLE_CODE,
};
use registry_platform_oidc::call_context::CallContextVerifierConfigError;
use registry_platform_oidc::{
    fetch_discovery_for_issuer, parse_static_jwks, AccessTokenAlgorithm, DeclaredKinds,
    IssuerNetworkPolicy, IssuerSetError, JwksFetcher, JwksFetcherConfig, OidcDiscoveryConfig,
    OidcEndpoint, OidcError, TokenVerifierConfig,
};
use registry_platform_yaml::{escape_pointer_segment, Diagnostic, Report, RetiredApiVersion};
use serde::{Deserialize, Deserializer};
use thiserror::Error;

use crate::auth::IssuerSource;
use crate::http_provider::{HttpProviderError, HttpProviderSettings};
use crate::package::{load_runtime_package, LoadedPackage, PackageLoadError, PackageLoadReason};
use crate::smtp::SmtpProviderSettings;

pub(crate) use registry_platform_config::describe_secret_failure;

/// The configuration name of a provider kind.
pub(crate) const fn provider_kind_name(kind: ProviderKind) -> &'static str {
    match kind {
        ProviderKind::Smtp => "smtp",
        ProviderKind::Http => "http",
    }
}

/// Read a member that holds one exact secret reference (CFG-SEC-1), refusing
/// any other text at the member's own position. The model keeps the
/// reference as text.
pub(crate) fn secret_reference<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    SecretReference::deserialize(deserializer).map(|reference| reference.as_str().to_owned())
}

/// [`secret_reference`] for an optional member; absent reads as `None`
/// through `serde(default)`.
pub(crate) fn optional_secret_reference<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    secret_reference(deserializer).map(Some)
}

/// The JSON Pointer of the `issuers` member.
const ISSUERS_POINTER: &str = "/authentication/oidc/issuers";

const CALL_CONTEXT_DOCUMENT_REF: &str = "authentication.callContext.jwksSource.documentRef";

/// The default listener binding. Each Registry Stack runtime has its own
/// default port so a laptop can run several side by side.
pub const DEFAULT_LISTENER_BIND: &str = "127.0.0.1:8107";

pub const NOTIFICATIONS_RUNTIME_ENVELOPE: RuntimeEnvelope = RuntimeEnvelope {
    api_version: NOTIFICATIONS_RUNTIME_API_VERSION,
    kind: NOTIFICATIONS_RUNTIME_KIND,
};

/// The keys the runtime document no longer accepts, each with what replaced
/// it (CFG-CHANGE-2).
pub const NOTIFICATIONS_REMOVED_KEYS: &[RemovedKey] = &[
    RemovedKey {
        path: "authentication.oidc.issuer",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "authentication.oidc.audience",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "authentication.oidc.jwksUri",
        replacement:
            "declare it under authentication.oidc.issuers.ISSUER_ID as jwksSource with type: uri",
    },
    RemovedKey {
        path: "authentication.oidc.jwksSource",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "authentication.oidc.allowInsecureHttp",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "authentication.oidc.allowedClients",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "authentication.oidc.assertionIssuers",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "authentication.oidc.scopeClaim",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "providers.*.attemptTimeoutSeconds",
        replacement: "Write attemptTimeoutMilliseconds in milliseconds: \
                      `attemptTimeoutSeconds: 10` becomes `attemptTimeoutMilliseconds: 10000`.",
    },
    RemovedKey {
        path: "providers.*.timeoutMilliseconds",
        replacement: "Write attemptTimeoutMilliseconds with the same number of milliseconds.",
    },
    RemovedKey {
        path: "providers.*.concurrencyLimit",
        replacement: "Write maximumConcurrentRequests with the same value.",
    },
    RemovedKey {
        path: "providers.*.kind",
        replacement: "Write type with the same value.",
    },
    RemovedKey {
        path: "providers.*.authentication.kind",
        replacement: "Write type with the same value.",
    },
    RemovedKey {
        path: "providers.*.callbackVerifier.kind",
        replacement: "Write type with the same value.",
    },
    RemovedKey {
        path: "retention.payloadDays",
        replacement: "Write retention.payloadRetentionDays with the same value.",
    },
    RemovedKey {
        path: "retention.recordDays",
        replacement: "Write retention.recordRetentionDays with the same value.",
    },
    RemovedKey {
        path: "retention.submissionReceiptDays",
        replacement: "Write retention.receiptRetentionDays with the same value.",
    },
    RemovedKey {
        path: "retention.submissionReceiptRetentionDays",
        replacement: "Write retention.receiptRetentionDays with the same value.",
    },
    RemovedKey {
        path: "audit.retainDays",
        replacement: "Write audit.retentionDays with the same value.",
    },
    REMOVED_DATABASE_TEST_ONLY_PLAINTEXT,
];

/// The `apiVersion` values the runtime document no longer accepts.
const NOTIFICATIONS_RETIRED_API_VERSIONS: &[RetiredApiVersion<'static>] = &[RetiredApiVersion {
    api_version: "id.registrystack.org/formats/messaging/runtime/v1alpha1",
    replacement: "Write apiVersion: id.registrystack.org/formats/notifications/runtime/v1alpha1 and kind: NotificationsRuntimeConfig. Keep the database identity and package pin.",
}, RetiredApiVersion {
    api_version: RETIRED_NOTIFICATIONS_RUNTIME_API_VERSION,
    replacement: "Write apiVersion: id.registrystack.org/formats/notifications/runtime/v1alpha1.",
}];

/// Retention defaults and bounds. A jurisdiction's retention schedule
/// approves the deployed values; the bounds only keep a typo from becoming a
/// policy.
pub const DEFAULT_PAYLOAD_RETENTION_DAYS: u16 = 7;
pub const MAXIMUM_PAYLOAD_RETENTION_DAYS: u16 = 30;
pub const DEFAULT_RECORD_RETENTION_DAYS: u16 = 90;
pub const MAXIMUM_RECORD_RETENTION_DAYS: u16 = 3650;
pub const DEFAULT_RECEIPT_RETENTION_DAYS: u16 = 7;
pub const MAXIMUM_RECEIPT_RETENTION_DAYS: u16 = 365;

/// The most trust profiles one runtime document declares.
pub const MAXIMUM_TLS_TRUST_PROFILES: usize = 64;

/// The largest `audit.rotateBytes`.
pub const MAXIMUM_AUDIT_ROTATE_BYTES: u64 = u32::MAX as u64;

/// The operator runtime configuration document.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeConfig {
    #[serde(skip, default = "default_posture_report")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    posture: PostureReport,
    #[serde(skip)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    development: Option<DevelopmentWitness>,
    pub api_version: String,
    pub kind: String,
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(required, with = "IdentityConfig"))]
    pub identity: Option<IdentityConfig>,
    pub package: RuntimePackageConfig,
    pub listener: ListenerConfig,
    #[serde(default)]
    pub metrics_listener: Option<MetricsListenerConfig>,
    pub secret_providers: SecretProvidersConfig,
    pub database: PooledDatabaseConfig,
    pub authentication: AuthenticationConfig,
    pub audit: AuditConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    /// The runtime half of each package provider, by provider id: where the
    /// provider is and how the runtime authenticates to it. A package
    /// provider with no entry has no transport, and its messages fail with
    /// `provider-unconfigured`.
    #[serde(default, deserialize_with = "typed::local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "typed::local_id_map_schema::<ProviderConnection>")
    )]
    pub providers: BTreeMap<String, ProviderConnection>,
    /// Named PEM bundles an `http` provider's `tlsTrustProfile` trusts in
    /// addition to the system roots, at most 64.
    #[serde(default, deserialize_with = "typed::local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "typed::local_id_map_schema::<TlsTrustProfileConfig>")
    )]
    pub tls_trust_profiles: BTreeMap<String, TlsTrustProfileConfig>,
}

/// The logical database identity this deployment owns. It is independent of
/// the connection URL and PostgreSQL database name.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityConfig {
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 256)))]
    pub database_id: String,
}

/// One provider's runtime half. The package declares the provider's type,
/// and for an `http` provider its scripts; the two halves must name the same
/// type.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
#[derive(Clone, Debug, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ProviderConnection {
    Smtp {
        #[serde(rename(deserialize = "registry-platform-yaml/shared-block/smtp-provider"))]
        #[cfg_attr(feature = "schema", schemars(flatten))]
        settings: SmtpProviderSettings,
    },
    Http {
        /// Boxed: an `http` connection is several times the size of an
        /// `smtp` one.
        #[serde(rename(deserialize = "registry-platform-yaml/shared-block/http-provider"))]
        #[cfg_attr(feature = "schema", schemars(flatten))]
        settings: Box<HttpProviderSettings>,
    },
}
registry_platform_yaml::tagged_union!(ProviderConnection);

impl ProviderConnection {
    /// The provider kind this connection is for.
    #[must_use]
    pub const fn kind(&self) -> ProviderKind {
        match self {
            Self::Smtp { .. } => ProviderKind::Smtp,
            Self::Http { .. } => ProviderKind::Http,
        }
    }

    /// Every secret reference the connection names, with the member naming
    /// it.
    #[must_use]
    pub fn secret_references(&self) -> Vec<(&'static str, &str)> {
        match self {
            Self::Smtp { settings } => settings.secret_references(),
            Self::Http { settings } => settings.secret_references(),
        }
    }
}

/// A PEM bundle of one or more certificate authorities, held in the secret
/// provider so it is read under the same file checks as every credential.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TlsTrustProfileConfig {
    #[serde(deserialize_with = "secret_reference")]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub bundle_ref: String,
}

impl std::fmt::Debug for TlsTrustProfileConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TlsTrustProfileConfig")
            .field("bundle_ref", &"<redacted>")
            .finish()
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthenticationConfig {
    pub oidc: OidcConfig,
    /// Verify Session's signed call context when present. If omitted, ignore
    /// Txn-Token. The bearer and its access profile still decide access.
    #[serde(default)]
    pub call_context: Option<CallContextVerifierConfig>,
}

/// The OIDC issuers whose access tokens this runtime accepts, each with the
/// clients it admits and the claim carrying their scopes.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OidcConfig {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuers"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub issuers: CallerIssuers<IssuerConfig>,
}

/// One issuer Notifications accepts access tokens from: the shared caller-issuer
/// members and the assertion authorities each client may exchange from.
///
/// `allowedClients` is `from-package` for the requester clients of the
/// package's access profiles, or a list. Every access profile resolves its
/// caller from the matched client, so the admitted set is never empty and
/// `unrestricted` is refused. A client belongs to one issuer, and the lists
/// of all entries together cover every client a profile names.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssuerConfig {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuer-core"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    core: CallerIssuerCore<PackageClients>,
    /// Assertion authorities each client may exchange a subject token from,
    /// keyed by client identifier. Omitted, a token carrying
    /// `registry_assertion_issuer` is refused. Written, it
    /// lists at least one client, each with at least one authority.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "registry_platform_config::non_empty_assertion_issuers"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_config::assertion_issuers_schema")
    )]
    pub assertion_issuers: BTreeMap<String, Vec<String>>,
}

impl CallerIssuerEntry for IssuerConfig {
    type Clients = PackageClients;

    fn core(&self) -> &CallerIssuerCore<PackageClients> {
        &self.core
    }
}

/// Where the audit journal is written and the key its hashes are made with.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditConfig {
    /// The secret keying the audit journal's hashes, `hashKeyRef`.
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/audit-key"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub key: AuditKeyConfig,
    /// Where audit entries go: a rotated `file` (the default) or `stdout`.
    #[serde(default)]
    pub destination: AuditDestinationKind,
    /// The absolute path of the active audit file, for `destination: file`.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = "^/")))]
    pub path: Option<PathBuf>,
    /// The size at which the active file is rotated and a new one begun, for
    /// `destination: file` (100 MiB when omitted).
    #[serde(
        default,
        deserialize_with = "typed::optional_bounded_u64::<_, MIN_AUDIT_ROTATE_BYTES, MAXIMUM_AUDIT_ROTATE_BYTES>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = MIN_AUDIT_ROTATE_BYTES, max = MAXIMUM_AUDIT_ROTATE_BYTES))
    )]
    pub rotate_bytes: Option<u64>,
    /// How many days a rotated audit file is kept; required for `destination: file`.
    #[serde(
        default,
        rename = "retentionDays",
        deserialize_with = "typed::optional_bounded_u32::<_, 1, MAX_AUDIT_RETAIN_DAYS>"
    )]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = MAX_AUDIT_RETAIN_DAYS)))]
    pub retain_days: Option<u32>,
}

impl AuditConfig {
    pub fn destination(&self) -> Result<AuditDestination, RuntimeConfigError> {
        AuditDestination::from_settings(
            self.destination,
            self.path.clone(),
            self.rotate_bytes,
            self.retain_days,
        )
        .map_err(|error| match error {
            AuditDestinationError::RelativePath => {
                RuntimeConfigError::RelativeOperatedPath("audit.path")
            }
            error => RuntimeConfigError::InvalidAuditDestination(error),
        })
    }
}

/// Retention periods the retention sweep enforces. Every value is deployment
/// configuration: a jurisdiction's retention schedule approves the deployed
/// numbers, and the audit journal records them at startup.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetentionConfig {
    /// How long a message's rendered payload and recipient contact are kept,
    /// from 1 to 30 days.
    #[serde(
        default = "default_payload_retention_days",
        deserialize_with = "typed::bounded_u16::<_, 1, 30>"
    )]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 30)))]
    pub payload_retention_days: u16,
    /// How long the content-free message record is kept, at least as long as
    /// the payload and at most ten years.
    #[serde(
        default = "default_record_retention_days",
        deserialize_with = "typed::bounded_u16::<_, 1, 3650>"
    )]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 3650)))]
    pub record_retention_days: u16,
    /// How long a submission receipt stays replayable under its idempotency
    /// key, from one day to the record period and at most 365 days.
    #[serde(
        default = "default_receipt_retention_days",
        deserialize_with = "typed::bounded_u16::<_, 1, 365>"
    )]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 365)))]
    pub receipt_retention_days: u16,
}

const _: () = assert!(MAXIMUM_PAYLOAD_RETENTION_DAYS == 30);
const _: () = assert!(MAXIMUM_RECEIPT_RETENTION_DAYS == 365);
const _: () = assert!(MAXIMUM_RECORD_RETENTION_DAYS == 3650);

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            payload_retention_days: DEFAULT_PAYLOAD_RETENTION_DAYS,
            record_retention_days: DEFAULT_RECORD_RETENTION_DAYS,
            receipt_retention_days: DEFAULT_RECEIPT_RETENTION_DAYS,
        }
    }
}

impl RetentionConfig {
    /// The retention periods as the audit journal and `notificationsctl` report
    /// them, keyed as the runtime document spells them.
    #[must_use]
    pub fn report(&self) -> serde_json::Value {
        serde_json::json!({
            "payloadRetentionDays": self.payload_retention_days,
            "recordRetentionDays": self.record_retention_days,
            "receiptRetentionDays": self.receipt_retention_days,
        })
    }
}

const fn default_payload_retention_days() -> u16 {
    DEFAULT_PAYLOAD_RETENTION_DAYS
}

const fn default_record_retention_days() -> u16 {
    DEFAULT_RECORD_RETENTION_DAYS
}

const fn default_receipt_retention_days() -> u16 {
    DEFAULT_RECEIPT_RETENTION_DAYS
}

/// A rule a runtime document must satisfy on its own; it records every
/// finding.
type FileRule = fn(&RuntimeConfig, &mut Vec<RuntimeConfigError>);
/// A rule a runtime document must satisfy against the package it serves.
type PackageRule = fn(&RuntimeConfig, &LoadedPackage, &mut Vec<RuntimeConfigError>);

/// The rules a runtime document satisfies on its own, in the order startup
/// applies them.
const FILE_RULES: &[FileRule] = &[
    RuntimeConfig::check_identity,
    RuntimeConfig::check_identifier_collisions,
    RuntimeConfig::check_package_block,
    RuntimeConfig::check_secret_providers,
    RuntimeConfig::check_audit,
    RuntimeConfig::check_secret_references,
    RuntimeConfig::check_listeners,
    RuntimeConfig::check_oidc,
    RuntimeConfig::check_database,
    RuntimeConfig::check_retention,
    RuntimeConfig::check_provider_settings,
];

/// The rules a runtime document satisfies against the package it serves.
const PACKAGE_RULES: &[PackageRule] = &[
    RuntimeConfig::check_profile_clients,
    RuntimeConfig::check_providers,
];

/// The declaration used when tests have no posture input.
pub const DEFAULT_POSTURE: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

fn default_posture_report() -> PostureReport {
    PostureReport::new(DEFAULT_POSTURE)
}

impl RuntimeConfig {
    pub fn posture_report(&self) -> &PostureReport {
        &self.posture
    }

    pub fn development_witness(&self) -> Option<&DevelopmentWitness> {
        self.development.as_ref()
    }

    fn finish_load(
        path: &Path,
        loaded: registry_platform_config::LoadedRuntimeConfig<Self>,
    ) -> Result<Self, RuntimeConfigError> {
        loaded.posture.decide(path)?;
        let mut config = loaded.config;
        config.posture = loaded.posture;
        config.development = loaded.development;
        config.check()?;
        Ok(config)
    }

    /// Load and validate the operator document at an absolute path, reading
    /// `${VAR}` expressions from the process environment.
    pub fn load(
        path: impl AsRef<Path>,
        declared: DeclaredPosture,
    ) -> Result<Self, RuntimeConfigError> {
        let path = path.as_ref();
        Self::finish_load(path, Self::loader(declared).load(path)?)
    }

    /// Load and validate the operator document, reading `${VAR}` expressions
    /// through `lookup`.
    pub fn load_with_environment(
        path: impl AsRef<Path>,
        lookup: &impl Fn(&str) -> Option<String>,
        declared: DeclaredPosture,
    ) -> Result<Self, RuntimeConfigError> {
        let path = path.as_ref();
        Self::finish_load(path, Self::loader(declared).load_with(path, lookup)?)
    }

    #[must_use]
    pub const fn loader(declared: DeclaredPosture) -> RuntimeConfigLoader {
        RuntimeConfigLoader::new(NOTIFICATIONS_RUNTIME_ENVELOPE, declared)
            .removed_keys(NOTIFICATIONS_REMOVED_KEYS)
            .retired_api_versions(NOTIFICATIONS_RETIRED_API_VERSIONS)
            .require_trusted_ownership()
    }

    /// Parse the operator document without checking it, for focused tests.
    #[cfg(test)]
    fn parse_with_environment(
        text: &str,
        lookup: &impl Fn(&str) -> Option<String>,
    ) -> Result<Self, RuntimeConfigError> {
        Ok(Self::loader(DEFAULT_POSTURE)
            .parse_str(text, lookup)?
            .config)
    }

    #[must_use]
    pub fn package_path(&self) -> PathBuf {
        self.package.root.join(PACKAGE_FILE)
    }

    /// Read and check the package this deployment runs, and hold this
    /// document to the rules about it: every client a profile names must be
    /// one the OIDC settings admit, or the profile could never be reached;
    /// every provider connection must be for a provider the package declares,
    /// of the declared type; and a pinned `expectedDigest` must equal the
    /// digest of what was read.
    pub fn load_package(&self) -> Result<LoadedPackage, RuntimeConfigError> {
        let loaded = load_runtime_package(&self.package).map_err(RuntimeConfigError::Package)?;
        let mut findings = Vec::new();
        for rule in PACKAGE_RULES {
            rule(self, &loaded, &mut findings);
        }
        first(findings)?;
        Ok(loaded)
    }

    #[must_use]
    pub fn database_id(&self) -> &str {
        self.identity
            .as_ref()
            .map_or("", |identity| identity.database_id.as_str())
    }

    /// Refuse the document at its first broken rule, then read the package
    /// it names and refuse it at the first rule about that package.
    pub fn check(&self) -> Result<(), RuntimeConfigError> {
        first(self.findings(None))?;
        self.load_package().map(|_| ())
    }

    /// Every rule this document breaks, in the order startup applies them.
    /// The rules about the package it serves run when `package` is given.
    /// Each finding names the member it concerns and never a configured
    /// value.
    #[must_use]
    pub fn findings(&self, package: Option<&LoadedPackage>) -> Vec<RuntimeConfigError> {
        let mut findings = Vec::new();
        for rule in FILE_RULES {
            rule(self, &mut findings);
        }
        if let Some(package) = package {
            for rule in PACKAGE_RULES {
                rule(self, package, &mut findings);
            }
        }
        findings
    }

    fn check_identity(&self, findings: &mut Vec<RuntimeConfigError>) {
        match &self.identity {
            None => findings.push(RuntimeConfigError::MissingIdentity),
            Some(identity) if !valid_database_id(&identity.database_id) => {
                findings.push(RuntimeConfigError::InvalidIdentity);
            }
            Some(_) => {}
        }
    }

    fn check_identifier_collisions(&self, findings: &mut Vec<RuntimeConfigError>) {
        if !registry_platform_yaml::lookalike_local_id_pairs(
            self.providers.keys().map(String::as_str),
        )
        .is_empty()
        {
            findings.push(RuntimeConfigError::ProviderIdCollision);
        }
        if !registry_platform_yaml::lookalike_local_id_pairs(
            self.tls_trust_profiles.keys().map(String::as_str),
        )
        .is_empty()
        {
            findings.push(RuntimeConfigError::TlsTrustProfileIdCollision);
        }
    }

    fn check_package_block(&self, findings: &mut Vec<RuntimeConfigError>) {
        if let Err(error) = self.package.check() {
            findings.push(error.into());
        }
    }

    fn check_secret_providers(&self, findings: &mut Vec<RuntimeConfigError>) {
        if let Err(error) = self.secret_providers.check() {
            findings.push(error.into());
        }
    }

    fn check_audit(&self, findings: &mut Vec<RuntimeConfigError>) {
        if let Err(error) = self.audit.destination() {
            findings.push(error);
        }
    }

    /// Every secret reference must name a provider `secretProviders`
    /// enables. Each already parsed as an exact reference when the document
    /// was read.
    fn check_secret_references(&self, findings: &mut Vec<RuntimeConfigError>) {
        // With no provider enabled every reference would be refused; the
        // provider rule reports that once.
        if self.secret_providers.check().is_err() {
            return;
        }
        let mut references: Vec<(String, &str)> = self
            .database
            .references()
            .into_iter()
            .map(|(field, raw)| (field.to_owned(), raw))
            .collect();
        references.push((
            "audit.hashKeyRef".to_owned(),
            self.audit.key.hash_key_ref.as_str(),
        ));
        if let Some(context) = &self.authentication.call_context {
            references.push((
                CALL_CONTEXT_DOCUMENT_REF.to_owned(),
                context.document_ref().as_str(),
            ));
        }
        for (id, entry) in self.authentication.oidc.issuers.iter() {
            if let Some(document_ref) = entry.core().provider.jwks_source.document_ref() {
                references.push((
                    format!(
                        "authentication.oidc.issuers.{}.jwksSource.documentRef",
                        id.as_str()
                    ),
                    document_ref,
                ));
            }
        }
        for (field, raw) in references {
            if let Err(error) = self.secret_providers.check_reference(&field, raw) {
                findings.push(error.into());
            }
        }
        for (name, profile) in &self.tls_trust_profiles {
            self.check_keyed_reference(
                findings,
                &["tlsTrustProfiles", name, "bundleRef"],
                &profile.bundle_ref,
            );
        }
        for (id, connection) in &self.providers {
            for (member, reference) in connection.secret_references() {
                let mut segments = vec!["providers", id.as_str()];
                segments.extend(member.split('.'));
                self.check_keyed_reference(findings, &segments, reference);
            }
        }
    }

    /// Check one secret reference of a member under a map keyed by an id the
    /// operator chose, located structurally so the finding points at its
    /// member.
    fn check_keyed_reference(
        &self,
        findings: &mut Vec<RuntimeConfigError>,
        segments: &[&str],
        raw: &str,
    ) {
        if let Err(error) = self
            .secret_providers
            .check_reference(&segments.join("."), raw)
        {
            findings.push(RuntimeConfigError::BindingSecret {
                pointer: pointer_to(segments),
                error,
            });
        }
    }

    fn check_listeners(&self, findings: &mut Vec<RuntimeConfigError>) {
        if !self.listener.is_valid() {
            findings.push(RuntimeConfigError::InvalidListener);
        }
        if let Some(metrics) = &self.metrics_listener {
            let exposure = metrics.network_exposure;
            let metrics = metrics.bind.socket_addr();
            if let Err(cause) =
                registry_platform_config::check_metrics_bind_address(metrics, exposure)
            {
                findings.push(RuntimeConfigError::InvalidMetricsListener(cause));
            } else if let Err(cause) = registry_platform_config::check_metrics_bind_apart(
                metrics,
                &[("listener", self.listener.bind.socket_addr())],
            ) {
                findings.push(RuntimeConfigError::MetricsListenerSharesSocket(cause));
            }
        }
    }

    fn check_oidc(&self, findings: &mut Vec<RuntimeConfigError>) {
        let issuers = &self.authentication.oidc.issuers;
        findings.extend(
            issuers
                .check(ISSUERS_POINTER)
                .into_iter()
                .map(|diagnostic| RuntimeConfigError::Issuer(Box::new(diagnostic))),
        );
        for (id, entry) in issuers.iter() {
            let field = format!("authentication.oidc.issuers.{}", id.as_str());
            let core = entry.core();
            if let Err(error) = core.provider.check(&field) {
                findings.push(error.into());
            }
            let assertions = OidcClientsConfig {
                allowed_clients: Vec::new(),
                assertion_issuers: entry.assertion_issuers.clone(),
            };
            if let Err(error) = assertions.check(&field) {
                findings.push(error.into());
            }
            // Every access profile resolves its caller from the matched
            // client, so `allowedClients: unrestricted` would admit every
            // client the issuer verifies while reaching no profile.
            // Development keeps no exception.
            match &core.allowed_clients {
                PackageClients::Unrestricted => {
                    findings.push(RuntimeConfigError::AllowedClientsRequired {
                        issuer: id.as_str().to_owned(),
                    });
                }
                PackageClients::Listed(clients) => {
                    if clients.iter().any(String::is_empty) {
                        findings.push(RuntimeConfigError::AllowedClientsRequired {
                            issuer: id.as_str().to_owned(),
                        });
                    }
                    self.check_assertion_issuer_clients(id.as_str(), entry, clients, findings);
                }
                PackageClients::FromPackage => {}
            }
        }
    }

    /// Every client an entry's `assertionIssuers` names must be one the
    /// entry admits.
    fn check_assertion_issuer_clients(
        &self,
        issuer: &str,
        entry: &IssuerConfig,
        admitted: &[String],
        findings: &mut Vec<RuntimeConfigError>,
    ) {
        for (client, issuers) in &entry.assertion_issuers {
            let pointer = pointer_to(&[
                "authentication",
                "oidc",
                "issuers",
                issuer,
                "assertionIssuers",
                client,
            ]);
            if issuers.is_empty() {
                findings.push(RuntimeConfigError::EmptyAssertionIssuers {
                    pointer: pointer.clone(),
                });
            }
            if !admitted.contains(client) {
                findings.push(RuntimeConfigError::AssertionIssuerClientNotAllowed {
                    issuer: issuer.to_owned(),
                    pointer,
                });
            }
        }
    }

    fn check_database(&self, findings: &mut Vec<RuntimeConfigError>) {
        if self.database.runtime_url_ref.is_empty() || self.database.migration_url_ref.is_empty() {
            findings.push(RuntimeConfigError::InvalidDatabaseReference);
        }
    }

    /// Each period is bounded when it is read; together the record outlives
    /// the payload and no receipt outlives its record.
    fn check_retention(&self, findings: &mut Vec<RuntimeConfigError>) {
        let retention = self.retention;
        if retention.record_retention_days < retention.payload_retention_days {
            findings.push(RuntimeConfigError::RecordRetentionShorterThanPayload);
        }
        if retention.receipt_retention_days > retention.record_retention_days {
            findings.push(RuntimeConfigError::ReceiptRetentionLongerThanRecord);
        }
    }

    /// Hold every trust profile and provider connection to the checks that
    /// need no package and no secret.
    fn check_provider_settings(&self, findings: &mut Vec<RuntimeConfigError>) {
        if self.tls_trust_profiles.len() > MAXIMUM_TLS_TRUST_PROFILES {
            findings.push(RuntimeConfigError::TooManyTlsTrustProfiles);
        }
        for (id, connection) in &self.providers {
            match connection {
                ProviderConnection::Smtp { settings } => {
                    if let Err(error) = settings.check() {
                        findings.push(RuntimeConfigError::Connection {
                            pointer: provider_pointer(id, error.member()),
                            reason: error.to_string(),
                        });
                    }
                }
                ProviderConnection::Http { settings } => {
                    if settings
                        .tls_trust_profile
                        .as_ref()
                        .is_some_and(|name| !self.tls_trust_profiles.contains_key(name))
                    {
                        findings.push(RuntimeConfigError::UndeclaredTrustProfile {
                            provider: id.clone(),
                        });
                    }
                }
            }
        }
    }

    fn check_profile_clients(
        &self,
        loaded: &LoadedPackage,
        findings: &mut Vec<RuntimeConfigError>,
    ) {
        let profiles = loaded.package.access_profiles();
        match self.admitted_clients(profiles) {
            Ok(admitted) => {
                for (id, entry) in self.authentication.oidc.issuers.iter() {
                    if entry.core().allowed_clients == PackageClients::FromPackage {
                        self.check_assertion_issuer_clients(
                            id.as_str(),
                            entry,
                            admitted[id.as_str()].as_slice(),
                            findings,
                        );
                    }
                }
                self.check_resolved_issuers(&admitted, findings);
            }
            // Each profile the lists leave out is its own finding.
            Err(RuntimeConfigError::ProfileClientNotAllowed { .. }) => {
                let covered = self.listed_clients();
                for profile in profiles.iter() {
                    if profile
                        .requester_clients
                        .iter()
                        .any(|client| !covered.contains(client.as_str()))
                    {
                        findings.push(self.profile_not_covered(&profile.id));
                    }
                }
            }
            Err(RuntimeConfigError::Resolved(_)) => {
                findings.extend(self.package_client_conflicts(&profiles.requester_clients()));
            }
            Err(error) => findings.push(error),
        }
    }

    /// The refusal for `profile`, which names a client no entry admits. It
    /// points at the one entry's list, or at the set of entries when there are
    /// several.
    fn profile_not_covered(&self, profile: &str) -> RuntimeConfigError {
        let issuers = &self.authentication.oidc.issuers;
        let pointer = match (issuers.len(), issuers.iter().next()) {
            (1, Some((id, _))) => pointer_to(&[
                "authentication",
                "oidc",
                "issuers",
                id.as_str(),
                "allowedClients",
            ]),
            _ => ISSUERS_POINTER.to_owned(),
        };
        RuntimeConfigError::ProfileClientNotAllowed {
            profile: profile.to_owned(),
            pointer,
        }
    }

    /// The clients the entries that list their clients name, together.
    fn listed_clients(&self) -> BTreeSet<&str> {
        self.authentication
            .oidc
            .issuers
            .iter()
            .filter_map(|(_, entry)| match &entry.core().allowed_clients {
                PackageClients::Listed(clients) => Some(clients),
                PackageClients::FromPackage | PackageClients::Unrestricted => None,
            })
            .flatten()
            .map(String::as_str)
            .collect()
    }

    /// The clients each token verifier admits, by issuer id, given the access
    /// profiles of the package this runtime serves. `from-package` is the
    /// sorted union of the profiles' requester clients and a list is the list.
    /// A client belongs to one issuer, so an entry that reads its clients
    /// from the package refuses every other entry's list naming a package
    /// client. Without such an entry, the lists together must cover every
    /// client a profile names, or the profile naming the missing client could
    /// never be reached. No verifier is handed an empty list, which it reads
    /// as "every client".
    pub fn admitted_clients(
        &self,
        profiles: &AccessProfiles,
    ) -> Result<BTreeMap<String, AdmittedClients>, RuntimeConfigError> {
        let package_clients = profiles.requester_clients();
        let issuers = &self.authentication.oidc.issuers;
        let mut admitted = BTreeMap::new();
        let mut from_package = None;
        for (id, entry) in issuers.iter() {
            let list = match &entry.core().allowed_clients {
                PackageClients::FromPackage => {
                    from_package = Some(id.as_str());
                    AdmittedClients::new(package_clients.clone())
                }
                PackageClients::Listed(listed) => AdmittedClients::new(listed.clone()),
                PackageClients::Unrestricted => None,
            };
            let list = list.ok_or_else(|| RuntimeConfigError::AllowedClientsRequired {
                issuer: id.as_str().to_owned(),
            })?;
            admitted.insert(id.as_str().to_owned(), list);
        }
        if from_package.is_some() {
            if let Some(conflict) = self
                .package_client_conflicts(&package_clients)
                .into_iter()
                .next()
            {
                return Err(conflict);
            }
        } else {
            let covered = self.listed_clients();
            if let Some(missing) = package_clients
                .iter()
                .find(|client| !covered.contains(client.as_str()))
            {
                return Err(self.profile_not_covered(
                    &profiles
                        .iter()
                        .find(|profile| profile.requester_clients.contains(missing))
                        .map_or_else(String::new, |profile| profile.id.clone()),
                ));
            }
        }
        Ok(admitted)
    }

    /// Every client a listing entry names that the package also names, while
    /// another entry reads its clients from the package. Each one points at
    /// the listing and relates to the entry that reads the package.
    fn package_client_conflicts(&self, package_clients: &[String]) -> Vec<RuntimeConfigError> {
        let issuers = &self.authentication.oidc.issuers;
        let Some((reading, _)) = issuers
            .iter()
            .find(|(_, entry)| entry.core().allowed_clients == PackageClients::FromPackage)
        else {
            return Vec::new();
        };
        let reading_pointer = pointer_to(&[
            "authentication",
            "oidc",
            "issuers",
            reading.as_str(),
            "allowedClients",
        ]);
        let mut conflicts = Vec::new();
        for (id, entry) in issuers.iter() {
            let PackageClients::Listed(listed) = &entry.core().allowed_clients else {
                continue;
            };
            for (index, _) in listed
                .iter()
                .enumerate()
                .filter(|(_, client)| package_clients.contains(client))
            {
                let mut diagnostic = Diagnostic::error(
                    "platform.oidc.client-in-two-issuers",
                    pointer_to(&[
                        "authentication",
                        "oidc",
                        "issuers",
                        id.as_str(),
                        "allowedClients",
                        &index.to_string(),
                    ]),
                    format!("the client is already admitted by the entry {reading}"),
                    "Admit each client through one issuer entry, so a client rule binds to one issuer.",
                );
                diagnostic.related.push(registry_platform_yaml::Related {
                    file: String::new(),
                    line: None,
                    column: None,
                    path: reading_pointer.clone(),
                    message: format!("the entry {reading} reads its clients from the package"),
                });
                conflicts.push(RuntimeConfigError::Resolved(Box::new(diagnostic)));
            }
        }
        conflicts
    }

    /// Run the rules about an entry's audience and client kinds again over
    /// the clients `from-package` resolved to, as the shared check runs them
    /// over a list.
    fn check_resolved_issuers(
        &self,
        admitted: &BTreeMap<String, AdmittedClients>,
        findings: &mut Vec<RuntimeConfigError>,
    ) {
        for (id, entry) in self.authentication.oidc.issuers.iter() {
            let core = entry.core();
            if core.allowed_clients != PackageClients::FromPackage {
                continue;
            }
            let clients = admitted[id.as_str()].as_slice();
            let base = ["authentication", "oidc", "issuers", id.as_str()];
            if core.access_token_type.get() == &AccessTokenType::Jwt
                && clients.contains(&core.provider.audience)
            {
                let mut segments = base.to_vec();
                segments.push("audience");
                findings.push(RuntimeConfigError::Resolved(Box::new(Diagnostic::error(
                    "platform.oidc.audience-is-a-client",
                    pointer_to(&segments),
                    "with accessTokenType JWT the audience is also one of the clients the package names",
                    "Use an audience that names this service and no client, so an ID token issued to a client is not read as an access token.",
                ))));
            }
            if let Some(kinds) = &core.client_actor_kinds {
                for client in
                    kinds.get().0.keys().filter(|client| {
                        !clients.iter().any(|admitted| admitted == client.as_str())
                    })
                {
                    let mut segments = base.to_vec();
                    segments.push("clientActorKinds");
                    segments.push(client.as_str());
                    findings.push(RuntimeConfigError::Resolved(Box::new(Diagnostic::error(
                        "platform.oidc.actor-kind-for-unadmitted-client",
                        pointer_to(&segments),
                        "clientActorKinds names a client the package does not name",
                        "Name only clients the package's access profiles name, or list the client in allowedClients.",
                    ))));
                }
            }
        }
    }

    /// Each connection must be for a provider the package declares, of the
    /// declared type, and an `http` connection must satisfy the package half
    /// it completes.
    fn check_providers(&self, loaded: &LoadedPackage, findings: &mut Vec<RuntimeConfigError>) {
        for (id, connection) in &self.providers {
            let Some(declared) = loaded.package.provider(id) else {
                findings.push(RuntimeConfigError::UndeclaredProvider {
                    provider: id.clone(),
                });
                continue;
            };
            if declared.kind != connection.kind() {
                findings.push(RuntimeConfigError::ProviderTypeMismatch {
                    provider: id.clone(),
                    declared: provider_kind_name(declared.kind),
                });
                continue;
            }
            let ProviderConnection::Http { settings } = connection else {
                continue;
            };
            let Some(source) = loaded.providers.get(id) else {
                findings.push(RuntimeConfigError::MissingProviderSource {
                    provider: id.clone(),
                });
                continue;
            };
            // The trust bundle itself is a secret, resolved at activation;
            // here only whether one is named matters.
            let trust = settings
                .tls_trust_profile
                .as_ref()
                .filter(|name| self.tls_trust_profiles.contains_key(*name))
                .map(|_| &[][..]);
            if settings.tls_trust_profile.is_some() && trust.is_none() {
                // check_provider_settings reports the undeclared profile.
                continue;
            }
            if let Err(error) = settings.check_connection(&source.package, trust) {
                let member = match &error {
                    HttpProviderError::Invalid { field, .. } => field,
                    HttpProviderError::Secret(_) | HttpProviderError::Script { .. } => "",
                };
                findings.push(RuntimeConfigError::Connection {
                    pointer: provider_pointer(id, member),
                    reason: error.to_string(),
                });
            }
        }
    }

    /// The entry `id` names. An id no entry carries reads as an empty set.
    fn issuer(&self, id: &str) -> Result<&IssuerConfig, RuntimeConfigError> {
        self.authentication
            .oidc
            .issuers
            .iter()
            .find_map(|(entry_id, entry)| (entry_id.as_str() == id).then_some(entry))
            .ok_or_else(|| RuntimeConfigError::from_issuer_set(&IssuerSetError::Empty))
    }

    /// Build the key source of the issuer entry `id` from its configured JWKS
    /// source.
    pub async fn jwks_fetcher(
        &self,
        id: &str,
        secrets: &SecretResolver,
    ) -> Result<std::sync::Arc<JwksFetcher>, RuntimeConfigError> {
        let provider = &self.issuer(id)?.core().provider;
        let document_field = format!("authentication.oidc.issuers.{id}.jwksSource.documentRef");
        IssuerNetworkPolicy::new(provider.issuer.as_str(), provider.allow_insecure_http)
            .map_err(|error| oidc_refusal(id, error))?;
        let fetcher = match &provider.jwks_source {
            source @ (OidcJwksSource::Discovery {} | OidcJwksSource::Uri { .. }) => {
                // A declared key endpoint is checked against the issuer
                // network policy now, as a discovered one is.
                let (discovery, policy) = fetch_discovery_for_issuer(
                    &OidcDiscoveryConfig {
                        issuer: provider.issuer.to_string(),
                        jwks_uri_override: source.uri().map(ToOwned::to_owned),
                        discovery_timeout: Duration::from_secs(5),
                        max_doc_bytes: 1024 * 1024,
                    },
                    provider.allow_insecure_http,
                )
                .await
                .map_err(|error| oidc_refusal(id, error))?;
                JwksFetcher::new_with_fetch_url_policy(
                    discovery.jwks_uri,
                    JwksFetcherConfig::defaults(),
                    policy,
                )
            }
            OidcJwksSource::Static { document_ref }
            | OidcJwksSource::TestIssuer { document_ref } => {
                let document = secrets
                    .resolve_public_document(document_ref)
                    .map_err(|error| RuntimeConfigError::OidcJwksSecret {
                        issuer: id.to_owned(),
                        message: describe_secret_failure(&document_field, document_ref, &error),
                    })?;
                let jwks = parse_static_jwks(document.expose_secret()).map_err(|error| {
                    match error {
                        // The document is the operator's own file, so its text names the
                        // rule it breaks and never a key value.
                        OidcError::StaticKeySet(refused) => RuntimeConfigError::OidcJwksSecret {
                            issuer: id.to_owned(),
                            message: format!(
                                "the document {document_field} names \
                                 is not a usable static key set: {refused}"
                            ),
                        },
                        _ => RuntimeConfigError::Oidc,
                    }
                })?;
                JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults())
            }
        };
        Ok(std::sync::Arc::new(fetcher))
    }

    /// The access-token verifier profile of the issuer entry `id`, over the
    /// clients `admitted` resolved for it.
    ///
    /// The entry's `accessTokenType` selects the token media type. An ID token
    /// is refused under either type.
    pub fn verifier_profile(
        &self,
        id: &str,
        admitted: &AdmittedClients,
    ) -> Result<TokenVerifierConfig, RuntimeConfigError> {
        let entry = self.issuer(id)?;
        TokenVerifierConfig::for_caller_issuer(
            entry.core(),
            vec![
                AccessTokenAlgorithm::RS256.to_jsonwebtoken(),
                AccessTokenAlgorithm::ES256.to_jsonwebtoken(),
            ],
            Some(admitted),
        )
        .map(|profile| profile.with_assertion_issuers(entry.assertion_issuers.clone()))
        .map_err(|_| RuntimeConfigError::AllowedClientsRequired {
            issuer: id.to_owned(),
        })
    }

    /// Every issuer entry as the authenticator takes it: its verifier
    /// profile over the clients resolved against `profiles`, its signing
    /// keys, and the caller kinds it declares.
    pub async fn issuer_sources(
        &self,
        secrets: &SecretResolver,
        profiles: &AccessProfiles,
    ) -> Result<Vec<IssuerSource>, RuntimeConfigError> {
        let admitted = self.admitted_clients(profiles)?;
        let mut sources = Vec::new();
        for (id, entry) in self.authentication.oidc.issuers.iter() {
            let id = id.as_str();
            sources.push(IssuerSource::new(
                id,
                self.verifier_profile(id, &admitted[id])?,
                self.jwks_fetcher(id, secrets).await?,
                DeclaredKinds::from_core(entry.core()).map_err(|_| {
                    RuntimeConfigError::Issuer(Box::new(Diagnostic::error(
                        "platform.oidc.actor-kind-twice",
                        pointer_to(&["authentication", "oidc", "issuers", id, "clientActorKinds"]),
                        "actorKind and clientActorKinds are both written",
                        "Declare one kind for the whole issuer with actorKind, or one per client with clientActorKinds.",
                    )))
                })?,
            ));
        }
        Ok(sources)
    }

    /// Build the secret resolver from the providers this document enables.
    pub fn secret_resolver(&self) -> Result<SecretResolver, RuntimeConfigError> {
        self.secret_providers
            .resolver(self.development_witness())
            .map_err(|_| RuntimeConfigError::InvalidSecretProviders)
    }
}

/// A database identity is non-empty text of at most 256 bytes, without
/// surrounding whitespace or control characters.
fn valid_database_id(database_id: &str) -> bool {
    !database_id.trim().is_empty()
        && database_id.trim() == database_id
        && database_id.len() <= 256
        && !database_id.chars().any(char::is_control)
}

/// An issuer that could not be initialized, carrying the remedy when the
/// issuer network policy refused it.
fn oidc_refusal(id: &str, error: OidcError) -> RuntimeConfigError {
    let Some(message) = error.policy_refusal() else {
        return RuntimeConfigError::Oidc;
    };
    let pointer = match error {
        OidcError::EndpointRefused {
            endpoint: OidcEndpoint::DeclaredJwks,
            ..
        } => pointer_to(&["authentication", "oidc", "issuers", id, "jwksSource", "uri"]),
        _ => pointer_to(&["authentication", "oidc", "issuers", id, "issuer"]),
    };
    RuntimeConfigError::OidcPolicy { pointer, message }
}

fn first(findings: Vec<RuntimeConfigError>) -> Result<(), RuntimeConfigError> {
    findings.into_iter().next().map_or(Ok(()), Err)
}

/// The JSON Pointer of the member these key segments name.
fn pointer_to(segments: &[&str]) -> String {
    segments
        .iter()
        .map(|segment| format!("/{}", escape_pointer_segment(segment)))
        .collect()
}

/// The JSON Pointer of `member`, a dotted path inside the connection of
/// provider `id`, or of the connection itself when `member` is empty.
fn provider_pointer(id: &str, member: &str) -> String {
    let mut segments = vec!["providers", id];
    segments.extend(member.split('.').filter(|segment| !segment.is_empty()));
    pointer_to(&segments)
}

/// A package refusal as a sentence: a digest pin that does not match names
/// the pin's own member, any other refusal names the package entry.
fn package_sentence(error: &PackageLoadError) -> String {
    if matches!(error.reason(), PackageLoadReason::DigestMismatch { .. }) {
        error.to_string()
    } else {
        format!("the Notifications package at {error}")
    }
}

/// The dotted spelling of a JSON Pointer, as refusals name members.
fn dotted(pointer: &str) -> String {
    pointer
        .split('/')
        .skip(1)
        .map(|segment| segment.replace("~1", "/").replace("~0", "~"))
        .collect::<Vec<_>>()
        .join(".")
}

/// The metrics listener binds a concrete private address on a non-zero port
/// and never shares the public listener's socket: sharing it would publish
/// the counters on the listener the public contract describes.
#[cfg(test)]
fn valid_metrics_listener(
    metrics: std::net::SocketAddr,
    exposure: ListenerNetworkExposure,
    listener: std::net::SocketAddr,
) -> bool {
    registry_platform_config::check_metrics_bind(metrics, exposure, &[("listener", listener)])
        .is_ok()
}

/// The package an offline check holds a runtime document's package rules
/// against.
#[derive(Clone, Copy, Debug)]
pub enum CheckedAgainst<'a> {
    /// The package `package.root` names, read and verified, its pinned
    /// digest included, as `notifications serve` reads it.
    NamedPackage,
    /// This package, or authoring project, in place of the one
    /// `package.root` names. `package.expectedDigest` is not compared with
    /// it, since a pin names a built package.
    Package(&'a LoadedPackage),
    /// No package: only the rules the document satisfies on its own.
    Nothing,
}

/// What an offline check of one runtime document found (CFG-CHECK-1).
#[derive(Debug)]
pub struct RuntimeCheck {
    /// Every finding, each naming the file as the path was given and each
    /// positioned at the member it concerns: the runtime document's, in file
    /// order, then those the package's authored files hold.
    pub diagnostics: Vec<Diagnostic>,
    /// The file, or the package it names, could not be read at all, as
    /// opposed to read and refused.
    pub unavailable: bool,
    /// The package `package.root` names, when the check read it.
    pub package: Option<LoadedPackage>,
    /// The runtime document and every package file the check read.
    pub files_checked: usize,
    check: RuntimeFileCheck<RuntimeConfig>,
}

impl RuntimeCheck {
    /// The decoded document, when the shared reader accepted it. A member
    /// the check left as an expression holds a stand-in.
    #[must_use]
    pub fn config(&self) -> Option<&RuntimeConfig> {
        self.check.loaded.as_ref().map(|loaded| &loaded.config)
    }

    /// Whether a member at, above, or below `pointer` holds an expression
    /// the check did not substitute, so its decoded value is a stand-in.
    #[must_use]
    pub fn defers_within(&self, pointer: &str) -> bool {
        self.check.defers_within(pointer)
    }

    /// The explicit production settings the document states, each with its
    /// position. A setting is never a finding: it records a choice the
    /// operator made on purpose.
    #[must_use]
    pub fn explicit_settings(&self) -> &[FoundExplicitSetting] {
        self.check
            .loaded
            .as_ref()
            .map_or(&[], |loaded| loaded.posture.explicit_settings())
    }
}

fn runtime_identifier_collision_diagnostics(
    check: &RuntimeFileCheck<RuntimeConfig>,
    config: &RuntimeConfig,
) -> Vec<Diagnostic> {
    fn collisions<T>(
        check: &RuntimeFileCheck<RuntimeConfig>,
        code: &str,
        pointer: &str,
        entries: &BTreeMap<String, T>,
    ) -> Vec<Diagnostic> {
        let ids = entries.keys().map(String::as_str).collect::<Vec<_>>();
        registry_platform_yaml::lookalike_local_id_pairs(ids.iter().copied())
            .into_iter()
            .map(|(first, second)| {
                let first_pointer = format!(
                    "{pointer}/{}",
                    escape_pointer_segment(ids[first])
                );
                let second_pointer = format!(
                    "{pointer}/{}",
                    escape_pointer_segment(ids[second])
                );
                let mut diagnostic = check.error_at_key(
                    NOTIFICATIONS_RUNTIME_KIND,
                    code,
                    &second_pointer,
                    format!(
                        "local identifiers `{}` and `{}` differ only by `-` versus `_`",
                        ids[first], ids[second]
                    ),
                    "Rename one identifier so the two definitions remain distinct after separator normalization.",
                );
                check.add_related_key(
                    &mut diagnostic,
                    &first_pointer,
                    format!("the other definition is `{}`", ids[first]),
                );
                diagnostic
            })
            .collect()
    }

    let mut diagnostics = collisions(
        check,
        "notifications.runtime.provider-id-collision",
        "/providers",
        &config.providers,
    );
    diagnostics.extend(collisions(
        check,
        "notifications.runtime.tls-trust-profile-id-collision",
        "/tlsTrustProfiles",
        &config.tls_trust_profiles,
    ));
    diagnostics
}

/// Check the runtime document at the absolute `path` as `notifications serve`
/// reads it, with no database, network, or secret material, and report
/// every rule it breaks. The rules about the package it serves run against
/// the package `against` selects.
///
/// With `substitute` set, `${NAME}` expressions are filled from the process
/// environment and every value is checked. Without it, each expression is
/// checked by syntax and position only, and a rule that reads its value is
/// left out.
#[must_use]
pub fn check_runtime_file(
    path: &Path,
    against: CheckedAgainst<'_>,
    substitute: bool,
    declared: DeclaredPosture,
) -> RuntimeCheck {
    let check = RuntimeConfig::loader(declared).check_offline::<RuntimeConfig>(
        path,
        substitute,
        stand_in_for,
    );
    let mut diagnostics = Vec::new();
    let mut unavailable = check.unavailable;
    let mut named = None;
    let mut refused_package = Report::default();
    if let Some(loaded) = &check.loaded {
        let config = &loaded.config;
        let mut findings = Vec::new();
        let package = match against {
            CheckedAgainst::Package(package) => Some(package),
            CheckedAgainst::Nothing => None,
            CheckedAgainst::NamedPackage if check.defers_within("/package") => None,
            CheckedAgainst::NamedPackage => match load_runtime_package(&config.package) {
                Ok(package) => Some(&*named.insert(package)),
                Err(error) => {
                    unavailable |= error.is_read_failure();
                    if let Some(report) = error.report() {
                        refused_package = report.clone();
                    } else {
                        findings.push(RuntimeConfigError::Package(error));
                    }
                    None
                }
            },
        };
        findings.extend(config.findings(package));
        diagnostics.extend(
            findings
                .iter()
                .filter(|finding| !finding.is_identifier_collision())
                .filter(|finding| !finding.is_shared_issuer_rule())
                .filter(|finding| !reads_deferred_value(&check, config, finding))
                .map(|finding| positioned(&check, finding)),
        );
        diagnostics.extend(runtime_identifier_collision_diagnostics(&check, config));
        diagnostics.extend(config.authentication.oidc.issuers.check_file(
            ISSUERS_POINTER,
            &check,
            NOTIFICATIONS_RUNTIME_KIND,
        ));
    }
    let runtime_report = check.report_with(NOTIFICATIONS_RUNTIME_KIND, diagnostics);
    let mut diagnostics = runtime_report.into_diagnostics();
    let mut files_checked = 1 + refused_package.files_checked().unwrap_or(0);
    diagnostics.extend(refused_package.into_diagnostics());
    let given = match against {
        CheckedAgainst::Package(package) => Some(package),
        CheckedAgainst::NamedPackage | CheckedAgainst::Nothing => None,
    };
    if let Some(package) = named.as_ref().or(given) {
        diagnostics.extend_from_slice(package.warnings().diagnostics());
        files_checked += package.warnings().files_checked().unwrap_or(0);
    }
    RuntimeCheck {
        diagnostics,
        unavailable,
        package: named,
        files_checked,
        check,
    }
}

/// The report `notifications serve` prints when it refuses the runtime document
/// at `path` with `error`: the shared loader's diagnostics, every
/// diagnostic the package's authored files hold, or every rule the document
/// breaks, each at its position. `None` for a refusal of a dependency, or of
/// a package that could not be read, which its message alone describes.
#[must_use]
pub fn startup_report(
    path: &Path,
    error: &RuntimeConfigError,
    declared: DeclaredPosture,
) -> Option<Report> {
    match error {
        RuntimeConfigError::Load(error) => {
            return Some(Report::new(error.diagnostics().to_vec()));
        }
        RuntimeConfigError::Package(error) => return error.report().cloned(),
        _ => {}
    }
    if !error.in_file() {
        return None;
    }
    let check =
        RuntimeConfig::loader(declared).check_offline::<RuntimeConfig>(path, true, stand_in_for);
    let config = &check.loaded.as_ref()?.config;
    let package = load_runtime_package(&config.package).ok();
    let mut diagnostics: Vec<Diagnostic> = config
        .findings(package.as_ref())
        .iter()
        .filter(|finding| !finding.is_identifier_collision())
        .filter(|finding| !finding.is_shared_issuer_rule())
        .map(|finding| positioned(&check, finding))
        .collect();
    diagnostics.extend(runtime_identifier_collision_diagnostics(&check, config));
    diagnostics.extend(config.authentication.oidc.issuers.check_file(
        ISSUERS_POINTER,
        &check,
        NOTIFICATIONS_RUNTIME_KIND,
    ));
    let report = check.report_with(NOTIFICATIONS_RUNTIME_KIND, diagnostics);
    (!report.is_empty()).then_some(report)
}

/// `finding` at the value of its member, or, for a member that is absent, at
/// the nearest mapping above it that is present.
fn positioned(check: &RuntimeFileCheck<RuntimeConfig>, finding: &RuntimeConfigError) -> Diagnostic {
    let pointer = finding.pointer();
    let mut diagnostic = check.error_at(
        NOTIFICATIONS_RUNTIME_KIND,
        finding.code(),
        &pointer,
        finding.to_string(),
        finding.suggested_action(),
    );
    if let RuntimeConfigError::Resolved(resolved) = finding {
        for related in &resolved.related {
            check.add_related_at(&mut diagnostic, &related.path, related.message.clone());
        }
    }
    let mut located = pointer.as_str();
    while diagnostic
        .source
        .as_ref()
        .is_some_and(|source| source.line.is_none())
        && !located.is_empty()
    {
        located = &located[..located.rfind('/').unwrap_or(0)];
        diagnostic.source = check
            .error_at(NOTIFICATIONS_RUNTIME_KIND, "", located, "", "")
            .source;
    }
    diagnostic
}

/// Whether `finding` reads the value of a member the check left as an
/// expression, so the stand-in, not the operator's value, decided it.
fn reads_deferred_value(
    check: &RuntimeFileCheck<RuntimeConfig>,
    config: &RuntimeConfig,
    finding: &RuntimeConfigError,
) -> bool {
    let pointer = finding.pointer();
    // The coverage of the profiles points at the set of entries, which the
    // lists of clients decide, not the members beside them.
    let at_pointer = !matches!(finding, RuntimeConfigError::ProfileClientNotAllowed { .. })
        && check.defers_within(&pointer);
    let reads: Vec<String> = match finding {
        RuntimeConfigError::InvalidListener => vec!["/listener".to_owned()],
        RuntimeConfigError::InvalidMetricsListener(_) => {
            vec!["/metricsListener/networkExposure".to_owned()]
        }
        RuntimeConfigError::MetricsListenerSharesSocket(_) => vec!["/listener/bind".to_owned()],
        RuntimeConfigError::Block(error) if error.field().starts_with("authentication.oidc.") => {
            vec!["/listener/tlsTermination".to_owned()]
        }
        RuntimeConfigError::RelativeOperatedPath(_)
        | RuntimeConfigError::InvalidAuditDestination(_) => vec!["/audit".to_owned()],
        // A rule about the clients reads the lists of clients, not the other
        // members of the entries.
        RuntimeConfigError::AllowedClientsRequired { issuer } => {
            vec![allowed_clients_pointer(issuer)]
        }
        RuntimeConfigError::AssertionIssuerClientNotAllowed { issuer, .. } => {
            vec![allowed_clients_pointer(issuer)]
        }
        RuntimeConfigError::ProfileClientNotAllowed { .. } | RuntimeConfigError::Resolved(_) => {
            config
                .authentication
                .oidc
                .issuers
                .iter()
                .map(|(id, _)| allowed_clients_pointer(id.as_str()))
                .collect()
        }
        // A connection rule reads several members of its provider, and the
        // listener's termination decides whether development transport is
        // accepted.
        RuntimeConfigError::Connection { .. }
        | RuntimeConfigError::UndeclaredTrustProfile { .. } => {
            let root: String = pointer.split('/').take(3).collect::<Vec<_>>().join("/");
            vec![root, "/listener/tlsTermination".to_owned()]
        }
        _ => Vec::new(),
    };
    at_pointer || reads.iter().any(|pointer| check.defers_within(pointer))
}

/// The member holding the clients an issuer entry admits.
fn allowed_clients_pointer(issuer: &str) -> String {
    pointer_to(&[
        "authentication",
        "oidc",
        "issuers",
        issuer,
        "allowedClients",
    ])
}

/// A value for an expression the offline check does not substitute, chosen
/// so the member it fills decodes and passes the rules about its value.
fn stand_in_for(pointer: &str) -> &'static str {
    let segments: Vec<&str> = pointer.split('/').skip(1).collect();
    match segments.as_slice() {
        ["listener", "bind"] => DEFAULT_LISTENER_BIND,
        ["listener", "tlsTermination"] => "loopback-plaintext",
        ["listener", "networkExposure"] => "private-address",
        ["metricsListener", "bind"] => "127.0.0.1:9107",
        ["metricsListener", "networkExposure"] => "private-address",
        ["audit", "destination"] => "file",
        ["package", "root"] | ["audit", "path"] | ["secretProviders", "file", "root"] => {
            "/deferred"
        }
        ["package", "expectedDigest"] => {
            "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        }
        ["authentication", "callContext", "jwksSource", "type"] => "static",
        ["authentication", "callContext", "trustDomain"]
        | ["authentication", "oidc", "issuers", _, "issuer"]
        | ["authentication", "oidc", "issuers", _, "jwksSource", "uri"]
        | ["providers", _, "authentication", "tokenEndpoint"] => "https://deferred.invalid",
        ["providers", _, "baseUrl"] => "https://deferred.invalid/",
        ["providers", _, "callbackVerifier", "url"] => "https://deferred.invalid/deferred",
        ["providers", _, "tls"] => "starttls",
        _ => DEFAULT_STAND_IN,
    }
}

/// Why the runtime document, or the package it names, was refused. Every
/// message names the member and never a configured value.
#[derive(Debug, Error)]
pub enum RuntimeConfigError {
    #[error("identity.databaseId is required; add identity.databaseId with the logical id of the database this deployment owns")]
    MissingIdentity,
    #[error("identity.databaseId must be non-empty, at most 256 bytes, without surrounding whitespace or control characters")]
    InvalidIdentity,
    #[error("providers contains identifiers that differ only by `-` versus `_`")]
    ProviderIdCollision,
    #[error("tlsTrustProfiles contains identifiers that differ only by `-` versus `_`")]
    TlsTrustProfileIdCollision,
    #[error(transparent)]
    Load(#[from] registry_platform_config::RuntimeConfigError),
    #[error(transparent)]
    Block(#[from] ConfigBlockError),
    #[error("{error}")]
    BindingSecret {
        pointer: String,
        #[source]
        error: ConfigBlockError,
    },
    #[error("{0}")]
    InvalidAuditDestination(AuditDestinationError),
    #[error("the operated runtime path {0} must be absolute")]
    RelativeOperatedPath(&'static str),
    #[error("secretProviders must explicitly enable file, environment, or both")]
    InvalidSecretProviders,
    #[error("listener is not valid for its declared TLS termination and network exposure")]
    InvalidListener,
    #[error("metricsListener.bind is refused: {0}")]
    InvalidMetricsListener(MetricsBindError),
    /// The same refusal as `InvalidMetricsListener`, for a metrics bind that
    /// is acceptable alone but shares the listener's socket. It is separate so
    /// the offline check can defer it while the listener bind is an expression.
    #[error("metricsListener.bind is refused: {0}")]
    MetricsListenerSharesSocket(MetricsBindError),
    /// A problem in the set of issuer entries that the shared check reports.
    #[error("{}", .0.message)]
    Issuer(Box<Diagnostic>),
    /// A rule about the issuer entries that needs the clients the package
    /// names, so it runs once those are resolved.
    #[error("{}", .0.message)]
    Resolved(Box<Diagnostic>),
    #[error(
        "authentication.oidc.issuers.{issuer}.allowedClients must be from-package or list at least one non-empty client identifier; unrestricted reaches no access profile"
    )]
    AllowedClientsRequired { issuer: String },
    #[error("{} must list at least one issuer", dotted(.pointer))]
    EmptyAssertionIssuers { pointer: String },
    #[error("{} names a client its issuer entry does not admit", dotted(.pointer))]
    AssertionIssuerClientNotAllowed { issuer: String, pointer: String },
    #[error(
        "database.runtimeUrlRef and database.migrationUrlRef must be non-empty secret references"
    )]
    InvalidDatabaseReference,
    #[error(transparent)]
    DatabaseTransport(DatabaseTransportError),
    #[error("retention.recordRetentionDays must be at least retention.payloadRetentionDays")]
    RecordRetentionShorterThanPayload,
    #[error(
        "retention.receiptRetentionDays must be at most \
         retention.recordRetentionDays"
    )]
    ReceiptRetentionLongerThanRecord,
    #[error("tlsTrustProfiles declares more than {MAXIMUM_TLS_TRUST_PROFILES} profiles")]
    TooManyTlsTrustProfiles,
    #[error(
        "providers.{provider}.tlsTrustProfile names a profile tlsTrustProfiles does not declare"
    )]
    UndeclaredTrustProfile { provider: String },
    #[error("{} is refused: {reason}", dotted(.pointer))]
    Connection { pointer: String, reason: String },
    #[error("{}", package_sentence(.0))]
    Package(#[source] PackageLoadError),
    #[error(
        "access profile {profile} names a requester client \
         that no entry under authentication.oidc.issuers admits"
    )]
    ProfileClientNotAllowed { profile: String, pointer: String },
    #[error("providers.{provider} names a provider the package does not declare")]
    UndeclaredProvider { provider: String },
    #[error("providers.{provider} has a type other than the package declares, {declared}")]
    ProviderTypeMismatch {
        provider: String,
        declared: &'static str,
    },
    #[error(
        "providers.{provider} completes an http provider the package ships no provider.yaml for"
    )]
    MissingProviderSource { provider: String },
    #[error("the OIDC issuer could not be initialized")]
    Oidc,
    /// The issuer network policy refused the issuer or a configured key
    /// endpoint. The text names the endpoint and the remedy, never the
    /// address.
    #[error("{pointer}: the OIDC issuer could not be initialized: {message}")]
    OidcPolicy { pointer: String, message: String },
    #[error("the static OIDC signing keys could not be loaded: {message}")]
    OidcJwksSecret { issuer: String, message: String },
    #[error("authentication.callContext.jwksSource.documentRef must name Session's public ES256 key set: {0}")]
    CallContext(#[from] CallContextVerifierConfigError),
}

/// The package refusal that a pinned digest decides.
const PACKAGE_EXPECTED_DIGEST: &str = "package.expectedDigest";

/// The fix for a refused package.
const REBUILD_PACKAGE: &str =
    "Correct the project as `notificationsctl check PROJECT` reports, then rebuild the package with `notificationsctl package` and point package.root at it.";

/// The fix when nothing usable exists at `package.root`.
const BUILD_PACKAGE: &str =
    "Build the package with `notificationsctl package PROJECT --output DIRECTORY`, then point package.root at DIRECTORY.";

impl RuntimeConfigError {
    fn is_identifier_collision(&self) -> bool {
        matches!(
            self,
            Self::ProviderIdCollision | Self::TlsTrustProfileIdCollision
        )
    }

    /// The JSON Pointer, in the runtime document, of the member this refusal
    /// concerns. A member that is absent is located by the mapping that
    /// lacks it when the refusal is positioned.
    #[must_use]
    pub fn pointer(&self) -> String {
        match self {
            Self::Load(error) => error.deciding_diagnostic().path.clone(),
            Self::BindingSecret { pointer, .. }
            | Self::OidcPolicy { pointer, .. }
            | Self::EmptyAssertionIssuers { pointer }
            | Self::AssertionIssuerClientNotAllowed { pointer, .. }
            | Self::Connection { pointer, .. } => pointer.clone(),
            Self::Block(error) => pointer_to(&error.field().split('.').collect::<Vec<_>>()),
            Self::MissingIdentity => "/identity".to_owned(),
            Self::InvalidIdentity => "/identity/databaseId".to_owned(),
            Self::ProviderIdCollision => "/providers".to_owned(),
            Self::TlsTrustProfileIdCollision => "/tlsTrustProfiles".to_owned(),
            Self::InvalidAuditDestination(error) => error.pointer(),
            Self::RelativeOperatedPath(path) => pointer_to(&path.split('.').collect::<Vec<_>>()),
            Self::InvalidSecretProviders => "/secretProviders".to_owned(),
            Self::InvalidListener => "/listener".to_owned(),
            Self::InvalidMetricsListener(_) | Self::MetricsListenerSharesSocket(_) => {
                "/metricsListener/bind".to_owned()
            }
            Self::Issuer(diagnostic) | Self::Resolved(diagnostic) => diagnostic.path.clone(),
            Self::AllowedClientsRequired { issuer } => pointer_to(&[
                "authentication",
                "oidc",
                "issuers",
                issuer,
                "allowedClients",
            ]),
            Self::ProfileClientNotAllowed { pointer, .. } => pointer.clone(),
            Self::InvalidDatabaseReference => "/database".to_owned(),
            Self::DatabaseTransport(error) => error.database_pointer().to_owned(),
            Self::RecordRetentionShorterThanPayload => "/retention/recordRetentionDays".to_owned(),
            Self::ReceiptRetentionLongerThanRecord => "/retention/receiptRetentionDays".to_owned(),
            Self::TooManyTlsTrustProfiles => "/tlsTrustProfiles".to_owned(),
            Self::UndeclaredTrustProfile { provider } => {
                provider_pointer(provider, "tlsTrustProfile")
            }
            Self::UndeclaredProvider { provider } | Self::MissingProviderSource { provider } => {
                provider_pointer(provider, "")
            }
            Self::ProviderTypeMismatch { provider, .. } => provider_pointer(provider, "type"),
            Self::Package(error) if error.path() == PACKAGE_EXPECTED_DIGEST => {
                "/package/expectedDigest".to_owned()
            }
            Self::Package(_) => "/package/root".to_owned(),
            Self::Oidc => "/authentication/oidc".to_owned(),
            Self::CallContext(_) => "/authentication/callContext/jwksSource/documentRef".to_owned(),
            Self::OidcJwksSecret { issuer, .. } => pointer_to(&[
                "authentication",
                "oidc",
                "issuers",
                issuer,
                "jwksSource",
                "documentRef",
            ]),
        }
    }

    /// The diagnostic code of this refusal.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::Load(error) => &error.deciding_diagnostic().code,
            Self::Block(error) | Self::BindingSecret { error, .. } => block_finding(error).0,
            Self::MissingIdentity => "notifications.runtime.missing-identity",
            Self::InvalidIdentity => "notifications.runtime.invalid-database-id",
            Self::ProviderIdCollision => "notifications.runtime.provider-id-collision",
            Self::TlsTrustProfileIdCollision => {
                "notifications.runtime.tls-trust-profile-id-collision"
            }
            Self::InvalidAuditDestination(_) => "notifications.runtime.invalid-audit",
            Self::RelativeOperatedPath(_) => "notifications.runtime.relative-path",
            Self::InvalidSecretProviders => "notifications.runtime.unusable-secret-providers",
            Self::InvalidListener => "notifications.runtime.invalid-listener",
            Self::InvalidMetricsListener(_) | Self::MetricsListenerSharesSocket(_) => {
                "notifications.runtime.invalid-metrics-listener"
            }
            Self::Issuer(diagnostic) | Self::Resolved(diagnostic) => &diagnostic.code,
            Self::AllowedClientsRequired { .. } => "notifications.runtime.allowed-clients-required",
            Self::EmptyAssertionIssuers { .. } => "notifications.runtime.empty-assertion-issuers",
            Self::AssertionIssuerClientNotAllowed { .. } => {
                "notifications.runtime.assertion-issuer-client-not-allowed"
            }
            Self::InvalidDatabaseReference => "notifications.runtime.invalid-database-reference",
            Self::DatabaseTransport(error) => error.code(),
            Self::RecordRetentionShorterThanPayload => {
                "notifications.runtime.record-retention-shorter-than-payload"
            }
            Self::ReceiptRetentionLongerThanRecord => {
                "notifications.runtime.receipt-retention-longer-than-record"
            }
            Self::TooManyTlsTrustProfiles => "notifications.runtime.too-many-tls-trust-profiles",
            Self::UndeclaredTrustProfile { .. } => {
                "notifications.runtime.undeclared-tls-trust-profile"
            }
            Self::Connection { .. } => "notifications.runtime.invalid-provider-connection",
            Self::Package(error) if error.path() == PACKAGE_EXPECTED_DIGEST => {
                "notifications.package.digest-mismatch"
            }
            Self::Package(_) => "notifications.package.invalid",
            Self::ProfileClientNotAllowed { .. } => {
                "notifications.runtime.profile-client-not-allowed"
            }
            Self::UndeclaredProvider { .. } => "notifications.runtime.undeclared-provider",
            Self::ProviderTypeMismatch { .. } => "notifications.runtime.provider-type-mismatch",
            Self::MissingProviderSource { .. } => "notifications.package.missing-provider-source",
            Self::Oidc | Self::OidcPolicy { .. } => "notifications.runtime-dependency.unavailable",
            Self::OidcJwksSecret { .. } | Self::CallContext(_) => {
                "notifications.runtime.unreadable-jwks-secret"
            }
        }
    }

    /// What the operator does to clear this refusal.
    #[must_use]
    pub fn suggested_action(&self) -> String {
        let action = match self {
            Self::Load(error) => return error.deciding_diagnostic().suggested_action.clone(),
            Self::Block(error) | Self::BindingSecret { error, .. } => block_finding(error).1,
            Self::MissingIdentity => {
                "Add `identity: {databaseId: notifications-production}` with a logical id chosen for this deployment."
            }
            Self::InvalidIdentity => {
                "Write identity.databaseId as at most 256 bytes without surrounding whitespace or control characters."
            }
            Self::ProviderIdCollision => {
                "Rename one provider identifier so the definitions remain distinct after separator normalization."
            }
            Self::TlsTrustProfileIdCollision => {
                "Rename one TLS trust profile identifier so the definitions remain distinct after separator normalization."
            }
            Self::InvalidAuditDestination(error) => error.suggested_action(),
            Self::RelativeOperatedPath(path) => {
                return format!("Write {path} as an absolute path.");
            }
            Self::InvalidSecretProviders => {
                "Make the directory secretProviders.file.root names readable, or enable only secretProviders.environment."
            }
            Self::InvalidListener => {
                "Bind to a loopback address under loopback-plaintext; under operator-controlled-upstream bind to a loopback or private address, or to the unspecified address only with networkExposure: container-private."
            }
            Self::InvalidMetricsListener(cause) | Self::MetricsListenerSharesSocket(cause) => {
                return cause.remedy("metricsListener.networkExposure");
            }
            Self::Issuer(diagnostic) | Self::Resolved(diagnostic) => {
                return diagnostic.suggested_action.clone();
            }
            Self::AllowedClientsRequired { issuer } => {
                return format!(
                    "Write authentication.oidc.issuers.{issuer}.allowedClients as from-package, or list the clients this issuer admits."
                );
            }
            Self::EmptyAssertionIssuers { .. } => {
                "List the issuers this client may exchange a subject token from, or remove the client from assertionIssuers."
            }
            Self::AssertionIssuerClientNotAllowed { .. } => {
                "Add the client to the allowedClients of its issuer entry, or remove it from assertionIssuers."
            }
            Self::InvalidDatabaseReference => {
                "Write database.runtimeUrlRef and database.migrationUrlRef as secret references."
            }
            Self::DatabaseTransport(error) => error.suggested_action(),
            Self::RecordRetentionShorterThanPayload => {
                "Raise retention.recordRetentionDays to at least retention.payloadRetentionDays."
            }
            Self::ReceiptRetentionLongerThanRecord => {
                "Lower retention.receiptRetentionDays to at most retention.recordRetentionDays."
            }
            Self::TooManyTlsTrustProfiles => {
                "Declare at most 64 profiles under tlsTrustProfiles, removing those no provider names."
            }
            Self::UndeclaredTrustProfile { .. } => {
                "Declare the profile under tlsTrustProfiles, or name one that is declared."
            }
            Self::Connection { .. } => {
                "Correct the provider connection member so it meets the rule the message names."
            }
            Self::Package(error) if error.path() == PACKAGE_EXPECTED_DIGEST => {
                "Recover the pinned package. To replace it, verify the approved replacement and its digest before updating package.expectedDigest."
            }
            Self::Package(error) if error.is_root_invalid() => BUILD_PACKAGE,
            Self::Package(_) => REBUILD_PACKAGE,
            Self::ProfileClientNotAllowed { .. } => {
                "Add every requester client the package's access profiles name to the allowedClients of an entry under authentication.oidc.issuers, or write from-package on one entry."
            }
            Self::UndeclaredProvider { .. } => {
                "Remove the connection, or declare the provider in the package and rebuild it with `notificationsctl package`."
            }
            Self::ProviderTypeMismatch { .. } => {
                "Write the connection's type as the package declares it."
            }
            Self::MissingProviderSource { .. } => REBUILD_PACKAGE,
            Self::Oidc => {
                "Restore access to the configured OIDC issuer or mounted JWKS, then retry."
            }
            Self::OidcPolicy { .. } => {
                "Correct the issuer or jwksSource.uri of the authentication.oidc.issuers entry as the refusal says, then retry."
            }
            Self::CallContext(_) => {
                "Make Session's public ES256 JWKS readable at authentication.callContext.jwksSource.documentRef."
            }
            Self::OidcJwksSecret { issuer, .. } => {
                return format!(
                    "Make the secret authentication.oidc.issuers.{issuer}.jwksSource.documentRef names readable and hold a JWKS document."
                );
            }
        };
        action.to_owned()
    }

    /// The refusal for an issuer set the authenticator could not build. The
    /// shared check refuses these documents at load, so the code is the one
    /// that check gives.
    #[must_use]
    pub fn from_issuer_set(error: &IssuerSetError) -> Self {
        let (code, pointer, action) = match error {
            IssuerSetError::DuplicateIss { second, .. } => (
                "platform.oidc.duplicate-issuer",
                pointer_to(&["authentication", "oidc", "issuers", second, "issuer"]),
                "Give each entry its own issuer. A token is matched to one entry by its exact issuer.",
            ),
            // The runtime reads the platform's own claim names, so these are
            // never invalid.
            IssuerSetError::InvalidClaimNames => return Self::Oidc,
            IssuerSetError::Empty => (
                "platform.oidc.no-issuer",
                ISSUERS_POINTER.to_owned(),
                "Write at least one entry under authentication.oidc.issuers.",
            ),
        };
        Self::Issuer(Box::new(Diagnostic::error(
            code,
            pointer,
            error.to_string(),
            action,
        )))
    }

    /// Whether this refusal is a rule the runtime document itself breaks,
    /// which an offline check reports at its position in the file. A
    /// refusal of the package, of an unreachable dependency, or one the
    /// shared loader already positioned is not.
    #[must_use]
    pub fn in_file(&self) -> bool {
        !matches!(
            self,
            Self::Load(_)
                | Self::Package(_)
                | Self::MissingProviderSource { .. }
                | Self::InvalidSecretProviders
                | Self::Oidc
                | Self::OidcPolicy { .. }
                | Self::CallContext(_)
                | Self::OidcJwksSecret { .. }
        )
    }

    /// Whether the shared issuer-set check reported this refusal, which an
    /// offline check reports through [`CallerIssuers::check_file`] so each
    /// diagnostic carries its position and the entry it involves.
    fn is_shared_issuer_rule(&self) -> bool {
        matches!(self, Self::Issuer(_))
    }
}

/// The code and fix of a shared block refusal.
fn block_finding(error: &ConfigBlockError) -> (&'static str, &'static str) {
    match error.kind() {
        ConfigBlockErrorKind::RelativePath => (
            "notifications.runtime.relative-path",
            "Write the path as an absolute path without `.` or `..` segments.",
        ),
        ConfigBlockErrorKind::NoSecretProvider => (
            "notifications.runtime.no-secret-provider",
            "Enable secretProviders.file, secretProviders.environment, or both.",
        ),
        ConfigBlockErrorKind::InvalidSecretReference => (
            "notifications.runtime.invalid-secret-reference",
            "Write the reference as secret:env/NAME or secret:file/name.",
        ),
        ConfigBlockErrorKind::SecretProviderDisabled => (
            "notifications.runtime.secret-provider-disabled",
            if error.field() == CALL_CONTEXT_DOCUMENT_REF {
                "Set secretProviders.file.root to the absolute path of the directory containing Session's mounted public JWKS."
            } else {
                "Enable the provider the reference names under secretProviders, or reference an enabled one."
            },
        ),
        ConfigBlockErrorKind::Empty => ("notifications.runtime.empty-value", "Give the member a value."),
        ConfigBlockErrorKind::InvalidDigest => (
            "notifications.runtime.invalid-digest",
            "Restore the pinned sha256: digest in package.expectedDigest. For a replacement, verify the approved package and its digest before updating the pin.",
        ),
        ConfigBlockErrorKind::InvalidUri => (
            "notifications.runtime.invalid-uri",
            "Write an absolute https URL without credentials, query, or fragment.",
        ),
        ConfigBlockErrorKind::InvalidAudience => (
            "notifications.runtime.invalid-audience",
            "Write the audience as non-empty text without control characters, within the bound the message names.",
        ),
        ConfigBlockErrorKind::InvalidAssertionIssuers => (
            "notifications.runtime.invalid-assertion-issuers",
            "Keep assertionIssuers within the bounds the message names, with non-empty clients and issuers and no issuer repeated for one client.",
        ),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
    )]
    use super::*;
    use registry_platform_yaml::{Severity, MAXIMUM_DIAGNOSTICS_PER_FILE};
    use serde_json::{json, Value};
    use std::collections::BTreeSet;

    /// The starter package's manifest, as a value a test may change.
    pub(crate) fn package_value() -> Value {
        let text =
            std::fs::read_to_string(crate::package::tests::starter_root().join(PACKAGE_FILE))
                .unwrap();
        serde_norway::from_str(&text).unwrap()
    }

    pub(crate) fn runtime_value(root: &Path) -> Value {
        json!({
            "apiVersion": NOTIFICATIONS_RUNTIME_API_VERSION,
            "kind": NOTIFICATIONS_RUNTIME_KIND,
        "identity": {"databaseId": "notifications-test"},
            "package": {"root": root.join("package")},
            "listener": {"bind": "127.0.0.1:8107", "tlsTermination": "development-loopback"},
            "secretProviders": {"file": {"root": root.join("secrets")}, "environment": {}},
            "database": {
                "runtimeUrlRef": "secret:env/NOTIFICATIONS_RUNTIME_URL",
                "migrationUrlRef": "secret:env/NOTIFICATIONS_MIGRATION_URL"
            },
            "authentication": {"oidc": {"issuers": {"main": {
                "issuer": "https://identity.example.test",
                "audience": "urn:example:notifications",
                "allowedClients": ["case-system", "operations-console"]
            }}}},
            "audit": {"path": root.join("audit"), "retentionDays": 90, "hashKeyRef": "secret:file/audit-hash-key"}
        })
    }

    /// Write the starter templates, `package` as the manifest, and a runtime
    /// document under `root`, returning the runtime document's path.
    pub(crate) fn write_project(root: &Path, runtime: &Value, package: &Value) -> PathBuf {
        let package_root = root.join("package");
        crate::package::tests::copy_starter(&package_root);
        std::fs::write(
            package_root.join(PACKAGE_FILE),
            serde_norway::to_string(package).unwrap(),
        )
        .unwrap();
        let _ = std::fs::remove_file(package_root.join(registry_platform_config::SUM_FILE));
        let _ = std::fs::remove_file(package_root.join(registry_platform_config::REVISION_FILE));
        registry_platform_config::write_sum_file(
            &package_root,
            None,
            &crate::package::package_limits(),
            crate::package::PACKAGE_COMMAND,
        )
        .unwrap();
        let path = root.join("runtime.yaml");
        std::fs::write(&path, serde_norway::to_string(runtime).unwrap()).unwrap();
        std::fs::canonicalize(path).unwrap()
    }

    #[cfg(unix)]
    fn write_ownership_test_runtime(directory: &Path) -> PathBuf {
        let path = directory.join("runtime.yaml");
        std::fs::write(
            &path,
            format!(
                "apiVersion: {NOTIFICATIONS_RUNTIME_API_VERSION}\nkind: {NOTIFICATIONS_RUNTIME_KIND}\n"
            ),
        )
        .unwrap();
        path
    }

    #[cfg(unix)]
    fn assert_unsafe_runtime(error: registry_platform_config::RuntimeConfigError) {
        let diagnostic = error.deciding_diagnostic();
        assert_eq!(diagnostic.code, "platform.runtime-config.unsafe-file");
        assert!(diagnostic.message.contains("is writable by its group"));
        assert!(diagnostic.suggested_action.contains("chmod g-w "));
    }

    #[cfg(unix)]
    #[test]
    fn runtime_loader_accepts_an_owner_writable_file_in_a_private_directory() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let path = write_ownership_test_runtime(directory.path());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        RuntimeConfig::loader(DEFAULT_POSTURE)
            .load::<serde_json::Value>(&path)
            .expect("an owner-writable runtime in a private directory loads");
    }

    #[cfg(unix)]
    #[test]
    fn runtime_loader_refuses_a_group_writable_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let path = write_ownership_test_runtime(directory.path());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        let result = RuntimeConfig::loader(DEFAULT_POSTURE).load::<serde_json::Value>(&path);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        assert_unsafe_runtime(result.expect_err("a group-writable runtime is refused"));
    }

    #[cfg(unix)]
    #[test]
    fn runtime_loader_refuses_a_group_writable_ancestor() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let writable = directory.path().join("writable");
        std::fs::create_dir(&writable).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o770)).unwrap();
        let path = write_ownership_test_runtime(&writable);
        let result = RuntimeConfig::loader(DEFAULT_POSTURE).load::<serde_json::Value>(&path);
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_unsafe_runtime(
            result.expect_err("a runtime below a group-writable directory is refused"),
        );
    }

    /// Load a runtime whose static key source names `document`, and build the
    /// key source from it.
    #[cfg(unix)]
    async fn static_key_source(document: &str) -> Result<(), RuntimeConfigError> {
        static_key_source_with_mode(document, 0o600).await
    }

    /// [`static_key_source`] with the key set file at `mode`.
    #[cfg(unix)]
    async fn static_key_source_with_mode(
        document: &str,
        mode: u32,
    ) -> Result<(), RuntimeConfigError> {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let secrets = root.path().join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = secrets.join("issuer-jwks");
        std::fs::write(&file, document).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        let mut runtime = runtime_value(root.path());
        runtime["authentication"]["oidc"]["issuers"]["main"]["jwksSource"] =
            json!({"type": "static", "documentRef": "secret:file/issuer-jwks"});
        let path = write_project(root.path(), &runtime, &package_value());
        let config = RuntimeConfig::load_with_environment(path, &no_environment, DEFAULT_POSTURE)?;
        let resolver = config.secret_resolver()?;
        config.jwks_fetcher("main", &resolver).await.map(|_| ())
    }

    /// An issuer or declared key endpoint the issuer network policy refuses
    /// stops startup with the endpoint and the remedy, never the address.
    #[tokio::test]
    async fn startup_names_the_remedy_when_the_policy_refuses_the_issuer_or_declared_keys() {
        for (issuer, jwks_source, endpoint) in [
            (
                "https://169.254.169.254",
                json!({"type": "discovery"}),
                "issuer endpoint",
            ),
            (
                "https://identity.example.test",
                json!({"type": "uri", "uri": "https://169.254.169.254/keys"}),
                "configured JWKS endpoint",
            ),
        ] {
            let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
            let mut runtime = runtime_value(root.path());
            runtime["authentication"]["oidc"]["issuers"]["main"]["issuer"] = json!(issuer);
            runtime["authentication"]["oidc"]["issuers"]["main"]["jwksSource"] = jwks_source;
            let path = write_project(root.path(), &runtime, &package_value());
            let config =
                RuntimeConfig::load_with_environment(path, &no_environment, DEFAULT_POSTURE)
                    .unwrap();
            let resolver = config.secret_resolver().unwrap();
            let error = config
                .jwks_fetcher("main", &resolver)
                .await
                .map(|_| ())
                .expect_err("the issuer network policy refuses the endpoint");
            assert_eq!(error.code(), "notifications.runtime-dependency.unavailable");
            let rendered = error.to_string();
            assert!(
                rendered.contains(&format!(
                    "{endpoint} refused by the issuer network policy: cloud metadata addresses \
                     are never fetched"
                )),
                "{rendered}"
            );
            assert!(!rendered.contains("169.254.169.254"), "{rendered}");
            assert!(!error.suggested_action().contains("169.254.169.254"));
        }
    }

    #[tokio::test]
    async fn startup_points_to_the_second_issuer_or_its_declared_key_address() {
        for (issuer, keys, field) in [
            (
                "https://169.254.169.254",
                json!({"type": "discovery"}),
                "issuer",
            ),
            (
                "https://partner.example.test",
                json!({"type": "uri", "uri": "https://169.254.169.254/keys"}),
                "jwksSource/uri",
            ),
        ] {
            let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
            let mut runtime = runtime_value(root.path());
            let issuers = &mut runtime["authentication"]["oidc"]["issuers"];
            issuers["main"]["allowedClients"] = json!(["case-system"]);
            issuers["main"]["jwksSource"] =
                json!({"type": "uri", "uri": "http://127.0.0.1:1/keys"});
            issuers["partner"] = json!({
                "issuer": issuer,
                "audience": "urn:example:notifications",
                "allowedClients": ["operations-console"],
                "jwksSource": keys
            });
            let path = write_project(root.path(), &runtime, &package_value());
            let config =
                RuntimeConfig::load_with_environment(path, &no_environment, DEFAULT_POSTURE)
                    .unwrap();
            let resolver = config.secret_resolver().unwrap();
            let package = config.load_package().unwrap();
            let error = config
                .issuer_sources(&resolver, package.package.access_profiles())
                .await
                .map(drop)
                .expect_err("the second issuer must be refused at startup");
            let pointer = format!("/authentication/oidc/issuers/partner/{field}");
            assert_eq!(error.code(), "notifications.runtime-dependency.unavailable");
            assert_eq!(error.pointer(), pointer);
            let message = error.to_string();
            assert!(message.contains(&pointer), "{message}");
            assert!(
                message.contains("cloud metadata addresses are never fetched"),
                "{message}"
            );
            assert!(!message.contains("169.254.169.254"), "{message}");
            assert!(!message.contains(issuer), "{message}");
        }
    }

    fn static_key(extra: Value) -> Value {
        let mut key = json!({
            "kty": "RSA",
            "kid": "issuer-key-1",
            "use": "sig",
            "alg": "RS256",
            "n": "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw",
            "e": "AQAB",
        });
        for (name, value) in extra.as_object().unwrap() {
            key[name] = value.clone();
        }
        key
    }

    /// A key set is a public document: a world-readable file loads, where a
    /// secret at the same mode is refused.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_world_readable_static_key_set_loads_as_a_public_document() {
        let document = json!({"keys": [static_key(json!({}))]});
        static_key_source_with_mode(&document.to_string(), 0o644)
            .await
            .expect("a world-readable key set loads");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_static_key_set_with_members_it_does_not_know_loads() {
        let key = static_key(
            json!({"ext": true, "x5t": "abc", "x5u": "https://identity.example.test/cert"}),
        );
        let document = json!({"keys": [key], "issuer": "https://identity.example.test"});
        static_key_source(&document.to_string())
            .await
            .expect("a public key set with unknown members loads");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_static_key_set_that_holds_a_private_member_is_refused_with_the_rule() {
        for member in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
            let key = static_key(json!({ member: "canary-private-value" }));
            let document = json!({"keys": [key]});
            let error = static_key_source(&document.to_string())
                .await
                .expect_err(member);
            assert!(
                matches!(error, RuntimeConfigError::OidcJwksSecret { .. }),
                "{member}: {error}"
            );
            assert_eq!(error.code(), "notifications.runtime.unreadable-jwks-secret");
            let text = error.to_string();
            assert!(
                text.contains(&format!("private-key member \"{member}\"")),
                "{member}: {text}"
            );
            assert!(!text.contains("canary-private-value"), "{text}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_static_key_set_that_repeats_a_member_name_is_refused() {
        let document = r#"{"keys":[{"kty":"RSA","kid":"a","kid":"b","n":"AQAB","e":"AQAB"}]}"#;
        let error = static_key_source(document)
            .await
            .expect_err("a repeated member");
        assert_eq!(error.code(), "notifications.runtime.unreadable-jwks-secret");
        assert!(
            error.to_string().contains("repeats a member name"),
            "{error}"
        );
    }

    fn no_environment(_: &str) -> Option<String> {
        None
    }

    fn load(runtime: Value) -> Result<RuntimeConfig, RuntimeConfigError> {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime;
        rebase(&mut runtime, root.path());
        let path = write_project(root.path(), &runtime, &package_value());
        RuntimeConfig::load_with_environment(path, &no_environment, DEFAULT_POSTURE)
    }

    /// Tests build documents against a placeholder root; point every path
    /// still under it at the temporary directory this load runs in.
    fn rebase(runtime: &mut Value, root: &Path) {
        for pointer in ["/package/root", "/audit/path", "/secretProviders/file/root"] {
            if let Some(value) = runtime.pointer_mut(pointer) {
                if let Some(rest) = value
                    .as_str()
                    .and_then(|text| text.strip_prefix("/placeholder/"))
                {
                    *value = json!(root.join(rest));
                }
            }
        }
    }

    fn base() -> Value {
        runtime_value(Path::new("/placeholder"))
    }

    /// The one issuer entry of a document that declares one.
    fn only_entry(config: &RuntimeConfig) -> &IssuerConfig {
        let mut entries = config.authentication.oidc.issuers.iter();
        let (_, entry) = entries.next().expect("an issuer entry");
        assert!(entries.next().is_none(), "one issuer entry");
        entry
    }

    /// `base()` with a second issuer entry, `partner`, naming `clients`.
    fn with_partner(clients: Value) -> Value {
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["partner"] = json!({
            "issuer": "https://partner.example.test",
            "audience": "urn:example:notifications",
            "allowedClients": clients,
        });
        value
    }

    fn codes_of(error: &RuntimeConfigError) -> Vec<String> {
        match error {
            RuntimeConfigError::Load(error) => error
                .diagnostics()
                .iter()
                .map(|diagnostic| diagnostic.code.clone())
                .collect(),
            other => vec![other.code().to_owned()],
        }
    }

    #[test]
    fn two_issuers_with_the_same_iss_refuse_at_startup() {
        let mut value = with_partner(json!(["partner-system"]));
        value["authentication"]["oidc"]["issuers"]["partner"]["issuer"] =
            json!("https://identity.example.test");
        let error = load(value).unwrap_err();
        assert_eq!(error.code(), "platform.oidc.duplicate-issuer", "{error}");
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/partner/issuer"
        );
        assert!(
            !error.to_string().contains("identity.example.test"),
            "{error}"
        );
    }

    #[test]
    fn a_client_listed_by_two_issuers_is_refused() {
        let error = load(with_partner(json!(["case-system"]))).unwrap_err();
        assert_eq!(
            error.code(),
            "platform.oidc.client-in-two-issuers",
            "{error}"
        );
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/partner/allowedClients/0"
        );
    }

    #[test]
    fn a_package_client_listed_beside_from_package_is_refused() {
        let mut value = with_partner(json!(["case-system"]));
        value["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!("from-package");
        let error = load(value).unwrap_err();
        assert_eq!(
            error.code(),
            "platform.oidc.client-in-two-issuers",
            "{error}"
        );
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/partner/allowedClients/0"
        );
    }

    #[test]
    fn each_issuer_admits_its_own_clients_and_together_they_cover_the_package() {
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!(["case-system"]);
        value["authentication"]["oidc"]["issuers"]["partner"] = json!({
            "issuer": "https://partner.example.test",
            "audience": "urn:example:notifications",
            "allowedClients": ["operations-console"],
        });
        let config = load(value).expect("two lists that together cover the package load");
        let profiles = registry_notifications_core::AccessProfiles::new(vec![
            profile_naming("first", &["case-system"]),
            profile_naming("second", &["operations-console"]),
        ])
        .unwrap();
        let admitted = config.admitted_clients(&profiles).unwrap();
        assert_eq!(admitted["main"].as_slice(), ["case-system"]);
        assert_eq!(admitted["partner"].as_slice(), ["operations-console"]);

        // Neither list names the second profile's client.
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!(["case-system"]);
        value["authentication"]["oidc"]["issuers"]["partner"] = json!({
            "issuer": "https://partner.example.test",
            "audience": "urn:example:notifications",
            "allowedClients": ["reporting-job"],
        });
        let error = load(value).unwrap_err();
        assert!(
            matches!(error, RuntimeConfigError::ProfileClientNotAllowed { .. }),
            "{error}"
        );
    }

    #[test]
    fn a_resolved_package_client_equal_to_the_audience_under_jwt_is_refused() {
        let mut value = from_package();
        value["authentication"]["oidc"]["issuers"]["main"]["accessTokenType"] = json!("JWT");
        value["authentication"]["oidc"]["issuers"]["main"]["audience"] = json!("case-system");
        let error = load(value).unwrap_err();
        assert_eq!(
            error.code(),
            "platform.oidc.audience-is-a-client",
            "{error}"
        );
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/audience"
        );
        assert!(
            !error.to_string().contains("case-system"),
            "the message names no client: {error}"
        );

        // The same audience under the default token type is not refused.
        let mut value = from_package();
        value["authentication"]["oidc"]["issuers"]["main"]["audience"] = json!("case-system");
        load(value).expect("the default token type keeps ID tokens out by its type");
    }

    #[test]
    fn a_client_actor_kind_for_a_client_the_package_does_not_name_is_refused() {
        let mut value = from_package();
        value["authentication"]["oidc"]["issuers"]["main"]["clientActorKinds"] =
            json!({"reporting-job": "service"});
        let error = load(value).unwrap_err();
        assert_eq!(
            error.code(),
            "platform.oidc.actor-kind-for-unadmitted-client",
            "{error}"
        );
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/clientActorKinds/reporting-job"
        );

        let mut value = from_package();
        value["authentication"]["oidc"]["issuers"]["main"]["clientActorKinds"] =
            json!({"case-system": "service"});
        load(value).expect("a package client may carry a declared kind");
    }

    #[test]
    fn a_kind_declared_for_the_issuer_and_for_its_clients_is_refused() {
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["actorKind"] = json!("service");
        value["authentication"]["oidc"]["issuers"]["main"]["clientActorKinds"] =
            json!({"case-system": "service"});
        let error = load(value).unwrap_err();
        assert_eq!(error.code(), "platform.oidc.actor-kind-twice", "{error}");
    }

    #[test]
    fn an_issuer_list_with_no_entry_is_refused() {
        let mut value = base();
        value["authentication"]["oidc"]["issuers"] = json!({});
        let error = load(value).unwrap_err();
        assert_eq!(codes_of(&error), ["platform.oidc.no-issuer"], "{error}");
    }

    #[test]
    fn an_issuer_set_error_is_a_refusal_with_the_shared_code() {
        let duplicate = RuntimeConfigError::from_issuer_set(&IssuerSetError::DuplicateIss {
            first: "main".to_owned(),
            second: "partner".to_owned(),
        });
        assert_eq!(duplicate.code(), "platform.oidc.duplicate-issuer");
        assert_eq!(
            duplicate.pointer(),
            "/authentication/oidc/issuers/partner/issuer"
        );
        assert!(duplicate.in_file());
        let empty = RuntimeConfigError::from_issuer_set(&IssuerSetError::Empty);
        assert_eq!(empty.code(), "platform.oidc.no-issuer");
        assert_eq!(empty.pointer(), "/authentication/oidc/issuers");
        assert!(empty.in_file());
    }

    #[test]
    fn the_token_type_and_scope_claim_are_the_entry_s_to_state() {
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["accessTokenType"] = json!("JWT");
        value["authentication"]["oidc"]["issuers"]["main"]["scopeClaim"] = json!("scp");
        let config = load(value).expect("an entry may state both");
        let core = only_entry(&config).core();
        assert_eq!(core.scope_claim.get().as_str(), "scp");
        let admitted = AdmittedClients::new(vec!["case-system".to_owned()]).unwrap();
        let profile = config.verifier_profile("main", &admitted).unwrap();
        assert_eq!(profile.scope_claim, "scp");
        assert!(profile
            .allowed_typ
            .iter()
            .any(|value| value.eq_ignore_ascii_case("JWT")));
    }

    #[test]
    fn a_non_default_token_type_or_scope_claim_is_an_explicit_production_setting() {
        let mut value = base();
        assert!(
            load(value.clone())
                .unwrap()
                .posture_report()
                .explicit_settings()
                .is_empty(),
            "the strict defaults record nothing"
        );
        value["authentication"]["oidc"]["issuers"]["main"]["accessTokenType"] = json!("JWT");
        value["authentication"]["oidc"]["issuers"]["main"]["scopeClaim"] = json!("scp");
        let config = load(value.clone()).expect("an explicit setting never refuses");
        let found: Vec<(&str, Option<&str>)> = config
            .posture_report()
            .explicit_settings()
            .iter()
            .map(|found| (found.setting.code, found.pointer.as_deref()))
            .collect();
        assert!(
            found.contains(&(
                "platform.posture.jwt-access-token",
                Some("/authentication/oidc/issuers/main/accessTokenType")
            )),
            "{found:?}"
        );
        assert!(
            found.contains(&(
                "platform.posture.scope-claim",
                Some("/authentication/oidc/issuers/main/scopeClaim")
            )),
            "{found:?}"
        );

        // The offline check lists the same settings with their positions.
        let root = tempfile::tempdir().unwrap();
        let mut runtime = value;
        rebase(&mut runtime, root.path());
        let path = write_project(root.path(), &runtime, &package_value());
        let checked =
            check_runtime_file(&path, CheckedAgainst::NamedPackage, true, DEFAULT_POSTURE);
        assert!(checked.diagnostics.is_empty(), "{:?}", checked.diagnostics);
        let codes: Vec<&str> = checked
            .explicit_settings()
            .iter()
            .map(|found| found.setting.code)
            .collect();
        assert!(
            codes.contains(&"platform.posture.jwt-access-token"),
            "{codes:?}"
        );
        assert!(codes.contains(&"platform.posture.scope-claim"), "{codes:?}");
        assert!(checked
            .explicit_settings()
            .iter()
            .all(|found| found.position.is_some()));
    }

    #[test]
    fn the_offline_check_reports_each_issuer_problem_with_its_other_entry() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = with_partner(json!(["case-system"]));
        rebase(&mut runtime, root.path());
        let path = write_project(root.path(), &runtime, &package_value());
        let checked =
            check_runtime_file(&path, CheckedAgainst::NamedPackage, true, DEFAULT_POSTURE);
        let found = checked
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "platform.oidc.client-in-two-issuers")
            .unwrap_or_else(|| panic!("{:?}", checked.diagnostics));
        assert_eq!(
            found.path,
            "/authentication/oidc/issuers/partner/allowedClients/0"
        );
        assert!(found
            .source
            .as_ref()
            .is_some_and(|source| source.line.is_some()));
        assert!(!found.related.is_empty(), "{found:?}");
    }

    #[test]
    fn an_unfilled_issuer_expression_does_not_hide_an_uncovered_package_client() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime_value(root.path());
        runtime["authentication"]["oidc"]["issuers"]["main"]["issuer"] =
            json!("${NOTIFICATIONS_CHECK_UNSET_ISSUER}");
        runtime["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!(["case-system"]);
        let path = write_project(root.path(), &runtime, &package_value());
        let checked =
            check_runtime_file(&path, CheckedAgainst::NamedPackage, false, DEFAULT_POSTURE);
        assert!(
            codes_and_pointers(&checked.diagnostics).contains(&(
                "notifications.runtime.profile-client-not-allowed",
                "/authentication/oidc/issuers/main/allowedClients"
            )),
            "{:?}",
            checked.diagnostics
        );

        // An unfilled list of clients, or a list mixing literals and an
        // expression, is left to the deployment.
        for allowed in [
            json!("${NOTIFICATIONS_CHECK_UNSET_CLIENTS}"),
            json!(["case-system", "${NOTIFICATIONS_CHECK_UNSET_CLIENT}"]),
        ] {
            let mut runtime = runtime_value(root.path());
            runtime["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] = allowed;
            let path = write_project(root.path(), &runtime, &package_value());
            let checked =
                check_runtime_file(&path, CheckedAgainst::NamedPackage, false, DEFAULT_POSTURE);
            assert!(
                checked.diagnostics.iter().all(|diagnostic| {
                    diagnostic.code != "notifications.runtime.profile-client-not-allowed"
                }),
                "{:?}",
                checked.diagnostics
            );
        }
    }

    #[test]
    fn an_unfilled_client_expression_does_not_refuse_an_assertion_issuer_client() {
        let root = tempfile::tempdir().unwrap();
        let assertions = json!({"case-system": ["https://assertions.example.test"]});

        // A literal client list still refuses an unlisted assertion-issuer
        // client, even when another member of the issuer entry is deferred.
        let mut runtime = runtime_value(root.path());
        runtime["authentication"]["oidc"]["issuers"]["main"]["issuer"] =
            json!("${NOTIFICATIONS_CHECK_UNSET_ISSUER}");
        runtime["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!(["operations-console"]);
        runtime["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] =
            assertions.clone();
        let path = write_project(root.path(), &runtime, &package_value());
        let checked =
            check_runtime_file(&path, CheckedAgainst::NamedPackage, false, DEFAULT_POSTURE);
        assert!(
            codes_and_pointers(&checked.diagnostics).contains(&(
                "notifications.runtime.assertion-issuer-client-not-allowed",
                "/authentication/oidc/issuers/main/assertionIssuers/case-system"
            )),
            "{:?}",
            checked.diagnostics
        );

        // An unfilled allowedClients expression, whether replacing the list,
        // alone in the list, or mixed with literal clients, defers the
        // assertion-issuer client check.
        for allowed in [
            json!("${NOTIFICATIONS_CHECK_UNSET_CLIENTS}"),
            json!(["${NOTIFICATIONS_CHECK_UNSET_CLIENT}"]),
            json!(["operations-console", "${NOTIFICATIONS_CHECK_UNSET_CLIENT}"]),
        ] {
            let mut runtime = runtime_value(root.path());
            runtime["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] = allowed;
            runtime["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] =
                assertions.clone();
            let path = write_project(root.path(), &runtime, &package_value());
            let checked =
                check_runtime_file(&path, CheckedAgainst::NamedPackage, false, DEFAULT_POSTURE);
            assert!(
                checked.diagnostics.iter().all(|diagnostic| {
                    diagnostic.code != "notifications.runtime.assertion-issuer-client-not-allowed"
                }),
                "{:?}",
                checked.diagnostics
            );
        }
    }

    #[test]
    fn a_package_client_listed_beside_a_from_package_entry_is_reported_for_each_client() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = with_partner(json!(["case-system", "operations-console"]));
        runtime["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!("from-package");
        rebase(&mut runtime, root.path());
        let path = write_project(root.path(), &runtime, &package_value());
        let checked =
            check_runtime_file(&path, CheckedAgainst::NamedPackage, true, DEFAULT_POSTURE);
        let found: Vec<&Diagnostic> = checked
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "platform.oidc.client-in-two-issuers")
            .collect();
        assert_eq!(found.len(), 2, "{:?}", checked.diagnostics);
        for (index, diagnostic) in found.iter().enumerate() {
            assert_eq!(
                diagnostic.path,
                format!("/authentication/oidc/issuers/partner/allowedClients/{index}")
            );
            assert_eq!(
                diagnostic.message,
                "the client is already admitted by the entry main"
            );
            assert_eq!(diagnostic.related.len(), 1, "{diagnostic:?}");
            assert_eq!(
                diagnostic.related[0].path,
                "/authentication/oidc/issuers/main/allowedClients"
            );
            assert!(diagnostic.related[0].line.is_some());
        }
    }

    #[test]
    fn default_posture_refuses_all_selected_development_settings() {
        let mut document = base();
        document["database"]["transport"] = serde_json::json!("private-network-plaintext");
        document["authentication"]["oidc"]["issuers"]["main"]["issuer"] =
            serde_json::json!("http://identity.example.test");
        document["authentication"]["oidc"]["issuers"]["main"]["allowInsecureHttp"] =
            serde_json::json!(true);
        let text = serde_norway::to_string(&document).unwrap();
        let error = RuntimeConfig::loader(DEFAULT_POSTURE)
            .parse_str::<RuntimeConfig>(&text, |_| None)
            .expect_err("default production must refuse development settings");
        let codes: Vec<_> = error
            .diagnostics()
            .iter()
            .map(|item| item.code.as_str())
            .collect();
        assert!(
            codes.contains(&"platform.posture.database-private-plaintext"),
            "{codes:?}"
        );
        assert!(
            codes.contains(&"platform.posture.insecure-issuer-http"),
            "{codes:?}"
        );
        for diagnostic in error.diagnostics() {
            assert!(
                diagnostic.suggested_action.contains("rstack dev"),
                "{diagnostic:?}"
            );
            assert!(
                diagnostic
                    .suggested_action
                    .contains("--posture development"),
                "{diagnostic:?}"
            );
        }
        let explicitly_production = DeclaredPosture {
            source: PostureSource::Flag,
            ..DEFAULT_POSTURE
        };
        assert!(RuntimeConfig::loader(explicitly_production)
            .parse_str::<RuntimeConfig>(&text, |_| None)
            .is_err());
        let development = DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        };
        let loaded = RuntimeConfig::loader(development)
            .parse_str::<RuntimeConfig>(&text, |_| None)
            .expect("development loads");
        assert!(loaded.development.is_some());
        assert_eq!(
            loaded.posture.ready_member()["developmentSettings"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        tracing::dispatcher::with_default(&captured.subscriber(), || loaded.posture.log_startup());
        let startup = captured.text();
        assert!(startup.contains("posture declared"), "{startup}");
        for code in codes {
            assert!(startup.contains(code), "{startup}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn development_posture_loads_a_0644_secret_file_with_a_warning_and_production_refuses_it() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let canonical_root = std::fs::canonicalize(root.path()).unwrap();
        let secrets_dir = canonical_root.join("secrets");
        std::fs::create_dir(&secrets_dir).unwrap();
        let secret_file = secrets_dir.join("audit-key");
        std::fs::write(&secret_file, b"development-secret-file-canary").unwrap();
        std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o644)).unwrap();

        let mut document = base();
        rebase(&mut document, &canonical_root);
        document["secretProviders"] = json!({"environment": {}, "file": {"root": secrets_dir}});
        let runtime_path = write_project(&canonical_root, &document, &package_value());

        let production = RuntimeConfig::load(&runtime_path, DEFAULT_POSTURE)
            .expect("production runtime config loads");
        let production_resolver = production.secret_resolver().expect("production resolver");
        assert_eq!(
            production_resolver
                .resolve("secret:file/audit-key")
                .unwrap_err(),
            registry_platform_config::SecretError::UnsafeFile(
                registry_platform_config::SecretFileCheck::WorldReadable
            )
        );

        let development = RuntimeConfig::load(
            &runtime_path,
            DeclaredPosture {
                posture: Posture::Development,
                source: PostureSource::Flag,
            },
        )
        .expect("development runtime config loads");
        let development_resolver = development.secret_resolver().expect("development resolver");
        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        let secret = tracing::dispatcher::with_default(&captured.subscriber(), || {
            development_resolver
                .resolve("secret:file/audit-key")
                .expect("development resolver loads a 0644 secret file")
        });
        assert_eq!(secret.expose_secret(), b"development-secret-file-canary");
        let warning = captured.text();
        assert!(
            warning.contains("platform.secret-file.world-readable"),
            "{warning}"
        );
    }

    #[test]
    fn database_identity_is_required_bounded_and_value_free() {
        let mut runtime = base();
        runtime.as_object_mut().unwrap().remove("identity");
        let error = load(runtime).unwrap_err();
        assert_eq!(error.pointer(), "/identity");
        assert_eq!(error.code(), "notifications.runtime.missing-identity");
        assert!(error
            .to_string()
            .contains("identity.databaseId is required"));
        for database_id in [
            "",
            " ",
            " production",
            "production ",
            "private\nidentity",
            &"x".repeat(257),
        ] {
            let mut runtime = base();
            runtime["identity"] = json!({"databaseId": database_id});
            let error = load(runtime).unwrap_err();
            assert_eq!(error.pointer(), "/identity/databaseId");
            assert!(matches!(error, RuntimeConfigError::InvalidIdentity));
            assert!(!error.to_string().contains("private"));
        }
        let mut runtime = base();
        runtime["identity"] = json!({"databaseId": "x".repeat(256)});
        assert_eq!(load(runtime).unwrap().database_id().len(), 256);
    }

    #[test]
    fn shared_runtime_configuration_blocks_use_the_platform_contract() {
        let config = load(base()).unwrap();
        assert_eq!(config.retention, RetentionConfig::default());
        let (_, entry) = config.authentication.oidc.issuers.iter().next().unwrap();
        assert_eq!(entry.core().scope_claim.get().as_str(), "scope");
        assert!(config.metrics_listener.is_none());
        assert_eq!(
            config.listener.bind.socket_addr(),
            DEFAULT_LISTENER_BIND.parse().unwrap()
        );
        assert!(only_entry(&config).assertion_issuers.is_empty());
    }

    #[test]
    fn loopback_http_issuer_needs_no_opt_in_in_production() {
        let mut runtime = base();
        runtime["authentication"]["oidc"]["issuers"]["main"]["issuer"] =
            json!("http://127.0.0.1:8082");
        let config = load(runtime).expect("loopback HTTP issuer");
        assert!(!only_entry(&config).core().provider.allow_insecure_http);
    }

    #[test]
    fn runtime_reads_the_explicit_http_issuer_opt_in() {
        let mut runtime = base();
        runtime["authentication"]["oidc"]["issuers"]["main"]["issuer"] =
            json!("http://identity.example.test");
        runtime["authentication"]["oidc"]["issuers"]["main"]["allowInsecureHttp"] = json!(true);
        let declared = DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        };
        let text = serde_norway::to_string(&runtime).unwrap();
        let loaded = RuntimeConfig::loader(declared)
            .parse_str::<RuntimeConfig>(&text, |_| None)
            .expect("explicit HTTP issuer opt-in in development");
        assert_eq!(
            loaded.posture.ready_member()["developmentSettings"][0]["code"],
            "platform.posture.insecure-issuer-http"
        );
        let config = loaded.config;
        assert!(only_entry(&config).core().provider.allow_insecure_http);
    }

    #[test]
    fn an_unknown_key_is_refused_with_its_path() {
        for (pointer, key) in [
            ("", "extraSection"),
            ("/listener", "port"),
            ("/database", "url"),
            ("/authentication/oidc", "clientSecret"),
            ("/retention", "payloadHours"),
        ] {
            let mut value = base();
            if pointer == "/retention" {
                value["retention"] = json!({});
            }
            value
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(key.to_owned(), json!("x"));
            let error = load(value).unwrap_err();
            assert!(
                matches!(error, RuntimeConfigError::Load(_)),
                "{key}: {error}"
            );
            assert!(error.to_string().contains(key), "{error}");
        }
    }

    #[test]
    fn shared_runtime_loader_refuses_environment_expressions_in_secret_references() {
        let mut value = base();
        value["database"]["runtimeUrlRef"] = json!("${DATABASE_URL}");
        let error = load(value).unwrap_err();
        assert!(matches!(error, RuntimeConfigError::Load(_)), "{error}");
        assert_eq!(error.pointer(), "/database/runtimeUrlRef");
        assert!(error.to_string().contains("secret reference"), "{error}");

        let mut value = base();
        value["audit"]["hashKeyRef"] = json!("secret:env/${KEY_NAME:-AUDIT}");
        let error = load(value).unwrap_err();
        assert_eq!(error.pointer(), "/audit/hashKeyRef");

        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["jwksSource"] =
            json!({"type": "static", "documentRef": "${JWKS}"});
        let error = load(value).unwrap_err();
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/jwksSource/documentRef"
        );
    }

    #[test]
    fn an_environment_expression_reaching_a_credential_field_through_an_alias_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let path = write_project(root.path(), &runtime_value(root.path()), &package_value());
        let text = std::fs::read_to_string(&path).unwrap().replace(
            "runtimeUrlRef: secret:env/NOTIFICATIONS_RUNTIME_URL",
            "runtimeUrlRef: *spliced",
        );
        let text = format!("x-spliced: &spliced ${{DATABASE_URL}}\n{text}");
        std::fs::write(&path, text).unwrap();
        let error = RuntimeConfig::load_with_environment(
            &path,
            &|_| Some("postgres://user:hunter2@db".to_owned()),
            DEFAULT_POSTURE,
        )
        .unwrap_err();
        // Anchors and aliases are outside the shared YAML subset, so both are
        // refused before any substitution runs.
        assert_eq!(error.pointer(), "/x-spliced", "{error}");
        let message = error.to_string();
        assert!(
            message.contains("error[yaml.alias]") && message.contains("/database/runtimeUrlRef"),
            "{message}"
        );
        assert!(!message.contains("hunter2"), "{message}");
    }

    #[test]
    fn a_refused_expression_never_repeats_the_value_or_the_default() {
        let mut value = base();
        value["database"]["runtimeUrlRef"] = json!("${X:-postgres://user:hunter2@db}");
        let error = load(value).unwrap_err();
        assert!(!error.to_string().contains("hunter2"), "{error}");
        assert!(!format!("{error:?}").contains("hunter2"));

        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime_value(root.path());
        runtime["authentication"]["oidc"]["issuers"]["main"]["issuer"] = json!("https://${HOST}/");
        let path = write_project(root.path(), &runtime, &package_value());
        let error = RuntimeConfig::load_with_environment(
            &path,
            &|_| Some("hunter2.example\nkind: Other".to_owned()),
            DEFAULT_POSTURE,
        )
        .unwrap_err();
        assert!(!error.to_string().contains("hunter2"), "{error}");
        assert!(!format!("{error:?}").contains("hunter2"));
    }

    #[test]
    fn shared_runtime_loader_substitutes_only_parsed_non_secret_strings() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime_value(root.path());
        runtime["listener"]["bind"] = json!("${NOTIFICATIONS_BIND}");
        runtime["authentication"]["oidc"]["issuers"]["main"]["issuer"] =
            json!("${ISSUER:-https://fallback.test}");
        let path = write_project(root.path(), &runtime, &package_value());
        let config = RuntimeConfig::load_with_environment(
            &path,
            &|name| (name == "NOTIFICATIONS_BIND").then(|| "127.0.0.1:9107".to_owned()),
            DEFAULT_POSTURE,
        )
        .unwrap();
        assert_eq!(
            config.listener.bind.socket_addr(),
            "127.0.0.1:9107".parse().unwrap()
        );
        assert_eq!(
            only_entry(&config).core().provider.issuer.as_str(),
            "https://fallback.test"
        );

        // Substitution runs over the parsed document, so an unset variable
        // is attributed to its member.
        let error = RuntimeConfig::load_with_environment(&path, &no_environment, DEFAULT_POSTURE)
            .unwrap_err();
        assert!(matches!(error, RuntimeConfigError::Load(_)), "{error}");
        assert_eq!(error.pointer(), "/listener/bind");
        assert!(error.to_string().contains("NOTIFICATIONS_BIND"), "{error}");
    }

    /// The issuer members an earlier runtime document wrote beside
    /// `authentication.oidc`, each refused where it stood and told where it
    /// goes.
    #[test]
    fn the_issuer_members_that_moved_name_the_issuer_entry() {
        for (member, value) in [
            ("issuer", json!("https://identity.example.test")),
            ("audience", json!("urn:example:notifications")),
            ("jwksUri", json!("https://identity.example.test/jwks.json")),
            (
                "jwksSource",
                json!({"type": "uri", "uri": "https://identity.example.test/jwks.json"}),
            ),
            ("allowInsecureHttp", json!(true)),
            ("allowedClients", json!("from-package")),
            (
                "assertionIssuers",
                json!({"case-system": ["https://a.test"]}),
            ),
            ("scopeClaim", json!("scope")),
        ] {
            let mut document = base();
            document["authentication"]["oidc"][member] = value;
            let error = load(document).unwrap_err();
            assert_eq!(
                error.pointer(),
                format!("/authentication/oidc/{member}"),
                "{member}"
            );
            assert_eq!(error.code(), "config.removed-key", "{member}");
            assert!(
                error
                    .suggested_action()
                    .contains("authentication.oidc.issuers.ISSUER_ID"),
                "{member}: {error}"
            );
            assert!(
                !error.to_string().contains("identity.example.test"),
                "{member}: {error}"
            );
        }
    }

    #[test]
    fn an_expanded_value_can_never_change_the_document_shape() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime_value(root.path());
        runtime["kind"] = json!("${SNEAKY}");
        let path = write_project(root.path(), &runtime, &package_value());
        let error = RuntimeConfig::load_with_environment(
            &path,
            &|_| Some(format!("x\nkind: {NOTIFICATIONS_RUNTIME_KIND}")),
            DEFAULT_POSTURE,
        )
        .unwrap_err();
        assert!(matches!(error, RuntimeConfigError::Load(_)), "{error}");

        let mut runtime = runtime_value(root.path());
        runtime["authentication"]["oidc"]["issuers"]["main"]["issuer"] = json!("https://${HOST}/");
        let path = write_project(root.path(), &runtime, &package_value());
        for value in [
            "a.example\nkind: Other",
            "a.example, b.example",
            "a.example # c",
        ] {
            let error = RuntimeConfig::load_with_environment(
                &path,
                &|_| Some(value.to_owned()),
                DEFAULT_POSTURE,
            )
            .unwrap_err();
            assert!(matches!(error, RuntimeConfigError::Load(_)), "{error}");
            assert_eq!(error.pointer(), "/authentication/oidc/issuers/main/issuer");
            assert!(
                error.to_string().contains("config.invalid-value"),
                "{error}"
            );
        }
    }

    #[test]
    fn the_starter_runtime_example_parses_as_written() {
        let example = crate::package::tests::starter_root().join("runtime.example.yaml");
        let text = std::fs::read_to_string(example).unwrap();
        RuntimeConfig::parse_with_environment(&text, &no_environment).unwrap();
    }

    #[test]
    fn a_malformed_environment_expression_is_refused() {
        for issuer in ["${ISSUER", "${1BAD}", "${}"] {
            let mut value = base();
            value["authentication"]["oidc"]["issuers"]["main"]["issuer"] = json!(issuer);
            let error = load(value).unwrap_err();
            assert!(
                matches!(
                    error,
                    RuntimeConfigError::Load(_) | RuntimeConfigError::Block(_)
                ),
                "{issuer}: {error}"
            );
        }
    }

    #[test]
    fn an_audit_file_without_retention_is_refused_and_stdout_needs_none() {
        let mut value = base();
        value["audit"]
            .as_object_mut()
            .unwrap()
            .remove("retentionDays");
        let error = load(value.clone()).unwrap_err();
        assert!(
            matches!(
                error,
                RuntimeConfigError::InvalidAuditDestination(
                    AuditDestinationError::MissingRetainDays
                )
            ),
            "{error}"
        );
        assert_eq!(error.code(), "notifications.runtime.invalid-audit");
        assert_eq!(error.pointer(), "/audit");

        value["audit"].as_object_mut().unwrap().remove("path");
        value["audit"]["destination"] = json!("stdout");
        load(value).unwrap();
    }

    #[test]
    fn retention_bounds_are_enforced() {
        for (retention, pointer) in [
            (
                json!({"payloadRetentionDays": 0}),
                "/retention/payloadRetentionDays",
            ),
            (
                json!({"payloadRetentionDays": 31}),
                "/retention/payloadRetentionDays",
            ),
            (
                json!({"recordRetentionDays": 3651}),
                "/retention/recordRetentionDays",
            ),
            (
                json!({"receiptRetentionDays": 0}),
                "/retention/receiptRetentionDays",
            ),
            (
                json!({"recordRetentionDays": 3650, "receiptRetentionDays": 366}),
                "/retention/receiptRetentionDays",
            ),
        ] {
            let mut value = base();
            value["retention"] = retention.clone();
            let error = load(value).unwrap_err();
            assert!(
                matches!(error, RuntimeConfigError::Load(_)),
                "{retention}: {error}"
            );
            assert_eq!(error.code(), "config.out-of-range", "{retention}");
            assert_eq!(error.pointer(), pointer, "{retention}");
        }

        let mut value = base();
        value["retention"] = json!({"payloadRetentionDays": 10, "recordRetentionDays": 9});
        let error = load(value).unwrap_err();
        assert!(
            matches!(error, RuntimeConfigError::RecordRetentionShorterThanPayload),
            "{error}"
        );
        assert_eq!(error.pointer(), "/retention/recordRetentionDays");

        let mut value = base();
        value["retention"] = json!({
            "recordRetentionDays": 10,
            "payloadRetentionDays": 5,
            "receiptRetentionDays": 11
        });
        let error = load(value).unwrap_err();
        assert!(
            matches!(error, RuntimeConfigError::ReceiptRetentionLongerThanRecord),
            "{error}"
        );
        assert_eq!(error.pointer(), "/retention/receiptRetentionDays");

        let mut value = base();
        value["retention"] = json!({
            "payloadRetentionDays": 30,
            "recordRetentionDays": 30,
            "receiptRetentionDays": 30
        });
        load(value).unwrap();
    }

    #[test]
    fn a_removed_key_names_the_key_that_replaced_it() {
        for (section, key, value, replacement) in [
            ("retention", "payloadDays", json!(7), "payloadRetentionDays"),
            ("retention", "recordDays", json!(90), "recordRetentionDays"),
            (
                "retention",
                "submissionReceiptDays",
                json!(7),
                "retention.receiptRetentionDays",
            ),
            (
                "retention",
                "submissionReceiptRetentionDays",
                json!(7),
                "retention.receiptRetentionDays",
            ),
            ("audit", "retainDays", json!(30), "audit.retentionDays"),
        ] {
            let mut runtime = base();
            if runtime.get(section).is_none() {
                runtime[section] = json!({});
            }
            runtime[section][key] = value;
            let error = load(runtime).unwrap_err();
            assert_eq!(error.code(), "config.removed-key", "{key}: {error}");
            assert_eq!(error.pointer(), format!("/{section}/{key}"));
            assert!(error.suggested_action().contains(replacement), "{error}");
        }

        for (pointer, key, value, replacement) in [
            (
                "/providers/sms-gateway",
                "attemptTimeoutSeconds",
                json!(10),
                "`attemptTimeoutSeconds: 10` becomes `attemptTimeoutMilliseconds: 10000`",
            ),
            (
                "/providers/sms-gateway",
                "timeoutMilliseconds",
                json!(5000),
                "attemptTimeoutMilliseconds",
            ),
            (
                "/providers/sms-gateway",
                "concurrencyLimit",
                json!(4),
                "maximumConcurrentRequests",
            ),
            ("/providers/mail-relay", "kind", json!("smtp"), "type"),
            (
                "/providers/sms-gateway/authentication",
                "kind",
                json!("static-authorization"),
                "type",
            ),
            (
                "/providers/sms-gateway/callbackVerifier",
                "kind",
                json!("hmac-sha256-body"),
                "type",
            ),
        ] {
            let mut runtime = base();
            runtime["providers"] = provider_connections();
            runtime
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(key.to_owned(), value);
            let error = load(runtime).unwrap_err();
            let removed: Vec<_> = match &error {
                RuntimeConfigError::Load(error) => error
                    .diagnostics()
                    .iter()
                    .filter(|diagnostic| diagnostic.code == "config.removed-key")
                    .collect(),
                other => panic!("{key}: {other}"),
            };
            assert_eq!(removed.len(), 1, "{key}: {error}");
            assert_eq!(removed[0].path, format!("{pointer}/{key}"));
            assert!(
                removed[0].suggested_action.contains(replacement),
                "{key}: {}",
                removed[0].suggested_action
            );
            assert!(removed[0].source.as_ref().unwrap().line.is_some());
        }
    }

    #[test]
    fn a_predecessor_runtime_requires_the_new_envelope() {
        let mut runtime = base();
        runtime["apiVersion"] = json!("id.registrystack.org/formats/messaging/runtime/v1alpha1");
        runtime["kind"] = json!("MessagingRuntimeConfig");
        let RuntimeConfigError::Load(error) = load(runtime).unwrap_err() else {
            panic!("expected a configuration diagnostic");
        };
        assert!(error
            .diagnostics()
            .iter()
            .any(|d| d.code == "config.retired-api-version"
                && d.suggested_action
                    .contains(NOTIFICATIONS_RUNTIME_API_VERSION)
                && d.suggested_action.contains("NotificationsRuntimeConfig")));
    }

    #[test]
    fn a_retired_api_version_names_its_replacement() {
        let mut runtime = base();
        runtime["apiVersion"] = json!(RETIRED_NOTIFICATIONS_RUNTIME_API_VERSION);
        let error = load(runtime).unwrap_err();
        assert_eq!(error.code(), "config.retired-api-version", "{error}");
        assert_eq!(error.pointer(), "/apiVersion");
        assert!(
            error
                .suggested_action()
                .contains(NOTIFICATIONS_RUNTIME_API_VERSION),
            "{error}"
        );
    }

    /// Two keys no block declares, inside the mapping at `pointer`, are both
    /// reported, each at its own line.
    fn assert_two_unknown_keys_reported(mut runtime: Value, pointer: &str) {
        let mapping = runtime
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap();
        mapping.insert("firstStray".to_owned(), json!("x"));
        mapping.insert("secondStray".to_owned(), json!("y"));
        let error = load(runtime).unwrap_err();
        let RuntimeConfigError::Load(load_error) = &error else {
            panic!("{pointer}: {error}");
        };
        let unknown: Vec<_> = load_error
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.code == "config.unknown-key")
            .collect();
        assert_eq!(unknown.len(), 2, "{pointer}: {error}");
        let mut paths: Vec<&str> = unknown
            .iter()
            .map(|diagnostic| diagnostic.path.as_str())
            .collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                format!("{pointer}/firstStray"),
                format!("{pointer}/secondStray")
            ]
        );
        let lines: BTreeSet<usize> = unknown
            .iter()
            .map(|diagnostic| diagnostic.source.as_ref().unwrap().line.unwrap())
            .collect();
        assert_eq!(lines.len(), 2, "{pointer}: {error}");
    }

    #[test]
    fn every_shared_block_reports_each_unknown_key_at_its_position() {
        // The OIDC issuer and client blocks share one mapping.
        assert_two_unknown_keys_reported(base(), "/authentication/oidc");
        assert_two_unknown_keys_reported(base(), "/audit");
        let mut runtime = base();
        runtime["providers"] = provider_connections();
        assert_two_unknown_keys_reported(runtime.clone(), "/providers/mail-relay");
        assert_two_unknown_keys_reported(runtime, "/providers/sms-gateway");
    }

    #[test]
    fn the_metrics_listener_must_be_private_and_apart_from_the_listener() {
        let mut value = base();
        value["metricsListener"] = json!({"bind": "127.0.0.1:8107"});
        assert!(matches!(
            load(value).unwrap_err(),
            RuntimeConfigError::MetricsListenerSharesSocket(
                MetricsBindError::OverlapsServedSocket("listener")
            )
        ));
        for bind in [
            "0.0.0.0:9090",
            "[::]:9090",
            "203.0.113.4:9090",
            "127.0.0.1:0",
            "[2001:db8::1]:9090",
        ] {
            let mut value = base();
            value["metricsListener"] = json!({"bind": bind});
            let error = load(value).unwrap_err();
            assert!(
                matches!(error, RuntimeConfigError::InvalidMetricsListener(_)),
                "{bind}: {error}"
            );
            assert!(!format!("{error:?}").contains(bind));
        }
        let mut value = base();
        value["metricsListener"] = json!({"bind": "127.0.0.1:9107"});
        assert!(load(value).unwrap().metrics_listener.is_some());
    }

    #[test]
    fn the_metrics_wildcard_needs_container_private_exposure() {
        let mut value = base();
        value["metricsListener"] = json!({"bind": "0.0.0.0:9107"});
        assert!(matches!(
            load(value).unwrap_err(),
            RuntimeConfigError::InvalidMetricsListener(MetricsBindError::Unspecified)
        ));
        let mut value = base();
        value["metricsListener"] =
            json!({"bind": "0.0.0.0:9107", "networkExposure": "container-private"});
        assert!(load(value).unwrap().metrics_listener.is_some());
        for bind in ["203.0.113.4:9107", "0.0.0.0:8107"] {
            let mut value = base();
            value["metricsListener"] =
                json!({"bind": bind, "networkExposure": "container-private"});
            let error = load(value).unwrap_err();
            let expected = if bind == "0.0.0.0:8107" {
                matches!(error, RuntimeConfigError::MetricsListenerSharesSocket(_))
            } else {
                matches!(error, RuntimeConfigError::InvalidMetricsListener(_))
            };
            assert!(expected, "{bind}: {error}");
        }
    }

    #[test]
    fn a_metrics_refusal_names_its_cause_and_remedy() {
        let refusal = |bind: &str| {
            let mut value = base();
            value["metricsListener"] = json!({"bind": bind});
            let error = load(value).unwrap_err();
            (error.to_string(), error.suggested_action())
        };
        let (message, action) = refusal("203.0.113.4:9107");
        assert!(message.contains("must be loopback or private"), "{message}");
        assert!(
            action.contains("keep metrics off public addresses"),
            "{action}"
        );
        assert!(!action.contains("container-private"), "{action}");
        let (_, action) = refusal("127.0.0.1:0");
        assert!(action.contains("non-zero port"), "{action}");
        assert!(!action.contains("container-private"), "{action}");
        let (_, action) = refusal("127.0.0.1:8107");
        assert!(action.contains("its own port"), "{action}");
        assert!(!action.contains("container-private"), "{action}");
        let (_, action) = refusal("0.0.0.0:9107");
        assert!(
            action.contains("metricsListener.networkExposure: container-private"),
            "{action}"
        );
    }

    #[test]
    fn the_metrics_listener_may_not_share_a_wildcard_listener_port() {
        assert!(!valid_metrics_listener(
            "10.0.0.5:8107".parse().unwrap(),
            ListenerNetworkExposure::PrivateAddress,
            "0.0.0.0:8107".parse().unwrap()
        ));
        assert!(!valid_metrics_listener(
            "10.0.0.5:8107".parse().unwrap(),
            ListenerNetworkExposure::PrivateAddress,
            "[::]:8107".parse().unwrap()
        ));
        assert!(valid_metrics_listener(
            "[fd00::5]:8107".parse().unwrap(),
            ListenerNetworkExposure::PrivateAddress,
            "0.0.0.0:8107".parse().unwrap()
        ));
    }

    #[test]
    fn allowed_clients_are_required_and_must_cover_every_profile() {
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!("unrestricted");
        let error = load(value).unwrap_err();
        assert!(
            matches!(error, RuntimeConfigError::AllowedClientsRequired { .. }),
            "{error}"
        );
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/allowedClients"
        );
        assert!(error.suggested_action().contains("allowedClients"));

        // The reader refuses the shapes that decide nothing: an empty list,
        // an omitted member, and a repeated client.
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] = json!([]);
        let error = load(value).unwrap_err();
        assert_eq!(error.code(), "config.invalid-value", "{error}");
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/allowedClients"
        );

        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]
            .as_object_mut()
            .unwrap()
            .remove("allowedClients");
        let error = load(value).unwrap_err();
        assert_eq!(error.code(), "config.missing-key", "{error}");
        assert!(error.to_string().contains("allowedClients"), "{error}");

        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!(["case-system", "operations-console", "case-system"]);
        let error = load(value).unwrap_err();
        assert_eq!(error.code(), "config.duplicate-item", "{error}");
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/allowedClients/2"
        );

        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!(["case-system"]);
        let error = load(value).unwrap_err();
        assert!(
            matches!(error, RuntimeConfigError::ProfileClientNotAllowed { .. }),
            "{error}"
        );
    }

    fn profile_naming(id: &str, clients: &[&str]) -> registry_notifications_core::AccessProfile {
        registry_notifications_core::AccessProfile {
            id: id.to_owned(),
            label: None,
            description: None,
            principal_claim: "sub".to_owned(),
            required_scopes: vec!["notifications:send".to_owned()],
            requester_clients: clients.iter().map(|client| (*client).to_owned()).collect(),
            actor_kind: None,
            acts_as: registry_notifications_core::ActsAs::Operator,
            sender_profiles: Vec::new(),
            templates: Vec::new(),
            allow_direct_content: false,
            requests_per_minute: 60,
            burst: 10,
            maximum_messages_per_day: None,
            maximum_messages_per_recipient_per_day: 100,
        }
    }

    fn from_package() -> Value {
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!("from-package");
        value
    }

    #[tokio::test]
    async fn from_package_admits_exactly_the_package_clients() {
        use crate::auth::tests::{keys, token};
        use registry_platform_oidc::TokenVerifier;

        let config = load(from_package()).expect("from-package loads against the starter package");
        let profiles = registry_notifications_core::AccessProfiles::new(vec![
            profile_naming("first", &["c1", "c2"]),
            profile_naming("second", &["c3"]),
        ])
        .unwrap();
        let admitted = config.admitted_clients(&profiles).unwrap();
        assert_eq!(admitted["main"].as_slice(), ["c1", "c2", "c3"]);
        let mut profile = config.verifier_profile("main", &admitted["main"]).unwrap();
        assert_eq!(profile.allowed_clients, ["c1", "c2", "c3"]);
        profile.allowed_algorithms = vec![jsonwebtoken::Algorithm::HS256];
        let verifier = TokenVerifier::new(profile, keys());
        let signed = |client: &str| {
            token(json!({
                "iss": "https://identity.example.test",
                "aud": "urn:example:notifications",
                "sub": "principal",
                "azp": client,
                "scope": "notifications:send",
            }))
        };
        for client in ["c1", "c2", "c3"] {
            verifier
                .verify(&signed(client))
                .await
                .unwrap_or_else(|error| panic!("{client} is admitted: {error}"));
        }
        let refused = verifier.verify(&signed("c4")).await;
        assert!(
            matches!(
                refused,
                Err(registry_platform_oidc::OidcError::ClientNotAllowed)
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn from_package_never_reaches_the_verifier_as_an_empty_list() {
        let config = load(from_package()).unwrap();
        let none = registry_notifications_core::AccessProfiles::default();
        let error = config.admitted_clients(&none).unwrap_err();
        assert!(
            matches!(error, RuntimeConfigError::AllowedClientsRequired { .. }),
            "{error}"
        );
    }

    #[test]
    fn an_explicit_list_missing_a_package_client_is_refused_with_the_profile() {
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!(["case-system"]);
        let config = RuntimeConfig::parse_with_environment(
            &serde_json::to_string(&value).unwrap(),
            &no_environment,
        )
        .unwrap();
        let profiles = registry_notifications_core::AccessProfiles::new(vec![
            profile_naming("covered", &["case-system"]),
            profile_naming("left-out", &["operations-console"]),
        ])
        .unwrap();
        let error = config.admitted_clients(&profiles).unwrap_err();
        assert!(
            matches!(&error, RuntimeConfigError::ProfileClientNotAllowed { profile, .. } if profile == "left-out"),
            "{error}"
        );
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/allowedClients"
        );
    }

    #[test]
    fn assertion_issuer_client_outside_the_package_is_refused_under_from_package() {
        let mut value = from_package();
        value["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] =
            json!({"unknown-client": ["https://assertions.example.test"]});
        let error = load(value).unwrap_err();
        assert!(
            matches!(
                error,
                RuntimeConfigError::AssertionIssuerClientNotAllowed { .. }
            ),
            "{error}"
        );
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/assertionIssuers/unknown-client"
        );
        let mut value = from_package();
        value["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] =
            json!({"case-system": ["https://assertions.example.test"]});
        assert!(!only_entry(&load(value).unwrap())
            .assertion_issuers
            .is_empty());
    }

    #[test]
    fn the_keywords_other_than_from_package_and_unrestricted_are_refused() {
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] = json!("any");
        let error = load(value).unwrap_err();
        assert_eq!(error.code(), "config.invalid-value", "{error}");
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/allowedClients"
        );
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!("unrestricted");
        assert!(matches!(
            load(value).unwrap_err(),
            RuntimeConfigError::AllowedClientsRequired { .. }
        ));
    }

    #[test]
    fn a_repeated_allowed_client_is_refused_at_the_repetition() {
        let mut value = base();
        let clients = value["authentication"]["oidc"]["issuers"]["main"]["allowedClients"]
            .as_array_mut()
            .unwrap();
        let first = clients[0].clone();
        clients.push(first);
        let last = clients.len() - 1;
        let error = load(value).unwrap_err();
        // The shared client list is a set (CFG-ID-6), so the reader refuses
        // the repetition and names the first listing.
        assert!(matches!(error, RuntimeConfigError::Load(_)), "{error}");
        assert_eq!(error.code(), "config.duplicate-item");
        assert_eq!(
            error.pointer(),
            format!("/authentication/oidc/issuers/main/allowedClients/{last}")
        );
        let report = error.to_string();
        assert!(report.contains("the list is a set"), "{report}");
        assert!(
            report.contains(
                "/authentication/oidc/issuers/main/allowedClients/0 the first occurrence"
            ),
            "{report}"
        );
    }

    #[test]
    fn assertion_issuers_may_name_only_allowed_clients() {
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] =
            json!({"unknown-client": ["https://assertions.example.test"]});
        let error = load(value).unwrap_err();
        assert!(
            matches!(
                error,
                RuntimeConfigError::AssertionIssuerClientNotAllowed { .. }
            ),
            "{error}"
        );
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/assertionIssuers/unknown-client"
        );
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] =
            json!({"case-system": ["https://a.test", "https://a.test"]});
        assert!(matches!(
            load(value).unwrap_err(),
            RuntimeConfigError::Block(_)
        ));
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] =
            json!({"case-system": ["https://assertions.example.test"]});
        assert!(!only_entry(&load(value).unwrap())
            .assertion_issuers
            .is_empty());
    }

    #[test]
    fn runtime_package_digest_pin_names_the_found_digest() {
        let mut value = base();
        value["package"]["expectedDigest"] = json!("sha256:ABC");
        assert!(matches!(
            load(value).unwrap_err(),
            RuntimeConfigError::Block(_)
        ));

        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime_value(root.path());
        let path = write_project(root.path(), &runtime, &package_value());
        let config =
            RuntimeConfig::load_with_environment(&path, &no_environment, DEFAULT_POSTURE).unwrap();
        let digest = config.load_package().unwrap().package.digest().to_owned();

        runtime["package"]["expectedDigest"] = json!(digest);
        let path = write_project(root.path(), &runtime, &package_value());
        RuntimeConfig::load_with_environment(&path, &no_environment, DEFAULT_POSTURE).unwrap();

        let pinned = format!("sha256:{}", "a".repeat(64));
        runtime["package"]["expectedDigest"] = json!(pinned);
        let path = write_project(root.path(), &runtime, &package_value());
        let error = RuntimeConfig::load_with_environment(&path, &no_environment, DEFAULT_POSTURE)
            .unwrap_err();
        assert!(matches!(&error, RuntimeConfigError::Package(_)), "{error}");
        assert_eq!(error.pointer(), "/package/expectedDigest");
        assert!(error.to_string().contains(&digest), "{error}");
        assert!(!error.to_string().contains(&pinned), "{error}");

        // A changed template is a changed package: the pin that matched it
        // no longer does.
        runtime["package"]["expectedDigest"] = json!(digest);
        let path = write_project(root.path(), &runtime, &package_value());
        std::fs::write(
            root.path()
                .join("package/templates/appointment-reminder/1/en/subject.j2"),
            "Changed {{ day|date }}",
        )
        .unwrap();
        assert!(matches!(
            RuntimeConfig::load_with_environment(&path, &no_environment, DEFAULT_POSTURE)
                .unwrap_err(),
            RuntimeConfigError::Package(_)
        ));
    }

    #[test]
    fn listener_and_secret_rules_are_enforced() {
        let mut value = base();
        value["listener"]["bind"] = json!("10.0.0.5:8107");
        assert!(matches!(
            load(value).unwrap_err(),
            RuntimeConfigError::InvalidListener
        ));

        let mut value = base();
        value["listener"] = json!({
            "bind": "0.0.0.0:8107",
            "tlsTermination": "operator-controlled-upstream",
            "networkExposure": "container-private"
        });
        load(value).unwrap();

        let mut value = base();
        value["database"]["runtimeUrlRef"] = json!("postgres://user:hunter2@db/notifications");
        let error = load(value).unwrap_err();
        assert!(matches!(error, RuntimeConfigError::Block(_)));
        assert!(!error.to_string().contains("hunter2"));

        let mut value = base();
        value["secretProviders"] = json!({"file": {"root": "/placeholder/secrets"}});
        assert!(matches!(
            load(value).unwrap_err(),
            RuntimeConfigError::Block(_)
        ));

        let mut value = base();
        value["secretProviders"] = json!({});
        assert!(matches!(
            load(value).unwrap_err(),
            RuntimeConfigError::Block(_)
        ));
    }

    #[test]
    fn an_empty_assertion_issuer_map_is_refused_at_its_pointer() {
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] = json!({});
        let error = load(value).unwrap_err();
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/assertionIssuers"
        );
    }

    #[test]
    fn a_listed_client_with_no_assertion_issuers_is_refused_at_that_client() {
        let mut value = base();
        value["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] =
            json!({"case-system": []});
        let error = load(value).unwrap_err();
        assert_eq!(error.code(), "config.invalid-value", "{error}");
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/assertionIssuers/case-system"
        );
    }

    #[test]
    fn relative_paths_are_refused() {
        let mut value = base();
        value["audit"]["path"] = json!("audit");
        let error = load(value).unwrap_err();
        assert_eq!(error.pointer(), "/audit/path");
        assert!(matches!(
            RuntimeConfig::load_with_environment("runtime.yaml", &no_environment, DEFAULT_POSTURE),
            Err(RuntimeConfigError::Load(_))
        ));
    }

    #[test]
    fn runtime_refuses_the_retired_plaintext_key() {
        let mut value = base();
        value["database"]["testOnlyPlaintext"] = json!(true);
        let error = load(value).unwrap_err();
        assert_eq!(error.code(), "config.removed-key");
        assert_eq!(error.pointer(), "/database/testOnlyPlaintext");
        assert!(
            error.suggested_action().contains("database.transport"),
            "missing database.transport guidance"
        );
        let RuntimeConfigError::Load(refusal) = &error else {
            panic!("expected a reader refusal");
        };
        let diagnostic = refusal
            .diagnostics()
            .iter()
            .find(|finding| finding.path == "/database/testOnlyPlaintext")
            .expect("retired key diagnostic");
        assert_eq!(diagnostic.code, "config.removed-key");
        assert!(
            diagnostic
                .source
                .as_ref()
                .is_some_and(|source| source.line.is_some() && source.column.is_some()),
            "missing source location"
        );
    }

    #[test]
    fn a_refused_value_is_not_repeated() {
        let mut value = base();
        value["retention"] = json!({"payloadDays": "secret:env/hunter2"});
        let error = load(value).unwrap_err();
        assert!(!error.to_string().contains("hunter2"), "{error}");
    }

    #[test]
    fn debug_output_redacts_database_references() {
        let config = load(base()).unwrap();
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("NOTIFICATIONS_RUNTIME_URL"));
        assert!(!rendered.contains("NOTIFICATIONS_MIGRATION_URL"));
    }

    #[test]
    fn a_refused_package_value_is_not_repeated_in_the_startup_report() {
        let root = tempfile::tempdir().unwrap();
        let runtime = runtime_value(root.path());
        let canary = "DO_NOT_DISCLOSE_PACKAGE_VALUE";
        let mut package = package_value();
        package["accessProfiles"]["case-notices"]["principalClaim"] = json!(canary);
        let profile = package["accessProfiles"]["case-notices"].take();
        package["accessProfiles"] = json!({ canary: profile });
        let path = write_project(root.path(), &runtime, &package);
        let error = RuntimeConfig::load_with_environment(&path, &no_environment, DEFAULT_POSTURE)
            .unwrap_err();
        assert!(matches!(error, RuntimeConfigError::Package(_)), "{error}");
        assert!(!error.to_string().contains(canary), "{error}");
        let report = startup_report(&path, &error, DEFAULT_POSTURE).expect("a package report");
        assert!(report.error_count() > 0);
        for diagnostic in report.diagnostics() {
            assert!(!diagnostic.message.contains(canary), "{diagnostic:?}");
            assert!(
                !diagnostic.suggested_action.contains(canary),
                "{diagnostic:?}"
            );
        }
    }

    #[test]
    fn an_invalid_package_is_refused_at_load() {
        let root = tempfile::tempdir().unwrap();
        let runtime = runtime_value(root.path());
        let mut package = package_value();
        package["accessProfiles"]["case-notices"]["templates"] = json!([]);
        let path = write_project(root.path(), &runtime, &package);
        let error = RuntimeConfig::load_with_environment(&path, &no_environment, DEFAULT_POSTURE)
            .unwrap_err();
        assert!(matches!(error, RuntimeConfigError::Package(_)), "{error}");
        assert_eq!(error.pointer(), "/package/root");
        assert!(
            error
                .to_string()
                .contains(" package.root/notifications.yaml "),
            "{error}"
        );

        let mut package = package_value();
        package["accessProfiles"]["case-notices"]["providerUrl"] = json!("https://x.test");
        let path = write_project(root.path(), &runtime, &package);
        let error = RuntimeConfig::load_with_environment(&path, &no_environment, DEFAULT_POSTURE)
            .unwrap_err();
        assert!(matches!(error, RuntimeConfigError::Package(_)), "{error}");
        assert!(error.to_string().contains("providerUrl"), "{error}");

        let mut package = package_value();
        package["providers"]["mail-relay"]["endpointRef"] = json!("${RELAY_URL}");
        let path = write_project(root.path(), &runtime, &package);
        let error = RuntimeConfig::load_with_environment(&path, &no_environment, DEFAULT_POSTURE)
            .unwrap_err();
        assert!(!error.to_string().contains("RELAY_URL"), "{error}");
        let RuntimeConfigError::Package(error) = error else {
            panic!("{error}");
        };
        let refusals: Vec<_> = error
            .report()
            .expect("an authored expression is refused with a report")
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect();
        assert_eq!(
            refusals,
            [(
                "config.substitution-not-allowed",
                "/providers/mail-relay/endpointRef"
            )]
        );
    }

    /// Runtime connections for both starter providers.
    pub(crate) fn provider_connections() -> Value {
        json!({
            "mail-relay": {
                "type": "smtp",
                "host": "smtp.example.org",
                "tls": "starttls",
                "authentication": {
                    "usernameRef": "secret:file/smtp-username",
                    "passwordRef": "secret:env/SMTP_PASSWORD"
                }
            },
            "sms-gateway": {
                "type": "http",
                "baseUrl": "https://gateway.example.org/v1/",
                "attemptTimeoutMilliseconds": 5000,
                "maximumResponseBytes": 65536,
                "maximumConcurrentRequests": 4,
                "redirects": "deny",
                "authentication": {
                    "type": "static-authorization",
                    "tokenRef": "secret:file/gateway-token"
                },
                "callbackVerifier": {
                    "type": "hmac-sha256-body",
                    "header": "x-signature",
                    "encoding": "hex",
                    "secretRef": "secret:file/gateway-callback-key"
                }
            }
        })
    }

    /// Enable only the file secret provider, moving the database
    /// references onto it.
    fn file_secrets_only(value: &mut Value) {
        value["secretProviders"] = json!({"file": {"root": "/placeholder/secrets"}});
        value["database"]["runtimeUrlRef"] = json!("secret:file/runtime-url");
        value["database"]["migrationUrlRef"] = json!("secret:file/migration-url");
    }

    #[test]
    fn provider_connections_load_against_the_package_declarations() {
        let mut value = base();
        value["providers"] = provider_connections();
        value["providers"]["sms-gateway"]["tlsTrustProfile"] = json!("gateway-ca");
        value["tlsTrustProfiles"] = json!({"gateway-ca": {"bundleRef": "secret:file/gateway-ca"}});
        let config = load(value).unwrap();
        assert_eq!(config.providers.len(), 2);
        assert!(matches!(
            config.providers["mail-relay"],
            ProviderConnection::Smtp { .. }
        ));
        assert!(matches!(
            config.providers["sms-gateway"],
            ProviderConnection::Http { .. }
        ));
        let rendered = format!("{config:?}");
        for reference in ["SMTP_PASSWORD", "gateway-token", "secret:file/gateway-ca"] {
            assert!(!rendered.contains(reference), "{rendered}");
        }

        // A package provider without a connection is not a configuration
        // error: its messages fail with provider-unconfigured.
        load(base()).unwrap();
    }

    #[test]
    fn a_connection_the_package_does_not_declare_or_of_another_kind_is_refused() {
        let mut value = base();
        value["providers"] = json!({"relay-two": provider_connections()["mail-relay"].clone()});
        let error = load(value).unwrap_err();
        assert_eq!(error.pointer(), "/providers/relay-two");
        assert_eq!(error.code(), "notifications.runtime.undeclared-provider");
        assert!(error.to_string().contains("does not declare"), "{error}");

        let mut value = base();
        value["providers"] = json!({"mail-relay": provider_connections()["sms-gateway"].clone()});
        let error = load(value).unwrap_err();
        assert_eq!(error.pointer(), "/providers/mail-relay/type");
        assert_eq!(error.code(), "notifications.runtime.provider-type-mismatch");
        assert!(
            error
                .to_string()
                .contains("type other than the package declares, smtp"),
            "{error}"
        );
    }

    #[test]
    fn a_connection_that_fails_its_checks_names_the_provider_and_the_member() {
        let mut value = base();
        value["providers"] = provider_connections();
        value["providers"]["mail-relay"]["port"] = json!(0);
        let error = load(value).unwrap_err();
        assert_eq!(error.code(), "config.out-of-range", "{error}");
        assert_eq!(error.pointer(), "/providers/mail-relay/port");

        let mut value = base();
        value["providers"] = provider_connections();
        value["providers"]["mail-relay"]["port"] = json!(465);
        let error = load(value).unwrap_err();
        assert_eq!(
            error.code(),
            "notifications.runtime.invalid-provider-connection"
        );
        assert_eq!(error.pointer(), "/providers/mail-relay/port");

        let mut value = base();
        value["providers"] = provider_connections();
        value["providers"]["sms-gateway"]["maximumConcurrentRequests"] = json!(9);
        let error = load(value).unwrap_err();
        assert_eq!(
            error.pointer(),
            "/providers/sms-gateway/maximumConcurrentRequests"
        );
        assert!(
            error.to_string().contains("maximumConcurrentRequests"),
            "{error}"
        );

        let mut value = base();
        value["providers"] = provider_connections();
        value["providers"]["sms-gateway"]
            .as_object_mut()
            .unwrap()
            .remove("callbackVerifier");
        let error = load(value).unwrap_err();
        assert_eq!(error.pointer(), "/providers/sms-gateway/callbackVerifier");
        assert!(error.to_string().contains("callbackVerifier"), "{error}");

        let mut value = base();
        value["providers"] = provider_connections();
        value["providers"]["sms-gateway"]["region"] = json!("eu");
        assert!(matches!(
            load(value).unwrap_err(),
            RuntimeConfigError::Load(_)
        ));
    }

    #[test]
    fn a_provider_secret_reference_must_parse_and_name_an_enabled_secret_provider() {
        let mut value = base();
        value["providers"] = provider_connections();
        value["providers"]["mail-relay"]["authentication"]["passwordRef"] = json!("hunter2");
        let error = load(value).unwrap_err();
        assert!(matches!(error, RuntimeConfigError::Load(_)), "{error}");
        assert_eq!(
            error.pointer(),
            "/providers/mail-relay/authentication/passwordRef"
        );
        assert!(!error.to_string().contains("hunter2"), "{error}");

        let mut value = base();
        value["providers"] = provider_connections();
        value["providers"]["sms-gateway"]["authentication"]["tokenRef"] = json!("hunter2");
        let error = load(value).unwrap_err();
        assert!(matches!(error, RuntimeConfigError::Load(_)), "{error}");
        assert_eq!(
            error.pointer(),
            "/providers/sms-gateway/authentication/tokenRef"
        );
        assert!(!error.to_string().contains("hunter2"), "{error}");

        let mut value = base();
        file_secrets_only(&mut value);
        value["providers"] = provider_connections();
        let error = load(value).unwrap_err();
        assert!(
            matches!(error, RuntimeConfigError::BindingSecret { .. }),
            "{error}"
        );
        assert_eq!(
            error.pointer(),
            "/providers/mail-relay/authentication/passwordRef"
        );
        assert_eq!(
            error.code(),
            "notifications.runtime.secret-provider-disabled"
        );

        let mut value = base();
        file_secrets_only(&mut value);
        value["providers"] = json!({"sms-gateway": provider_connections()["sms-gateway"].clone()});
        value["providers"]["sms-gateway"]["callbackVerifier"]["secretRef"] =
            json!("secret:env/CALLBACK_KEY");
        let error = load(value).unwrap_err();
        assert_eq!(
            error.pointer(),
            "/providers/sms-gateway/callbackVerifier/secretRef"
        );
        assert!(!error.to_string().contains("CALLBACK_KEY"), "{error}");
    }

    #[test]
    fn a_trust_profile_must_be_declared_and_its_bundle_a_secret_reference() {
        let mut value = base();
        value["providers"] = provider_connections();
        value["providers"]["sms-gateway"]["tlsTrustProfile"] = json!("gateway-ca");
        let error = load(value).unwrap_err();
        assert!(
            matches!(error, RuntimeConfigError::UndeclaredTrustProfile { .. }),
            "{error}"
        );
        assert_eq!(error.pointer(), "/providers/sms-gateway/tlsTrustProfile");

        let mut value = base();
        value["tlsTrustProfiles"] = json!({"gateway-ca": {"bundleRef": "/etc/ca.pem"}});
        let error = load(value).unwrap_err();
        assert!(matches!(error, RuntimeConfigError::Load(_)), "{error}");
        assert_eq!(error.pointer(), "/tlsTrustProfiles/gateway-ca/bundleRef");

        let mut value = base();
        file_secrets_only(&mut value);
        value["tlsTrustProfiles"] = json!({"gateway-ca": {"bundleRef": "secret:env/CA"}});
        let error = load(value).unwrap_err();
        assert_eq!(error.pointer(), "/tlsTrustProfiles/gateway-ca/bundleRef");
    }

    #[test]
    fn the_verifier_admits_only_the_access_token_media_type() {
        let config = load(base()).unwrap();
        let admitted = AdmittedClients::new(vec!["case-system".to_owned()]).unwrap();
        let profile = config.verifier_profile("main", &admitted).unwrap();
        assert!(registry_platform_oidc::is_access_token_typ_pair(
            &profile.allowed_typ
        ));
        assert!(!profile
            .allowed_typ
            .iter()
            .any(|value| value.eq_ignore_ascii_case("JWT")));
    }

    fn codes_and_pointers(diagnostics: &[Diagnostic]) -> Vec<(&str, &str)> {
        diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect()
    }

    #[test]
    fn runtime_definition_maps_refuse_separator_lookalikes_at_both_keys() {
        fn key_position(text: &str, id: &str) -> (usize, usize) {
            text.lines()
                .enumerate()
                .find_map(|(line, text)| {
                    (text.trim_start() == format!("{id}:")).then(|| {
                        (
                            line + 1,
                            text.find(id).expect("key begins on its source line") + 1,
                        )
                    })
                })
                .expect("runtime key is authored")
        }

        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime_value(root.path());
        runtime["providers"] = provider_connections();
        let provider = runtime["providers"]["mail-relay"].clone();
        runtime["providers"]["mail_relay"] = provider;
        runtime["tlsTrustProfiles"] = json!({
            "gateway-ca": {"bundleRef": "secret:file/gateway-ca"},
            "gateway_ca": {"bundleRef": "secret:file/other-ca"}
        });
        let path = write_project(root.path(), &runtime, &package_value());
        let text = std::fs::read_to_string(&path).unwrap();
        let check = check_runtime_file(&path, CheckedAgainst::Nothing, true, DEFAULT_POSTURE);
        let collisions = check
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code.ends_with("-id-collision"))
            .collect::<Vec<_>>();
        assert_eq!(collisions.len(), 2, "{collisions:?}");
        for (diagnostic, code, primary, related, first, second) in [
            (
                collisions[0],
                "notifications.runtime.provider-id-collision",
                "/providers/mail_relay",
                "/providers/mail-relay",
                "mail-relay",
                "mail_relay",
            ),
            (
                collisions[1],
                "notifications.runtime.tls-trust-profile-id-collision",
                "/tlsTrustProfiles/gateway_ca",
                "/tlsTrustProfiles/gateway-ca",
                "gateway-ca",
                "gateway_ca",
            ),
        ] {
            assert_eq!(diagnostic.code, code);
            assert_eq!(diagnostic.path, primary);
            assert_eq!(diagnostic.related.len(), 1);
            assert_eq!(diagnostic.related[0].path, related);
            let source = diagnostic.source.as_ref().expect("primary source");
            assert_eq!(
                (source.line.unwrap(), source.column.unwrap()),
                key_position(&text, second)
            );
            assert_eq!(
                (
                    diagnostic.related[0].line.unwrap(),
                    diagnostic.related[0].column.unwrap(),
                ),
                key_position(&text, first)
            );
        }
        let config = check.config().expect("decoded runtime is retained");
        assert!(config
            .findings(None)
            .iter()
            .any(RuntimeConfigError::is_identifier_collision));

        let mut independent = runtime_value(root.path());
        independent["providers"] = json!({"shared-id": provider_connections()["mail-relay"]});
        independent["tlsTrustProfiles"] =
            json!({"shared_id": {"bundleRef": "secret:file/gateway-ca"}});
        let path = write_project(root.path(), &independent, &package_value());
        assert!(
            check_runtime_file(&path, CheckedAgainst::Nothing, true, DEFAULT_POSTURE)
                .diagnostics
                .iter()
                .all(|diagnostic| !diagnostic.code.ends_with("-id-collision"))
        );
    }

    fn runtime_with_provider_collisions(root: &Path, pairs: usize) -> (Value, Value) {
        let mut runtime = runtime_value(root);
        let mut package = package_value();
        let connection = provider_connections()["mail-relay"].clone();
        runtime["providers"] = json!({});
        let providers = runtime["providers"]
            .as_object_mut()
            .expect("providers is a mapping");
        let declarations = package["providers"]
            .as_object_mut()
            .expect("package providers is a mapping");
        for index in 0..pairs {
            for id in [format!("relay-{index:03}"), format!("relay_{index:03}")] {
                providers.insert(id.clone(), connection.clone());
                declarations.insert(id, json!({"type": "smtp"}));
            }
        }
        (runtime, package)
    }

    #[test]
    fn runtime_collision_reports_are_sorted_and_bounded_per_file() {
        let root = tempfile::tempdir().unwrap();
        let hidden = 21;
        let pairs = MAXIMUM_DIAGNOSTICS_PER_FILE + hidden;
        let (runtime, package) = runtime_with_provider_collisions(root.path(), pairs);
        let path = write_project(root.path(), &runtime, &package);

        let checked = check_runtime_file(&path, CheckedAgainst::Nothing, true, DEFAULT_POSTURE);
        assert_eq!(checked.diagnostics.len(), MAXIMUM_DIAGNOSTICS_PER_FILE + 1);
        assert!(checked.diagnostics[..MAXIMUM_DIAGNOSTICS_PER_FILE]
            .iter()
            .all(|diagnostic| diagnostic.code == "notifications.runtime.provider-id-collision"));
        let marker = checked.diagnostics.last().unwrap();
        assert_eq!(marker.severity, Severity::Error);
        assert_eq!(marker.code, "config.too-many-problems");
        assert_eq!(
            marker.message,
            format!("{hidden} more problems in this file are not shown")
        );
        assert_eq!(marker.path, "");
        assert_eq!(marker.artifact.as_deref(), Some(NOTIFICATIONS_RUNTIME_KIND));
        let source = marker.source.as_ref().unwrap();
        assert_eq!(source.file, path.display().to_string());
        assert_eq!((source.line, source.column), (None, None));
        assert_eq!(checked.files_checked, 1);

        let error = RuntimeConfig::load_with_environment(&path, &no_environment, DEFAULT_POSTURE)
            .unwrap_err();
        assert!(matches!(error, RuntimeConfigError::ProviderIdCollision));
        let startup = startup_report(&path, &error, DEFAULT_POSTURE)
            .expect("a file-owned refusal has a report");
        assert_eq!(
            startup.diagnostics().len(),
            MAXIMUM_DIAGNOSTICS_PER_FILE + 1
        );
        assert_eq!(startup.files_checked(), Some(1));
        assert_eq!(startup.diagnostics().last(), Some(marker));
    }

    #[test]
    fn an_offline_check_reports_every_broken_rule_at_its_position() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime_value(root.path());
        runtime["retention"] = json!({"payloadRetentionDays": 10, "recordRetentionDays": 9});
        runtime["providers"] = provider_connections();
        runtime["providers"]["sms-gateway"]["tlsTrustProfile"] = json!("gateway-ca");
        runtime["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            json!(["case-system"]);
        let path = write_project(root.path(), &runtime, &package_value());

        let check = check_runtime_file(&path, CheckedAgainst::Nothing, true, DEFAULT_POSTURE);
        assert!(!check.unavailable);
        assert_eq!(
            codes_and_pointers(&check.diagnostics),
            [
                (
                    "notifications.runtime.undeclared-tls-trust-profile",
                    "/providers/sms-gateway/tlsTrustProfile"
                ),
                (
                    "notifications.runtime.record-retention-shorter-than-payload",
                    "/retention/recordRetentionDays"
                ),
            ]
        );
        for diagnostic in &check.diagnostics {
            let source = diagnostic.source.as_ref().unwrap();
            assert_eq!(source.file, path.display().to_string());
            assert!(source.line.is_some() && source.column.is_some());
            assert!(!diagnostic.suggested_action.is_empty());
        }

        // The rules about the package run when the package is given.
        let text = std::fs::read_to_string(&path).unwrap();
        let config = RuntimeConfig::parse_with_environment(&text, &no_environment).unwrap();
        let package = load_runtime_package(&config.package).unwrap();
        let check = check_runtime_file(
            &path,
            CheckedAgainst::Package(&package),
            true,
            DEFAULT_POSTURE,
        );
        assert!(codes_and_pointers(&check.diagnostics).contains(&(
            "notifications.runtime.profile-client-not-allowed",
            "/authentication/oidc/issuers/main/allowedClients"
        )));

        // The package `package.root` names is the one the check reads by
        // default.
        let check = check_runtime_file(&path, CheckedAgainst::NamedPackage, true, DEFAULT_POSTURE);
        assert!(check.package.is_some());
        assert!(codes_and_pointers(&check.diagnostics).contains(&(
            "notifications.runtime.profile-client-not-allowed",
            "/authentication/oidc/issuers/main/allowedClients"
        )));

        // The startup refusal reports the same findings.
        let error = RuntimeConfig::load_with_environment(&path, &no_environment, DEFAULT_POSTURE)
            .unwrap_err();
        let report = startup_report(&path, &error, DEFAULT_POSTURE).unwrap();
        assert_eq!(report.diagnostics().len(), 3, "{error}");
    }

    #[test]
    fn call_context_offline_check_defers_the_origin_and_checks_the_document_provider() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime_value(root.path());
        runtime["authentication"]["callContext"] = json!({
            "trustDomain": "${SESSION_ORIGIN}",
            "jwksSource": {"type": "static", "documentRef": "secret:file/context-jwks"}
        });
        let path = write_project(root.path(), &runtime, &package_value());
        let check = check_runtime_file(&path, CheckedAgainst::Nothing, false, DEFAULT_POSTURE);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);

        runtime["authentication"]["callContext"]["trustDomain"] =
            json!("https://session.example.test");
        runtime["secretProviders"] = json!({"environment": {}});
        runtime["audit"]["hashKeyRef"] = json!("secret:env/AUDIT_KEY");
        std::fs::write(&path, serde_norway::to_string(&runtime).unwrap()).unwrap();
        let check = check_runtime_file(&path, CheckedAgainst::Nothing, false, DEFAULT_POSTURE);
        let error = load(runtime).unwrap_err();
        assert_eq!(
            error.code(),
            "notifications.runtime.secret-provider-disabled"
        );
        assert_eq!(
            error.pointer(),
            "/authentication/callContext/jwksSource/documentRef"
        );
        assert_eq!(
            codes_and_pointers(&check.diagnostics),
            [(error.code(), error.pointer().as_str())]
        );
        let action = &check.diagnostics[0].suggested_action;
        assert_eq!(action, &error.suggested_action());
        assert!(action.contains("secretProviders.file"), "{action}");
        let remedy = action.to_lowercase();
        assert!(
            remedy.contains("mount") && remedy.contains("public") && remedy.contains("jwks"),
            "{action}"
        );
    }

    #[test]
    fn deferred_call_context_still_checks_the_file_provider() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime_value(root.path());
        runtime["authentication"]["callContext"] = json!({
            "trustDomain": "${SESSION_ORIGIN}",
            "jwksSource": {"type": "${SOURCE_TYPE}", "documentRef": "secret:file/context-jwks"}
        });
        runtime["audit"]["hashKeyRef"] = json!("secret:env/AUDIT_KEY");
        let path = root.path().canonicalize().unwrap().join("runtime.yaml");
        let check = |value: &Value| {
            std::fs::write(&path, serde_norway::to_string(value).unwrap()).unwrap();
            check_runtime_file(&path, CheckedAgainst::Nothing, false, DEFAULT_POSTURE)
        };
        let pointer = "/authentication/callContext/jwksSource/documentRef";
        let mut disabled = runtime.clone();
        disabled["secretProviders"] = json!({"environment": {}});
        let refused = check(&disabled);
        assert_eq!(
            codes_and_pointers(&refused.diagnostics),
            [("notifications.runtime.secret-provider-disabled", pointer)]
        );
        assert_eq!(refused.diagnostics[0].severity, Severity::Error);
        let action = &refused.diagnostics[0].suggested_action;
        assert!(action.contains("secretProviders.file"), "{action}");

        let valid = check(&runtime);
        assert!(valid.diagnostics.is_empty(), "{:?}", valid.diagnostics);

        runtime["authentication"]["callContext"]["jwksSource"]["documentRef"] =
            json!("secret:file/${SESSION_JWKS}");
        let refused = check(&runtime);
        assert_eq!(
            codes_and_pointers(&refused.diagnostics),
            [("config.substitution-not-allowed", pointer)]
        );
        assert_eq!(refused.diagnostics[0].severity, Severity::Error);
    }

    #[test]
    fn an_offline_check_without_substitution_leaves_an_expression_to_the_deployment() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime_value(root.path());
        runtime["listener"]["bind"] = json!("${NOTIFICATIONS_CHECK_UNSET_BIND}");
        runtime["authentication"]["oidc"]["issuers"]["main"]["issuer"] =
            json!("${NOTIFICATIONS_CHECK_UNSET_ISSUER}");
        let path = write_project(root.path(), &runtime, &package_value());

        let check = check_runtime_file(&path, CheckedAgainst::Nothing, false, DEFAULT_POSTURE);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);

        let check = check_runtime_file(&path, CheckedAgainst::Nothing, true, DEFAULT_POSTURE);
        assert_eq!(
            codes_and_pointers(&check.diagnostics),
            [
                (
                    "config.substitution",
                    "/authentication/oidc/issuers/main/issuer"
                ),
                ("config.substitution", "/listener/bind"),
            ]
        );
    }

    #[test]
    fn a_deferred_listener_bind_defers_only_the_metrics_socket_comparison() {
        let root = tempfile::tempdir().unwrap();
        let check = |bind: &str| {
            let mut runtime = runtime_value(root.path());
            runtime["listener"]["bind"] = json!("${NOTIFICATIONS_CHECK_UNSET_BIND}");
            runtime["metricsListener"] = json!({"bind": bind});
            let path = write_project(root.path(), &runtime, &package_value());
            check_runtime_file(&path, CheckedAgainst::Nothing, false, DEFAULT_POSTURE)
                .diagnostics
                .iter()
                .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
                .collect::<Vec<_>>()
        };
        // The stand-in listener is 127.0.0.1:8107: a metrics bind on it is not
        // judged until the environment supplies the real listener.
        assert!(check("127.0.0.1:8107").is_empty());
        for bind in ["169.254.1.1:9107", "203.0.113.4:9107", "0.0.0.0:9107"] {
            assert_eq!(
                check(bind),
                [(
                    "notifications.runtime.invalid-metrics-listener".to_owned(),
                    "/metricsListener/bind".to_owned()
                )],
                "{bind}"
            );
        }
    }

    #[test]
    fn an_offline_check_of_an_absent_named_package_reports_it_at_the_root() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime_value(root.path());
        let absent = root.path().canonicalize().unwrap().join("absent-package");
        runtime["package"]["root"] = json!(absent.display().to_string());
        let path = write_project(root.path(), &runtime, &package_value());

        let check = check_runtime_file(&path, CheckedAgainst::NamedPackage, true, DEFAULT_POSTURE);
        assert!(check.unavailable);
        assert!(check.package.is_none());
        assert_eq!(
            codes_and_pointers(&check.diagnostics),
            [("notifications.package.invalid", "/package/root")]
        );
        let source = check.diagnostics[0].source.as_ref().unwrap();
        assert!(source.line.is_some());
        // The binary is named as it is installed, and an absent package is
        // fixed by building it, not by checking the project.
        assert!(
            check.diagnostics[0]
                .message
                .contains("`notificationsctl package`"),
            "{}",
            check.diagnostics[0].message
        );
        assert_eq!(
            check.diagnostics[0].suggested_action,
            "Build the package with `notificationsctl package PROJECT --output DIRECTORY`, then point package.root at DIRECTORY."
        );

        // An expression the check leaves to the deployment is not read.
        runtime["package"]["root"] = json!("${NOTIFICATIONS_CHECK_UNSET_ROOT}");
        let path = write_project(root.path(), &runtime, &package_value());
        let check = check_runtime_file(&path, CheckedAgainst::NamedPackage, false, DEFAULT_POSTURE);
        assert!(!check.unavailable);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
    }

    #[test]
    fn an_offline_check_of_an_unreadable_file_reports_it_unavailable() {
        let root = tempfile::tempdir().unwrap();
        let absent = root.path().canonicalize().unwrap().join("absent.yaml");
        let check = check_runtime_file(&absent, CheckedAgainst::Nothing, true, DEFAULT_POSTURE);
        assert!(check.unavailable);
        assert_eq!(check.diagnostics.len(), 1);
    }

    #[test]
    fn a_startup_refusal_by_the_reader_reports_every_reader_diagnostic() {
        let mut runtime = base();
        runtime["audit"]["firstStray"] = json!(1);
        runtime["listener"]["secondStray"] = json!(2);
        let root = tempfile::tempdir().unwrap();
        rebase(&mut runtime, root.path());
        let path = write_project(root.path(), &runtime, &package_value());
        let error = RuntimeConfig::load_with_environment(&path, &no_environment, DEFAULT_POSTURE)
            .unwrap_err();
        let report = startup_report(&path, &error, DEFAULT_POSTURE).unwrap();
        assert_eq!(
            codes_and_pointers(report.diagnostics()),
            [
                ("config.unknown-key", "/audit/firstStray"),
                ("config.unknown-key", "/listener/secondStray"),
            ]
        );
    }
}
