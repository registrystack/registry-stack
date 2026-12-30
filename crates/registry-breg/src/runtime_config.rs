// SPDX-License-Identifier: Apache-2.0
//! Strict deployment-only runtime configuration for Base Registry Engine.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fmt, fs,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::jwk::JwkSet;
use registry_platform_audit::{
    AuditDestination, AuditDestinationError, AuditDestinationKind, AuditProfile,
};
use registry_platform_config::{
    check_metrics_bind_address, check_metrics_bind_apart, claims, Admitted, AllowedClients,
    AuditKeyConfig, CallContextVerifierConfig, CallerIssuerCore, CallerIssuerEntry, CallerIssuers,
    ClientRule, DatabaseMember, DatabaseTransport, DatabaseTransportError, DeclaredPosture,
    DevelopmentWitness, ExplicitProductionSetting, FoundExplicitSetting, JwksSource,
    LoadedRuntimeConfig, MetricsBindError, PackageConfig as SharedPackageConfig, Posture,
    PostureReport, RemovedKey, RuntimeConfigLoader, RuntimeEnvelope, SecretError, SecretFileCheck,
    SecretReference, SecretResolver, SettingOrigin, TaskGrantStatusConfig,
    REMOVED_DATABASE_TEST_ONLY_PLAINTEXT, REMOVED_OIDC_JWKS_SOURCE_KIND,
};
use registry_platform_crypto::{delivery_signature::DeliveryKeys, PublicJwk, SigningAlgorithm};
#[cfg(feature = "schema")]
use registry_platform_httputil::destination::{
    MAX_DESTINATION_ORIGIN_URL_BYTES, MAX_DESTINATION_PRIVATE_CIDRS, MAX_DESTINATION_TARGET_BYTES,
};
use registry_platform_oidc::call_context::{CallContextVerifier, CallContextVerifierConfigError};
use registry_platform_oidc::{
    fetch_discovery_for_issuer, public_jwks_document, AccessTokenAlgorithm, DeclaredKinds,
    IssuerNetworkPolicy, JwksFetcher, JwksFetcherConfig, OidcDiscoveryConfig, OidcError,
    StaticJwksError, TokenVerifierConfig,
};
use registry_platform_yaml::{
    lookalike_local_id_pairs, Diagnostic, LocalId, Related, Report, RetiredApiVersion, Severity,
    Source, Url,
};
#[cfg(feature = "schema")]
use registry_platform_yaml::{BoundedU32, BoundedU64};
use serde::Deserialize;
use serde_json::{Map, Value};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::contract::{external_id_map, local_id_map};
#[cfg(feature = "schema")]
use crate::contract::{external_id_map_schema, local_id_map_schema};
use crate::{
    auth::{AuthenticationConfigError, AuthenticatorIssuer, AuthorityClaimConfig},
    cursor::CursorCodec,
    event_destination::{
        labeled_delivery_keys, present_hook_key_reference, resolve_delivery_keys,
        signing_key_action, ActivatedEventDestinationRegistry, EventDestinationActivationError,
        EventDestinationConfigs, RawEventDestinationConfigs, CURRENT_KEY_MEMBER,
        PREVIOUS_KEY_MEMBER,
    },
    model::CompiledRegistry,
    package::{
        load_package_with_verified_envelope, load_predecessor_package_with_verified_envelope,
        PackageError, PackageLoadContext, VerifiedPackage, VerifiedPredecessorPackage,
    },
    postgres::{ConnectionConfig, PoolBounds, SqlIdentifier},
};

const MAX_PATH_BYTES: usize = 512;
const MAX_DEPLOYMENT_VALUE_BYTES: usize = 256;
const MAX_OIDC_VALUE_BYTES: usize = 2048;
const MAX_PUBLIC_ORIGIN_BYTES: usize = 2048;
const MAX_LIST_ITEMS: usize = 128;
const MAX_LIST_VALUE_BYTES: usize = 512;
const MAX_JWKS_DOCUMENT_BYTES: u64 = 1024 * 1024;
const MIN_RSA_MODULUS_BITS: usize = 2048;
const MAX_RSA_MODULUS_BITS: usize = 8192;
const MAX_RSA_EXPONENT_BYTES: usize = 8;
const DEFAULT_HOOK_PAYLOAD_RETENTION_DAYS: u8 = 7;
const MAX_HOOK_PAYLOAD_RETENTION_DAYS: u8 = 30;
const DEFAULT_POOL_WAIT_TIMEOUT_MILLISECONDS: u64 = 1_000;
const DEFAULT_POOL_CREATE_TIMEOUT_MILLISECONDS: u64 = 2_000;
const DEFAULT_POOL_RECYCLE_TIMEOUT_MILLISECONDS: u64 = 2_000;
const MAX_OIDC_LEEWAY_MILLISECONDS: u64 = 300_000;
const DEFAULT_JWKS_CACHE_TTL_SECONDS: u64 = 600;
const DEFAULT_JWKS_NEGATIVE_CACHE_TTL_SECONDS: u64 = 60;
const DEFAULT_JWKS_REFRESH_COOLDOWN_SECONDS: u64 = 30;
const DEFAULT_JWKS_MAX_DOCUMENT_BYTES: u64 = 65_536;
const DEFAULT_JWKS_REQUEST_TIMEOUT_MILLISECONDS: u64 = 5_000;
const DEFAULT_JWKS_OUTAGE_TOLERANCE_SECONDS: u64 = 900;
const DEFAULT_CURSOR_MAX_AGE_SECONDS: u64 = 300;
const DEFAULT_HTTP_REQUEST_TIMEOUT_MILLISECONDS: u64 = 10_000;
/// The longest a Registry request may run before the server abandons it.
pub(crate) const MAX_HTTP_REQUEST_TIMEOUT_MILLISECONDS: u64 = 60_000;
const DEFAULT_SHUTDOWN_GRACE_MILLISECONDS: u64 = 30_000;
const DEFAULT_RECORD_LOCK_MILLISECONDS: u64 = 5_000;
const DEFAULT_MIGRATION_LOCK_MILLISECONDS: u64 = 30_000;
const DEFAULT_MIGRATION_STATEMENT_MILLISECONDS: u64 = 60_000;
const MAX_DATABASE_POOL_SIZE: u32 = 128;
/// The longest a pool waits for, creates, or recycles a connection.
const MAX_POOL_TIMEOUT_MILLISECONDS: u64 = 60_000;
#[cfg(feature = "schema")]
const SQL_IDENTIFIER_SCHEMA_PATTERN: &str = "^[_a-z][_a-z0-9]{0,62}$";
#[cfg(feature = "schema")]
const CLAIM_NAME_SCHEMA_PATTERN: &str = "^[\\x21-\\x7E]+$";
#[cfg(feature = "schema")]
const LIST_VALUE_SCHEMA_PATTERN: &str = "^[^\\x00-\\x20\\x7F]+$";
#[cfg(feature = "schema")]
const VALUE_NO_EDGE_WHITESPACE_SCHEMA_PATTERN: &str =
    "^[^\\s\\x00-\\x1F\\x7F](?:[^\\x00-\\x1F\\x7F]*[^\\s\\x00-\\x1F\\x7F])?$";
#[cfg(feature = "schema")]
const SCOPE_SEPARATOR_SCHEMA_PATTERN: &str = "^[^A-Za-z0-9\\x00-\\x1F\\x7F]$";
#[cfg(feature = "schema")]
const INSTANCE_ID_SCHEMA_PATTERN: &str = "^[a-z][a-z0-9_-]{0,63}$";
#[cfg(feature = "schema")]
const EVENT_DESTINATION_PATH_SCHEMA_PATTERN: &str =
    "^/[\\x20-\\x22\\x24\\x26-\\x3E\\x40-\\x5B\\x5D-\\x7E]*$";

pub const RUNTIME_CONFIG_API_VERSION: &str = "id.registrystack.org/formats/breg/runtime/v1";
pub const RUNTIME_CONFIG_KIND: &str = "BRegRuntimeConfig";

/// The operational log level selected by the runtime file when `BREG_LOG`
/// is not set. The closed vocabulary prevents configuration from enabling
/// debug output or dependency logging.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
}

impl LogLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
        }
    }
}

/// Previously published runtime headers, with the value that replaces them.
const RETIRED_RUNTIME_API_VERSIONS: &[RetiredApiVersion<'static>] = &[
    RetiredApiVersion {
        api_version: "id.registrystack.org/formats/breg/runtime/v1alpha1",
        replacement: "Write apiVersion id.registrystack.org/formats/breg/runtime/v1.",
    },
    RetiredApiVersion {
        api_version: "registry.registrystack.org/breg-runtime/v1alpha1",
        replacement: "Write apiVersion id.registrystack.org/formats/breg/runtime/v1.",
    },
];

/// Keys the runtime file no longer accepts, each refused with the edit that
/// replaces it.
const REMOVED_KEYS: &[RemovedKey] = &[
    RemovedKey {
        path: "reviewAuthorities.*.completionTokenRef",
        replacement: "Replace completionTokenRef with completion.hmacSha256KeyRef. Casework signs review completions with Standard Webhooks.",
    },
    RemovedKey {
        path: "reviewAuthorities.*.completionRecipient",
        replacement: "Move completionRecipient to completion.recipientBinding.",
    },
    RemovedKey {
        path: "identity.databaseInitializationEnvironment",
        replacement: "Delete identity.databaseInitializationEnvironment. If it said local, recreate the development database and apply the package with development declared.",
    },
    RemovedKey {
        path: "database.url",
        replacement: "delete database.url and name the connection URL by secret reference in database.runtimeUrlRef and database.migrationUrlRef",
    },
    RemovedKey {
        path: "database.password",
        replacement: "delete database.password and put the password inside the connection URL that database.runtimeUrlRef and database.migrationUrlRef name by secret reference",
    },
    RemovedKey {
        path: "database.plaintext",
        replacement: "delete database.plaintext; the connection URL is always named by secret reference in database.runtimeUrlRef and database.migrationUrlRef",
    },
    REMOVED_DATABASE_TEST_ONLY_PLAINTEXT,
    RemovedKey {
        path: "database.pool.maxSize",
        replacement: "rename database.pool.maxSize to database.pool.maximumConnections; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.authorityClaims.contextual",
        replacement: "delete authentication.authorityClaims.contextual; BReg reads the task-grant and contextual claims only under their fixed names, registry_actor_kind, registry_purpose, registry_grant_id, registry_grant_source_issuer, registry_grant_client, registry_grant_resource, registry_grant_exp, registry_grant_bounds and registry_approver, so an issuer that writes other names must write these instead",
    },
    RemovedKey {
        path: "authentication.oidc.issuer",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.issuer, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.audience",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.audience, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.jwksSource",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.jwksSource, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.allowInsecureHttp",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.allowInsecureHttp, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.allowedAlgorithm",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.allowedAlgorithm, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.accessTokenType",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.accessTokenType, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.scopeClaim",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.scopeClaim, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.scopeSeparator",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.scopeSeparator, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.allowedClients",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.allowedClients, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.revokedKeyIds",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.revokedKeyIds, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.assertionIssuers",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.assertionIssuers, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.maximumTokenLifetimeSeconds",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.maximumTokenLifetimeSeconds, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.leewayMilliseconds",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.leewayMilliseconds, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.jwksCache",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.jwksCache, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.maxTokenLifetimeSeconds",
        replacement: "declare it as authentication.oidc.issuers.ISSUER_ID.maximumTokenLifetimeSeconds, in the entry of the issuer it belongs to; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.deniedKids",
        replacement: "declare it as `authentication.oidc.issuers.ISSUER_ID.revokedKeyIds`, in the entry of the issuer it belongs to; the values stay as they are",
    },
    RemovedKey {
        path: "authentication.oidc.issuers.*.maxTokenLifetimeSeconds",
        replacement: "rename authentication.oidc.issuers.ISSUER_ID.maxTokenLifetimeSeconds to authentication.oidc.issuers.ISSUER_ID.maximumTokenLifetimeSeconds; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.issuers.*.deniedKids",
        replacement: "rename `authentication.oidc.issuers.ISSUER_ID.deniedKids` to `authentication.oidc.issuers.ISSUER_ID.revokedKeyIds`; the values stay as they are",
    },
    RemovedKey {
        path: "authentication.oidc.issuers.*.jwksCache.maxDocumentBytes",
        replacement: "rename authentication.oidc.issuers.ISSUER_ID.jwksCache.maxDocumentBytes to authentication.oidc.issuers.ISSUER_ID.jwksCache.maximumDocumentBytes; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.issuers.*.jwksCache.requestTimeoutMilliseconds",
        replacement: "rename authentication.oidc.issuers.ISSUER_ID.jwksCache.requestTimeoutMilliseconds to authentication.oidc.issuers.ISSUER_ID.jwksCache.attemptTimeoutMilliseconds; the value stays as it is",
    },
    RemovedKey {
        path: "authentication.oidc.issuers.*.jwksSource.kind",
        replacement: "Write `authentication.oidc.issuers.ISSUER_ID.jwksSource.type` with the same value.",
    },
    RemovedKey {
        path: "authentication.oidc.issuers.*.jwksUri",
        replacement: "Declare `authentication.oidc.issuers.ISSUER_ID.jwksSource` with `type: uri` and `uri` set to the https URL.",
    },
    RemovedKey {
        path: "audit.retainDays",
        replacement: "rename audit.retainDays to audit.retentionDays; the value stays as it is",
    },
    RemovedKey {
        path: "eventDelivery",
        replacement: "move eventDelivery.payloadRetentionDays to retention.hookPayloadRetentionDays and delete the eventDelivery block; the value stays as it is",
    },
    RemovedKey {
        path: "eventDelivery.payloadRetentionDays",
        replacement: "rename eventDelivery.payloadRetentionDays to retention.hookPayloadRetentionDays; the value stays as it is",
    },
    RemovedKey {
        path: "idempotency",
        replacement: "move idempotency.receiptRetentionDays to retention.receiptRetentionDays and delete the idempotency block; the value stays as it is",
    },
    RemovedKey {
        path: "idempotency.receiptRetentionDays",
        replacement: "rename idempotency.receiptRetentionDays to retention.receiptRetentionDays; the value stays as it is",
    },
    RemovedKey {
        path: "cursor.maxAgeSeconds",
        replacement: "rename cursor.maxAgeSeconds to cursor.maximumAgeSeconds; the value stays as it is",
    },
    RemovedKey {
        path: "wasmExecution",
        replacement: "remove wasmExecution after migrating all WASM plans and hooks to Rhai on the previous release",
    },
    RemovedKey {
        path: "fieldEncryption.provider.timeoutMilliseconds",
        replacement: "rename fieldEncryption.provider.timeoutMilliseconds to fieldEncryption.provider.attemptTimeoutMilliseconds; the value stays as it is",
    },
    RemovedKey {
        path: "attachmentStorage.timeoutMilliseconds",
        replacement: "rename attachmentStorage.timeoutMilliseconds to attachmentStorage.attemptTimeoutMilliseconds; the value stays as it is",
    },
    RemovedKey {
        path: "attachmentVerification.timeoutMilliseconds",
        replacement: "rename attachmentVerification.timeoutMilliseconds to attachmentVerification.attemptTimeoutMilliseconds; the value stays as it is",
    },
    RemovedKey {
        path: "fieldEncryption.provider.kind",
        replacement: "rename fieldEncryption.provider.kind to fieldEncryption.provider.type, and write the value localFile as local-file",
    },
    RemovedKey {
        path: "attachmentStorage[type=s3].endpoint",
        replacement: "rename attachmentStorage.endpoint to attachmentStorage.url; the value stays as it is",
    },
    RemovedKey {
        path: "attachmentVerification[type=http].endpoint",
        replacement: "rename attachmentVerification.endpoint to attachmentVerification.url; the value stays as it is",
    },
    RemovedKey {
        path: "attachmentStorage.kind",
        replacement: "rename attachmentStorage.kind to attachmentStorage.type; the value stays as it is",
    },
    RemovedKey {
        path: "attachmentVerification.kind",
        replacement: "rename attachmentVerification.kind to attachmentVerification.type; the value stays as it is",
    },
    REMOVED_OIDC_JWKS_SOURCE_KIND,
    RemovedKey {
        path: "eventDestinations",
        replacement: "move each eventDestinations entry under destinations.hooks; the entries stay as they are",
    },
    RemovedKey {
        path: "taskGrantStatus.*.caseworkResource",
        replacement: "rename caseworkResource to statusResource in each taskGrantStatus entry; the value stays as it is",
    },
];

/// The shared reader's refusal of a runtime configuration file: every
/// diagnostic it reported, each with its code, pointer, line, and column.
///
/// `Debug` names the deciding code and pointer only, so a refusal carried in
/// a startup error never prints the configured file path.
#[derive(Clone, Eq, PartialEq)]
pub struct ReaderRefusal(ReaderRefusalKind);

#[derive(Clone, Eq, PartialEq)]
enum ReaderRefusalKind {
    Shared(registry_platform_config::RuntimeConfigError),
    Diagnostics(Vec<Diagnostic>),
}

impl ReaderRefusal {
    /// Every diagnostic, in the order the reader reported them.
    #[must_use]
    pub fn diagnostics(&self) -> &[Diagnostic] {
        match &self.0 {
            ReaderRefusalKind::Shared(error) => error.diagnostics(),
            ReaderRefusalKind::Diagnostics(diagnostics) => diagnostics,
        }
    }

    /// The diagnostic the refusal is classified by: the first error of the
    /// earliest kind.
    #[must_use]
    pub fn deciding_diagnostic(&self) -> &Diagnostic {
        match &self.0 {
            ReaderRefusalKind::Shared(error) => error.deciding_diagnostic(),
            ReaderRefusalKind::Diagnostics(diagnostics) => diagnostics
                .iter()
                .find(|diagnostic| diagnostic.severity == Severity::Error)
                .unwrap_or_else(|| diagnostics.first().expect("a refusal has a diagnostic")),
        }
    }
}

/// The deciding diagnostic on one line, without the file: its pointer, its
/// message, and after `next:` its suggested action. Like every diagnostic, it
/// never repeats a value.
impl fmt::Display for ReaderRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let deciding = self.deciding_diagnostic();
        let path = if deciding.path.is_empty() {
            "/"
        } else {
            deciding.path.as_str()
        };
        write!(formatter, "{path}: {}", deciding.message)?;
        if !deciding.suggested_action.is_empty() {
            write!(formatter, "; next: {}", deciding.suggested_action)?;
        }
        Ok(())
    }
}

impl fmt::Debug for ReaderRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let deciding = self.deciding_diagnostic();
        formatter
            .debug_struct("ReaderRefusal")
            .field("code", &deciding.code)
            .field("path", &deciding.path)
            .finish()
    }
}

#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum RuntimeConfigError {
    /// The shared reader refused the file: it could not be read, it is not
    /// in the shared YAML subset, its envelope is wrong, a substitution
    /// failed, or a member does not fit its typed shape. The message is the
    /// deciding diagnostic on one line and never repeats a value.
    #[error("{0}")]
    Reader(ReaderRefusal),
    #[error("runtime configuration contains an invalid deployment binding")]
    InvalidBinding,
    /// One `externalSources` entry breaks a rule of its own; `path` is the
    /// member at fault.
    #[error("{reason}")]
    InvalidExternalSource { path: String, reason: String },
    /// One `evidenceProviders` or `reviewAuthorities` entry breaks a rule on
    /// its values; `path` is the member at fault.
    #[error("{reason}")]
    InvalidServiceBinding { path: String, reason: String },
    #[error(
        "runtime configuration taskGrantStatus must contain at most 32 unique absolute source issuers; configure safe service/token URLs, non-empty client and assertion audience, absolute resource identifiers, one status scope token, and a status path with one {{grantId}} segment"
    )]
    InvalidTaskGrantStatus,
    #[error(
        "runtime configuration identity.instanceId must start with a lowercase letter and hold at most 64 lowercase letters, digits, `-`, or `_`; set identity.instanceId to such a value"
    )]
    InvalidInstanceId,
    #[error("runtime configuration contains an invalid listener binding")]
    InvalidListener,
    #[error("listener.bind is not allowed for its tlsTermination and networkExposure")]
    PublicBind,
    #[error("runtime configuration contains an invalid metrics listener binding: {0}")]
    InvalidMetricsListener(MetricsBindError),
    #[error("runtime configuration contains an invalid secret provider binding")]
    InvalidSecretProvider,
    #[error("the configured file secret provider root is missing or is not a readable directory")]
    SecretProviderRootUnavailable,
    #[error("the configured file secret provider root path contains a symbolic link")]
    UnsafeSecretProviderRoot,
    #[error("runtime configuration contains an invalid database binding")]
    InvalidDatabase,
    #[error(transparent)]
    DatabaseTransport(DatabaseTransportError),
    #[error("runtime configuration contains an invalid package binding")]
    InvalidPackage,
    #[error("the configured package root is missing or is not a readable directory")]
    PackageRootUnavailable,
    #[error("the configured package root path contains a symbolic link")]
    UnsafePackageRoot,
    #[error("runtime configuration contains an invalid OIDC binding")]
    InvalidOidc,
    /// The issuer network policy refused the issuer or a declared key
    /// endpoint. The text names the endpoint and the remedy, never the
    /// address.
    #[error("runtime configuration contains an invalid OIDC binding: {0}")]
    InvalidOidcPolicy(String),
    #[error("authentication.callContext is required when an access profile grants mandateChecks")]
    MandateChecksWithoutCallContext,
    #[error(transparent)]
    CallContext(CallContextVerifierConfigError),
    // The cause is the remedy `diagnostics` reports, so the message does not repeat it.
    #[error("the static OIDC key set was refused")]
    InvalidStaticJwks(StaticJwksError),
    #[error("the OIDC leeway must be a whole number of seconds from 0 to 300000 milliseconds")]
    InvalidOidcLeeway {
        /// The `leewayMilliseconds` member of the refused issuer entry.
        pointer: String,
    },
    /// `refusal`, raised by the members of one issuer entry without naming
    /// the member, located at that entry. It has the code, message and
    /// remedy of `refusal`.
    #[error("{refusal}")]
    IssuerEntry {
        /// The refused issuer entry, `/authentication/oidc/issuers/<id>`.
        pointer: String,
        refusal: Box<RuntimeConfigError>,
    },
    /// The issuer set breaks a rule that spans its entries, such as two
    /// entries naming one issuer. Each diagnostic names the member to correct
    /// and never repeats a value.
    #[error("{}", .0.first().map_or("the issuer set was refused", |problem| problem.message.as_str()))]
    IssuerSet(Vec<Diagnostic>),
    #[error("runtime configuration contains an invalid audit binding")]
    InvalidAudit,
    #[error("audit.retentionDays is required when audit.destination is file or omitted")]
    MissingAuditRetention,
    #[error("runtime configuration contains an invalid cursor binding")]
    InvalidCursor,
    #[error("runtime configuration contains an invalid event destination binding")]
    InvalidEventDestination,
    #[error("{reason} {action}")]
    InvalidDeliveryKey {
        path: String,
        reason: String,
        action: String,
    },
    #[error("{first} and {second} select the same completion recipient.")]
    DuplicateCompletionRecipient {
        first: String,
        second: String,
        path: String,
    },
    #[error(
        "runtime configuration destinations.hooks contains identifiers that differ only by `-` versus `_`"
    )]
    EventDestinationIdCollision,
    #[error(
        "runtime configuration evidenceProviders contains identifiers that differ only by `-` versus `_`"
    )]
    EvidenceProviderIdCollision,
    #[error(
        "runtime configuration reviewAuthorities contains identifiers that differ only by `-` versus `_`"
    )]
    ReviewAuthorityIdCollision,
    #[error(
        "runtime configuration externalRefresh contains identifiers that differ only by `-` versus `_`"
    )]
    ExternalRefreshIdCollision,
    #[error("runtime configuration contains an invalid attachment storage binding")]
    InvalidAttachmentStorage,
    #[error("runtime configuration contains an invalid attachment verification binding")]
    InvalidAttachmentVerification,
    #[error(
        "attachmentStorage.attemptTimeoutMilliseconds plus attachmentVerification.attemptTimeoutMilliseconds exceeds the {budget} millisecond budget of one verification attempt",
        budget = crate::attachment_verification_worker::ATTEMPT_BUDGET.as_millis()
    )]
    AttachmentAttemptBudgetExceeded,
    #[error("runtime configuration contains an invalid field encryption binding")]
    InvalidFieldEncryption,
    #[error("runtime configuration contains invalid operational bounds")]
    InvalidBounds,
    #[error("pool acquisition must finish before the HTTP request deadline")]
    PoolBudgetExceeded,
    #[error("runtime configuration secret resolution failed")]
    Secret,
    #[error("runtime configuration secret file refused: {} ({})", .0.message(), .0.code())]
    SecretFile(SecretFileCheck),
    #[error("runtime configuration public document refused: {} ({})", .0.public_message(), .0.code())]
    PublicDocumentFile(SecretFileCheck),
    #[error("runtime configuration public document holds a PEM private key block")]
    PublicDocumentPrivateKey,
}

/// The config path of the exposure key a wildcard metrics refusal names.
const METRICS_NETWORK_EXPOSURE_KEY: &str = "metricsListener.networkExposure";

impl RuntimeConfigError {
    /// The code of the refusal: the deciding reader diagnostic's code, or
    /// this runtime's code for a rule the reader cannot state.
    #[must_use]
    fn code(&self) -> &str {
        match self {
            Self::Reader(refusal) => &refusal.deciding_diagnostic().code,
            Self::InvalidBinding | Self::InvalidServiceBinding { .. } | Self::CallContext(_) => {
                "breg.runtime.invalid-binding"
            }
            Self::MandateChecksWithoutCallContext => {
                "breg.runtime.mandate-checks-without-call-context"
            }
            Self::InvalidExternalSource { .. } => "breg.runtime.invalid-external-sources",
            Self::InvalidTaskGrantStatus => "breg.runtime.invalid-task-grant-status",
            Self::InvalidInstanceId => "breg.runtime.invalid-instance-id",
            Self::InvalidListener => "breg.runtime.invalid-listener",
            Self::PublicBind => "breg.runtime.public-bind",
            Self::InvalidMetricsListener(_) => "breg.runtime.invalid-metrics-listener",
            Self::InvalidSecretProvider => "breg.runtime.invalid-secret-provider",
            Self::SecretProviderRootUnavailable => "breg.runtime.secret-provider-root-unavailable",
            Self::UnsafeSecretProviderRoot => "breg.runtime.unsafe-secret-provider-root",
            Self::InvalidDatabase => "breg.runtime.invalid-database",
            Self::DatabaseTransport(error) => error.code(),
            Self::InvalidPackage => "breg.runtime.invalid-package",
            Self::PackageRootUnavailable => "breg.runtime.package-root-unavailable",
            Self::UnsafePackageRoot => "breg.runtime.unsafe-package-root",
            Self::InvalidOidc | Self::InvalidOidcPolicy(_) | Self::InvalidStaticJwks(_) => {
                "breg.runtime.invalid-oidc"
            }
            Self::InvalidOidcLeeway { .. } => "breg.runtime.invalid-oidc-leeway",
            Self::IssuerEntry { refusal, .. } => refusal.code(),
            Self::IssuerSet(problems) => problems
                .first()
                .map_or("breg.runtime.invalid-oidc", |problem| problem.code.as_str()),
            Self::InvalidAudit | Self::MissingAuditRetention => "breg.runtime.invalid-audit",
            Self::InvalidCursor => "breg.runtime.invalid-cursor",
            Self::InvalidEventDestination => "breg.runtime.invalid-hook-destination",
            Self::InvalidDeliveryKey { .. } => "breg.runtime.invalid-delivery-key",
            Self::DuplicateCompletionRecipient { .. } => {
                "breg.runtime.duplicate-completion-recipient"
            }
            Self::EventDestinationIdCollision => "breg.runtime.hook-destination-id-collision",
            Self::EvidenceProviderIdCollision => "breg.runtime.evidence-provider-id-collision",
            Self::ReviewAuthorityIdCollision => "breg.runtime.review-authority-id-collision",
            Self::ExternalRefreshIdCollision => "breg.runtime.external-refresh-id-collision",
            Self::InvalidAttachmentStorage => "breg.runtime.invalid-attachment-storage",
            Self::InvalidAttachmentVerification => "breg.runtime.invalid-attachment-verification",
            Self::AttachmentAttemptBudgetExceeded => {
                "breg.runtime.attachment-attempt-budget-exceeded"
            }
            Self::InvalidFieldEncryption => "breg.runtime.invalid-field-encryption",
            Self::InvalidBounds => "breg.runtime.invalid-bounds",
            Self::PoolBudgetExceeded => "breg.runtime.pool-budget-exceeded",
            Self::Secret
            | Self::SecretFile(_)
            | Self::PublicDocumentFile(_)
            | Self::PublicDocumentPrivateKey => "breg.runtime.secret",
        }
    }

    /// The RFC 6901 pointer the refusal concerns; `""` for the whole file.
    #[must_use]
    fn path(&self) -> &str {
        match self {
            Self::Reader(refusal) => &refusal.deciding_diagnostic().path,
            Self::InvalidBinding
            | Self::Secret
            | Self::SecretFile(_)
            | Self::PublicDocumentFile(_)
            | Self::PublicDocumentPrivateKey => "",
            Self::InvalidExternalSource { path, .. }
            | Self::InvalidServiceBinding { path, .. }
            | Self::InvalidDeliveryKey { path, .. }
            | Self::DuplicateCompletionRecipient { path, .. } => path,
            Self::InvalidTaskGrantStatus => "/taskGrantStatus",
            Self::InvalidInstanceId => "/identity/instanceId",
            Self::InvalidListener => "/listener",
            Self::PublicBind => "/listener/bind",
            Self::InvalidMetricsListener(_) => "/metricsListener",
            Self::InvalidSecretProvider => "/secretProviders",
            Self::SecretProviderRootUnavailable | Self::UnsafeSecretProviderRoot => {
                "/secretProviders/file/root"
            }
            Self::InvalidDatabase => "/database",
            Self::DatabaseTransport(error) => error.database_pointer(),
            Self::InvalidPackage => "/package",
            Self::PackageRootUnavailable | Self::UnsafePackageRoot => "/package/root",
            Self::InvalidOidc | Self::InvalidOidcPolicy(_) | Self::InvalidStaticJwks(_) => {
                ISSUERS_POINTER
            }
            Self::MandateChecksWithoutCallContext => "/authentication/callContext",
            Self::CallContext(_) => "/authentication/callContext/jwksSource/documentRef",
            Self::InvalidOidcLeeway { pointer } | Self::IssuerEntry { pointer, .. } => pointer,
            Self::IssuerSet(problems) => problems
                .first()
                .map_or(ISSUERS_POINTER, |problem| problem.path.as_str()),
            Self::InvalidAudit | Self::MissingAuditRetention => "/audit",
            Self::InvalidCursor => "/cursor",
            Self::InvalidEventDestination => "/destinations/hooks",
            Self::EventDestinationIdCollision => "/destinations/hooks",
            Self::EvidenceProviderIdCollision => "/evidenceProviders",
            Self::ReviewAuthorityIdCollision => "/reviewAuthorities",
            Self::ExternalRefreshIdCollision => "/externalRefresh",
            Self::InvalidAttachmentStorage => "/attachmentStorage",
            Self::InvalidAttachmentVerification => "/attachmentVerification",
            Self::AttachmentAttemptBudgetExceeded => {
                "/attachmentVerification/attemptTimeoutMilliseconds"
            }
            Self::InvalidFieldEncryption => "/fieldEncryption",
            Self::InvalidBounds => "/operationalTimeouts",
            Self::PoolBudgetExceeded => "/database/pool",
        }
    }

    /// The edit that fixes a refusal this runtime decides itself
    /// (CFG-DIAG-6). A reader refusal carries its own action in each
    /// diagnostic.
    fn suggested_action(&self) -> &str {
        match self {
            Self::Reader(_) => "",
            Self::InvalidTaskGrantStatus => {
                "Configure at most 32 distinct taskGrantStatus source issuers, safe service/token URLs, a client and assertion audience, absolute resource identifiers, one statusScope token, and a statusPath that starts with / and holds exactly one {grantId} segment."
            }
            Self::InvalidExternalSource { .. } => {
                "Correct the member the path names. Key each binding by the ID of a projection the package declares; give it a bounded absolute packFile, approved fields, endpoint policies and an RFC 3339 grant cutoff."
            }
            Self::InvalidServiceBinding { .. } => {
                "Correct the member the path names as the refusal says."
            }
            Self::InvalidBinding => {
                "Give every identity value as trimmed text without control characters, and declare in the runtime file, with a valid endpoint and credential, every task grant status source, Evidence provider, and review authority the package relies on."
            }
            Self::InvalidInstanceId => {
                "Set identity.instanceId to a lowercase letter followed by at most 63 lowercase letters, digits, `-`, or `_`."
            }
            Self::InvalidListener => {
                "Set listener.bind to a numeric address and port, and listener.publicOrigin, when given, to an HTTPS origin with no query, fragment, or user information. Development also accepts an HTTP origin on loopback."
            }
            Self::PublicBind => {
                "Bind a loopback address for loopback-plaintext or development-loopback, or a private address behind operator-controlled-upstream. A wildcard address also needs networkExposure: container-private."
            }
            // The remedy depends on the cause, which `diagnostics` states.
            Self::InvalidMetricsListener(_) => "",
            Self::InvalidSecretProvider => {
                "Declare each secret provider once, with the file provider's root an absolute normal path."
            }
            Self::SecretProviderRootUnavailable => {
                "Create the file secret provider root as a readable directory, or point secretProviders.file.root at one."
            }
            Self::UnsafeSecretProviderRoot => {
                "Point secretProviders.file.root at a path with no symbolic link in it."
            }
            Self::InvalidDatabase => {
                "Name database.runtimeUrlRef, database.migrationUrlRef, and database.caBundleRef (PEM root certificates), when given, by secret reference, give each SQL role a lowercase identifier, and use two references when the roles differ."
            }
            Self::DatabaseTransport(error) => error.suggested_action(),
            Self::InvalidPackage => {
                "Set package.root to an absolute normal path and package.expectedDigest, when given, to the package's sha256 digest."
            }
            Self::PackageRootUnavailable => {
                "Create the package root as a readable directory, or point package.root at one."
            }
            Self::UnsafePackageRoot => "Point package.root at a path with no symbolic link in it.",
            Self::InvalidOidc => {
                "Correct each authentication.oidc.issuers entry and authentication.authorityClaims: use an https issuer, loopback http, or (in development only) set allowInsecureHttp: true on the entry of a declared non-loopback http issuer; keep values bounded without whitespace, list entries distinct, and claim names non-repeating."
            }
            Self::InvalidOidcPolicy(_) => {
                "Correct the issuer or jwksSource.uri of the authentication.oidc.issuers entry as the refusal says."
            }
            Self::MandateChecksWithoutCallContext => "Add authentication.callContext with Session's trust domain and public key set.",
            Self::CallContext(_) => "Mount Session's public ES256 key set at the file named by authentication.callContext.jwksSource.documentRef.",
            // The remedy is the cause's own text, which `diagnostics` states.
            Self::InvalidStaticJwks(_) => "",
            Self::IssuerEntry { refusal, .. } => refusal.suggested_action(),
            Self::InvalidOidcLeeway { .. } => {
                "Set leewayMilliseconds on the issuer entry to a multiple of 1000 no greater than 300000."
            }
            Self::IssuerSet(problems) => problems
                .first()
                .map_or("", |problem| problem.suggested_action.as_str()),
            Self::InvalidAudit => {
                "Give the file audit destination an absolute path, and leave audit.path, audit.rotateBytes, and audit.retentionDays out for the stdout destination."
            }
            Self::MissingAuditRetention => {
                "Add audit.retentionDays (1 to 36500), the days a rotated audit file is kept, or write audit.destination: stdout."
            }
            Self::InvalidCursor => "Name cursor.secretRef by secret reference.",
            Self::InvalidDeliveryKey { action, .. } => action,
            Self::DuplicateCompletionRecipient { .. } => "Give each review authority its own completion.recipientBinding.",
            Self::InvalidEventDestination => {
                "Use a verified HTTPS or loopback HTTP origin matching networkProfile, a fixed path starting with `/`, and signing key secret references. Omit tls for loopback HTTP."
            }
            Self::EventDestinationIdCollision
            | Self::EvidenceProviderIdCollision
            | Self::ReviewAuthorityIdCollision
            | Self::ExternalRefreshIdCollision => {
                "Rename one identifier so the two definitions remain distinct after separator normalization."
            }
            Self::InvalidAttachmentStorage => {
                "Correct attachmentStorage: name every credential by secret reference and give the S3 service url as an https URL."
            }
            Self::InvalidAttachmentVerification => {
                "Correct attachmentVerification: give the verifier as an https URL and name its authorization by secret reference."
            }
            // The figure is `attachment_verification_worker::ATTEMPT_BUDGET`;
            // the runtime configuration tests hold the two together.
            Self::AttachmentAttemptBudgetExceeded => {
                "Lower attachmentStorage.attemptTimeoutMilliseconds or attachmentVerification.attemptTimeoutMilliseconds so the two add up to at most 55000."
            }
            Self::InvalidFieldEncryption => {
                "Correct fieldEncryption: name the data key by secret reference and give the transit endpoint as an https URL."
            }
            Self::InvalidBounds => {
                "Keep every timeout, retention, and pool member within the bounds the runtime schema states."
            }
            Self::PoolBudgetExceeded => {
                "Lower database.pool.waitTimeoutMilliseconds, createTimeoutMilliseconds, or recycleTimeoutMilliseconds so the wait plus the longer connection operation is less than operationalTimeouts.httpRequestMilliseconds."
            }
            Self::Secret => {
                "Make every secret reference resolve through the declared secret providers."
            }
            Self::SecretFile(check) => check.suggested_action(),
            Self::PublicDocumentFile(check) => check.public_suggested_action(),
            Self::PublicDocumentPrivateKey => {
                SecretError::PrivateKeyInPublicDocument.suggested_action()
            }
        }
    }

    /// The refusal as diagnostics in the shared shape (CFG-DIAG-1): every
    /// diagnostic the reader reported, or one for a rule this runtime
    /// decides itself, naming `file` as its source when one is given.
    #[must_use]
    pub fn diagnostics(&self, file: Option<&Path>) -> Vec<Diagnostic> {
        if let Self::Reader(refusal) = self {
            return refusal.diagnostics().to_vec();
        }
        if let Self::IssuerSet(problems) = self {
            return problems
                .iter()
                .cloned()
                .map(|mut problem| {
                    if problem.source.is_none() {
                        problem.source = file.map(|file| Source {
                            file: file.display().to_string(),
                            line: None,
                            column: None,
                        });
                    }
                    problem
                })
                .collect();
        }
        let action = match self {
            Self::InvalidMetricsListener(cause) => cause.remedy(METRICS_NETWORK_EXPOSURE_KEY),
            Self::InvalidStaticJwks(cause) => cause.to_string(),
            Self::IssuerEntry { refusal, .. } => match refusal.as_ref() {
                Self::InvalidStaticJwks(cause) => cause.to_string(),
                other => other.suggested_action().to_owned(),
            },
            other => other.suggested_action().to_owned(),
        };
        let message = match self {
            Self::InvalidDeliveryKey { reason, .. } => reason.clone(),
            other => other.to_string(),
        };
        let mut diagnostic = Diagnostic::error(self.code(), self.path(), message, action);
        diagnostic.source = file.map(|file| Source {
            file: file.display().to_string(),
            line: None,
            column: None,
        });
        vec![diagnostic]
    }

    /// The refusal in the shared human form (CFG-DIAG-2): every diagnostic,
    /// then the summary line.
    #[must_use]
    pub fn render_human(&self, file: Option<&Path>) -> String {
        let diagnostics = self.diagnostics(file);
        let runtime_file = file.map(Path::to_string_lossy);
        let files = diagnostics
            .iter()
            .filter_map(|diagnostic| diagnostic.source.as_ref())
            .map(|source| source.file.as_str())
            .chain(runtime_file.as_deref())
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let mut report = Report::new(diagnostics);
        report.set_files_checked(files.max(1));
        report.render_human()
    }
}

impl From<SecretError> for RuntimeConfigError {
    fn from(error: SecretError) -> Self {
        match error {
            SecretError::UnsafeFile(check) => Self::SecretFile(check),
            SecretError::UnsafePublicDocument(check) => Self::PublicDocumentFile(check),
            SecretError::PrivateKeyInPublicDocument => Self::PublicDocumentPrivateKey,
            _ => Self::Secret,
        }
    }
}

pub type Result<T> = std::result::Result<T, RuntimeConfigError>;

/// The configured package's envelope refusal, as the active package loaders
/// report it. A `package.expectedDigest` pin that names another package keeps
/// both digests, which are package identities and not secrets; every other
/// envelope refusal stays value free, since it can name files in the package.
fn active_package_envelope_error(
    error: registry_platform_config::package::PackageError,
) -> PackageError {
    match error.kind() {
        registry_platform_config::package::PackageErrorKind::DigestMismatch(mismatch) => {
            PackageError::ExpectedDigestMismatch(mismatch.clone())
        }
        _ => PackageError::Envelope,
    }
}

pub fn load_runtime_config(path: &Path, declared: DeclaredPosture) -> Result<RuntimeConfig> {
    load_runtime_config_with_env(path, |name| std::env::var(name).ok(), declared)
}

/// Load the runtime configuration file without requiring `package.root` to
/// exist on disk yet.
///
/// Used by `bregctl provision`, which provisions the database before a package
/// has been built into `package.root`, and by `bregctl status`, which reads
/// only the database. Syntax, posture, and file secret provider root checks
/// still run unchanged.
pub fn load_runtime_config_without_package_root(
    path: &Path,
    declared: DeclaredPosture,
) -> Result<RuntimeConfig> {
    load_runtime_config_parts(path, |name| std::env::var(name).ok(), declared, false)
}

pub fn load_runtime_config_with_env(
    path: &Path,
    lookup: impl Fn(&str) -> Option<String>,
    declared: DeclaredPosture,
) -> Result<RuntimeConfig> {
    load_runtime_config_parts(path, lookup, declared, true)
}

fn load_runtime_config_parts(
    path: &Path,
    lookup: impl Fn(&str) -> Option<String>,
    declared: DeclaredPosture,
    require_package_root: bool,
) -> Result<RuntimeConfig> {
    let raw = runtime_config_loader(declared)
        .load_with::<RawRuntimeConfig>(path, lookup)
        .map_err(|error| {
            RuntimeConfigError::Reader(ReaderRefusal(ReaderRefusalKind::Shared(error)))
        })?;
    let mut config = RuntimeConfig::from_raw(raw)?;
    config.source_path = Some(path.to_path_buf());
    if require_package_root {
        config.validate_loaded_paths()?;
    } else {
        config.validate_secret_provider_root()?;
    }
    Ok(config)
}

pub(crate) fn load_verified_startup_config(
    path: &Path,
    declared: DeclaredPosture,
    selected_package: Option<&Path>,
) -> std::result::Result<(RuntimeConfig, VerifiedPackage), crate::startup::StartupError> {
    use crate::startup::StartupError;

    let check = runtime_config_loader(declared).check_offline::<RawRuntimeConfig>(
        path,
        true,
        runtime_stand_in,
    );
    let loaded = check.loaded.ok_or({
        StartupError::RuntimeConfig(RuntimeConfigError::Reader(ReaderRefusal(
            ReaderRefusalKind::Diagnostics(check.diagnostics),
        )))
    })?;
    let package = loaded.config.package.shared.clone();
    let package_root = selected_package.unwrap_or(&package.root);
    let mut report = loaded.posture.clone();
    let pending_refusal = report.posture() == Posture::Production && !report.settings().is_empty();
    // Preserve ordinary configuration validation before reading the package.
    // A development-only binding can fail construction without a witness, so
    // a pending posture refusal takes precedence over that typed error.
    let config = match RuntimeConfig::from_raw(loaded) {
        Err(error) if !pending_refusal => return Err(StartupError::RuntimeConfig(error)),
        config => config,
    };
    let verify_package = || {
        package
            .check()
            .map_err(|_| StartupError::RuntimeConfig(RuntimeConfigError::InvalidPackage))?;
        validate_existing_directory(
            &package.root,
            RuntimeConfigError::UnsafePackageRoot,
            RuntimeConfigError::PackageRootUnavailable,
        )
        .map_err(StartupError::RuntimeConfig)?;
        let shared = if let Some(root) = selected_package {
            crate::package::verify_shared_package(root).map_err(StartupError::PackageRefused)?
        } else {
            package
                .verify_package(&crate::package::shared_package_limits(), "bregctl package")
                .map_err(|error| {
                    StartupError::PackageEnvelopeRefused(
                        error.naming_root_as("package.root").to_string(),
                    )
                })?
        };
        crate::package::load_verified_package_for_startup(
            package_root,
            &PackageLoadContext {
                posture: declared.posture,
            },
            &shared,
        )
        .map_err(StartupError::PackageRefused)
    };
    let verified = match verify_package() {
        Ok(verified) => verified,
        Err(error) if pending_refusal => {
            let mut diagnostics = report.diagnostics(path);
            match error {
                StartupError::RuntimeConfig(cause) => {
                    diagnostics.extend(cause.diagnostics(Some(path)))
                }
                error @ (StartupError::PackageEnvelopeRefused(_)
                | StartupError::PackageRefused(_)) => {
                    let message = match error {
                        StartupError::PackageEnvelopeRefused(message) => message,
                        StartupError::PackageRefused(cause) => cause.to_string(),
                        _ => unreachable!(),
                    };
                    let mut diagnostic = Diagnostic::error(
                        "startup.package.refused",
                        if selected_package.is_some() { "arguments" } else { "/package/root" },
                        message,
                        "Verify the selected package directory and deploy the complete reviewed package.",
                    );
                    diagnostic.source = Some(Source {
                        file: package_root.display().to_string(),
                        line: None,
                        column: None,
                    });
                    diagnostics.push(diagnostic);
                }
                _ => unreachable!(
                    "verifying the package returns only package configuration or closure errors"
                ),
            }
            return Err(StartupError::RuntimeConfig(RuntimeConfigError::Reader(
                ReaderRefusal(ReaderRefusalKind::Diagnostics(diagnostics)),
            )));
        }
        Err(error) => return Err(error),
    };
    decide_startup_posture(&mut report, &verified, path, package_root)
        .map_err(StartupError::RuntimeConfig)?;
    let mut config = config.map_err(StartupError::RuntimeConfig)?;
    config
        .authentication
        .check_mandate_checks(verified.registry())
        .map_err(StartupError::RuntimeConfig)?;
    let profile_problems =
        config
            .authentication
            .access_profile_diagnostics(verified.registry(), Some(path), None);
    if !profile_problems.is_empty() {
        return Err(StartupError::RuntimeConfig(RuntimeConfigError::Reader(
            ReaderRefusal(ReaderRefusalKind::Diagnostics(profile_problems)),
        )));
    }
    for setting in config
        .authentication
        .combination_posture_settings(verified.registry())
    {
        report.record_explicit(setting);
    }
    config.posture = report;
    config.source_path = Some(path.to_path_buf());
    config
        .validate_loaded_paths()
        .map_err(StartupError::RuntimeConfig)?;
    Ok((config, verified))
}

pub(crate) fn decide_startup_posture(
    report: &mut PostureReport,
    package: &VerifiedPackage,
    runtime_path: &Path,
    package_root: &Path,
) -> Result<()> {
    package.record_posture_settings(report);
    let mut diagnostics = report.diagnostics(runtime_path);
    for (found, diagnostic) in report.settings().iter().zip(&mut diagnostics) {
        if found.origin == registry_platform_config::SettingOrigin::Package {
            if let Some(source) = &mut diagnostic.source {
                source.file = package_root
                    .join(&package.manifest().sources.project)
                    .display()
                    .to_string();
            }
        }
    }
    if diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == Severity::Error)
    {
        return Err(RuntimeConfigError::Reader(ReaderRefusal(
            ReaderRefusalKind::Diagnostics(diagnostics),
        )));
    }
    Ok(())
}

pub fn parse_runtime_config(raw: &str, declared: DeclaredPosture) -> Result<RuntimeConfig> {
    parse_runtime_config_with_env(raw, |name| std::env::var(name).ok(), declared)
}

pub fn parse_runtime_config_with_env(
    raw: &str,
    lookup: impl Fn(&str) -> Option<String>,
    declared: DeclaredPosture,
) -> Result<RuntimeConfig> {
    let raw = runtime_config_loader(declared)
        .parse_str::<RawRuntimeConfig>(raw, lookup)
        .map_err(|error| {
            RuntimeConfigError::Reader(ReaderRefusal(ReaderRefusalKind::Shared(error)))
        })?;
    RuntimeConfig::from_raw(raw)
}

/// What an offline check of one runtime file found (CFG-CHECK-1).
#[derive(Debug)]
pub struct RuntimeConfigCheck {
    /// Every finding, each naming the file as `path` was given to
    /// [`check_runtime_config`].
    pub diagnostics: Vec<Diagnostic>,
    /// The explicit production settings the file states, as `check` lists
    /// them. A file that could not be read lists none.
    pub explicit_settings: Vec<FoundExplicitSetting>,
    /// The file could not be read at all, as opposed to read and refused.
    pub unavailable: bool,
}

/// Static timing inputs doctor can assess without reading refresh queue state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalRefreshTiming {
    pub plan: String,
    pub interval_seconds: u64,
    pub effective_cache_ttl_seconds: u32,
    pub grant_valid_until: i64,
}

/// Check the runtime file at the absolute `path` as `breg` reads it at
/// startup, with no package, database, network, or secret material
/// (CFG-CHECK-1).
///
/// With `substitute` set, `${NAME}` expressions are filled from the process
/// environment and every value is checked. Without it, each expression is
/// checked by syntax and position only, and a member that takes a URL, a URI,
/// or an absolute path is read as a placeholder of that form. The runtime's
/// own rules stop at their first refusal, as they do at startup; when that
/// refusal is about a block that holds an expression, it says nothing about
/// the file, and the check reports the warning
/// `platform.runtime-config.check-incomplete` there in its place. The package
/// root and the file secret provider root are not looked for: a runtime file
/// is checked before the deployment it describes exists.
///
/// With the `registry` the file will serve, the authentication block is also
/// held to the compiled access profiles, as startup holds it: a client the
/// registry names that `authentication.oidc.allowedClients` does not list, or
/// a principal claim the profiles do not use, is refused here. So is a file
/// that does not bind what the registry needs: its hook destinations, Evidence
/// providers, task grant issuers, public origin, split roles or field
/// encryption. An unbound review authority is not refused, as startup serves
/// without it.
#[must_use]
pub fn check_runtime_config(
    path: &Path,
    substitute: bool,
    registry: Option<&CompiledRegistry>,
    declared: DeclaredPosture,
) -> RuntimeConfigCheck {
    // Decode gated values for offline validation only. The declared posture
    // still decides the reported severity, and this configuration never runs.
    let validation_posture = DeclaredPosture {
        posture: Posture::Development,
        source: declared.source,
    };
    // The validation witness must not relax startup's file and ancestor
    // permissions. Apply the loader's stricter path policy before it reads.
    if declared.posture != validation_posture.posture {
        if let Err(error) =
            registry_platform_config::require_trusted_runtime_path(path, declared.posture)
        {
            return RuntimeConfigCheck {
                diagnostics: error.diagnostics().to_vec(),
                explicit_settings: Vec::new(),
                unavailable: error.deciding_diagnostic().code
                    == registry_platform_config::UNAVAILABLE_CODE,
            };
        }
    }
    let check_under = |posture| {
        runtime_config_loader(posture).check_offline::<RawRuntimeConfig>(
            path,
            substitute,
            runtime_stand_in,
        )
    };
    let mut check = check_under(validation_posture);
    if check.loaded.is_none() {
        // No gated value is left to validate, so the declared posture reports
        // the settings found in the refused file.
        check = check_under(declared);
    }
    if declared.posture == Posture::Production {
        if let Some(loaded) = &mut check.loaded {
            let mut report = PostureReport::new(declared);
            for setting in loaded.posture.settings() {
                report.record(setting.clone());
            }
            for setting in loaded.posture.explicit_settings() {
                report.record_explicit(setting.clone());
            }
            check.diagnostics = report.diagnostics(path);
            loaded.posture = report;
        }
    }
    let id_collisions = check
        .loaded
        .as_ref()
        .map(|loaded| runtime_definition_id_diagnostics(&check, &loaded.config))
        .unwrap_or_default();
    if !id_collisions.is_empty() {
        return RuntimeConfigCheck {
            diagnostics: check
                .report_with(RUNTIME_CONFIG_KIND, id_collisions)
                .into_diagnostics(),
            explicit_settings: check
                .loaded
                .as_ref()
                .map(|loaded| loaded.posture.explicit_settings().to_vec())
                .unwrap_or_default(),
            unavailable: check.unavailable,
        };
    }
    let mut diagnostics = std::mem::take(&mut check.diagnostics);
    let mut explicit_settings = Vec::new();
    if let Some(loaded) = check.loaded.take() {
        explicit_settings = loaded.posture.explicit_settings().to_vec();
        // The issuer set's own rules, positioned in the file. Startup runs
        // the same rules, so its refusal of them is not reported twice.
        let issuers = &loaded.config.authentication.oidc.issuers;
        let mut issuer_set_problems =
            issuers.check_file(ISSUERS_POINTER, &check, RUNTIME_CONFIG_KIND);
        let mandate_checks =
            registry.is_some_and(|registry| !registry.access().mandate_checks.is_empty());
        if mandate_checks && loaded.config.authentication.call_context.is_none() {
            let refusal = RuntimeConfigError::MandateChecksWithoutCallContext;
            diagnostics.push(check.error_at(
                RUNTIME_CONFIG_KIND,
                refusal.code(),
                refusal.path(),
                refusal.to_string(),
                refusal.suggested_action(),
            ));
        }
        let one_audience = if !loaded.config.task_grant_status.is_empty() {
            Some(TASK_GRANT_STATUS_KEY)
        } else {
            mandate_checks.then_some(MANDATE_CHECKS_KEY)
        };
        if let Some(key) = one_audience {
            issuer_set_problems.extend(issuers.check_one_audience_file(
                ISSUERS_POINTER,
                key,
                &check,
                RUNTIME_CONFIG_KIND,
            ));
        }
        let issuer_set_reported = issuer_set_problems
            .iter()
            .map(|problem| (problem.code.clone(), problem.path.clone()))
            .collect::<std::collections::BTreeSet<_>>();
        diagnostics.extend(issuer_set_problems);
        // A metrics bind that passes the address rules alone can only fail the
        // overlap rule, which reads the listener bind. While that bind is an
        // expression the overlap is judged against a stand-in, so it defers.
        let metrics_overlap_deferred = check.defers("/listener/bind")
            && loaded
                .config
                .metrics_listener
                .as_ref()
                .is_some_and(|metrics| {
                    check_metrics_bind_address(metrics.bind.socket_addr(), metrics.network_exposure)
                        .is_ok()
                });
        // The bind refusal reads the three members that place the listener, so
        // an expression in any of them defers it.
        let public_bind_deferred = [
            "/listener/bind",
            "/listener/tlsTermination",
            "/listener/networkExposure",
        ]
        .iter()
        .any(|pointer| check.defers(pointer));
        match RuntimeConfig::from_raw(loaded) {
            Err(RuntimeConfigError::IssuerSet(problems)) => {
                // `check_file` above reported the issuer set's problems. One
                // it skipped compared stand-ins, so its refusal says nothing
                // about the file, but the rules after the issuer set did not
                // run, and the check says so.
                if problems.iter().any(|problem| {
                    !issuer_set_reported.contains(&(problem.code.clone(), problem.path.clone()))
                }) {
                    diagnostics.push(check_stopped_at(&check, ISSUERS_POINTER));
                }
            }
            Err(RuntimeConfigError::PublicBind) if public_bind_deferred => {
                diagnostics.push(check_stopped_at(&check, "/listener"));
            }
            Err(error) => {
                for refusal in error.diagnostics(None) {
                    let overlap_deferred = metrics_overlap_deferred
                        && refusal.path
                            == RuntimeConfigError::InvalidMetricsListener(
                                MetricsBindError::PortZero,
                            )
                            .path();
                    diagnostics.push(if overlap_deferred || check.defers_within(&refusal.path) {
                        // The rule read a stand-in, so its refusal says
                        // nothing about the file; the rules after it did
                        // not run, and the check says so.
                        check_stopped_at(&check, &refusal.path)
                    } else {
                        check.error_at(
                            RUNTIME_CONFIG_KIND,
                            &refusal.code,
                            &refusal.path,
                            refusal.message,
                            refusal.suggested_action,
                        )
                    });
                }
            }
            Ok(config) => {
                for pointer in config.authentication().oidc().wildcard_spelled_clients() {
                    let mut warning = check.error_at(
                        RUNTIME_CONFIG_KIND,
                        "breg.access.wildcard-spelled-item",
                        &pointer,
                        "The item is spelled like a wildcard but names one client: `*` and `unrestricted` match nothing else in this list.",
                        "List each client by its exact identifier, or write allowedClients: unrestricted to admit every client.",
                    );
                    warning.severity = Severity::Warning;
                    diagnostics.push(warning);
                }
                if let Some(registry) = registry {
                    if !check.defers_within("/authentication") {
                        diagnostics.extend(config.authentication().access_profile_diagnostics(
                            registry,
                            Some(path),
                            Some(&check),
                        ));
                        if let Err(error) = config.authentication().check_against(registry) {
                            let (pointer, code) = authentication_refusal_site(error);
                            diagnostics.push(check.error_at(
                                RUNTIME_CONFIG_KIND,
                                code,
                                pointer,
                                error.to_string(),
                                "Correct the authentication block so it agrees with the project's access profiles.",
                            ));
                        }
                        explicit_settings.extend(
                            config
                                .authentication()
                                .combination_posture_settings(registry),
                        );
                    }
                    diagnostics.extend(config.registry_binding_diagnostics(registry, &check));
                    diagnostics.extend(external_source_diagnostics(&check, &config, registry));
                    for problem in config.external_refresh_diagnostics(registry) {
                        diagnostics.push(check.error_at(
                            RUNTIME_CONFIG_KIND,
                            &problem.code,
                            &problem.path,
                            problem.message,
                            problem.suggested_action,
                        ));
                    }
                }
            }
        }
    }
    RuntimeConfigCheck {
        diagnostics,
        explicit_settings,
        unavailable: check.unavailable,
    }
}

/// Bind each `externalSources` entry offline against the compiled registry:
/// read its pack, check the digest, and hold the pack to the projection's
/// contract and the approved fields. No connection opens and no credential is
/// read. A pack path or digest that holds an expression the check did not
/// fill is skipped with a warning.
fn external_source_diagnostics(
    check: &registry_platform_config::RuntimeFileCheck<RawRuntimeConfig>,
    config: &RuntimeConfig,
    registry: &CompiledRegistry,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for binding in config.external_sources() {
        let id = binding.id.as_str();
        let base = format!("/externalSources/{id}");
        if check.defers_within(&format!("{base}/packFile"))
            || check.defers_within(&format!("{base}/packDigest"))
        {
            let mut warning = check.error_at(
                RUNTIME_CONFIG_KIND,
                registry_platform_config::INCOMPLETE_CODE,
                &base,
                "The check does not fill an expression in this binding's packFile or packDigest, so it did not read the pack.",
                "Check the file again with --environment, where the variable the expression names is set.",
            );
            warning.severity = Severity::Warning;
            diagnostics.push(warning);
            continue;
        }
        if let Err(refusal) = crate::external_source::check_binding_offline(registry, binding) {
            diagnostics.push(check.error_at(
                RUNTIME_CONFIG_KIND,
                "breg.runtime.invalid-external-sources",
                &format!("{base}/{}", refusal.member),
                refusal.reason,
                "Correct the binding, or the pack or package it disagrees with, so the pack's route matches the projection the package declares.",
            ));
        }
    }
    diagnostics
}

fn runtime_definition_id_diagnostics(
    check: &registry_platform_config::RuntimeFileCheck<RawRuntimeConfig>,
    raw: &RawRuntimeConfig,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for (namespace, code, ids) in [
        (
            "destinations/hooks",
            "breg.runtime.hook-destination-id-collision",
            raw.destinations
                .hooks
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        ),
        (
            "evidenceProviders",
            "breg.runtime.evidence-provider-id-collision",
            raw.evidence_providers
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        ),
        (
            "reviewAuthorities",
            "breg.runtime.review-authority-id-collision",
            raw.review_authorities
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        ),
        (
            "externalRefresh/plans",
            "breg.runtime.external-refresh-id-collision",
            raw.external_refresh
                .plans()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        ),
    ] {
        for (first, second) in lookalike_local_id_pairs(ids.iter().copied()) {
            let first = ids[first];
            let second = ids[second];
            let first_pointer = format!("/{namespace}/{first}");
            let second_pointer = format!("/{namespace}/{second}");
            let mut diagnostic = check.error_at_key(
                RUNTIME_CONFIG_KIND,
                code,
                &second_pointer,
                format!(
                    "local identifiers `{first}` and `{second}` differ only by `-` versus `_`"
                ),
                "Rename one identifier so the two definitions remain distinct after separator normalization.",
            );
            check.add_related_key(
                &mut diagnostic,
                &first_pointer,
                format!("the other definition is `{first}`"),
            );
            diagnostics.push(diagnostic);
        }
    }
    diagnostics
}

/// The member of the runtime file an authentication refusal is about, and its
/// diagnostic code.
fn authentication_refusal_site(error: AuthenticationConfigError) -> (&'static str, &'static str) {
    match error {
        AuthenticationConfigError::NamedClientNotListed => {
            (ISSUERS_POINTER, "breg.runtime.clients-unlisted")
        }
        AuthenticationConfigError::PrincipalClaimMismatch => (
            "/authentication/authorityClaims/principal",
            "breg.runtime.principal-claim-mismatch",
        ),
        AuthenticationConfigError::UnknownAccessProfile => {
            (ISSUERS_POINTER, "breg.runtime.unknown-access-profile")
        }
        AuthenticationConfigError::PrincipalAcrossIssuers => {
            (ISSUERS_POINTER, "breg.runtime.principal-across-issuers")
        }
        _ => (
            "/authentication/authorityClaims",
            "breg.runtime.invalid-authority-claims",
        ),
    }
}

/// The warning an offline check gives where a rule about the block at
/// `pointer` read a stand-in for an expression: the check stopped there, and
/// the rules after it were not checked.
fn check_stopped_at(
    check: &registry_platform_config::RuntimeFileCheck<RawRuntimeConfig>,
    pointer: &str,
) -> Diagnostic {
    let mut warning = check.error_at(
        RUNTIME_CONFIG_KIND,
        registry_platform_config::INCOMPLETE_CODE,
        pointer,
        "The check does not fill an expression this block holds, and a rule about the block needs its value; the check stopped here, and the rules after it were not checked.",
        "Check the file again with --environment, where the variable the expression names is set.",
    );
    warning.severity = Severity::Warning;
    warning
}

/// A value that satisfies the member at `pointer`, so a deferred expression
/// decides neither whether its neighbours decode nor whether the rules about
/// its block run. Every member that takes a URL, a URI, or an absolute path
/// has one; any other member takes the shared default.
fn runtime_stand_in(pointer: &str) -> &'static str {
    let segments: Vec<&str> = pointer.split('/').skip(1).collect();
    match segments.as_slice() {
        ["listener", "bind"] => "127.0.0.1:8080",
        // Allows every address another placement allows, so the check goes on.
        ["listener", "tlsTermination"] => "operator-controlled-upstream",
        ["listener", "networkExposure"] => "private-address",
        ["metricsListener", "bind"] => "127.0.0.1:9100",
        ["metricsListener", "networkExposure"] => "private-address",
        ["listener", "publicOrigin"] => "https://registry.invalid",
        ["authentication", "callContext", "trustDomain"] => "https://session.invalid",
        ["authentication", "oidc", "issuers", _, "issuer"] => "https://issuer.invalid",
        ["authentication", "oidc", "issuers", _, "jwksSource", "uri"] => {
            "https://issuer.invalid/jwks"
        }
        ["package", "root"] => "/",
        ["package", "expectedDigest"] => {
            "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        }
        ["audit", "path"]
        | ["fieldEncryption", "provider", "unixSocketPath"]
        | ["destinations", "hooks", _, "path"] => "/deferred",
        ["taskGrantStatus", _, "statusPath"] => "/{grantId}",
        ["externalSources", _, "packFile"] => "/deferred/pack.yaml",
        ["externalSources", _, "packDigest"] => {
            "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        }
        ["attachmentStorage" | "attachmentVerification", "url"]
        | ["destinations", "hooks", _, "origin"]
        | ["evidenceProviders", _, "baseUrl"]
        | ["taskGrantStatus", _, "baseUrl"
        | "sourceIssuer"
        | "tokenEndpoint"
        | "clientAssertionAudience"
        | "statusResource"]
        | ["reviewAuthorities", _, "endpoint"]
        | ["reviewAuthorities", _, "privateKeyJwt", "tokenEndpoint" | "assertionAudience" | "resource"] => {
            "https://deferred.invalid/"
        }
        _ => registry_platform_config::DEFAULT_STAND_IN,
    }
}

/// The shared runtime configuration loader under BReg's envelope. BReg reads
/// the file through it: the loader holds the path, symbolic link, regular
/// file, and bounded read checks, and the shared reader decodes the typed
/// configuration, so every unknown key, its closest accepted key, and every
/// position reach the operator. The file is held to the shared 1 MiB bound
/// (CFG-YAML-6).
const fn runtime_config_loader(declared: DeclaredPosture) -> RuntimeConfigLoader {
    RuntimeConfigLoader::new(
        RuntimeEnvelope {
            api_version: RUNTIME_CONFIG_API_VERSION,
            kind: RUNTIME_CONFIG_KIND,
        },
        declared,
    )
    .removed_keys(REMOVED_KEYS)
    .retired_api_versions(RETIRED_RUNTIME_API_VERSIONS)
    .require_trusted_ownership()
}

#[derive(Clone)]
pub struct RuntimeConfig {
    posture: PostureReport,
    development: Option<DevelopmentWitness>,
    peer_policy: registry_platform_httputil::PeerPolicy,
    source_path: Option<PathBuf>,
    log_level: LogLevel,
    listener: ListenerConfig,
    identity: DeploymentIdentity,
    secret_providers: SecretProvidersConfig,
    database: DatabaseConfig,
    attachment_storage: crate::attachment_storage::AttachmentStorageConfig,
    attachment_verification: crate::attachment_verification::AttachmentVerificationConfig,
    field_encryption: crate::field_encryption::FieldEncryptionConfig,
    package: PackageConfig,
    authentication: AuthenticationConfig,
    task_grant_status: Vec<TaskGrantStatusConfig>,
    audit: AuditConfig,
    cursor: CursorConfig,
    event_destinations: EventDestinationConfigs,
    external_sources: Vec<crate::external_source::ExternalSourceBinding>,
    external_refresh: crate::external_refresh_config::ExternalRefreshConfig,
    evidence_providers:
        std::collections::BTreeMap<String, crate::action_evidence_config::EvidenceProviderConfig>,
    review_authorities: BTreeMap<String, ReviewAuthorityConfig>,
    retention: RetentionConfig,
    operational_timeouts: OperationalTimeouts,
    metrics_listener: Option<MetricsListenerConfig>,
}

/// Refuses a storage read and a verifier call that could not both finish
/// inside one verification attempt. A database read makes no network call
/// and takes none of the budget; without a verifier no attempt runs.
fn validate_attachment_attempt_budget(
    storage: &crate::attachment_storage::RawAttachmentStorageConfig,
    verification: &crate::attachment_verification::RawAttachmentVerificationConfig,
) -> Result<()> {
    use crate::attachment_storage::RawAttachmentStorageConfig;
    use crate::attachment_verification::RawAttachmentVerificationConfig;
    let RawAttachmentVerificationConfig::Http(verifier) = verification else {
        return Ok(());
    };
    let storage_ms = match storage {
        RawAttachmentStorageConfig::Database {} => 0,
        RawAttachmentStorageConfig::S3(config) => config.attempt_timeout_milliseconds.get(),
    };
    let total_ms = u128::from(storage_ms) + u128::from(verifier.attempt_timeout_milliseconds.get());
    if total_ms > crate::attachment_verification_worker::ATTEMPT_BUDGET.as_millis() {
        return Err(RuntimeConfigError::AttachmentAttemptBudgetExceeded);
    }
    Ok(())
}

fn validate_pool_acquisition_budget(
    database: &DatabaseConfig,
    operational_timeouts: &OperationalTimeouts,
) -> Result<()> {
    let pool = database.pool_bounds();
    let connection_operation = pool.create_timeout.max(pool.recycle_timeout);
    if pool.wait_timeout + connection_operation >= operational_timeouts.http_request {
        return Err(RuntimeConfigError::PoolBudgetExceeded);
    }
    Ok(())
}

/// The `externalSources` entries as bindings in ID order, each held to the
/// rules its own members state.
fn external_source_bindings(
    raw: std::collections::BTreeMap<String, crate::external_source::ExternalSourceMembers>,
) -> Result<Vec<crate::external_source::ExternalSourceBinding>> {
    let bindings: Vec<_> = raw
        .into_iter()
        .map(|(id, members)| {
            registry_platform_yaml::LocalId::new(id)
                .map(|id| crate::external_source::ExternalSourceBinding::new(id, members))
        })
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| RuntimeConfigError::InvalidExternalSource {
            path: "/externalSources".to_owned(),
            reason: "an externalSources key must be a projection ID".to_owned(),
        })?;
    crate::external_source::validate_bindings(&bindings).map_err(|fault| {
        RuntimeConfigError::InvalidExternalSource {
            path: fault.path,
            reason: fault.reason,
        }
    })?;
    Ok(bindings)
}

/// Field-encryption key state is needed exactly when the package declares an
/// encrypted field.
pub(crate) fn declares_encrypted_fields(compiled: &CompiledRegistry) -> bool {
    compiled.entities().values().any(|entity| {
        entity
            .fields
            .values()
            .any(|field| field.encryption.is_some())
    })
}

pub(crate) fn pointer_token(id: &str) -> String {
    id.replace('~', "~0").replace('/', "~1")
}

fn completion_pointer(authority: &str) -> String {
    format!("/reviewAuthorities/{}/completion", pointer_token(authority))
}

/// A completion names its recipient, so two authorities may not share one.
fn distinct_completion_recipients(
    authorities: &BTreeMap<String, ReviewAuthorityConfig>,
) -> Result<()> {
    let mut recipients = BTreeMap::new();
    for (authority, config) in authorities {
        let Some(completion) = &config.completion else {
            continue;
        };
        if let Some(first) = recipients.insert(&completion.recipient_binding, authority) {
            return Err(RuntimeConfigError::DuplicateCompletionRecipient {
                first: format!("reviewAuthorities.{first}.completion.recipientBinding"),
                second: format!("reviewAuthorities.{authority}.completion.recipientBinding"),
                path: format!("{}/recipientBinding", completion_pointer(authority)),
            });
        }
    }
    Ok(())
}

impl RuntimeConfig {
    fn from_raw(loaded: LoadedRuntimeConfig<RawRuntimeConfig>) -> Result<Self> {
        let LoadedRuntimeConfig {
            config: raw,
            posture,
            development,
            ..
        } = loaded;
        validate_runtime_definition_ids(&raw)?;
        let external_sources = external_source_bindings(raw.external_sources)?;
        let listener = ListenerConfig::from_raw(raw.listener, development.as_ref())?;
        let identity = DeploymentIdentity::from_raw(raw.identity)?;
        let secret_providers = SecretProvidersConfig::from_raw(raw.secret_providers)?;
        let database = DatabaseConfig::from_raw(raw.database)?;
        let peer_policy = match posture.posture() {
            Posture::Production => registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
            Posture::Development => registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer,
        };
        validate_attachment_attempt_budget(&raw.attachment_storage, &raw.attachment_verification)?;
        let attachment_storage = crate::attachment_storage::AttachmentStorageConfig::from_raw(
            raw.attachment_storage,
            peer_policy,
        )
        .map_err(|_| RuntimeConfigError::InvalidAttachmentStorage)?;
        let attachment_verification =
            crate::attachment_verification::AttachmentVerificationConfig::from_raw(
                raw.attachment_verification,
                peer_policy,
            )
            .map_err(|_| RuntimeConfigError::InvalidAttachmentVerification)?;
        let field_encryption = crate::field_encryption::FieldEncryptionConfig::from_raw(
            raw.field_encryption,
            development.as_ref(),
        )
        .map_err(|_| RuntimeConfigError::InvalidFieldEncryption)?;
        let package = PackageConfig::from_raw(raw.package)?;
        let one_audience = one_audience_problems(&raw.authentication, &raw.task_grant_status);
        let authentication = AuthenticationConfig::from_raw(raw.authentication)?;
        if !one_audience.is_empty() {
            return Err(RuntimeConfigError::IssuerSet(one_audience));
        }
        // Task-grant status is read with one audience, which every issuer
        // entry names once `one_audience_problems` finds nothing, so the
        // first entry's audience is the set's.
        crate::task_grant::TaskGrantStatusRegistry::validate_configuration(
            &raw.task_grant_status,
            authentication.oidc.first().audience(),
        )
        .map_err(|_| RuntimeConfigError::InvalidTaskGrantStatus)?;
        let audit = AuditConfig::from_raw(raw.audit)?;
        let cursor = CursorConfig::from_raw(raw.cursor)?;
        let event_destinations = EventDestinationConfigs::from_raw(raw.destinations.hooks)
            .map_err(|_| RuntimeConfigError::InvalidEventDestination)?;
        let retention = RetentionConfig::from_raw(raw.retention);
        let review_authorities = raw
            .review_authorities
            .into_iter()
            .map(|(id, authority)| {
                ReviewAuthorityConfig::from_raw(&id, authority)
                    .map(|authority| (id, authority))
                    .map_err(|_| RuntimeConfigError::InvalidBinding)
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        distinct_completion_recipients(&review_authorities)?;
        for (id, authority) in &review_authorities {
            authority.check_destinations().map_err(|(member, reason)| {
                RuntimeConfigError::InvalidServiceBinding {
                    path: format!("/reviewAuthorities/{}/{member}", pointer_token(id)),
                    reason,
                }
            })?;
        }
        let operational_timeouts = OperationalTimeouts::from_raw(raw.operational_timeouts)?;
        validate_pool_acquisition_budget(&database, &operational_timeouts)?;
        for (id, provider) in &raw.evidence_providers {
            provider.check(id)?;
        }
        let metrics_listener = raw
            .metrics_listener
            .map(MetricsListenerConfig::from_raw)
            .transpose()?;
        if let Some(metrics) = &metrics_listener {
            metrics.validate_separate_binding(&listener)?;
        }
        Ok(Self {
            posture,
            peer_policy,
            source_path: None,
            development,
            log_level: raw.log_level,
            listener,
            identity,
            secret_providers,
            database,
            attachment_storage,
            attachment_verification,
            field_encryption,
            package,
            authentication,
            task_grant_status: raw.task_grant_status,
            audit,
            cursor,
            event_destinations,
            external_sources,
            external_refresh: raw.external_refresh,
            evidence_providers: raw.evidence_providers,
            review_authorities,
            retention,
            operational_timeouts,
            metrics_listener,
        })
    }

    #[must_use]
    pub const fn log_level(&self) -> LogLevel {
        self.log_level
    }

    pub fn activate_task_status(
        &self,
        compiled: &CompiledRegistry,
    ) -> Result<Arc<crate::task_grant::TaskGrantStatusRegistry>> {
        // Every issuer entry names this audience where task-grant status is
        // configured: loading refuses entries with different audiences.
        let status = crate::task_grant::TaskGrantStatusRegistry::activate(
            &self.task_grant_status,
            self.authentication.oidc.first().audience(),
            &self.secret_resolver()?,
            self.peer_policy(),
        )
        .map_err(|_| RuntimeConfigError::InvalidBinding)?;
        if self.unbound_task_grant_issuers(compiled).next().is_some() {
            return Err(RuntimeConfigError::InvalidBinding);
        }
        Ok(Arc::new(status))
    }

    /// The task grant issuers of the registry that `taskGrantStatus` has no
    /// entry for.
    fn unbound_task_grant_issuers<'a>(
        &'a self,
        compiled: &'a CompiledRegistry,
    ) -> impl Iterator<Item = &'a str> {
        crate::task_grant::required_source_issuers(compiled)
            .into_iter()
            .filter(|issuer| {
                !self
                    .task_grant_status
                    .iter()
                    .any(|status| status.source_issuer.as_str() == *issuer)
            })
    }

    /// An external projection needs a runtime role that cannot change it.
    pub(crate) fn lacks_split_roles(&self, compiled: &CompiledRegistry) -> bool {
        crate::postgres::external_projection::enabled(compiled)
            && crate::postgres::RoleMode::from_roles(
                self.database.roles().migration(),
                self.database.roles().runtime(),
            ) != crate::postgres::RoleMode::Split
    }

    /// A GIS collection links to itself, so it needs the public origin.
    pub(crate) fn lacks_public_origin(&self, compiled: &CompiledRegistry) -> bool {
        self.listener.public_origin().is_none()
            && compiled
                .queries()
                .operations
                .iter()
                .any(|operation| operation.gis_collection_id().is_some())
    }

    /// The first rule of each kind that the file breaks against the registry
    /// it will serve. Startup calls the same predicates one at a time.
    ///
    /// A rule that compares a value the check did not read says nothing, and
    /// reports that the check is incomplete there. A binding that is absent is
    /// absent whatever the file's expressions hold.
    fn registry_binding_diagnostics(
        &self,
        compiled: &CompiledRegistry,
        check: &registry_platform_config::RuntimeFileCheck<RawRuntimeConfig>,
    ) -> Vec<Diagnostic> {
        let refuse = |error: RuntimeConfigError, pointer: &str, message: String, action: &str| {
            check.error_at(RUNTIME_CONFIG_KIND, error.code(), pointer, message, action)
        };
        let mut diagnostics = Vec::new();
        if self.lacks_split_roles(compiled) {
            let pointer = "/database/roles";
            diagnostics.push(if check.defers_within(pointer) {
                check_stopped_at(check, pointer)
            } else {
                refuse(
                    RuntimeConfigError::InvalidDatabase,
                    pointer,
                    "The package has an indexed external projection, which needs a migration role and a runtime role that differ.".to_owned(),
                    "Give database.roles.migration and database.roles.runtime different roles, each with its own connection reference.",
                )
            });
        }
        if self.lacks_public_origin(compiled) {
            diagnostics.push(refuse(
                RuntimeConfigError::InvalidListener,
                "/listener",
                "The package serves a GIS collection, whose links need listener.publicOrigin."
                    .to_owned(),
                "Set listener.publicOrigin to the HTTPS origin clients use.",
            ));
        }
        if let Err(refusal) = self.event_destinations.check_against(compiled) {
            let compares_values = !matches!(
                *refusal.error,
                EventDestinationActivationError::InventoryMismatch
            );
            diagnostics.push(if compares_values && check.defers_within(&refusal.pointer) {
                check_stopped_at(check, &refusal.pointer)
            } else {
                refuse(
                    RuntimeConfigError::InvalidEventDestination,
                    &refusal.pointer,
                    refusal.reason,
                    "Bind under destinations.hooks exactly the destinations the package's hooks name, and keep each binding within what its hooks declare.",
                )
            });
        }
        let unused =
            crate::action_evidence_config::unused_provider_ids(compiled, &self.evidence_providers);
        for id in unused {
            diagnostics.push(refuse(
                RuntimeConfigError::InvalidBinding,
                &format!("/evidenceProviders/{}", pointer_token(id)),
                "No Action of the package asks this Evidence provider.".to_owned(),
                "Remove the entry, or name it as the package's Actions do.",
            ));
        }
        if let Some(issuer) = self.unbound_task_grant_issuers(compiled).next() {
            let pointer = "/taskGrantStatus";
            let unread = (0..self.task_grant_status.len())
                .any(|index| check.defers(&format!("{pointer}/{index}/sourceIssuer")));
            diagnostics.push(if unread {
                check_stopped_at(check, pointer)
            } else {
                refuse(
                    RuntimeConfigError::InvalidBinding,
                    pointer,
                    format!("The package accepts task grants from {issuer}, which taskGrantStatus has no entry for."),
                    "Add a taskGrantStatus entry with that sourceIssuer.",
                )
            });
        }
        if declares_encrypted_fields(compiled) && self.field_encryption.provider().is_none() {
            diagnostics.push(refuse(
                RuntimeConfigError::InvalidFieldEncryption,
                "/fieldEncryption",
                "The package has an encrypted field, which needs a fieldEncryption provider."
                    .to_owned(),
                "Configure fieldEncryption with a provider.",
            ));
        }
        diagnostics
    }

    pub fn activate_evidence(
        &self,
        compiled: &CompiledRegistry,
    ) -> Result<Option<Arc<crate::action_evidence::ActionEvidenceEvaluator>>> {
        crate::action_evidence_config::activate(
            compiled,
            &self.evidence_providers,
            &self.secret_resolver()?,
            self.peer_policy(),
        )
    }

    fn review_token_provider(
        &self,
        token_ref: Option<&SecretReference>,
        private_key_jwt: Option<&ReviewPrivateKeyJwtConfig>,
    ) -> Result<Arc<dyn registry_platform_httputil::TokenProvider>> {
        let resolver = self.secret_resolver()?;
        Ok(if let Some(token_ref) = token_ref {
            let token = resolver.resolve_reference(token_ref)?;
            let token = std::str::from_utf8(token.expose_secret())
                .map_err(|_| RuntimeConfigError::Secret)?;
            Arc::new(
                registry_platform_httputil::StaticToken::new(token.to_owned())
                    .map_err(|_| RuntimeConfigError::Secret)?,
            )
        } else {
            let oauth = private_key_jwt.ok_or(RuntimeConfigError::InvalidBinding)?;
            let client_id = resolver.resolve_reference(&oauth.client_id_ref)?;
            let client_id = std::str::from_utf8(client_id.expose_secret())
                .map_err(|_| RuntimeConfigError::Secret)?;
            let key = resolver.resolve_reference(&oauth.client_assertion_key_ref)?;
            let key =
                std::str::from_utf8(key.expose_secret()).map_err(|_| RuntimeConfigError::Secret)?;
            let key = registry_platform_crypto::PrivateJwk::parse(key)
                .map_err(|_| RuntimeConfigError::InvalidBinding)?;
            let mut provider = registry_platform_httputil::PrivateKeyJwtConfig::new(
                oauth.token_endpoint.clone(),
                client_id.to_owned(),
                key,
            )
            .with_audience(oauth.assertion_audience.clone())
            .with_resource(oauth.resource.clone())
            .with_scopes(oauth.scopes.clone())
            .with_attempt_timeout(self.operational_timeouts.http_request)
            .with_connect_timeout(self.operational_timeouts.http_request);
            if let Some(reference) = &oauth.ca_bundle_ref {
                let ca = resolver.resolve_public_document_reference(reference)?;
                provider = provider.with_trusted_root_certificates(ca.expose_secret().to_vec());
            }
            Arc::new(
                registry_platform_httputil::PrivateKeyJwt::new(provider)
                    .map_err(|_| RuntimeConfigError::InvalidBinding)?,
            )
        })
    }

    fn review_client(
        &self,
        endpoint: reqwest::Url,
    ) -> Result<registry_review_client::ReviewClient> {
        registry_review_client::ReviewClient::new(
            registry_review_client::ReviewClientConfig::new(endpoint, self.peer_policy())
                .with_attempt_timeout(self.operational_timeouts.http_request)
                .with_connect_timeout(self.operational_timeouts.http_request),
        )
        .map_err(|_| RuntimeConfigError::InvalidBinding)
    }

    pub fn activate_review_authorities(
        &self,
        compiled: &CompiledRegistry,
    ) -> Result<Option<Arc<crate::review_store::ReviewAuthorityRegistry>>> {
        // Review is an optional runtime dependency. An absent binding disables
        // only operations that need that authority; no replacement is inferred.
        let _ = compiled;
        if self.review_authorities.is_empty() {
            return Ok(None);
        }
        let resolver = self.secret_resolver()?;
        let mut activated = BTreeMap::new();
        // Activate retained operator bindings as well as bindings referenced by
        // the new package. Durable submissions created by the previous package
        // must keep their worker after a review policy is changed or removed.
        for (authority, config) in &self.review_authorities {
            let token_provider = self.review_token_provider(
                config.token_ref.as_ref(),
                config.private_key_jwt.as_ref(),
            )?;
            let (completion_keys, recipient) = if let Some(completion) = &config.completion {
                let block = format!("reviewAuthorities.{authority}.completion");
                let pointer = completion_pointer(authority);
                let keys = completion.resolve_keys(&resolver, &block).map_err(|error| {
                    let (member_path, reason, action) = match error {
                        EventDestinationActivationError::SigningKeyUnavailable {path, reason, action} => (
                            path.clone(),
                            format!("{path} could not be resolved: {reason}."),
                            action.to_owned(),
                        ),
                        EventDestinationActivationError::InvalidSigningKey {
                            path, length, trailing_newline, reason,
                        } => (
                            path.clone(),
                            format!("{path} has {length} bytes (trailing newline: {trailing_newline})."),
                            signing_key_action(&reason).to_owned(),
                        ),
                        EventDestinationActivationError::PreviousEqualsCurrent { current, previous } => (
                            previous.clone(),
                            format!("{previous} holds the same bytes as {current}."),
                            format!("To rotate, write 32 new random bytes to the secret {current} references and keep the old bytes behind {previous}."),
                        ),
                        _ => unreachable!("key resolution returns only key errors"),
                    };
                    let member = if member_path.ends_with(PREVIOUS_KEY_MEMBER) {
                        PREVIOUS_KEY_MEMBER
                    } else {
                        CURRENT_KEY_MEMBER
                    };
                    RuntimeConfigError::InvalidDeliveryKey {
                        path: format!("{pointer}/{member}"),
                        reason,
                        action,
                    }
                })?;
                (Some(keys), Some(completion.recipient_binding.clone()))
            } else {
                (None, None)
            };
            let client = self.review_client(config.endpoint.clone())?;
            let authority_client = crate::review_store::ReviewAuthorityClient::new(
                authority.clone(),
                client,
                token_provider,
                config.profile.clone(),
                config.producer_id.clone(),
                config.recovery_days,
                completion_keys,
                recipient,
            )
            .map_err(|_| RuntimeConfigError::InvalidBinding)?;
            activated.insert(authority.clone(), Arc::new(authority_client));
        }
        crate::review_store::ReviewAuthorityRegistry::new(activated)
            .map(Arc::new)
            .map(Some)
            .map_err(|_| RuntimeConfigError::InvalidBinding)
    }

    /// Missing optional bindings affect only Submit for the named authorities.
    /// This inventory performs no provider I/O and adds no startup dependency.
    pub fn unbound_review_authorities(&self, compiled: &CompiledRegistry) -> Vec<String> {
        compiled
            .actions()
            .actions
            .iter()
            .filter_map(|action| {
                if let Some(guard) = &action.approval {
                    return (!self.review_authorities.contains_key(&guard.authority))
                        .then(|| guard.authority.clone());
                }
                let crate::model::CompiledActionExecution::Proposal { proposal } =
                    &action.execution
                else {
                    return None;
                };
                let crate::model::CompiledProposalReview::Required { authority, .. } =
                    &proposal.review
                else {
                    return None;
                };
                (!self.review_authorities.contains_key(authority)).then_some(authority.clone())
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Resolve the selected content backend before accepting attachment requests.
    pub async fn activate_attachment_storage(
        &self,
        registry_id: &str,
    ) -> std::result::Result<
        crate::attachment_storage::AttachmentStorage,
        crate::attachment_storage::AttachmentStorageError,
    > {
        let resolver = self
            .secret_resolver()
            .map_err(|_| crate::attachment_storage::AttachmentStorageError::Secret)?;
        // Separate databases may activate the same portable Registry package.
        // They must never share a last-reference deletion namespace.
        let scope = serde_json::to_string(&(self.identity.database_id(), registry_id))
            .map_err(|_| crate::attachment_storage::AttachmentStorageError::InvalidConfiguration)?;
        self.attachment_storage.activate(&scope, &resolver).await
    }

    /// Activate the external verification transport without submitting content.
    pub fn activate_attachment_verification(
        &self,
    ) -> std::result::Result<
        crate::attachment_verification::AttachmentVerification,
        crate::attachment_verification::AttachmentVerificationError,
    > {
        let resolver = self
            .secret_resolver()
            .map_err(|_| crate::attachment_verification::AttachmentVerificationError::Secret)?;
        self.attachment_verification.activate(&resolver)
    }

    pub fn listener(&self) -> &ListenerConfig {
        &self.listener
    }

    pub fn identity(&self) -> &DeploymentIdentity {
        &self.identity
    }

    pub fn database(&self) -> &DatabaseConfig {
        &self.database
    }

    pub fn package(&self) -> &PackageConfig {
        &self.package
    }

    /// Verify the shared package envelope and optional package digest pin
    /// before any product-specific closure or derivation work.
    pub fn verify_package_envelope(
        &self,
    ) -> std::result::Result<
        registry_platform_config::package::VerifiedPackage,
        registry_platform_config::package::PackageError,
    > {
        self.package
            .shared
            .verify_package(&crate::package::shared_package_limits(), "bregctl package")
            .map_err(|error| error.naming_root_as("package.root"))
    }

    /// Verify the configured package pin and consume that same shared
    /// envelope through BReg's closure and derivation checks.
    pub fn load_active_package(&self) -> std::result::Result<VerifiedPackage, PackageError> {
        let shared = self
            .verify_package_envelope()
            .map_err(active_package_envelope_error)?;
        load_package_with_verified_envelope(
            self.package().root(),
            &self.package_load_context(),
            &shared,
        )
    }

    /// Verify and retain the configured shared package while loading the
    /// database-active predecessor representation used for successor planning.
    pub fn load_active_predecessor_package(
        &self,
    ) -> std::result::Result<VerifiedPredecessorPackage, PackageError> {
        let shared = self
            .verify_package_envelope()
            .map_err(active_package_envelope_error)?;
        load_predecessor_package_with_verified_envelope(
            self.package().root(),
            &self.package_load_context(),
            &shared,
        )
    }

    pub fn authentication(&self) -> &AuthenticationConfig {
        &self.authentication
    }

    pub fn audit(&self) -> &AuditConfig {
        &self.audit
    }

    pub fn cursor(&self) -> &CursorConfig {
        &self.cursor
    }

    pub fn retention(&self) -> &RetentionConfig {
        &self.retention
    }

    /// The idempotency policy of this runtime. Its issuer is the one a write
    /// no token verified, such as one the engine starts itself, is recorded
    /// under: the issuer of the first issuer entry in issuer id order. With
    /// one entry every caller is recorded under it too. With more than one,
    /// each caller is recorded under the issuer of the entry that verified
    /// its token.
    pub fn idempotency_policy(&self) -> Result<crate::idempotency::IdempotencyPolicy> {
        crate::idempotency::IdempotencyPolicy::new(
            self.authentication.oidc.first().issuer(),
            self.retention.receipt_retention_days(),
        )
        .map_err(|_| RuntimeConfigError::InvalidBounds)
    }

    /// The field-encryption binding, defaulting to no provider.
    pub fn field_encryption(&self) -> &crate::field_encryption::FieldEncryptionConfig {
        &self.field_encryption
    }

    /// Resolve Session's pinned public keys at startup, independently of bearer verification.
    pub fn call_context_verifier(&self) -> Result<Option<CallContextVerifier>> {
        let Some(config) = &self.authentication.call_context else {
            return Ok(None);
        };
        CallContextVerifier::from_config(config, &self.secret_resolver()?)
            .map(Some)
            .map_err(RuntimeConfigError::CallContext)
    }

    /// One authenticator issuer per issuer entry, in issuer id order, each
    /// with the key source its `jwksSource` names.
    pub async fn authenticator_issuers(&self) -> Result<Vec<AuthenticatorIssuer>> {
        let resolver = self.secret_resolver()?;
        let mut issuers = Vec::new();
        for entry in self.authentication.oidc.issuers() {
            let key_source =
                entry
                    .key_source(&resolver)
                    .await
                    .map_err(|refusal| match refusal {
                        RuntimeConfigError::InvalidOidc
                        | RuntimeConfigError::InvalidOidcPolicy(_)
                        | RuntimeConfigError::InvalidStaticJwks(_) => {
                            RuntimeConfigError::IssuerEntry {
                                pointer: entry_pointer(&entry.id),
                                refusal: Box::new(refusal),
                            }
                        }
                        other => other,
                    })?;
            issuers.push(entry.authenticator_issuer(key_source));
        }
        Ok(issuers)
    }

    /// Activate the exact deployment bindings required by the compiled Registry.
    pub fn activate_event_destinations(
        &self,
        compiled: &CompiledRegistry,
    ) -> std::result::Result<
        ActivatedEventDestinationRegistry,
        crate::event_destination::EventDestinationActivationError,
    > {
        let resolver = self
            .secret_resolver()
            .map_err(|_| EventDestinationActivationError::Secret)?;
        let completion_keys = self
            .review_authorities
            .iter()
            .filter_map(|(authority, config)| Some((authority, config.completion.as_ref()?)))
            .map(|(authority, completion)| {
                let block = format!("reviewAuthorities.{authority}.completion");
                completion
                    .resolve_keys(&resolver, &block)
                    .map(|keys| (block, keys))
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        ActivatedEventDestinationRegistry::activate(
            compiled,
            &self.event_destinations,
            &resolver,
            completion_keys
                .iter()
                .flat_map(|(block, keys)| labeled_delivery_keys(block, keys))
                .collect(),
            self.peer_policy(),
        )
        .map(|destinations| destinations.with_payload_retention(self.retention.payload_retention))
    }

    /// Activate hook destinations and check their keys against the active review authorities.
    pub fn activate_event_destinations_with_review_authorities(
        &self,
        compiled: &CompiledRegistry,
        authorities: Option<&crate::review_store::ReviewAuthorityRegistry>,
    ) -> std::result::Result<ActivatedEventDestinationRegistry, EventDestinationActivationError>
    {
        let resolver = self
            .secret_resolver()
            .map_err(|_| crate::event_destination::EventDestinationActivationError::Secret)?;
        let review_keys = authorities
            .into_iter()
            .flat_map(|authority| authority.labeled_completion_keys())
            .collect();
        ActivatedEventDestinationRegistry::activate(
            compiled,
            &self.event_destinations,
            &resolver,
            review_keys,
            self.peer_policy(),
        )
        .map(|destinations| destinations.with_payload_retention(self.retention.payload_retention))
    }

    pub fn operational_timeouts(&self) -> &OperationalTimeouts {
        &self.operational_timeouts
    }

    /// The operator-private metrics listener binding, when one is configured.
    pub fn metrics_listener(&self) -> Option<&MetricsListenerConfig> {
        self.metrics_listener.as_ref()
    }

    /// Operator bindings for the registry's separately governed external reads.
    pub fn external_sources(&self) -> &[crate::external_source::ExternalSourceBinding] {
        &self.external_sources
    }

    /// Resolve managed external refresh plans against one compiled package.
    /// Each plan resolves independently so one bad operator binding does not
    /// disable unrelated external views or plans.
    pub(crate) fn resolve_external_refresh(
        &self,
        registry: &CompiledRegistry,
    ) -> crate::external_refresh_config::ExternalRefreshResolution {
        self.external_refresh
            .resolve(registry, &self.external_sources)
    }

    /// Field-specific plan binding refusals for offline check and doctor.
    #[must_use]
    pub fn external_refresh_diagnostics(&self, registry: &CompiledRegistry) -> Vec<Diagnostic> {
        self.resolve_external_refresh(registry)
            .unavailable
            .values()
            .map(|problem| {
                Diagnostic::error(
                    problem.code,
                    &problem.path,
                    problem.message,
                    problem.suggested_action,
                )
            })
            .collect()
    }

    /// Every hook destination that gives up earlier than its operator may
    /// expect: one that keeps an attempt limit an earlier release required,
    /// and one whose event body expires before its last attempt, which would
    /// then have nothing to send.
    #[must_use]
    pub fn hook_destination_diagnostics(&self) -> Vec<Diagnostic> {
        const HOUR: u64 = 60 * 60;
        const REPLAY_DAYS: u64 = 3;
        // The most attempts a runtime file could state before the limit
        // became optional.
        const EARLIER_LIMIT: u8 = 5;
        let retention = self.retention.payload_retention;
        let earlier_limits = self
            .event_destinations
            .longest_deliveries()
            .filter(|(_, attempts, _)| *attempts <= EARLIER_LIMIT)
            .map(|(id, attempts, longest)| {
                Diagnostic::warning(
                    "hooks.retries.earlier-limit",
                    format!("/destinations/hooks/{id}/deliveryCeilings/maximumAttempts"),
                    format!(
                        "The hook destination gives up on an event after {attempts} attempts and {} seconds, because the file still states the limit an earlier release required.",
                        longest.as_secs(),
                    ),
                    "To retry new events for 88 hours, activate a package of this release. Then name it in the runtime file, remove deliveryCeilings.maximumAttempts and restart BReg. Events that already wait keep the old limit, also after a replay. Keep the number only if a late event is worse than a missing one.",
                )
            });
        let short_retention = self
            .event_destinations
            .longest_deliveries()
            .filter(|(_, _, longest)| *longest > retention)
            .map(|(id, _, longest)| {
                let retry_days = longest.as_secs().div_ceil(24 * HOUR);
                Diagnostic::warning(
                    "hooks.retention.shorter-than-retries",
                    format!("/destinations/hooks/{id}/deliveryCeilings"),
                    format!(
                        "The hook destination may be retried for {} hours, but an event body is kept for {} hours, so the later attempts have nothing to send.",
                        longest.as_secs().div_ceil(HOUR),
                        retention.as_secs() / HOUR,
                    ),
                    format!(
                        "Set retention.hookPayloadRetentionDays to {}: {retry_days} days cover the retries only, and {REPLAY_DAYS} more leave time to replay a dead letter. Or lower deliveryCeilings.maximumAttempts.",
                        retry_days + REPLAY_DAYS,
                    ),
                )
            });
        earlier_limits.chain(short_retention).collect()
    }

    /// Static cadence, TTL and grant cutoff inputs for every available plan.
    /// Queue age and measured sweep duration remain database-backed runtime
    /// status and are deliberately absent here.
    #[must_use]
    pub fn external_refresh_timings(
        &self,
        registry: &CompiledRegistry,
    ) -> Vec<ExternalRefreshTiming> {
        self.resolve_external_refresh(registry)
            .available
            .values()
            .map(|plan| {
                let primary = &plan.target.primary_projection;
                let (ttl, cutoff) = plan.target.label_projection.as_ref().map_or(
                    (
                        primary.effective_cache_ttl_seconds,
                        primary.grant_valid_until,
                    ),
                    |label| {
                        (
                            primary
                                .effective_cache_ttl_seconds
                                .min(label.effective_cache_ttl_seconds),
                            primary.grant_valid_until.min(label.grant_valid_until),
                        )
                    },
                );
                ExternalRefreshTiming {
                    plan: plan.id.clone(),
                    interval_seconds: plan.interval.as_secs(),
                    effective_cache_ttl_seconds: ttl,
                    grant_valid_until: cutoff.timestamp(),
                }
            })
            .collect()
    }

    pub fn secret_resolver(&self) -> Result<SecretResolver> {
        self.secret_providers.resolver(self.development.as_ref())
    }

    pub fn runtime_database_connection_config(&self) -> Result<ConnectionConfig> {
        self.database_connection_config_for(
            &self.database.runtime_url_ref,
            self.database.roles.runtime(),
            DatabaseMember::RuntimeUrl,
        )
    }

    pub fn migration_database_connection_config(&self) -> Result<ConnectionConfig> {
        self.database_connection_config_for(
            &self.database.migration_url_ref,
            self.database.roles.migration(),
            DatabaseMember::MigrationUrl,
        )
    }

    fn database_connection_config_for(
        &self,
        url_ref: &SecretReference,
        expected_role: &SqlIdentifier,
        member: DatabaseMember,
    ) -> Result<ConnectionConfig> {
        let secret = self.secret_resolver()?.resolve_reference(url_ref)?;
        let url =
            std::str::from_utf8(secret.expose_secret()).map_err(|_| RuntimeConfigError::Secret)?;
        let postgres = registry_platform_postgres::parse_runtime_url(
            url,
            &self.database.transport,
            self.development_witness(),
        )
        .map_err(|error| RuntimeConfigError::DatabaseTransport(error.at_url(member)))?;
        if postgres.get_user() != Some(expected_role.as_str()) {
            return Err(RuntimeConfigError::InvalidDatabase);
        }
        let postgres = match checked_connection(
            &self.database.transport,
            postgres,
            self.development_witness(),
            self.database.pool_bounds,
            &registry_platform_config::resolve_database_host,
        )? {
            CheckedConnection::Plaintext(connection) => return Ok(connection),
            CheckedConnection::VerifiedTls(postgres) => postgres,
        };
        let connection = match &self.database.ca_bundle_ref {
            Some(roots_ref) => {
                let roots = self
                    .secret_resolver()?
                    .resolve_public_document_reference(roots_ref)?;
                ConnectionConfig::require_tls_config_with_roots_pem(
                    postgres,
                    roots.expose_secret(),
                    self.database.pool_bounds,
                )
            }
            None => ConnectionConfig::require_tls_config(postgres, self.database.pool_bounds),
        };
        connection.map_err(|_| RuntimeConfigError::InvalidDatabase)
    }

    pub fn audit_profile(&self) -> Result<AuditProfile> {
        let secret = self
            .secret_resolver()?
            .resolve_reference(&self.audit.hash_key_ref)?;
        AuditProfile::production_from_secret_bytes(Zeroizing::new(secret.expose_secret().to_vec()))
            .map_err(|_| RuntimeConfigError::InvalidAudit)
    }

    pub fn cursor_codec(&self) -> Result<CursorCodec> {
        let secret = self
            .secret_resolver()?
            .resolve_reference(&self.cursor.secret_ref)?;
        CursorCodec::new(
            Zeroizing::new(secret.expose_secret().to_vec()),
            self.cursor.max_age,
        )
        .map_err(|_| RuntimeConfigError::InvalidCursor)
    }

    pub(crate) fn decide_package_posture(&mut self, package: &VerifiedPackage) -> Result<()> {
        let path = self
            .source_path
            .as_deref()
            .unwrap_or_else(|| Path::new("<runtime>"));
        decide_startup_posture(&mut self.posture, package, path, self.package.root())?;
        self.authentication
            .check_mandate_checks(package.registry())?;
        for setting in self
            .authentication
            .combination_posture_settings(package.registry())
        {
            self.posture.record_explicit(setting);
        }
        Ok(())
    }

    pub(crate) fn peer_policy(&self) -> registry_platform_httputil::PeerPolicy {
        self.peer_policy
    }

    pub(crate) fn log_startup_posture(&self) {
        self.posture.log_startup();
    }

    pub fn posture_report(&self) -> &PostureReport {
        &self.posture
    }

    pub fn development_witness(&self) -> Option<&DevelopmentWitness> {
        self.development.as_ref()
    }

    pub fn posture(&self) -> Posture {
        self.posture.posture()
    }

    pub fn package_load_context(&self) -> PackageLoadContext {
        PackageLoadContext {
            posture: self.posture(),
        }
    }

    fn validate_loaded_paths(&self) -> Result<()> {
        validate_existing_directory(
            self.package.root(),
            RuntimeConfigError::UnsafePackageRoot,
            RuntimeConfigError::PackageRootUnavailable,
        )?;
        self.validate_secret_provider_root()
    }

    fn validate_secret_provider_root(&self) -> Result<()> {
        if let Some(root) = self.secret_providers.file_root() {
            validate_existing_directory(
                root,
                RuntimeConfigError::UnsafeSecretProviderRoot,
                RuntimeConfigError::SecretProviderRootUnavailable,
            )?;
        }
        Ok(())
    }
}

fn validate_runtime_definition_ids(raw: &RawRuntimeConfig) -> Result<()> {
    for (ids, error) in [
        (
            raw.destinations
                .hooks
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            RuntimeConfigError::EventDestinationIdCollision,
        ),
        (
            raw.evidence_providers
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            RuntimeConfigError::EvidenceProviderIdCollision,
        ),
        (
            raw.review_authorities
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            RuntimeConfigError::ReviewAuthorityIdCollision,
        ),
        (
            raw.external_refresh
                .plans()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            RuntimeConfigError::ExternalRefreshIdCollision,
        ),
    ] {
        if !lookalike_local_id_pairs(ids).is_empty() {
            return Err(error);
        }
    }
    Ok(())
}

impl fmt::Debug for RuntimeConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuntimeConfig")
            .field("log_level", &self.log_level)
            .field("listener", &self.listener)
            .field("identity", &self.identity)
            .field("secret_providers", &self.secret_providers)
            .field("database", &self.database)
            .field("attachment_storage", &self.attachment_storage)
            .field("attachment_verification", &self.attachment_verification)
            .field("field_encryption", &self.field_encryption)
            .field("package", &self.package)
            .field("authentication", &self.authentication)
            .field("audit", &self.audit)
            .field("cursor", &self.cursor)
            .field("event_destinations", &self.event_destinations)
            .field("external_refresh", &self.external_refresh)
            .field("retention", &self.retention)
            .field("operational_timeouts", &self.operational_timeouts)
            .field("metrics_listener", &self.metrics_listener)
            .finish()
    }
}

#[derive(Clone)]
pub struct ListenerConfig {
    bind: SocketAddr,
    public_origin: Option<PublicOrigin>,
}

impl ListenerConfig {
    fn from_raw(
        raw: RawRegistryListener,
        development: Option<&DevelopmentWitness>,
    ) -> Result<Self> {
        if !raw.listener.is_valid() {
            return Err(RuntimeConfigError::PublicBind);
        }
        let bind = raw.listener.bind.socket_addr();
        Ok(Self {
            bind,
            public_origin: raw
                .public_origin
                .as_ref()
                .map(|origin| {
                    let origin = origin
                        .get(development)
                        .map_err(|_| RuntimeConfigError::InvalidListener)?;
                    PublicOrigin::parse(&origin.0)
                })
                .transpose()?,
        })
    }

    pub fn bind(&self) -> SocketAddr {
        self.bind
    }

    pub fn public_origin(&self) -> Option<&PublicOrigin> {
        self.public_origin.as_ref()
    }
}

impl fmt::Debug for ListenerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ListenerConfig")
            .field("bind", &"<redacted>")
            .field("public_origin", &self.public_origin)
            .finish()
    }
}

/// Operator-only metrics listener binding.
///
/// It is a separate binding rather than a route on the Registry listener so
/// that reaching the counters requires reaching a different socket. Only
/// loopback or private addresses on a named port are accepted: the counters
/// are operator material and the public Registry contract never describes
/// them.
#[derive(Clone, Eq, PartialEq)]
pub struct MetricsListenerConfig {
    bind: SocketAddr,
}

impl MetricsListenerConfig {
    fn from_raw(raw: registry_platform_config::MetricsListenerConfig) -> Result<Self> {
        let bind = raw.bind.socket_addr();
        check_metrics_bind_address(bind, raw.network_exposure)
            .map_err(RuntimeConfigError::InvalidMetricsListener)?;
        Ok(Self { bind })
    }

    /// Sharing the Registry binding would publish the counters on the
    /// listener the public contract describes, which is the separation this
    /// binding exists to enforce.
    fn validate_separate_binding(&self, listener: &ListenerConfig) -> Result<()> {
        check_metrics_bind_apart(self.bind, &[("listener", listener.bind())])
            .map_err(RuntimeConfigError::InvalidMetricsListener)?;
        Ok(())
    }

    #[must_use]
    pub fn bind(&self) -> SocketAddr {
        self.bind
    }
}

impl fmt::Debug for MetricsListenerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MetricsListenerConfig")
            .field("bind", &"<redacted>")
            .finish()
    }
}

/// Operator-configured public base URL for authenticated absolute discovery
/// and paging links. It never derives authority from request Host or forwarded
/// headers.
#[derive(Clone, Eq, PartialEq)]
pub struct PublicOrigin {
    value: String,
    deployment_prefix: String,
}

impl PublicOrigin {
    pub fn parse(value: &str) -> Result<Self> {
        if value.len() > MAX_PUBLIC_ORIGIN_BYTES
            || Url::new(value).is_err()
            || value.contains(['?', '#', '@'])
        {
            return Err(RuntimeConfigError::InvalidListener);
        }
        let uri: axum::http::Uri = value
            .parse()
            .map_err(|_| RuntimeConfigError::InvalidListener)?;
        let authority = uri.authority().ok_or(RuntimeConfigError::InvalidListener)?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let loopback = registry_platform_httputil::loopback::loopback_host(host).is_some();
        let scheme_allowed = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => loopback && uri.path() == "/",
            _ => false,
        };
        let path = uri.path();
        let deployment_prefix = path.strip_suffix('/').unwrap_or(path);
        let valid_deployment_prefix = deployment_prefix.is_empty()
            || deployment_prefix.starts_with('/')
                && deployment_prefix.split('/').skip(1).all(|segment| {
                    !segment.is_empty()
                        && segment != "."
                        && segment != ".."
                        && segment.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'-' | b'.' | b'_' | b'~')
                        })
                });
        if authority.host().is_empty()
            || (authority.as_str() != authority.host() && authority.port_u16().is_none())
            || authority.port_u16() == Some(0)
            || !valid_deployment_prefix
            || uri.query().is_some()
            || !scheme_allowed
        {
            return Err(RuntimeConfigError::InvalidListener);
        }
        Ok(Self {
            value: format!(
                "{}://{}{}",
                uri.scheme_str().unwrap(),
                authority,
                deployment_prefix
            ),
            deployment_prefix: deployment_prefix.to_owned(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.value
    }

    pub fn deployment_prefix(&self) -> &str {
        &self.deployment_prefix
    }
}

impl fmt::Debug for PublicOrigin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublicOrigin(<redacted>)")
    }
}

#[derive(Clone)]
pub struct DeploymentIdentity {
    environment: String,
    instance_id: String,
    database_id: String,
}

impl DeploymentIdentity {
    fn from_raw(raw: RawDeploymentIdentity) -> Result<Self> {
        validate_deployment_value(&raw.environment)?;
        validate_deployment_value(&raw.instance_id)?;
        // The instance id is the event source URN's instance term, whose
        // envelope budget holds only inside this closed grammar.
        if !crate::package::valid_build_id(&raw.instance_id) {
            return Err(RuntimeConfigError::InvalidInstanceId);
        }
        validate_deployment_value(&raw.database_id)?;
        Ok(Self {
            environment: raw.environment,
            instance_id: raw.instance_id,
            database_id: raw.database_id,
        })
    }

    pub fn environment(&self) -> &str {
        &self.environment
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub fn database_id(&self) -> &str {
        &self.database_id
    }
}

impl fmt::Debug for DeploymentIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeploymentIdentity")
            .field("environment", &"<redacted>")
            .field("instance_id", &"<redacted>")
            .field("database_id", &"<redacted>")
            .finish()
    }
}

/// The shared secret-provider block, checked once at load. Its `Debug` keeps
/// the file root out of logs.
#[derive(Clone)]
pub struct SecretProvidersConfig {
    block: registry_platform_config::SecretProvidersConfig,
}

impl SecretProvidersConfig {
    fn from_raw(raw: registry_platform_config::SecretProvidersConfig) -> Result<Self> {
        raw.check()
            .map_err(|_| RuntimeConfigError::InvalidSecretProvider)?;
        if let Some(file) = &raw.file {
            validate_absolute_lexical_path(&file.root, RuntimeConfigError::InvalidSecretProvider)?;
        }
        Ok(Self { block: raw })
    }

    fn resolver(&self, witness: Option<&DevelopmentWitness>) -> Result<SecretResolver> {
        self.block.resolver(witness).map_err(Into::into)
    }

    fn file_root(&self) -> Option<&Path> {
        self.block.file.as_ref().map(|file| file.root.as_path())
    }
}

impl fmt::Debug for SecretProvidersConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretProvidersConfig")
            .field("environment", &self.block.environment.is_some())
            .field("file", &self.block.file.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Clone)]
pub struct DatabaseConfig {
    runtime_url_ref: SecretReference,
    migration_url_ref: SecretReference,
    ca_bundle_ref: Option<SecretReference>,
    transport: registry_platform_config::DatabaseConfig,
    pool_bounds: PoolBounds,
    roles: SqlRoles,
}

impl DatabaseConfig {
    fn from_raw(raw: RawRegistryDatabase) -> Result<Self> {
        let runtime_url_ref = parse_secret_reference(
            raw.database.runtime_url_ref.clone(),
            RuntimeConfigError::InvalidDatabase,
        )?;
        let migration_url_ref = parse_secret_reference(
            raw.database.migration_url_ref.clone(),
            RuntimeConfigError::InvalidDatabase,
        )?;
        let ca_bundle_ref = raw
            .database
            .ca_bundle_ref
            .clone()
            .map(|reference| parse_secret_reference(reference, RuntimeConfigError::InvalidDatabase))
            .transpose()?;
        let roles = SqlRoles::from_raw(raw.roles)?;
        // One database reference logs in as one role, so two references are
        // required only when the runtime and migration roles differ.
        if runtime_url_ref == migration_url_ref && roles.migration != roles.runtime {
            return Err(RuntimeConfigError::InvalidDatabase);
        }
        let pool_bounds = PoolBounds::new(
            raw.pool.maximum_connections,
            Duration::from_millis(raw.pool.wait_timeout_milliseconds),
            Duration::from_millis(raw.pool.create_timeout_milliseconds),
            Duration::from_millis(raw.pool.recycle_timeout_milliseconds),
        )
        .map_err(|_| RuntimeConfigError::InvalidBounds)?;
        Ok(Self {
            runtime_url_ref,
            migration_url_ref,
            ca_bundle_ref,
            transport: raw.database,
            pool_bounds,
            roles,
        })
    }

    pub fn pool_bounds(&self) -> PoolBounds {
        self.pool_bounds
    }

    /// The secret reference to the PEM root certificates the database
    /// connections trust, when the platform roots are not used.
    pub fn ca_bundle_ref(&self) -> Option<&SecretReference> {
        self.ca_bundle_ref.as_ref()
    }

    /// The secret reference to the runtime role's PostgreSQL URL, which
    /// `bregctl provision` reads for the role, database and password.
    pub fn runtime_url_ref(&self) -> &SecretReference {
        &self.runtime_url_ref
    }

    /// The secret reference to the migration role's PostgreSQL URL, which
    /// `bregctl provision` reads for the role, database and password.
    pub fn migration_url_ref(&self) -> &SecretReference {
        &self.migration_url_ref
    }

    /// The shared database block holding `database.transport`.
    pub fn transport_config(&self) -> &registry_platform_config::DatabaseConfig {
        &self.transport
    }
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DatabaseConfig")
            .field("runtime_url_ref", &"<redacted>")
            .field("migration_url_ref", &"<redacted>")
            .field(
                "ca_bundle_ref",
                &self.ca_bundle_ref.as_ref().map(|_| "<redacted>"),
            )
            .field("pool_bounds", &self.pool_bounds)
            .finish()
    }
}

#[derive(Clone)]
pub struct PackageConfig {
    shared: SharedPackageConfig,
}

impl PackageConfig {
    fn from_raw(raw: RawPackageConfig) -> Result<Self> {
        raw.shared
            .check()
            .map_err(|_| RuntimeConfigError::InvalidPackage)?;
        Ok(Self { shared: raw.shared })
    }

    pub fn root(&self) -> &Path {
        &self.shared.root
    }

    pub fn shared(&self) -> &SharedPackageConfig {
        &self.shared
    }
}

impl fmt::Debug for PackageConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PackageConfig")
            .field("shared", &"<redacted>")
            .finish()
    }
}

#[derive(Clone)]
pub struct AuthenticationConfig {
    oidc: OidcConfig,
    call_context: Option<CallContextVerifierConfig>,
    // The verified package determines whether the issuer set needs a single register audience.
    mandate_audience_problems: Vec<Diagnostic>,
    authority_claims: AuthorityClaimsConfig,
}

impl AuthenticationConfig {
    fn from_raw(raw: RawAuthenticationConfig) -> Result<Self> {
        Ok(Self {
            oidc: OidcConfig::from_raw(&raw.oidc)?,
            mandate_audience_problems: if raw.call_context.is_some() {
                raw.oidc
                    .issuers
                    .check_one_audience(ISSUERS_POINTER, MANDATE_CHECKS_KEY)
            } else {
                Vec::new()
            },
            call_context: raw.call_context,
            authority_claims: AuthorityClaimsConfig::from_raw(raw.authority_claims)?,
        })
    }

    fn check_mandate_checks(&self, registry: &CompiledRegistry) -> Result<()> {
        if registry.access().mandate_checks.is_empty() {
            return Ok(());
        }
        if self.call_context.is_none() {
            return Err(RuntimeConfigError::MandateChecksWithoutCallContext);
        }
        if !self.mandate_audience_problems.is_empty() {
            return Err(RuntimeConfigError::IssuerSet(
                self.mandate_audience_problems.clone(),
            ));
        }
        Ok(())
    }

    pub fn oidc(&self) -> &OidcConfig {
        &self.oidc
    }

    /// The `callContext` verifier block, when the runtime configures one.
    #[must_use]
    pub fn call_context(&self) -> Option<&CallContextVerifierConfig> {
        self.call_context.as_ref()
    }

    pub fn authority_claim_config(&self) -> AuthorityClaimConfig {
        self.authority_claims.to_platform_config()
    }

    /// Hold this block to the compiled access profiles, as startup does.
    pub fn check_against(
        &self,
        registry: &CompiledRegistry,
    ) -> std::result::Result<(), AuthenticationConfigError> {
        let verifiers = self
            .oidc
            .issuers()
            .map(|entry| (entry.token_verifier_config(), entry.access_profiles()))
            .collect::<Vec<_>>();
        crate::auth::check_claim_mapping(
            registry,
            &verifiers
                .iter()
                .map(|(verifier, profiles)| (verifier, *profiles))
                .collect::<Vec<_>>(),
            &self.authority_claim_config(),
        )
    }

    /// Check `accessProfiles` on every issuer entry against the compiled
    /// registry: unknown references, internal hook profiles exposed to HTTP,
    /// and principal-reading, client-restricted or attesting profiles
    /// reachable from two or more issuer entries.
    fn access_profile_diagnostics(
        &self,
        registry: &CompiledRegistry,
        runtime_path: Option<&Path>,
        check: Option<&registry_platform_config::RuntimeFileCheck<RawRuntimeConfig>>,
    ) -> Vec<Diagnostic> {
        let profile_facts = crate::auth::compiled_profile_facts(registry);
        let hook_profiles = crate::auth::proposing_hook_profiles(registry);
        let mut diagnostics = Vec::new();
        for entry in self.oidc.issuers() {
            if let Some(listed) = entry.access_profiles() {
                for (index, profile_id) in listed.iter().enumerate() {
                    if !profile_facts.contains_key(profile_id) {
                        let pointer = format!("{}/accessProfiles/{index}", entry.pointer());
                        let code = "breg.runtime.unknown-access-profile";
                        let message = "This issuer entry names an access profile that the compiled registry does not declare.";
                        let action = "List only declared profiles available to HTTP, or omit accessProfiles to use the default HTTP profiles, which exclude profiles reserved for proposing Record hooks.";
                        let diag = if let Some(check) = check {
                            check.error_at(RUNTIME_CONFIG_KIND, code, &pointer, message, action)
                        } else {
                            let mut diag = Diagnostic::error(code, &pointer, message, action);
                            diag.source = runtime_path.map(|path| Source {
                                file: path.display().to_string(),
                                line: None,
                                column: None,
                            });
                            diag
                        };
                        diagnostics.push(diag);
                    } else if hook_profiles.contains(profile_id) {
                        let pointer = format!("{}/accessProfiles/{index}", entry.pointer());
                        let code = "breg.runtime.hook-profile-http-reachable";
                        let message = "This issuer entry explicitly reaches an internal access profile selected by a proposing Record hook.";
                        let action = "Remove this profile from the issuer entry. Omit accessProfiles to let BReg exclude proposing-hook profiles from HTTP automatically.";
                        let diag = if let Some(check) = check {
                            check.error_at(RUNTIME_CONFIG_KIND, code, &pointer, message, action)
                        } else {
                            let mut diag = Diagnostic::error(code, &pointer, message, action);
                            diag.source = runtime_path.map(|path| Source {
                                file: path.display().to_string(),
                                line: None,
                                column: None,
                            });
                            diag
                        };
                        diagnostics.push(diag);
                    }
                }
            }
        }
        if self.oidc.issuers().count() > 1 {
            let mut reported_pairs = BTreeSet::<(String, String)>::new();
            for (profile_id, facts) in &profile_facts {
                if !facts.needs_issuer_boundary() {
                    continue;
                }
                let reaching = self
                    .oidc
                    .issuers()
                    .filter(|entry| {
                        crate::auth::issuer_reaches_profile(
                            entry.access_profiles(),
                            &hook_profiles,
                            profile_id,
                        )
                    })
                    .collect::<Vec<_>>();
                if reaching.len() < 2 {
                    continue;
                }
                let first = reaching[0];
                for second in &reaching[1..] {
                    if !reported_pairs.insert((first.id().to_owned(), second.id().to_owned())) {
                        continue;
                    }
                    let second_pointer = second.pointer();
                    let first_pointer = first.pointer();
                    let code = "breg.runtime.principal-across-issuers";
                    let message = "An access profile that reads the principal, names requester clients or attests a Submit guard is reachable from more than one issuer entry.";
                    let action = "Set accessProfiles on each issuer entry so every profile that reads the principal, names requester clients or attests a Submit guard is reached by at most one issuer entry.";
                    let related_note = "the other issuer entry that reaches this access profile";
                    let diag = if let Some(check) = check {
                        let mut diag = check.error_at_key(
                            RUNTIME_CONFIG_KIND,
                            code,
                            &second_pointer,
                            message,
                            action,
                        );
                        check.add_related_key(&mut diag, &first_pointer, related_note);
                        diag
                    } else {
                        let mut diag = Diagnostic::error(code, &second_pointer, message, action);
                        let file = runtime_path
                            .map(|path| path.display().to_string())
                            .unwrap_or_default();
                        diag.source = runtime_path.map(|_| Source {
                            file: file.clone(),
                            line: None,
                            column: None,
                        });
                        diag.related.push(Related {
                            file,
                            line: None,
                            column: None,
                            path: first_pointer,
                            message: related_note.to_owned(),
                        });
                        diag
                    };
                    diagnostics.push(diag);
                }
            }
        }
        diagnostics
    }

    /// Explicit production settings that arise from the combination of this
    /// authentication block and the compiled registry's access profiles.
    pub(crate) fn combination_posture_settings(
        &self,
        registry: &CompiledRegistry,
    ) -> Vec<FoundExplicitSetting> {
        let profile_facts = crate::auth::compiled_profile_facts(registry);
        let hook_profiles = crate::auth::proposing_hook_profiles(registry);
        let mut settings = Vec::new();
        for (profile_id, facts) in &profile_facts {
            if facts.has_subject_row_rule {
                continue;
            }
            let admitted = self.oidc.issuers().any(|entry| {
                if !crate::auth::issuer_reaches_profile(
                    entry.access_profiles(),
                    &hook_profiles,
                    profile_id,
                ) {
                    return false;
                }
                match entry.declared_kinds() {
                    DeclaredKinds::None => false,
                    DeclaredKinds::Issuer(kind) => facts.admits_scopeless_declared_kind(*kind),
                    DeclaredKinds::Clients(clients) => clients
                        .values()
                        .any(|kind| facts.admits_scopeless_declared_kind(*kind)),
                }
            });
            if admitted {
                settings.push(FoundExplicitSetting {
                    setting: &SCOPELESS_WITHOUT_SUBJECT_RULE,
                    pointer: Some(format!("/accessProfiles/{profile_id}")),
                    position: None,
                    origin: SettingOrigin::Combination,
                });
            }
        }
        settings
    }
}

static SCOPELESS_WITHOUT_SUBJECT_RULE: ExplicitProductionSetting = ExplicitProductionSetting {
    code: "breg.posture.scopeless-without-subject-rule",
    key: "accessProfiles",
    summary:
        "A profile admits declared-kind tokens with no scope and no row rule keyed on the subject",
};

impl fmt::Debug for AuthenticationConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthenticationConfig")
            .field("oidc", &self.oidc)
            .field("authority_claims", &self.authority_claims)
            .finish()
    }
}

/// The JSON pointer of the issuer set in the runtime file.
const ISSUERS_POINTER: &str = "/authentication/oidc/issuers";

/// The member that configures task-grant status, which reads tokens with one
/// audience.
const TASK_GRANT_STATUS_KEY: &str = "taskGrantStatus";
const MANDATE_CHECKS_KEY: &str = "mandateChecks";

/// Where task-grant status is configured, the problems of issuer entries that
/// do not all name one audience: the status registry reads every token with
/// one. Nothing where it is not configured.
fn one_audience_problems(
    authentication: &RawAuthenticationConfig,
    task_grant_status: &[TaskGrantStatusConfig],
) -> Vec<Diagnostic> {
    if task_grant_status.is_empty() {
        return Vec::new();
    }
    authentication
        .oidc
        .issuers
        .check_one_audience(ISSUERS_POINTER, TASK_GRANT_STATUS_KEY)
}

/// The JSON pointer of the issuer entry `id` in the runtime file.
fn entry_pointer(id: &str) -> String {
    format!(
        "{ISSUERS_POINTER}/{}",
        registry_platform_yaml::escape_pointer_segment(id)
    )
}

/// The issuers this registry accepts access tokens from, in issuer id order.
/// It holds at least one.
#[derive(Clone, Debug)]
pub struct OidcConfig {
    issuers: Vec<OidcVerifierConfig>,
}

impl OidcConfig {
    /// Check the set as a whole, then read each entry. A rule that spans
    /// entries is refused with every problem the set's check found.
    fn from_raw(raw: &RawOidcConfig) -> Result<Self> {
        let problems = raw.issuers.check(ISSUERS_POINTER);
        if !problems.is_empty() {
            return Err(RuntimeConfigError::IssuerSet(problems));
        }
        let issuers = raw
            .issuers
            .iter()
            .map(|(id, entry)| {
                OidcVerifierConfig::from_raw(id.as_str(), entry).map_err(|refusal| match refusal {
                    // Located at the entry, so a refusal in one entry is
                    // found, and an expression in another entry does not
                    // defer it in an offline check.
                    RuntimeConfigError::InvalidOidc => RuntimeConfigError::IssuerEntry {
                        pointer: entry_pointer(id.as_str()),
                        refusal: Box::new(refusal),
                    },
                    other => other,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if issuers.is_empty() {
            return Err(RuntimeConfigError::InvalidOidc);
        }
        Ok(Self { issuers })
    }

    /// Every issuer entry, in issuer id order.
    pub fn issuers(&self) -> impl Iterator<Item = &OidcVerifierConfig> {
        self.issuers.iter()
    }

    /// The entry with the issuer id `id`.
    #[must_use]
    pub fn issuer(&self, id: &str) -> Option<&OidcVerifierConfig> {
        self.issuers.iter().find(|entry| entry.id == id)
    }

    /// The first entry in issuer id order. The set holds at least one.
    #[must_use]
    pub fn first(&self) -> &OidcVerifierConfig {
        &self.issuers[0]
    }

    /// The operator-visible warning emitted when an entry turns on the plain
    /// HTTP opt-in.
    #[must_use]
    pub fn insecure_http_startup_diagnostic(&self) -> Option<&'static str> {
        self.issuers
            .iter()
            .any(|entry| entry.allow_insecure_http)
            .then_some(
                "an authentication.oidc.issuers entry sets allowInsecureHttp, which permits plain HTTP to its issuer and to a JWKS URI declared in configuration",
            )
    }

    /// Whether an entry leaves `allowedClients` unrestricted, so a token
    /// from any client of its issuer is accepted.
    #[must_use]
    pub fn admits_every_client(&self) -> bool {
        self.issuers
            .iter()
            .any(OidcVerifierConfig::admits_every_client)
    }

    /// The pointer of each listed client spelled like a wildcard, which
    /// names one client.
    fn wildcard_spelled_clients(&self) -> impl Iterator<Item = String> + '_ {
        self.issuers.iter().flat_map(|entry| {
            entry
                .wildcard_spelled_clients()
                .map(move |index| format!("{}/allowedClients/{index}", entry.pointer()))
        })
    }
}

#[derive(Clone)]
pub struct OidcVerifierConfig {
    id: String,
    issuer: String,
    audience: String,
    allowed_algorithm: AccessTokenAlgorithm,
    allowed_clients: Vec<String>,
    denied_kids: Vec<String>,
    assertion_issuers: BTreeMap<String, Vec<String>>,
    max_token_lifetime: Duration,
    jwks_cache: JwksCacheConfig,
    jwks_source: OidcJwksSource,
    /// The `jwksSource` block as written, for identity facts to compare.
    jwks_block: JwksSource,
    allow_insecure_http: bool,
    verifier: TokenVerifierConfig,
    declared: DeclaredKinds,
    access_profiles: Option<Vec<String>>,
}

impl OidcVerifierConfig {
    /// The issuer id the operator gave this entry.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The token issuer this entry verifies.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The audience a token from this entry's issuer must name.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The JSON pointer of this entry in the runtime file.
    fn pointer(&self) -> String {
        entry_pointer(&self.id)
    }

    fn from_raw(id: &str, raw: &RawOidcVerifierConfig) -> Result<Self> {
        let core = &raw.core;
        validate_oidc_value(core.provider.issuer.as_str())?;
        validate_oidc_value(&core.provider.audience)?;
        // Loopback HTTP for the issuer or key URI is accepted in every posture.
        core.provider
            .check(&format!("authentication.oidc.issuers.{id}"))
            .map_err(|_| RuntimeConfigError::InvalidOidc)?;
        validate_claim_name(core.scope_claim.get().as_str())?;
        if raw.scope_separator.is_control() || raw.scope_separator.is_alphanumeric() {
            return Err(RuntimeConfigError::InvalidOidc);
        }
        let allowed_clients = match core.allowed_clients.admitted() {
            Admitted::Listed(clients) => clients.to_vec(),
            Admitted::Unrestricted => Vec::new(),
            Admitted::FromPackage | Admitted::FromAccessProfiles => {
                return Err(RuntimeConfigError::InvalidOidc)
            }
        };
        validate_bounded_list(&allowed_clients)?;
        validate_bounded_list(&raw.revoked_key_ids)?;
        let denied_unique = raw.revoked_key_ids.iter().collect::<HashSet<_>>();
        if denied_unique.len() != raw.revoked_key_ids.len() {
            return Err(RuntimeConfigError::InvalidOidc);
        }
        let allowed_unique = allowed_clients.iter().collect::<HashSet<_>>();
        if allowed_unique.len() != allowed_clients.len() {
            return Err(RuntimeConfigError::InvalidOidc);
        }
        // Duplicate assertion-issuer client keys are already refused before this
        // point: the shared reader refuses any duplicate YAML mapping key
        // anywhere in the document, including here.
        let assertion_issuers = raw.assertion_issuers.clone();
        let assertion_issuer_clients = assertion_issuers.keys().cloned().collect::<Vec<_>>();
        validate_bounded_list(&assertion_issuer_clients)?;
        for issuers in assertion_issuers.values() {
            validate_bounded_list(issuers)?;
            let issuer_unique = issuers.iter().collect::<HashSet<_>>();
            if issuer_unique.len() != issuers.len() {
                return Err(RuntimeConfigError::InvalidOidc);
            }
        }
        let max_token_lifetime = Duration::from_secs(raw.maximum_token_lifetime_seconds);
        let leeway = oidc_leeway(raw.leeway_milliseconds).ok_or_else(|| {
            RuntimeConfigError::InvalidOidcLeeway {
                pointer: format!(
                    "{ISSUERS_POINTER}/{}/leewayMilliseconds",
                    registry_platform_yaml::escape_pointer_segment(id)
                ),
            }
        })?;
        let jwks_source = OidcJwksSource::from_block(core.provider.jwks_source.clone())?;
        let jwks_cache = JwksCacheConfig::from_raw(raw.jwks_cache.clone())?;
        let verifier = TokenVerifierConfig::for_caller_issuer(
            core,
            vec![raw.allowed_algorithm.to_jsonwebtoken()],
            None,
        )
        .map_err(|_| RuntimeConfigError::InvalidOidc)?
        .with_scope_separator(raw.scope_separator)
        .with_denied_kids(raw.revoked_key_ids.iter().cloned().collect())
        .with_assertion_issuers(assertion_issuers.clone())
        .with_max_token_lifetime(Some(max_token_lifetime))
        .with_leeway(leeway);
        let declared =
            DeclaredKinds::from_core(core).map_err(|_| RuntimeConfigError::InvalidOidc)?;
        let access_profiles = match &raw.access_profiles {
            None => None,
            Some(profiles) => {
                let ids = profiles
                    .iter()
                    .map(|id| id.as_str().to_owned())
                    .collect::<Vec<_>>();
                if ids.is_empty() {
                    return Err(RuntimeConfigError::InvalidOidc);
                }
                validate_bounded_list(&ids)?;
                let unique = ids.iter().collect::<HashSet<_>>();
                if unique.len() != ids.len() {
                    return Err(RuntimeConfigError::InvalidOidc);
                }
                Some(ids)
            }
        };
        Ok(Self {
            id: id.to_owned(),
            issuer: core.provider.issuer.as_str().to_owned(),
            audience: core.provider.audience.clone(),
            allowed_algorithm: raw.allowed_algorithm,
            allowed_clients,
            denied_kids: raw.revoked_key_ids.clone(),
            assertion_issuers,
            max_token_lifetime,
            jwks_cache,
            jwks_source,
            jwks_block: core.provider.jwks_source.clone(),
            allow_insecure_http: core.provider.allow_insecure_http,
            verifier,
            declared,
            access_profiles,
        })
    }

    /// Where this entry's signing keys come from, as the runtime file states
    /// it.
    #[must_use]
    pub fn jwks_source(&self) -> &JwksSource {
        &self.jwks_block
    }

    /// The explicit access profile list, or `None` to use the package's default
    /// HTTP reach, which excludes profiles reserved for proposing Record hooks.
    #[must_use]
    pub fn access_profiles(&self) -> Option<&[String]> {
        self.access_profiles.as_deref()
    }

    /// True when this issuer entry reaches `profile_id`.
    #[must_use]
    pub fn reaches_profile(&self, profile_id: &str) -> bool {
        self.access_profiles
            .as_ref()
            .is_none_or(|listed| listed.iter().any(|id| id == profile_id))
    }

    pub(crate) fn declared_kinds(&self) -> &DeclaredKinds {
        &self.declared
    }

    /// This entry as the authenticator verifies it, with `key_source` as
    /// where its signing keys come from.
    #[must_use]
    pub fn authenticator_issuer(&self, key_source: Arc<JwksFetcher>) -> AuthenticatorIssuer {
        let issuer =
            AuthenticatorIssuer::new(self.id.clone(), self.token_verifier_config(), key_source)
                .with_declared_kinds(self.declared.clone());
        match &self.access_profiles {
            Some(profiles) => issuer.with_access_profiles(profiles.iter().cloned()),
            None => issuer,
        }
    }

    /// Discovery at the issuer, with the JWKS URI a `uri` key source
    /// declares in place of the discovered one.
    pub fn discovery_config(&self) -> OidcDiscoveryConfig {
        OidcDiscoveryConfig {
            issuer: self.issuer.clone(),
            jwks_uri_override: match &self.jwks_source {
                OidcJwksSource::Uri { uri } => Some(uri.clone()),
                OidcJwksSource::Discovery | OidcJwksSource::Static { .. } => None,
            },
            discovery_timeout: self.jwks_cache.request_timeout,
            max_doc_bytes: self.jwks_cache.max_document_bytes,
        }
    }

    pub fn jwks_fetcher_config(&self) -> JwksFetcherConfig {
        JwksFetcherConfig {
            cache_ttl: self.jwks_cache.cache_ttl,
            negative_cache_ttl: self.jwks_cache.negative_cache_ttl,
            refresh_cooldown: self.jwks_cache.refresh_cooldown,
            max_doc_bytes: self.jwks_cache.max_document_bytes,
            request_timeout: self.jwks_cache.request_timeout,
            outage_tolerance: self.jwks_cache.outage_tolerance,
        }
    }

    /// Whether this entry leaves `allowedClients` unrestricted, so a token
    /// from any client of its issuer is accepted.
    #[must_use]
    pub fn admits_every_client(&self) -> bool {
        self.allowed_clients.is_empty()
    }

    /// The positions of listed clients spelled like a wildcard, which name one
    /// client each.
    fn wildcard_spelled_clients(&self) -> impl Iterator<Item = usize> + '_ {
        self.allowed_clients
            .iter()
            .enumerate()
            .filter(|(_, client)| matches!(client.as_str(), "*" | "unrestricted"))
            .map(|(index, _)| index)
    }

    pub fn token_verifier_config(&self) -> TokenVerifierConfig {
        self.verifier.clone()
    }

    pub(crate) async fn key_source(&self, resolver: &SecretResolver) -> Result<Arc<JwksFetcher>> {
        IssuerNetworkPolicy::new(&self.issuer, self.allow_insecure_http).map_err(oidc_refusal)?;
        match &self.jwks_source {
            OidcJwksSource::Discovery | OidcJwksSource::Uri { .. } => {
                // A declared key endpoint is checked against the issuer
                // network policy now, as a discovered one is.
                let (discovery, policy) =
                    fetch_discovery_for_issuer(&self.discovery_config(), self.allow_insecure_http)
                        .await
                        .map_err(oidc_refusal)?;
                Ok(Arc::new(JwksFetcher::new_with_fetch_url_policy(
                    discovery.jwks_uri,
                    self.jwks_fetcher_config(),
                    policy,
                )))
            }
            OidcJwksSource::Static { document_ref } => {
                let document = resolver
                    .resolve_public_document_reference(document_ref)
                    .map_err(|_| RuntimeConfigError::InvalidOidc)?;
                if document.is_empty()
                    || u64::try_from(document.len())
                        .map_or(true, |len| len > self.jwks_cache.max_document_bytes)
                {
                    return Err(RuntimeConfigError::InvalidOidc);
                }
                let jwks = validate_static_jwks(
                    document.expose_secret(),
                    self.allowed_algorithm,
                    &self.denied_kids,
                )?;
                Ok(Arc::new(JwksFetcher::new_static(
                    jwks,
                    self.jwks_fetcher_config(),
                )))
            }
        }
    }
}

impl fmt::Debug for OidcVerifierConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcVerifierConfig")
            .field("id", &self.id)
            .field("issuer", &"<redacted>")
            .field("audience", &"<redacted>")
            .field("allowed_algorithm", &self.allowed_algorithm)
            .field("access_token_type", &"<redacted>")
            .field("scope_claim", &"<redacted>")
            .field("scope_separator", &"<redacted>")
            .field("allowed_clients_count", &self.allowed_clients.len())
            .field("denied_kids_count", &self.denied_kids.len())
            .field(
                "assertion_issuers_client_count",
                &self.assertion_issuers.len(),
            )
            .field("max_token_lifetime", &self.max_token_lifetime)
            .field("leeway", &self.verifier.leeway)
            .field("jwks_cache", &self.jwks_cache)
            .field("jwks_source", &self.jwks_source.kind())
            .finish()
    }
}

/// An issuer whose key source could not be built, carrying the remedy when
/// the issuer network policy refused it.
fn oidc_refusal(error: OidcError) -> RuntimeConfigError {
    error.policy_refusal().map_or(
        RuntimeConfigError::InvalidOidc,
        RuntimeConfigError::InvalidOidcPolicy,
    )
}

fn signing_algorithm_of(algorithm: AccessTokenAlgorithm) -> SigningAlgorithm {
    match algorithm {
        AccessTokenAlgorithm::EdDSA => SigningAlgorithm::EdDsa,
        AccessTokenAlgorithm::ES256 => SigningAlgorithm::Es256,
        AccessTokenAlgorithm::ES384 => SigningAlgorithm::Es384,
        AccessTokenAlgorithm::RS256 => SigningAlgorithm::Rs256,
        AccessTokenAlgorithm::RS384 => SigningAlgorithm::Rs384,
    }
}

#[derive(Clone)]
enum OidcJwksSource {
    Discovery,
    Uri { uri: String },
    Static { document_ref: SecretReference },
}

impl OidcJwksSource {
    fn from_block(block: JwksSource) -> Result<Self> {
        match block {
            JwksSource::Discovery {} => Ok(Self::Discovery),
            JwksSource::Uri { uri } => Ok(Self::Uri {
                uri: uri.into_string(),
            }),
            JwksSource::Static { document_ref } | JwksSource::TestIssuer { document_ref } => {
                Ok(Self::Static {
                    document_ref: parse_secret_reference(
                        document_ref,
                        RuntimeConfigError::InvalidOidc,
                    )?,
                })
            }
        }
    }

    const fn kind(&self) -> OidcJwksSourceKind {
        match self {
            Self::Discovery => OidcJwksSourceKind::Discovery,
            Self::Uri { .. } => OidcJwksSourceKind::Uri,
            Self::Static { .. } => OidcJwksSourceKind::Static,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum OidcJwksSourceKind {
    Discovery,
    Uri,
    Static,
}

fn validate_static_jwks(
    bytes: &[u8],
    allowed_algorithm: AccessTokenAlgorithm,
    denied_kids: &[String],
) -> Result<JwkSet> {
    let value = public_jwks_document(bytes).map_err(RuntimeConfigError::InvalidStaticJwks)?;
    let object = value.as_object().ok_or(RuntimeConfigError::InvalidOidc)?;
    let keys = object
        .get("keys")
        .and_then(Value::as_array)
        .ok_or(RuntimeConfigError::InvalidOidc)?;
    if keys.is_empty() || keys.len() > MAX_LIST_ITEMS {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    for key in keys {
        validate_static_jwk(key, allowed_algorithm, denied_kids)?;
    }
    serde_json::from_value::<JwkSet>(value).map_err(|_| RuntimeConfigError::InvalidOidc)
}

fn validate_static_jwk(
    value: &Value,
    allowed_algorithm: AccessTokenAlgorithm,
    denied_kids: &[String],
) -> Result<()> {
    let object = value.as_object().ok_or(RuntimeConfigError::InvalidOidc)?;
    validate_static_jwk_use(object)?;
    validate_static_jwk_key_ops(object)?;
    let kid = object
        .get("kid")
        .and_then(Value::as_str)
        .ok_or(RuntimeConfigError::InvalidOidc)?;
    validate_bounded_list(&[kid.to_owned()])?;
    if denied_kids.iter().any(|denied| denied == kid) {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    if object.get("alg").and_then(Value::as_str) != Some(allowed_algorithm.jwa_name()) {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    let public_jwk = PublicJwk::parse(
        std::str::from_utf8(
            &serde_json::to_vec(value).map_err(|_| RuntimeConfigError::InvalidOidc)?,
        )
        .map_err(|_| RuntimeConfigError::InvalidOidc)?,
    )
    .map_err(|_| RuntimeConfigError::InvalidOidc)?;
    if public_jwk
        .algorithm()
        .map_err(|_| RuntimeConfigError::InvalidOidc)?
        != signing_algorithm_of(allowed_algorithm)
    {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    validate_static_jwk_shape(object, allowed_algorithm)?;
    Ok(())
}

fn validate_static_jwk_use(object: &Map<String, Value>) -> Result<()> {
    match object.get("use") {
        None => Ok(()),
        Some(Value::String(value)) if value == "sig" => Ok(()),
        Some(_) => Err(RuntimeConfigError::InvalidOidc),
    }
}

fn validate_static_jwk_key_ops(object: &Map<String, Value>) -> Result<()> {
    match object.get("key_ops") {
        None => Ok(()),
        Some(Value::Array(values)) => match values.as_slice() {
            [Value::String(value)] if value == "verify" => Ok(()),
            _ => Err(RuntimeConfigError::InvalidOidc),
        },
        Some(_) => Err(RuntimeConfigError::InvalidOidc),
    }
}

fn validate_static_jwk_shape(
    object: &Map<String, Value>,
    allowed_algorithm: AccessTokenAlgorithm,
) -> Result<()> {
    match allowed_algorithm {
        AccessTokenAlgorithm::EdDSA => {
            if object.get("kty").and_then(Value::as_str) != Some("OKP")
                || object.get("crv").and_then(Value::as_str) != Some("Ed25519")
                || object.contains_key("y")
                || object.contains_key("n")
                || object.contains_key("e")
            {
                return Err(RuntimeConfigError::InvalidOidc);
            }
            decode_exact_jwk_member(object, "x", 32)?;
        }
        AccessTokenAlgorithm::ES256 | AccessTokenAlgorithm::ES384 => {
            let (curve, coordinate_len) = match allowed_algorithm {
                AccessTokenAlgorithm::ES256 => ("P-256", 32),
                AccessTokenAlgorithm::ES384 => ("P-384", 48),
                _ => unreachable!("only EC algorithms enter this branch"),
            };
            if object.get("kty").and_then(Value::as_str) != Some("EC")
                || object.get("crv").and_then(Value::as_str) != Some(curve)
                || object.contains_key("n")
                || object.contains_key("e")
            {
                return Err(RuntimeConfigError::InvalidOidc);
            }
            decode_exact_jwk_member(object, "x", coordinate_len)?;
            decode_exact_jwk_member(object, "y", coordinate_len)?;
        }
        AccessTokenAlgorithm::RS256 | AccessTokenAlgorithm::RS384 => {
            if object.get("kty").and_then(Value::as_str) != Some("RSA")
                || object.contains_key("crv")
                || object.contains_key("x")
                || object.contains_key("y")
            {
                return Err(RuntimeConfigError::InvalidOidc);
            }
            validate_static_rsa_members(object)?;
        }
    }
    Ok(())
}

fn decode_exact_jwk_member(
    object: &Map<String, Value>,
    member: &'static str,
    expected_len: usize,
) -> Result<Vec<u8>> {
    let value = object
        .get(member)
        .and_then(Value::as_str)
        .ok_or(RuntimeConfigError::InvalidOidc)?;
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| RuntimeConfigError::InvalidOidc)?;
    if decoded.len() != expected_len {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    Ok(decoded)
}

fn validate_static_rsa_members(object: &Map<String, Value>) -> Result<()> {
    let modulus = decode_nonempty_jwk_member(object, "n")?;
    let significant_bits = significant_bit_len(&modulus);
    if !(MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS).contains(&significant_bits) {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    let exponent = decode_nonempty_jwk_member(object, "e")?;
    if exponent.len() > MAX_RSA_EXPONENT_BYTES {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    let exponent_value = exponent
        .iter()
        .fold(0_u64, |acc, byte| (acc << 8) | u64::from(*byte));
    if exponent_value < 3 || exponent_value % 2 == 0 {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    Ok(())
}

fn decode_nonempty_jwk_member(
    object: &Map<String, Value>,
    member: &'static str,
) -> Result<Vec<u8>> {
    let value = object
        .get(member)
        .and_then(Value::as_str)
        .ok_or(RuntimeConfigError::InvalidOidc)?;
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| RuntimeConfigError::InvalidOidc)?;
    if decoded.is_empty() {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    Ok(decoded)
}

fn significant_bit_len(bytes: &[u8]) -> usize {
    let first_non_zero = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let significant = &bytes[first_non_zero..];
    significant
        .first()
        .map(|first| (significant.len() - 1) * 8 + (8 - first.leading_zeros() as usize))
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct JwksCacheConfig {
    cache_ttl: Duration,
    negative_cache_ttl: Duration,
    refresh_cooldown: Duration,
    max_document_bytes: u64,
    request_timeout: Duration,
    outage_tolerance: Duration,
}

impl JwksCacheConfig {
    fn from_raw(raw: RawJwksCacheConfig) -> Result<Self> {
        Ok(Self {
            cache_ttl: Duration::from_secs(raw.cache_ttl_seconds),
            negative_cache_ttl: Duration::from_secs(raw.negative_cache_ttl_seconds),
            refresh_cooldown: Duration::from_secs(raw.refresh_cooldown_seconds),
            max_document_bytes: raw.maximum_document_bytes,
            request_timeout: Duration::from_millis(raw.attempt_timeout_milliseconds),
            outage_tolerance: Duration::from_secs(raw.outage_tolerance_seconds),
        })
    }
}

impl fmt::Debug for JwksCacheConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JwksCacheConfig")
            .field("cache_ttl", &self.cache_ttl)
            .field("negative_cache_ttl", &self.negative_cache_ttl)
            .field("refresh_cooldown", &self.refresh_cooldown)
            .field("max_document_bytes", &self.max_document_bytes)
            .field("request_timeout", &self.request_timeout)
            .field("outage_tolerance", &self.outage_tolerance)
            .finish()
    }
}

#[derive(Clone)]
pub struct AuthorityClaimsConfig {
    principal: String,
    purpose: Option<String>,
    trusted_actors: BTreeMap<String, String>,
}

impl AuthorityClaimsConfig {
    fn from_raw(raw: RawAuthorityClaimsConfig) -> Result<Self> {
        if raw.principal != "sub" {
            validate_authority_claim_name(&raw.principal)?;
        }
        if let Some(purpose) = &raw.purpose {
            validate_authority_claim_name(purpose)?;
        }
        let mut names = HashSet::new();
        names.insert(raw.principal.as_str());
        if let Some(purpose) = &raw.purpose {
            if !names.insert(purpose.as_str()) {
                return Err(RuntimeConfigError::InvalidOidc);
            }
        }
        if raw.trusted_actors.len() > MAX_LIST_ITEMS
            || raw.trusted_actors.iter().any(|(client, actor)| {
                client.is_empty()
                    || client.len() > MAX_LIST_VALUE_BYTES
                    || actor.is_empty()
                    || actor.len() > MAX_LIST_VALUE_BYTES
                    || client.chars().any(char::is_whitespace)
                    || actor.chars().any(char::is_whitespace)
            })
        {
            return Err(RuntimeConfigError::InvalidOidc);
        }
        Ok(Self {
            principal: raw.principal,
            purpose: raw.purpose,
            trusted_actors: raw.trusted_actors,
        })
    }

    fn to_platform_config(&self) -> AuthorityClaimConfig {
        AuthorityClaimConfig::new(self.principal.clone(), self.purpose.clone())
            .with_trusted_actors(self.trusted_actors.clone())
    }
}

impl fmt::Debug for AuthorityClaimsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorityClaimsConfig")
            .field("principal", &"<redacted>")
            .field("purpose", &self.purpose.as_ref().map(|_| "<redacted>"))
            .field("trusted_actor_clients", &self.trusted_actors.keys())
            .finish()
    }
}

#[derive(Clone)]
pub struct AuditConfig {
    hash_key_ref: SecretReference,
    destination: AuditDestination,
}

impl AuditConfig {
    fn from_raw(raw: RawAuditConfig) -> Result<Self> {
        let hash_key_ref = raw.key.hash_key_ref;
        let destination = AuditDestination::from_settings(
            raw.destination,
            raw.path.map(PathBuf::from),
            raw.rotate_bytes,
            raw.retention_days,
        )
        .map_err(|error| match error {
            AuditDestinationError::MissingRetainDays => RuntimeConfigError::MissingAuditRetention,
            _ => RuntimeConfigError::InvalidAudit,
        })?;
        Ok(Self {
            hash_key_ref,
            destination,
        })
    }

    /// Where the service writes its audit entries. Operator tooling that runs
    /// beside the service writes to the sibling destination
    /// `destination().for_process("bregctl")`, so the two never share a
    /// writer lock.
    #[must_use]
    pub fn destination(&self) -> &AuditDestination {
        &self.destination
    }
}

impl fmt::Debug for AuditConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuditConfig")
            .field("hash_key_ref", &"<redacted>")
            .field("destination", &self.destination)
            .finish()
    }
}

#[derive(Clone)]
pub struct CursorConfig {
    secret_ref: SecretReference,
    max_age: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionConfig {
    receipt_retention_days: u16,
    payload_retention: Duration,
}

impl RetentionConfig {
    fn from_raw(raw: RawRetentionConfig) -> Self {
        Self {
            receipt_retention_days: raw.receipt_retention_days,
            payload_retention: Duration::from_secs(
                u64::from(raw.hook_payload_retention_days) * 24 * 60 * 60,
            ),
        }
    }

    /// How many days a held response is kept after its commit.
    #[must_use]
    pub fn receipt_retention_days(&self) -> u16 {
        self.receipt_retention_days
    }

    #[must_use]
    pub fn payload_retention(&self) -> Duration {
        self.payload_retention
    }
}

impl CursorConfig {
    fn from_raw(raw: RawCursorConfig) -> Result<Self> {
        Ok(Self {
            secret_ref: raw.secret_ref,
            max_age: Duration::from_secs(raw.maximum_age_seconds),
        })
    }

    pub fn max_age(&self) -> Duration {
        self.max_age
    }
}

impl fmt::Debug for CursorConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CursorConfig")
            .field("secret_ref", &"<redacted>")
            .field("max_age", &self.max_age)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationalTimeouts {
    pub http_request: Duration,
    pub shutdown_grace: Duration,
    pub record_lock: Duration,
    pub migration_lock: Duration,
    pub migration_statement: Duration,
}

impl OperationalTimeouts {
    fn from_raw(raw: RawOperationalTimeouts) -> Result<Self> {
        Ok(Self {
            http_request: Duration::from_millis(raw.http_request_milliseconds),
            shutdown_grace: Duration::from_millis(raw.shutdown_grace_milliseconds),
            record_lock: Duration::from_millis(raw.record_lock_milliseconds),
            migration_lock: Duration::from_millis(raw.migration_lock_milliseconds),
            migration_statement: Duration::from_millis(raw.migration_statement_milliseconds),
        })
    }
}

#[derive(Clone)]
pub struct SqlRoles {
    migration: SqlIdentifier,
    runtime: SqlIdentifier,
}

impl SqlRoles {
    fn from_raw(raw: RawSqlRoles) -> Result<Self> {
        Ok(Self {
            migration: SqlIdentifier::parse(&raw.migration)
                .map_err(|_| RuntimeConfigError::InvalidDatabase)?,
            runtime: SqlIdentifier::parse(&raw.runtime)
                .map_err(|_| RuntimeConfigError::InvalidDatabase)?,
        })
    }

    pub fn migration(&self) -> &SqlIdentifier {
        &self.migration
    }

    pub fn runtime(&self) -> &SqlIdentifier {
        &self.runtime
    }
}

impl fmt::Debug for SqlRoles {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SqlRoles")
            .field("migration", &"<redacted>")
            .field("runtime", &"<redacted>")
            .finish()
    }
}

impl DatabaseConfig {
    pub fn roles(&self) -> &SqlRoles {
        &self.roles
    }
}

pub(crate) fn parse_secret_reference(
    value: String,
    error: RuntimeConfigError,
) -> Result<SecretReference> {
    SecretReference::parse(value).map_err(|_| error)
}

/// Why a `reviewAuthorities` entry is refused: the rule it breaks, stated
/// without repeating a value.
#[derive(Debug, Error, Clone, Copy, Eq, PartialEq)]
#[error("{0}")]
pub struct ReviewAuthorityRefusal(&'static str);

/// Checks one `reviewAuthorities` entry with the reader the runtime uses, so
/// a caller that renders the entry can refuse it before the runtime starts.
/// Secret references are checked for shape only; nothing is resolved.
pub fn check_review_authority(
    id: &str,
    authority: &serde_json::Value,
) -> std::result::Result<(), ReviewAuthorityRefusal> {
    let raw = RawReviewAuthorityConfig::deserialize(authority).map_err(|_| {
        ReviewAuthorityRefusal(
            "the review authority must hold only its documented members, each with a value of the documented type",
        )
    })?;
    ReviewAuthorityConfig::from_raw(id, raw).map(|_| ())
}

/// The rule for a review authority ID and its producer ID: non-blank text of
/// at most 128 bytes without control characters.
fn bounded_identity_text(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}

#[derive(Clone)]
struct ReviewAuthorityConfig {
    endpoint: reqwest::Url,
    profile: String,
    token_ref: Option<SecretReference>,
    private_key_jwt: Option<ReviewPrivateKeyJwtConfig>,
    producer_id: String,
    recovery_days: u32,
    completion: Option<RawReviewCompletionConfig>,
}

impl ReviewAuthorityConfig {
    /// The URLs a credential goes to: the member and the cause of a refusal.
    /// Activation builds the clients from the same URLs and refuses the same.
    fn check_destinations(&self) -> std::result::Result<(), (&'static str, String)> {
        registry_platform_httputil::ServiceBaseUrl::new(self.endpoint.clone())
            .map_err(|cause| ("endpoint", cause.to_string()))?;
        let Some(oauth) = &self.private_key_jwt else {
            return Ok(());
        };
        // The client identifier is a secret reference, so the rule on its
        // value waits for activation.
        registry_platform_httputil::PrivateKeyJwtConfig::check_identity(
            &oauth.token_endpoint,
            "secret",
            &oauth.assertion_audience,
        )
        .map_err(|cause| ("privateKeyJwt/tokenEndpoint", cause.to_string()))
    }

    fn from_raw(
        id: &str,
        raw: RawReviewAuthorityConfig,
    ) -> std::result::Result<Self, ReviewAuthorityRefusal> {
        if !bounded_identity_text(id) {
            return Err(ReviewAuthorityRefusal(
                "the review authority ID must be non-blank text of at most 128 bytes without control characters",
            ));
        }
        let endpoint = reqwest::Url::parse(&raw.endpoint)
            .map_err(|_| ReviewAuthorityRefusal("endpoint must be an absolute URL"))?;
        // `check_destinations` holds the URL to the client's own rule. Refuse
        // URL suffixes here as well so a typo never survives parsing.
        if !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(ReviewAuthorityRefusal(
                "endpoint must not carry user information, a query or a fragment",
            ));
        }
        let completion = raw.completion;
        if completion.as_ref().is_some_and(|completion| {
            !crate::review_store::valid_completion_recipient(&completion.recipient_binding)
        }) {
            return Err(ReviewAuthorityRefusal(
                "completion.recipientBinding must contain 1 to 256 visible ASCII characters",
            ));
        }
        let token_ref = raw.token_ref;
        let private_key_jwt = raw
            .private_key_jwt
            .map(ReviewPrivateKeyJwtConfig::from_raw)
            .transpose()?;
        if token_ref.is_some() == private_key_jwt.is_some() {
            return Err(ReviewAuthorityRefusal(
                "exactly one of tokenRef and privateKeyJwt must be written",
            ));
        }
        if raw.profile.trim().is_empty()
            || raw.profile.len() > 128
            || !raw.profile.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
            })
        {
            return Err(ReviewAuthorityRefusal(
                "the profile must be 1 to 128 ASCII letters, digits, `-`, `_`, `.` or `:`",
            ));
        }
        if !bounded_identity_text(&raw.producer_id) {
            return Err(ReviewAuthorityRefusal(
                "producerId must be non-blank text of at most 128 bytes without control characters",
            ));
        }
        Ok(Self {
            endpoint,
            profile: raw.profile,
            token_ref,
            private_key_jwt,
            producer_id: raw.producer_id,
            recovery_days: raw.recovery_days,
            completion,
        })
    }
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawReviewAuthorityConfig {
    endpoint: String,
    profile: String,
    /// A static bearer token for the review service. Exactly one of
    /// `tokenRef` and `privateKeyJwt` is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_ref: Option<SecretReference>,
    /// A refreshing client-assertion credential for the review service.
    /// Exactly one of `tokenRef` and `privateKeyJwt` is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_key_jwt: Option<RawReviewPrivateKeyJwtConfig>,
    producer_id: String,
    #[serde(
        deserialize_with = "crate::contract::bounded_u32::<_, 1, { crate::review_store::MAXIMUM_REVIEW_RECOVERY_DAYS }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, { crate::review_store::MAXIMUM_REVIEW_RECOVERY_DAYS }>")
    )]
    recovery_days: u32,
    /// Standard Webhooks authentication for review completion notifications.
    /// Omit this block to poll for results without notifications.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    completion: Option<RawReviewCompletionConfig>,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawReviewCompletionConfig {
    /// Recipient binding the completion sender supplies to select this authority.
    recipient_binding: String,
    /// Runtime secret reference for 32 to 64 exact HMAC-SHA-256 key bytes.
    hmac_sha256_key_ref: SecretReference,
    /// Optional previous completion signing key during rotation.
    #[serde(
        default,
        deserialize_with = "present_hook_key_reference",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    previous_hmac_sha256_key_ref: Option<SecretReference>,
}

impl RawReviewCompletionConfig {
    fn resolve_keys(
        &self,
        resolver: &SecretResolver,
        path: &str,
    ) -> std::result::Result<DeliveryKeys, EventDestinationActivationError> {
        resolve_delivery_keys(
            resolver,
            path,
            &self.hmac_sha256_key_ref,
            self.previous_hmac_sha256_key_ref.as_ref(),
        )
    }
}

#[derive(Clone)]
struct ReviewPrivateKeyJwtConfig {
    token_endpoint: reqwest::Url,
    client_id_ref: SecretReference,
    client_assertion_key_ref: SecretReference,
    assertion_audience: String,
    resource: String,
    scopes: Vec<String>,
    ca_bundle_ref: Option<SecretReference>,
}

impl ReviewPrivateKeyJwtConfig {
    fn from_raw(
        raw: RawReviewPrivateKeyJwtConfig,
    ) -> std::result::Result<Self, ReviewAuthorityRefusal> {
        let token_endpoint = raw.token_endpoint.parse().map_err(|_| {
            ReviewAuthorityRefusal("the privateKeyJwt token endpoint must be an absolute URL")
        })?;
        if !registry_platform_httputil::valid_resource_uri(&raw.assertion_audience) {
            return Err(ReviewAuthorityRefusal(
                "the privateKeyJwt assertion audience must be one absolute URI without a fragment or userinfo",
            ));
        }
        if !registry_platform_httputil::valid_resource_uri(&raw.resource) {
            return Err(ReviewAuthorityRefusal(
                "the privateKeyJwt resource must be one absolute URI without a fragment or userinfo",
            ));
        }
        registry_platform_httputil::validate_requested_scopes(&raw.scopes).map_err(|error| {
            ReviewAuthorityRefusal(match error {
                registry_platform_httputil::TokenError::Configuration { reason } => reason,
                _ => "the privateKeyJwt scopes are not a scope list the token client requests",
            })
        })?;
        Ok(Self {
            token_endpoint,
            client_id_ref: raw.client_id_ref,
            client_assertion_key_ref: raw.client_assertion_key_ref,
            assertion_audience: raw.assertion_audience,
            resource: raw.resource,
            scopes: raw.scopes,
            ca_bundle_ref: raw.ca_bundle_ref,
        })
    }
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawReviewPrivateKeyJwtConfig {
    token_endpoint: String,
    client_id_ref: SecretReference,
    client_assertion_key_ref: SecretReference,
    assertion_audience: String,
    resource: String,
    scopes: Vec<String>,
    /// A PEM bundle of the roots that sign the token endpoint's certificate.
    /// Omitted, the platform's trusted roots verify it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ca_bundle_ref: Option<SecretReference>,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRuntimeConfig {
    /// The reader checks the envelope before it decodes; the members are
    /// declared only so the generated schema describes them.
    #[cfg(feature = "schema")]
    api_version: String,
    #[cfg(feature = "schema")]
    kind: String,
    /// Operational log level when `BREG_LOG` is not set. Defaults to `info`;
    /// accepted values are `error`, `warn`, and `info`.
    #[serde(default)]
    log_level: LogLevel,
    listener: RawRegistryListener,
    identity: RawDeploymentIdentity,
    secret_providers: registry_platform_config::SecretProvidersConfig,
    database: RawRegistryDatabase,
    /// Defaults to PostgreSQL; S3 requires a bucket with versioning never enabled.
    #[serde(default)]
    attachment_storage: crate::attachment_storage::RawAttachmentStorageConfig,
    /// Optional external verdict hook. Disabled by default.
    #[serde(default)]
    attachment_verification: crate::attachment_verification::RawAttachmentVerificationConfig,
    /// Optional field-encryption data-key provider. Absent by default, which
    /// serves unencrypted entities only.
    #[serde(default)]
    field_encryption: crate::field_encryption::RawFieldEncryptionConfig,
    package: RawPackageConfig,
    authentication: RawAuthenticationConfig,
    #[serde(default)]
    task_grant_status: Vec<TaskGrantStatusConfig>,
    audit: RawAuditConfig,
    cursor: RawCursorConfig,
    /// Outbound destination bindings. Absent by default, which binds no
    /// destination.
    #[serde(default)]
    destinations: RawDestinationsConfig,
    /// Independent acquisition bindings. Omission permits no source calls.
    #[serde(default, deserialize_with = "local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "local_id_map_schema::<crate::external_source::ExternalSourceMembers>"
        )
    )]
    external_sources:
        std::collections::BTreeMap<String, crate::external_source::ExternalSourceMembers>,
    /// Managed scheduled and targeted refresh plans. Omission starts no
    /// refresh worker and admits no source-change notifier.
    #[serde(default)]
    external_refresh: crate::external_refresh_config::ExternalRefreshConfig,
    #[serde(default, deserialize_with = "local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "local_id_map_schema::<crate::action_evidence_config::EvidenceProviderConfig>"
        )
    )]
    evidence_providers:
        std::collections::BTreeMap<String, crate::action_evidence_config::EvidenceProviderConfig>,
    #[serde(default, deserialize_with = "local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_id_map_schema::<RawReviewAuthorityConfig>")
    )]
    review_authorities: BTreeMap<String, RawReviewAuthorityConfig>,
    /// Optional retention windows for idempotency receipts and retained
    /// event payloads. Defaults to a seven-day receipt horizon and the
    /// server's bounded payload retention policy.
    #[serde(default)]
    retention: RawRetentionConfig,
    /// Optional operational request, shutdown, locking, and migration timeout tuning.
    #[serde(default)]
    operational_timeouts: RawOperationalTimeouts,
    /// Optional operator-private metrics listener. Absent by default, which
    /// serves no metrics surface at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metrics_listener: Option<registry_platform_config::MetricsListenerConfig>,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// The registry's listener: the shared private listener block and an optional
/// public origin.
struct RawRegistryListener {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/listener"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    listener: registry_platform_config::PrivateListenerConfig,
    /// Canonical public origin for QGIS discovery and pagination links, with
    /// an optional deployment path prefix such as
    /// `https://registry.example.org/breg`. Production requires `https`.
    /// Development also accepts `http` for a loopback host with no deployment
    /// path prefix. Required when the
    /// registry exposes GIS collections; omitted, the registry builds no
    /// absolute discovery or paging links.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_origin: Option<registry_platform_config::Gated<RawPublicOrigin>>,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(transparent)]
struct RawPublicOrigin(#[cfg_attr(feature = "schema", schemars(with = "Url"))] String);

static BREG_HTTP_PUBLIC_ORIGIN: registry_platform_config::DevelopmentSetting =
    registry_platform_config::DevelopmentSetting {
        code: "breg.posture.http-public-origin",
        key: "publicOrigin",
        summary: "The registry publishes links with a plain HTTP origin",
        production: "Set listener.publicOrigin to an HTTPS origin.",
    };

impl registry_platform_config::DevelopmentClass for RawPublicOrigin {
    const SETTINGS: &'static [&'static registry_platform_config::DevelopmentSetting] =
        &[&BREG_HTTP_PUBLIC_ORIGIN];

    fn development_setting(&self) -> Option<&'static registry_platform_config::DevelopmentSetting> {
        let origin = PublicOrigin::parse(&self.0).ok()?;
        origin
            .value
            .starts_with("http://")
            .then_some(&BREG_HTTP_PUBLIC_ORIGIN)
    }
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawDeploymentIdentity {
    /// A deployment label recorded in activation audit entries.
    environment: String,
    instance_id: String,
    database_id: String,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// The registry's database: the shared database block and the connection
/// pool and SQL roles the registry adds.
struct RawRegistryDatabase {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/database"))]
    #[cfg_attr(feature = "schema", schemars(flatten), serde(skip_serializing))]
    database: registry_platform_config::DatabaseConfig,
    pool: RawPoolBounds,
    roles: RawSqlRoles,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPoolBounds {
    #[serde(deserialize_with = "crate::contract::bounded_usize::<_, 1, MAX_DATABASE_POOL_SIZE>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAX_DATABASE_POOL_SIZE>")
    )]
    maximum_connections: usize,
    /// Defaults to the bounded PostgreSQL pool wait timeout.
    #[serde(default = "default_pool_wait_timeout_milliseconds")]
    #[serde(
        deserialize_with = "crate::contract::bounded_u64::<_, 1, MAX_POOL_TIMEOUT_MILLISECONDS>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU64<1, MAX_POOL_TIMEOUT_MILLISECONDS>")
    )]
    wait_timeout_milliseconds: u64,
    /// Defaults to the bounded PostgreSQL pool connection-creation timeout.
    #[serde(default = "default_pool_create_timeout_milliseconds")]
    #[serde(
        deserialize_with = "crate::contract::bounded_u64::<_, 1, MAX_POOL_TIMEOUT_MILLISECONDS>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU64<1, MAX_POOL_TIMEOUT_MILLISECONDS>")
    )]
    create_timeout_milliseconds: u64,
    /// Defaults to the bounded PostgreSQL pool connection-recycle timeout.
    #[serde(default = "default_pool_recycle_timeout_milliseconds")]
    #[serde(
        deserialize_with = "crate::contract::bounded_u64::<_, 1, MAX_POOL_TIMEOUT_MILLISECONDS>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU64<1, MAX_POOL_TIMEOUT_MILLISECONDS>")
    )]
    recycle_timeout_milliseconds: u64,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawSqlRoles {
    migration: String,
    runtime: String,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPackageConfig {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/package"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    shared: SharedPackageConfig,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawAuthenticationConfig {
    oidc: RawOidcConfig,
    /// Session's trust domain and public keys. Required for mandateChecks.
    /// If omitted, no call context is trusted. Access tokens remain required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    call_context: Option<CallContextVerifierConfig>,
    authority_claims: RawAuthorityClaimsConfig,
}

/// The issuers this registry accepts access tokens from.
#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawOidcConfig {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuers"))]
    #[cfg_attr(feature = "schema", schemars(flatten), serde(skip_serializing))]
    issuers: CallerIssuers<RawOidcVerifierConfig>,
}

/// One issuer a token may come from: the members every caller issuer entry
/// shares, and the verification rules this registry adds.
#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawOidcVerifierConfig {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuer-core"))]
    #[cfg_attr(feature = "schema", schemars(flatten), serde(skip_serializing))]
    core: CallerIssuerCore<AllowedClients>,
    allowed_algorithm: AccessTokenAlgorithm,
    scope_separator: char,
    /// The signing key identifiers this registry refuses locally even while
    /// the issuer publishes them. Omitted, no key is refused; written, it
    /// names at least one key and does not revoke it at the issuer.
    #[serde(default, deserialize_with = "non_empty_revoked_key_ids")]
    revoked_key_ids: Vec<String>,
    /// The assertion authorities each client may exchange a subject token
    /// from, keyed by client identifier. Omitted, a token carrying
    /// `registry_assertion_issuer` is refused. Written, it lists at least
    /// one client, each with at least one authority, and a client not
    /// listed may exchange from no authority.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "registry_platform_config::non_empty_assertion_issuers"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_config::assertion_issuers_schema")
    )]
    assertion_issuers: BTreeMap<String, Vec<String>>,
    #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 1, 7_200>")]
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU64<1, 7_200>"))]
    maximum_token_lifetime_seconds: u64,
    #[serde(
        deserialize_with = "crate::contract::bounded_u64::<_, 0, MAX_OIDC_LEEWAY_MILLISECONDS>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU64<0, MAX_OIDC_LEEWAY_MILLISECONDS>")
    )]
    leeway_milliseconds: u64,
    /// Optional JWKS fetch and cache tuning. Defaults to bounded cache behavior.
    #[serde(default)]
    jwks_cache: RawJwksCacheConfig,
    /// The compiled access profiles this issuer entry may reach. Omit the list
    /// to reach all HTTP-reachable profiles. An explicit list needs at least
    /// one profile identifier. Record hook profiles are reserved for delivery.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_non_empty_access_profiles"
    )]
    #[cfg_attr(feature = "schema", schemars(schema_with = "access_profiles_schema"))]
    access_profiles: Option<Vec<LocalId>>,
}

impl CallerIssuerEntry for RawOidcVerifierConfig {
    type Clients = AllowedClients;

    fn core(&self) -> &CallerIssuerCore<AllowedClients> {
        &self.core
    }
}

/// An empty list is not how the file says "refuse no key" (CFG-EMPTY-2):
/// omitting the member says it.
fn non_empty_revoked_key_ids<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error> {
    let kids = Vec::<String>::deserialize(deserializer)?;
    if kids.is_empty() {
        return Err(registry_platform_yaml::Invalid::expected(
            "at least one key identifier",
            "List at least one key identifier to refuse, or delete revokedKeyIds to refuse no key.",
        )
        .into_error());
    }
    Ok(kids)
}

/// Omit `accessProfiles` for the default HTTP reach (CFG-EMPTY-2).
fn optional_non_empty_access_profiles<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Vec<LocalId>>, D::Error> {
    let profiles = Option::<Vec<LocalId>>::deserialize(deserializer)?;
    if profiles.as_ref().is_some_and(Vec::is_empty) {
        return Err(registry_platform_yaml::Invalid::expected(
            "at least one access profile",
            "List at least one access profile this issuer entry reaches, or omit accessProfiles to use the default HTTP profiles, which exclude profiles reserved for proposing Record hooks.",
        )
        .into_error());
    }
    Ok(profiles)
}

#[cfg(feature = "schema")]
fn access_profiles_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let item = generator.subschema_for::<LocalId>();
    schemars::json_schema!({
        "type": "array",
        "minItems": 1,
        "maxItems": MAX_LIST_ITEMS,
        "uniqueItems": true,
        "items": item
    })
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawJwksCacheConfig {
    /// Defaults to the bounded JWKS cache time-to-live.
    #[serde(default = "default_jwks_cache_ttl_seconds")]
    #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 1, 86_400>")]
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU64<1, 86_400>"))]
    cache_ttl_seconds: u64,
    /// Defaults to the bounded JWKS negative-cache time-to-live.
    #[serde(default = "default_jwks_negative_cache_ttl_seconds")]
    #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 1, 3_600>")]
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU64<1, 3_600>"))]
    negative_cache_ttl_seconds: u64,
    /// Defaults to the bounded JWKS refresh cooldown.
    #[serde(default = "default_jwks_refresh_cooldown_seconds")]
    #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 1, 3_600>")]
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU64<1, 3_600>"))]
    refresh_cooldown_seconds: u64,
    /// Defaults to the bounded maximum JWKS document size.
    #[serde(default = "default_jwks_max_document_bytes")]
    #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 1, MAX_JWKS_DOCUMENT_BYTES>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU64<1, MAX_JWKS_DOCUMENT_BYTES>")
    )]
    maximum_document_bytes: u64,
    /// Defaults to the bounded JWKS fetch timeout.
    #[serde(default = "default_jwks_request_timeout_milliseconds")]
    #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 1, 30_000>")]
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU64<1, 30_000>"))]
    attempt_timeout_milliseconds: u64,
    /// Defaults to the bounded cached-key outage tolerance.
    #[serde(default = "default_jwks_outage_tolerance_seconds")]
    #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 0, 86_400>")]
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU64<0, 86_400>"))]
    outage_tolerance_seconds: u64,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawAuthorityClaimsConfig {
    principal: String,
    #[serde(default)]
    purpose: Option<String>,
    #[serde(default, deserialize_with = "external_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "external_id_map_schema::<String>")
    )]
    trusted_actors: BTreeMap<String, String>,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawAuditConfig {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/audit-key"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    key: AuditKeyConfig,
    /// `file` (the default) writes a durable, rotated JSON Lines file at
    /// `path`; `stdout` writes one JSON line per entry to standard output.
    #[serde(default)]
    destination: AuditDestinationKind,
    /// Absolute path of the active audit file. Required for, and accepted
    /// only with, the `file` destination; omitted with `stdout`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    /// Size in bytes at which the active file rotates, accepted only with the
    /// `file` destination. Omitted, the file rotates at 100 MiB.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::contract::optional_bounded_u64::<_, { registry_platform_audit::MIN_AUDIT_ROTATE_BYTES }, { u32::MAX as u64 }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "BoundedU64<{ registry_platform_audit::MIN_AUDIT_ROTATE_BYTES }, { u32::MAX as u64 }>"
        )
    )]
    rotate_bytes: Option<u64>,
    /// Days a rotated file is retained, required for and accepted only with
    /// the `file` destination.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::contract::optional_bounded_u32::<_, 1, { registry_platform_audit::MAX_AUDIT_RETAIN_DAYS }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, { registry_platform_audit::MAX_AUDIT_RETAIN_DAYS }>")
    )]
    retention_days: Option<u32>,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawCursorConfig {
    secret_ref: SecretReference,
    /// Defaults to the bounded cursor validity lifetime.
    #[serde(default = "default_cursor_max_age_seconds")]
    #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 1, 86_400>")]
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU64<1, 86_400>"))]
    maximum_age_seconds: u64,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// Outbound destination bindings, grouped by what sends to them.
struct RawDestinationsConfig {
    /// URL hook destinations, keyed by the identifier a reviewed hook names.
    #[serde(default, deserialize_with = "local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "local_id_map_schema::<crate::event_destination::RawEventDestinationConfig>"
        )
    )]
    hooks: RawEventDestinationConfigs,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRetentionConfig {
    /// Days a held response is kept after its commit. A retry after it is
    /// refused as expired and never executed; the key stays spent.
    #[serde(default = "default_receipt_retention_days")]
    #[serde(
        deserialize_with = "crate::contract::bounded_u16::<_, 1, { crate::idempotency::MAX_RECEIPT_RETENTION_DAYS as u32 }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "BoundedU32<1, { crate::idempotency::MAX_RECEIPT_RETENTION_DAYS as u32 }>"
        )
    )]
    receipt_retention_days: u16,
    /// Defaults to the bounded retained payload lifetime for pending or dead-letter hook work.
    #[serde(default = "default_hook_payload_retention_days")]
    #[serde(
        deserialize_with = "crate::contract::bounded_u8::<_, 1, { MAX_HOOK_PAYLOAD_RETENTION_DAYS as u32 }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, { MAX_HOOK_PAYLOAD_RETENTION_DAYS as u32 }>")
    )]
    hook_payload_retention_days: u8,
}

impl Default for RawRetentionConfig {
    fn default() -> Self {
        Self {
            receipt_retention_days: default_receipt_retention_days(),
            hook_payload_retention_days: default_hook_payload_retention_days(),
        }
    }
}

const fn default_hook_payload_retention_days() -> u8 {
    DEFAULT_HOOK_PAYLOAD_RETENTION_DAYS
}

const fn default_receipt_retention_days() -> u16 {
    crate::idempotency::DEFAULT_RECEIPT_RETENTION_DAYS
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawOperationalTimeouts {
    /// Defaults to the bounded per-request HTTP timeout.
    #[serde(default = "default_http_request_timeout_milliseconds")]
    #[serde(
        deserialize_with = "crate::contract::bounded_u64::<_, 1, MAX_HTTP_REQUEST_TIMEOUT_MILLISECONDS>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU64<1, MAX_HTTP_REQUEST_TIMEOUT_MILLISECONDS>")
    )]
    http_request_milliseconds: u64,
    /// Defaults to the bounded graceful-shutdown timeout.
    #[serde(default = "default_shutdown_grace_milliseconds")]
    #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 1, 300_000>")]
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU64<1, 300_000>"))]
    shutdown_grace_milliseconds: u64,
    /// Defaults to the bounded record lock timeout.
    #[serde(default = "default_record_lock_milliseconds")]
    #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 1, 30_000>")]
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU64<1, 30_000>"))]
    record_lock_milliseconds: u64,
    /// Defaults to the bounded migration lock timeout.
    #[serde(default = "default_migration_lock_milliseconds")]
    #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 1, 300_000>")]
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU64<1, 300_000>"))]
    migration_lock_milliseconds: u64,
    /// Defaults to the bounded migration statement timeout.
    #[serde(default = "default_migration_statement_milliseconds")]
    #[serde(deserialize_with = "crate::contract::bounded_u64::<_, 1, 3_600_000>")]
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU64<1, 3_600_000>"))]
    migration_statement_milliseconds: u64,
}

impl Default for RawOperationalTimeouts {
    fn default() -> Self {
        Self {
            http_request_milliseconds: default_http_request_timeout_milliseconds(),
            shutdown_grace_milliseconds: default_shutdown_grace_milliseconds(),
            record_lock_milliseconds: default_record_lock_milliseconds(),
            migration_lock_milliseconds: default_migration_lock_milliseconds(),
            migration_statement_milliseconds: default_migration_statement_milliseconds(),
        }
    }
}

impl Default for RawJwksCacheConfig {
    fn default() -> Self {
        Self {
            cache_ttl_seconds: default_jwks_cache_ttl_seconds(),
            negative_cache_ttl_seconds: default_jwks_negative_cache_ttl_seconds(),
            refresh_cooldown_seconds: default_jwks_refresh_cooldown_seconds(),
            maximum_document_bytes: default_jwks_max_document_bytes(),
            attempt_timeout_milliseconds: default_jwks_request_timeout_milliseconds(),
            outage_tolerance_seconds: default_jwks_outage_tolerance_seconds(),
        }
    }
}

const fn default_pool_wait_timeout_milliseconds() -> u64 {
    DEFAULT_POOL_WAIT_TIMEOUT_MILLISECONDS
}

const fn default_pool_create_timeout_milliseconds() -> u64 {
    DEFAULT_POOL_CREATE_TIMEOUT_MILLISECONDS
}

const fn default_pool_recycle_timeout_milliseconds() -> u64 {
    DEFAULT_POOL_RECYCLE_TIMEOUT_MILLISECONDS
}

const fn default_jwks_cache_ttl_seconds() -> u64 {
    DEFAULT_JWKS_CACHE_TTL_SECONDS
}

const fn default_jwks_negative_cache_ttl_seconds() -> u64 {
    DEFAULT_JWKS_NEGATIVE_CACHE_TTL_SECONDS
}

const fn default_jwks_refresh_cooldown_seconds() -> u64 {
    DEFAULT_JWKS_REFRESH_COOLDOWN_SECONDS
}

const fn default_jwks_max_document_bytes() -> u64 {
    DEFAULT_JWKS_MAX_DOCUMENT_BYTES
}

const fn default_jwks_request_timeout_milliseconds() -> u64 {
    DEFAULT_JWKS_REQUEST_TIMEOUT_MILLISECONDS
}

const fn default_jwks_outage_tolerance_seconds() -> u64 {
    DEFAULT_JWKS_OUTAGE_TOLERANCE_SECONDS
}

const fn default_cursor_max_age_seconds() -> u64 {
    DEFAULT_CURSOR_MAX_AGE_SECONDS
}

const fn default_http_request_timeout_milliseconds() -> u64 {
    DEFAULT_HTTP_REQUEST_TIMEOUT_MILLISECONDS
}

const fn default_shutdown_grace_milliseconds() -> u64 {
    DEFAULT_SHUTDOWN_GRACE_MILLISECONDS
}

const fn default_record_lock_milliseconds() -> u64 {
    DEFAULT_RECORD_LOCK_MILLISECONDS
}

const fn default_migration_lock_milliseconds() -> u64 {
    DEFAULT_MIGRATION_LOCK_MILLISECONDS
}

const fn default_migration_statement_milliseconds() -> u64 {
    DEFAULT_MIGRATION_STATEMENT_MILLISECONDS
}

#[cfg(feature = "schema")]
pub fn runtime_config_schema() -> std::result::Result<Value, serde_json::Error> {
    let mut schema = serde_json::to_value(schemars::schema_for!(RawRuntimeConfig))?;
    install_schema_const_property(&mut schema, "apiVersion", RUNTIME_CONFIG_API_VERSION);
    install_schema_const_property(&mut schema, "kind", RUNTIME_CONFIG_KIND);
    install_schema_constraints(&mut schema);
    if let Some(provider) = schema
        .pointer_mut("/$defs/EvidenceProviderConfig")
        .and_then(Value::as_object_mut)
    {
        provider.insert(
            "oneOf".to_owned(),
            serde_json::json!([
                {"required": ["tokenRef"]},
                {"required": ["privateKeyJwt"]}
            ]),
        );
    }
    for definition in ["RuntimeCredential", "EvidenceAuthenticationPolicy"] {
        internally_tagged(
            schema
                .pointer_mut(&format!("/$defs/{definition}"))
                .expect("the runtime schema defines each tagged union"),
            "type",
        );
    }
    for pointer in [
        "/properties/destinations",
        "/$defs/RawDestinationsConfig/properties/hooks",
        "/$defs/RawAuthorityClaimsConfig/properties/purpose",
        "/$defs/RawEventDestinationConfig/properties/tls",
        "/$defs/RawOidcVerifierConfig/properties/revokedKeyIds",
        "/$defs/RawOidcVerifierConfig/properties/jwksSource",
        "/$defs/RawOidcVerifierConfig/properties/assertionIssuers",
    ] {
        remove_schema_default(&mut schema, pointer);
    }
    Ok(schema)
}

/// Rewrite one union whose serde representation the `registry-platform-yaml`
/// union macros implement by hand: `schemars` renders the external form
/// (`{"static-api-key": {...}}`), the reader accepts the internally tagged
/// form (`{"type": "static-api-key", ...}`). Every variant keeps its
/// description and fields and gains the required constant tag member.
#[cfg(feature = "schema")]
fn internally_tagged(definition: &mut Value, tag: &str) {
    let object = definition
        .as_object_mut()
        .expect("a definition is an object");
    let Some(Value::Array(variants)) = object.remove("oneOf") else {
        panic!("schemars renders the tagged union as oneOf");
    };
    let tagged = variants
        .iter()
        .map(|variant| tagged_variant(variant, tag))
        .collect();
    object.insert("oneOf".to_owned(), Value::Array(tagged));
}

/// The internally tagged form of one externally rendered variant.
#[cfg(feature = "schema")]
fn tagged_variant(variant: &Value, tag: &str) -> Value {
    let properties = variant
        .get("properties")
        .and_then(Value::as_object)
        .expect("schemars renders each variant under its kind name");
    let mut kinds = properties.iter();
    let (kind, fields) = kinds.next().expect("schemars renders one kind per variant");
    assert!(
        kinds.next().is_none(),
        "schemars renders one kind per variant"
    );
    let mut members = serde_json::Map::new();
    members.insert(
        tag.to_owned(),
        serde_json::json!({"const": kind, "type": "string"}),
    );
    if let Some(fields) = fields.get("properties").and_then(Value::as_object) {
        members.extend(
            fields
                .iter()
                .map(|(name, field)| (name.clone(), field.clone())),
        );
    }
    let mut required = vec![tag.to_owned()];
    if let Some(names) = fields.get("required").and_then(Value::as_array) {
        required.extend(names.iter().filter_map(Value::as_str).map(str::to_owned));
    }
    required.sort();
    let mut tagged = serde_json::Map::new();
    if let Some(description) = variant.get("description") {
        tagged.insert("description".to_owned(), description.clone());
    }
    tagged.insert("type".to_owned(), Value::String("object".to_owned()));
    tagged.insert("additionalProperties".to_owned(), Value::Bool(false));
    tagged.insert("properties".to_owned(), Value::Object(members));
    tagged.insert("required".to_owned(), serde_json::json!(required));
    Value::Object(tagged)
}

#[cfg(feature = "schema")]
fn install_schema_constraints(schema: &mut Value) {
    schema["allOf"] = registry_platform_config::schema::jwks_document_provider_requirements();
    let hook = schema
        .pointer_mut("/$defs/RawEventDestinationConfig")
        .expect("the runtime schema defines hook destinations");
    hook["allOf"] = serde_json::json!([
        {
            "if": {"properties": {"networkProfile": {"const": "loopback-http"}}},
            "then": {"not": {"required": ["tls"]}}
        }
    ]);
    // `AuditDestination::from_settings`: the `stdout` destination refuses
    // every file setting, and the `file` destination needs an absolute path.
    if let Some(audit) = schema
        .pointer_mut("/$defs/RawAuditConfig")
        .and_then(Value::as_object_mut)
    {
        let set = |name: &str| serde_json::json!({"required": [name]});
        audit.insert(
            "if".to_owned(),
            serde_json::json!({
                "required": ["destination"],
                "properties": {"destination": {"const": "stdout"}}
            }),
        );
        audit.insert(
            "then".to_owned(),
            serde_json::json!({
                "not": {"anyOf": [set("path"), set("rotateBytes"), set("retentionDays")]}
            }),
        );
        audit.insert(
            "else".to_owned(),
            serde_json::json!({
                "required": ["path", "retentionDays"],
                "properties": {"path": {
                    "type": "string",
                    "pattern": registry_platform_audit::ABSOLUTE_AUDIT_PATH_PATTERN
                }}
            }),
        );
    }

    for (pointer, minimum, maximum, pattern) in [
        (
            "/$defs/RawDeploymentIdentity/properties/environment",
            1,
            MAX_DEPLOYMENT_VALUE_BYTES,
            VALUE_NO_EDGE_WHITESPACE_SCHEMA_PATTERN,
        ),
        (
            "/$defs/RawDeploymentIdentity/properties/instanceId",
            1,
            crate::compiler::MAX_BUILD_ID_BYTES as usize,
            INSTANCE_ID_SCHEMA_PATTERN,
        ),
        (
            "/$defs/RawDeploymentIdentity/properties/databaseId",
            1,
            MAX_DEPLOYMENT_VALUE_BYTES,
            VALUE_NO_EDGE_WHITESPACE_SCHEMA_PATTERN,
        ),
        (
            "/$defs/RawSqlRoles/properties/migration",
            1,
            63,
            SQL_IDENTIFIER_SCHEMA_PATTERN,
        ),
        (
            "/$defs/RawSqlRoles/properties/runtime",
            1,
            63,
            SQL_IDENTIFIER_SCHEMA_PATTERN,
        ),
        (
            "/$defs/RawOidcVerifierConfig/properties/issuer",
            1,
            MAX_OIDC_VALUE_BYTES,
            "",
        ),
        (
            "/$defs/RawOidcVerifierConfig/properties/audience",
            1,
            registry_platform_config::MAX_OIDC_AUDIENCE_CHARACTERS,
            VALUE_NO_EDGE_WHITESPACE_SCHEMA_PATTERN,
        ),
        (
            "/$defs/RawOidcVerifierConfig/properties/scopeClaim",
            1,
            128,
            CLAIM_NAME_SCHEMA_PATTERN,
        ),
        (
            "/$defs/RawOidcVerifierConfig/properties/scopeSeparator",
            1,
            1,
            SCOPE_SEPARATOR_SCHEMA_PATTERN,
        ),
        (
            "/$defs/RawAuthorityClaimsConfig/properties/principal",
            1,
            128,
            CLAIM_NAME_SCHEMA_PATTERN,
        ),
        (
            "/$defs/RawAuthorityClaimsConfig/properties/purpose",
            1,
            128,
            CLAIM_NAME_SCHEMA_PATTERN,
        ),
        (
            "/$defs/RawEventDestinationConfig/properties/origin",
            1,
            MAX_DESTINATION_ORIGIN_URL_BYTES,
            "",
        ),
        (
            "/$defs/RawEventDestinationConfig/properties/path",
            1,
            MAX_DESTINATION_TARGET_BYTES,
            EVENT_DESTINATION_PATH_SCHEMA_PATTERN,
        ),
    ] {
        install_schema_string_constraints(schema, pointer, minimum, maximum, pattern);
    }

    for pointer in [
        // The list arm of `allowedClients`; the other arm is the keyword
        // `unrestricted`.
        "/$defs/RawOidcVerifierConfig/properties/allowedClients/anyOf/1",
        "/$defs/RawOidcVerifierConfig/properties/revokedKeyIds",
        "/$defs/RawOidcVerifierConfig/properties/assertionIssuers/additionalProperties",
    ] {
        install_schema_array_constraints(schema, pointer, MAX_LIST_ITEMS, true);
        if let Some(items) = schema
            .pointer_mut(pointer)
            .and_then(Value::as_object_mut)
            .and_then(|member| member.get_mut("items"))
            .and_then(Value::as_object_mut)
        {
            install_string_constraints_in_object(
                items,
                1,
                MAX_LIST_VALUE_BYTES,
                LIST_VALUE_SCHEMA_PATTERN,
            );
        }
    }
    // `non_empty_revoked_key_ids` refuses a list that names no key, and
    // `registry_platform_config::non_empty_assertion_issuers` refuses a client
    // listed with no assertion issuer.
    for pointer in [
        "/$defs/RawOidcVerifierConfig/properties/revokedKeyIds",
        "/$defs/RawOidcVerifierConfig/properties/assertionIssuers/additionalProperties",
    ] {
        if let Some(member) = schema.pointer_mut(pointer).and_then(Value::as_object_mut) {
            member.insert("minItems".to_owned(), Value::from(1_u64));
        }
    }
    // `OidcVerifierConfig::from_raw` passes these client keys through
    // `validate_bounded_list`, so the published schema carries that pattern
    // and length bound beside the `ExternalId` the reader reads, rather than
    // accepting a document the runtime refuses at startup.
    if let Some(names) = schema
        .pointer_mut("/$defs/RawOidcVerifierConfig/properties/assertionIssuers/propertyNames")
        .and_then(Value::as_object_mut)
    {
        install_string_constraints_in_object(
            names,
            1,
            MAX_LIST_VALUE_BYTES,
            LIST_VALUE_SCHEMA_PATTERN,
        );
    }
    if let Some(member) = schema
        .pointer_mut("/$defs/RawOidcVerifierConfig/properties/assertionIssuers")
        .and_then(Value::as_object_mut)
    {
        member.insert("minProperties".to_owned(), Value::from(1_u64));
        member.insert("maxProperties".to_owned(), Value::from(MAX_LIST_ITEMS));
    }
    install_schema_array_constraints(
        schema,
        "/$defs/RawEventDestinationConfig/properties/allowedPrivateCidrs",
        MAX_DESTINATION_PRIVATE_CIDRS,
        true,
    );
    if let Some(member) = schema
        .pointer_mut("/$defs/RawDestinationsConfig/properties/hooks")
        .and_then(Value::as_object_mut)
    {
        member.insert("maxProperties".to_owned(), Value::from(128_u64));
    }
    install_schema_authority_claim_exclusions(schema);
    install_schema_tls_presence_constraint(schema);
}

#[cfg(feature = "schema")]
fn install_schema_const_property(schema: &mut Value, property: &'static str, expected: &str) {
    let Some(properties) = schema
        .get_mut("properties")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    let Some(member) = properties
        .get_mut(property)
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    member.clear();
    member.insert("type".to_owned(), Value::String("string".to_owned()));
    member.insert("const".to_owned(), Value::String(expected.to_owned()));
}

#[cfg(feature = "schema")]
fn install_schema_string_constraints(
    schema: &mut Value,
    pointer: &str,
    minimum: usize,
    maximum: usize,
    pattern: &str,
) {
    if let Some(member) = schema.pointer_mut(pointer).and_then(Value::as_object_mut) {
        install_string_constraints_in_object(member, minimum, maximum, pattern);
    }
}

#[cfg(feature = "schema")]
fn install_string_constraints_in_object(
    member: &mut Map<String, Value>,
    minimum: usize,
    maximum: usize,
    pattern: &str,
) {
    member.insert("minLength".to_owned(), Value::from(minimum));
    member.insert("maxLength".to_owned(), Value::from(maximum));
    if !pattern.is_empty() {
        member.insert("pattern".to_owned(), Value::String(pattern.to_owned()));
    }
}

#[cfg(feature = "schema")]
fn install_schema_array_constraints(
    schema: &mut Value,
    pointer: &str,
    maximum: usize,
    unique_items: bool,
) {
    if let Some(member) = schema.pointer_mut(pointer).and_then(Value::as_object_mut) {
        member.insert("maxItems".to_owned(), Value::from(maximum));
        if unique_items {
            member.insert("uniqueItems".to_owned(), Value::Bool(true));
        }
    }
}

#[cfg(feature = "schema")]
fn install_schema_authority_claim_exclusions(schema: &mut Value) {
    for (pointer, allow_subject) in [
        ("/$defs/RawAuthorityClaimsConfig/properties/principal", true),
        ("/$defs/RawAuthorityClaimsConfig/properties/purpose", false),
    ] {
        let refused = claims::PROTOCOL_CLAIMS
            .into_iter()
            .filter(|name| !allow_subject || *name != "sub")
            .chain(claims::ISSUER_OWNED_CLAIMS)
            .collect::<Vec<_>>();
        let prefix = format!("^{}", claims::ISSUER_OWNED_CLAIM_PREFIX);
        if let Some(member) = schema.pointer_mut(pointer).and_then(Value::as_object_mut) {
            member.insert(
                "not".to_owned(),
                serde_json::json!({"anyOf": [{"enum": refused}, {"pattern": prefix}]}),
            );
        }
    }
}

#[cfg(feature = "schema")]
fn install_schema_tls_presence_constraint(schema: &mut Value) {
    let Some(member) = schema
        .pointer_mut("/$defs/RawEventDestinationTlsConfig")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    member.insert(
        "anyOf".to_owned(),
        serde_json::json!([
            {"required": ["caBundleRef"]},
            {"required": ["clientIdentityRef"]}
        ]),
    );
}

#[cfg(feature = "schema")]
fn remove_schema_default(schema: &mut Value, pointer: &str) {
    if let Some(member) = schema.pointer_mut(pointer).and_then(Value::as_object_mut) {
        member.remove("default");
    }
}

fn validate_existing_directory(
    path: &Path,
    unsafe_error: RuntimeConfigError,
    unavailable_error: RuntimeConfigError,
) -> Result<()> {
    reject_symlink_components(path, unsafe_error.clone(), unavailable_error.clone())?;
    let metadata = fs::symlink_metadata(path).map_err(|_| unavailable_error.clone())?;
    if metadata.file_type().is_symlink() {
        return Err(unsafe_error);
    }
    if !metadata.is_dir() {
        return Err(unavailable_error);
    }
    Ok(())
}

/// Refuses a path any of whose components is a symbolic link. A component the
/// process cannot read is a separate outcome: it reports the configured path as
/// unavailable rather than accusing the deployment of an unsafe path.
fn reject_symlink_components(
    path: &Path,
    unsafe_error: RuntimeConfigError,
    unavailable_error: RuntimeConfigError,
) -> Result<()> {
    let mut checked = PathBuf::new();
    for component in path.components() {
        checked.push(component.as_os_str());
        if matches!(component, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        match fs::symlink_metadata(&checked) {
            Ok(metadata) if metadata.file_type().is_symlink() => return Err(unsafe_error),
            Ok(_) => {}
            Err(_) => return Err(unavailable_error),
        }
    }
    Ok(())
}

fn validate_absolute_lexical_path(path: &Path, error: RuntimeConfigError) -> Result<()> {
    if path.as_os_str().is_empty()
        || !path.is_absolute()
        || path.to_string_lossy().len() > MAX_PATH_BYTES
    {
        return Err(error);
    }
    if path.components().any(|component| {
        !matches!(
            component,
            Component::Prefix(_) | Component::RootDir | Component::Normal(_)
        )
    }) {
        return Err(error);
    }
    Ok(())
}

fn validate_deployment_value(value: &str) -> Result<()> {
    if value.trim().is_empty()
        || value.trim() != value
        || value.len() > MAX_DEPLOYMENT_VALUE_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(RuntimeConfigError::InvalidBinding);
    }
    Ok(())
}

fn validate_oidc_value(value: &str) -> Result<()> {
    if value.trim().is_empty()
        || value.trim() != value
        || value.len() > MAX_OIDC_VALUE_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    Ok(())
}

fn validate_claim_name(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value.is_ascii()
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    Ok(())
}

fn validate_authority_claim_name(value: &str) -> Result<()> {
    validate_claim_name(value)?;
    if claims::is_protocol_claim(value) || claims::is_issuer_owned_claim(value) {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    Ok(())
}

fn validate_bounded_list(values: &[String]) -> Result<()> {
    if values.len() > MAX_LIST_ITEMS {
        return Err(RuntimeConfigError::InvalidOidc);
    }
    for value in values {
        if value.is_empty()
            || value.len() > MAX_LIST_VALUE_BYTES
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(RuntimeConfigError::InvalidOidc);
        }
    }
    Ok(())
}

/// The token verifier applies leeway in whole seconds, so a value carrying
/// sub-second precision would be truncated without the operator being told.
/// `None` for such a value.
fn oidc_leeway(milliseconds: u64) -> Option<Duration> {
    milliseconds
        .is_multiple_of(1_000)
        .then(|| Duration::from_millis(milliseconds))
}

enum CheckedConnection {
    /// The plaintext connection, dialling only the checked addresses.
    Plaintext(ConnectionConfig),
    /// The configuration as written, for the caller to secure with TLS.
    VerifiedTls(tokio_postgres::Config),
}

/// Check every host and hostaddr of `postgres` against the configured
/// transport. Under a plaintext transport every TCP host is replaced by the
/// numeric addresses its check accepted, so the driver never resolves a name
/// again.
fn checked_connection(
    database: &registry_platform_config::DatabaseConfig,
    postgres: tokio_postgres::Config,
    witness: Option<&DevelopmentWitness>,
    pool_bounds: PoolBounds,
    resolve: &registry_platform_config::HostResolver,
) -> Result<CheckedConnection> {
    let (transport, postgres) =
        registry_platform_postgres::postgres_connection(database, postgres, witness, resolve)
            .map_err(RuntimeConfigError::DatabaseTransport)?;
    match transport {
        DatabaseTransport::VerifiedTls => Ok(CheckedConnection::VerifiedTls(postgres)),
        DatabaseTransport::LoopbackPlaintext | DatabaseTransport::PrivateNetworkPlaintext => {
            ConnectionConfig::plaintext_config(postgres, pool_bounds)
                .map(CheckedConnection::Plaintext)
                .map_err(|_| RuntimeConfigError::InvalidDatabase)
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::fs;
    use std::path::{Path, PathBuf};

    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};

    use super::{parse_runtime_config, RuntimeConfig};

    fn create_owner_only_dir(path: &Path) {
        fs::create_dir(path).expect("directory creates");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .expect("directory mode sets");
        }
    }

    fn write_owner_only_file(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).expect("file writes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("file mode sets");
        }
    }

    pub(crate) struct SyntheticConfigFixture {
        _scratch: tempfile::TempDir,
        root: PathBuf,
        secrets_dir: PathBuf,
    }

    impl SyntheticConfigFixture {
        pub(crate) fn new() -> Self {
            let scratch = tempfile::tempdir().expect("tempdir creates");
            let root = scratch
                .path()
                .canonicalize()
                .expect("tempdir canonicalizes");
            let secrets_dir = root.join("secrets");
            create_owner_only_dir(&secrets_dir);
            Self {
                _scratch: scratch,
                root,
                secrets_dir,
            }
        }

        pub(crate) fn dir(&self, name: &str) -> PathBuf {
            let path = self.root.join(name);
            create_owner_only_dir(&path);
            path
        }

        pub(crate) fn absent_dir(&self, name: &str) -> PathBuf {
            self.root.join(name)
        }

        pub(crate) fn write_secret(&self, name: &str, bytes: &[u8]) {
            write_owner_only_file(&self.secrets_dir.join(name), bytes);
        }

        pub(crate) fn runtime_config_yaml(&self, audit_dir: &Path) -> String {
            let example =
                include_str!("../../../products/breg/examples/minimal/runtime.example.yaml");
            let audit_file = audit_dir.join("audit.jsonl");
            example
                .replace(
                    "root: /var/lib/breg/secrets",
                    &format!("root: {}", self.secrets_dir.display()),
                )
                .replace(
                    "path: /var/log/breg/audit.jsonl",
                    &format!("path: {}", audit_file.display()),
                )
        }

        pub(crate) fn runtime_config(&self, audit_dir: &Path) -> RuntimeConfig {
            parse_runtime_config(
                &self.runtime_config_yaml(audit_dir),
                DeclaredPosture {
                    posture: Posture::Production,
                    source: PostureSource::Default,
                },
            )
            .expect("synthetic runtime config parses")
        }
    }

    pub(crate) fn directory_entries(path: &Path) -> Vec<PathBuf> {
        fs::read_dir(path)
            .expect("directory reads")
            .map(|entry| entry.expect("entry reads").path())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::RuntimeConfigError;
    use crate::attachment_verification_worker::ATTEMPT_BUDGET;

    fn open_membership_registry() -> crate::CompiledRegistry {
        use serde_json::json;
        let mut source = registry_platform_yaml::Reader::new("registry.yaml")
            .scan(include_bytes!(
                "../../../products/breg/fixtures/organization-membership-access/registry.yaml"
            ))
            .unwrap()
            .unwrap()
            .to_json_value();
        source["recordTypes"]["membership"]
            .as_object_mut()
            .unwrap()
            .remove("accessRequirements");
        source["accessProfiles"]
            .as_object_mut()
            .unwrap()
            .remove("steward");
        source["accessProfiles"]["member"]["principalClaim"] = json!("sub");
        source["accessProfiles"]["member"]["requiredScopes"] = json!("unrestricted");
        let project = crate::parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap()
    }

    fn membership_runtime(two_issuers: bool) -> super::RuntimeConfig {
        use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
        let example = include_str!("../../../products/breg/examples/minimal/runtime.example.yaml");
        let mut runtime = example.replace("principal: registry_principal", "principal: sub");
        let first = runtime.find("      primary:\n").unwrap();
        let end = runtime.find("  authorityClaims:\n").unwrap();
        let definition = format!("{}        actorKind: human\n", &runtime[first..end]);
        let mut issuers = definition.clone();
        if two_issuers {
            issuers.push_str(
                &definition
                    .replace("primary:", "second:")
                    .replace(
                        "https://issuer.example.com",
                        "https://other-issuer.example.com",
                    )
                    .replace("directory-client", "second-directory-client"),
            );
        }
        runtime.replace_range(first..end, &issuers);
        super::parse_runtime_config(
            &runtime,
            DeclaredPosture {
                posture: Posture::Development,
                source: PostureSource::Flag,
            },
        )
        .unwrap()
    }

    #[test]
    fn a_membership_bounded_profile_reachable_from_two_issuers_refuses_at_startup() {
        let runtime = membership_runtime(true);
        let diagnostics = runtime.authentication().access_profile_diagnostics(
            &open_membership_registry(),
            None,
            None,
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, "breg.runtime.principal-across-issuers");
    }

    #[test]
    fn an_open_profile_bounded_by_membership_is_not_listed_as_scopeless_without_subject_rule() {
        let runtime = membership_runtime(false);
        let registry = open_membership_registry();
        let settings = runtime
            .authentication()
            .combination_posture_settings(&registry);
        assert!(!settings
            .iter()
            .any(|found| found.setting.code == "breg.posture.scopeless-without-subject-rule"));
    }

    #[test]
    fn a_loopback_name_reaches_the_pool_as_numeric_loopback_addresses() {
        // A fixed answer, so the test needs no particular `localhost` mapping
        // on the machine that runs it.
        let fixed = |name: &str| -> std::io::Result<Vec<std::net::IpAddr>> {
            assert_eq!(name, "localhost");
            Ok(vec![
                std::net::IpAddr::from([127, 0, 0, 9]),
                std::net::Ipv6Addr::LOCALHOST.into(),
            ])
        };
        use registry_platform_config::{DatabaseTransport, Gated};
        let database = registry_platform_config::DatabaseConfig {
            runtime_url_ref: "secret:env/DB_RUNTIME".to_owned(),
            migration_url_ref: "secret:env/DB_MIGRATION".to_owned(),
            ca_bundle_ref: None,
            transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
        };
        let bounds = super::PoolBounds::new(
            4,
            super::Duration::from_secs(1),
            super::Duration::from_secs(1),
            super::Duration::from_secs(1),
        )
        .unwrap();
        let postgres = "postgresql://registry_runtime@localhost:5433/registry"
            .parse()
            .unwrap();
        let Ok(super::CheckedConnection::Plaintext(connection)) =
            super::checked_connection(&database, postgres, None, bounds, &fixed)
        else {
            panic!("a loopback name under loopback-plaintext is a plaintext connection");
        };
        let postgres = connection.postgres();
        assert!(postgres.get_hosts().is_empty());
        assert_eq!(
            postgres.get_hostaddrs(),
            &[
                std::net::IpAddr::from([127, 0, 0, 9]),
                std::net::Ipv6Addr::LOCALHOST.into(),
            ]
        );
        assert!(postgres.get_ports().iter().all(|port| *port == 5433));
    }

    #[test]
    fn declared_posture_selects_task_grant_peer_policy() {
        use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
        use registry_platform_httputil::PeerPolicy;

        let raw = include_str!("../../../products/breg/examples/minimal/runtime.example.yaml");
        for (posture, expected) in [
            (Posture::Production, PeerPolicy::RefuseDevelopmentPeer),
            (Posture::Development, PeerPolicy::AcceptDevelopmentPeer),
        ] {
            let config = super::parse_runtime_config(
                raw,
                DeclaredPosture {
                    posture,
                    source: PostureSource::Flag,
                },
            )
            .unwrap();
            assert_eq!(config.peer_policy(), expected, "{posture:?}");
        }
    }

    #[tokio::test]
    async fn attachment_clients_follow_the_runtime_posture() {
        use crate::attachment_verification::AttachmentVerification;
        use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
        use registry_platform_objectstore::{ObjectStoreError, Verdict, VerifierError};
        use sha2::{Digest, Sha256};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let app = axum::Router::new()
                .route(
                    "/verify",
                    axum::routing::post(|| async {
                        (
                            [("registry-posture", "development")],
                            axum::Json(serde_json::json!({"verdict":"approved"})),
                        )
                    }),
                )
                .fallback(|| async {
                    (
                        [("registry-posture", "development")],
                        "<VersioningConfiguration></VersioningConfiguration>",
                    )
                });
            axum::serve(listener, app).await.unwrap();
        });
        let secrets = tempfile::tempdir().unwrap();
        let credential = secrets.path().join("attachment-peer");
        std::fs::write(&credential, "synthetic-attachment-peer").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let runtime = include_str!("../../../products/breg/examples/minimal/runtime.example.yaml")
            .replace("/var/lib/breg/secrets", secrets.path().to_str().unwrap());
        let runtime = format!(
            "{runtime}\nattachmentStorage:\n  type: s3\n  url: {endpoint}\n  bucket: synthetic-attachments\n  region: us-east-1\n  accessKeyIdRef: secret:file/attachment-peer\n  secretAccessKeyRef: secret:file/attachment-peer\nattachmentVerification:\n  type: http\n  url: {endpoint}/verify\n  authorizationRef: secret:file/attachment-peer\n  policyId: synthetic-policy\n"
        );
        let bytes = b"synthetic attachment".to_vec();
        let digest = hex::encode(Sha256::digest(&bytes));
        for posture in [Posture::Production, Posture::Development] {
            let runtime = super::parse_runtime_config(
                &runtime,
                DeclaredPosture {
                    posture,
                    source: PostureSource::Flag,
                },
            )
            .unwrap();
            let storage = runtime
                .activate_attachment_storage("synthetic-registry")
                .await;
            let AttachmentVerification::Http(verifier) =
                runtime.activate_attachment_verification().unwrap()
            else {
                panic!("the configured verifier must be active");
            };
            let verdict = verifier
                .verify(&digest, "application/pdf", bytes.clone())
                .await;
            match posture {
                Posture::Production => {
                    assert!(
                        matches!(storage, Err(ObjectStoreError::DevelopmentPeer)),
                        "{storage:?}"
                    );
                    assert_eq!(verdict, Err(VerifierError::DevelopmentPeer));
                }
                Posture::Development => {
                    assert!(storage.is_ok(), "{storage:?}");
                    assert_eq!(verdict, Ok(Verdict::Approved));
                }
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn review_client_respects_the_runtime_posture() {
        use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
        use registry_review_client::{BearerToken, ReviewAuth, ReviewClientError};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let app = axum::Router::new().fallback(|| async {
                (
                    axum::http::StatusCode::NOT_FOUND,
                    [("registry-posture", "development")],
                )
            });
            axum::serve(listener, app).await.unwrap();
        });

        let runtime = include_str!("../../../products/breg/examples/minimal/runtime.example.yaml");
        let secrets = tempfile::tempdir().unwrap();
        let token_file = secrets.path().join("review-token");
        std::fs::write(&token_file, "synthetic-review-token").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let runtime = runtime.replace("/var/lib/breg/secrets", secrets.path().to_str().unwrap());
        let runtime = format!(
            "{runtime}
reviewAuthorities:
  test-review:
    endpoint: {endpoint}
    profile: review-producer
    producerId: synthetic-producer
    recoveryDays: 7
    tokenRef: secret:file/review-token
"
        );
        let project = crate::contract::parse_project_yaml(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap();
        let compiled = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .unwrap();
        let token = BearerToken::new("synthetic-review-token").unwrap();
        for posture in [Posture::Production, Posture::Development] {
            let config = super::parse_runtime_config(
                &runtime,
                DeclaredPosture {
                    posture,
                    source: PostureSource::Flag,
                },
            )
            .unwrap();
            let registry = config
                .activate_review_authorities(&compiled)
                .unwrap()
                .unwrap();
            let client = registry.client_for_test("test-review");
            let result = client
                .request(
                    ReviewAuth::new(&token, "review-producer"),
                    uuid::Uuid::new_v4(),
                )
                .await;
            match posture {
                Posture::Production => assert!(
                    matches!(result, Err(ReviewClientError::DevelopmentPeer)),
                    "{result:?}"
                ),
                Posture::Development => assert!(
                    matches!(result, Err(ReviewClientError::Protocol { status, .. }) if status == 404),
                    "{result:?}"
                ),
            }
        }
        server.abort();
    }

    fn review_authority_fragment() -> serde_json::Value {
        serde_json::json!({
            "endpoint": "https://casework.example/reviews/",
            "profile": "producer",
            "producerId": "registry-producer",
            "recoveryDays": 7,
            "privateKeyJwt": {
                "tokenEndpoint": "https://issuer.example/oauth2/token",
                "clientIdRef": "secret:file/review-client-id",
                "clientAssertionKeyRef": "secret:file/review-client-key",
                "assertionAudience": "https://issuer.example",
                "resource": "urn:casework:primary",
                "scopes": ["casework:reviews:request"]
            }
        })
    }

    #[test]
    fn check_review_authority_applies_the_runtime_reader_and_names_the_rule() {
        super::check_review_authority("casework-a", &review_authority_fragment())
            .expect("a well-formed review authority is accepted");

        let too_long = (0..17)
            .map(|index| format!("{index:02}{}", "s".repeat(254)))
            .collect::<Vec<_>>();
        for (pointer, value, rule) in [
            (
                "/endpoint",
                serde_json::json!("https://casework.example/reviews/?q=1"),
                "query",
            ),
            ("/endpoint", serde_json::json!("not-a-url"), "absolute URL"),
            ("/profile", serde_json::json!("not a profile"), "profile"),
            ("/producerId", serde_json::json!(" "), "producerId"),
            ("/surprise", serde_json::json!(true), "documented members"),
            (
                "/tokenRef",
                serde_json::json!("secret:file/review-token"),
                "exactly one of tokenRef and privateKeyJwt",
            ),
            (
                "/completion",
                serde_json::json!({"recipientBinding": "registry bad", "hmacSha256KeyRef": "secret:file/completion-key"}),
                "completion.recipientBinding",
            ),
            (
                "/privateKeyJwt/resource",
                serde_json::json!("casework"),
                "absolute URI",
            ),
            (
                "/privateKeyJwt/assertionAudience",
                serde_json::json!("issuer"),
                "assertion audience",
            ),
            (
                "/privateKeyJwt/scopes",
                serde_json::json!(too_long),
                "within 4096 bytes",
            ),
            (
                "/privateKeyJwt/scopes",
                serde_json::json!(["has space"]),
                "scope-tokens",
            ),
        ] {
            let mut fragment = review_authority_fragment();
            let (parent, member) = pointer.rsplit_once('/').unwrap();
            fragment.pointer_mut(parent).unwrap()[member] = value.clone();
            let refusal = super::check_review_authority("casework-a", &fragment)
                .expect_err(pointer)
                .to_string();
            assert!(refusal.contains(rule), "{pointer}: {refusal}");
            if let Some(text) = value.as_str().filter(|text| text.trim().len() > 1) {
                assert!(!refusal.contains(text), "{pointer}: {refusal}");
            }
        }
        let refusal = super::check_review_authority("", &review_authority_fragment())
            .unwrap_err()
            .to_string();
        assert!(refusal.contains("review authority ID"), "{refusal}");
    }

    #[test]
    fn the_attempt_budget_action_states_the_worker_budget() {
        let budget = ATTEMPT_BUDGET.as_millis();
        assert_eq!(budget, 55_000);
        let action = RuntimeConfigError::AttachmentAttemptBudgetExceeded.suggested_action();
        assert!(
            action.ends_with(&format!("add up to at most {budget}.")),
            "{action}"
        );
        let message = RuntimeConfigError::AttachmentAttemptBudgetExceeded.to_string();
        assert!(
            message.contains(&format!("the {budget} millisecond budget")),
            "{message}"
        );
    }
}

#[cfg(all(test, feature = "schema"))]
mod schema_tests {
    use serde_json::{json, Value};

    fn runtime_example() -> Value {
        registry_platform_yaml::Reader::new("runtime.example.yaml")
            .scan(include_bytes!(
                "../../../products/breg/examples/minimal/runtime.example.yaml"
            ))
            .unwrap()
            .unwrap()
            .to_json_value()
    }

    fn published_runtime_schema() -> Value {
        let documents = crate::schema::runtime_documents().unwrap();
        serde_json::from_str(&documents[crate::schema::RUNTIME_CONFIG_SCHEMA_FILE]).unwrap()
    }

    fn assert_missing_provider(validator: &jsonschema::JSONSchema, runtime: &Value) {
        let errors = validator
            .validate(runtime)
            .expect_err("the JWKS document needs its secret provider");
        let paths: Vec<_> = errors
            .map(|error| error.instance_path.to_string())
            .collect();
        assert_eq!(paths, ["/secretProviders"]);
    }

    #[test]
    fn optional_call_context_uses_the_shared_verifier_and_requires_the_file_provider() {
        let schema = published_runtime_schema();
        let shared: Value = serde_json::from_str(
            &registry_platform_config::schema::shared_blocks_document().unwrap(),
        )
        .unwrap();
        assert_eq!(
            schema["$defs"]["RawAuthenticationConfig"]["properties"]["callContext"]["$ref"],
            "#/$defs/CallContextVerifierConfig"
        );
        assert_eq!(
            schema["$defs"]["CallContextVerifierConfig"],
            shared["$defs"]["CallContextVerifierConfig"]
        );

        let validator = jsonschema::JSONSchema::compile(&schema).unwrap();
        let mut runtime = runtime_example();
        // The issuer uses discovery. Only the call context needs the file provider.
        runtime["secretProviders"] = json!({"environment": {}});
        runtime["database"]["runtimeUrlRef"] = json!("secret:env/RUNTIME_URL");
        runtime["database"]["migrationUrlRef"] = json!("secret:env/MIGRATION_URL");
        runtime["audit"]["hashKeyRef"] = json!("secret:env/AUDIT_KEY");
        runtime["cursor"]["secretRef"] = json!("secret:env/CURSOR_KEY");
        assert!(validator.is_valid(&runtime));

        runtime["authentication"]["callContext"] = json!({
            "trustDomain": "https://session.example",
            "jwksSource": {"type": "static", "documentRef": "secret:file/session-jwks"}
        });
        assert_missing_provider(&validator, &runtime);

        runtime["secretProviders"]["file"] = json!({"root": "/run/secrets"});
        assert!(validator.is_valid(&runtime));
    }

    #[test]
    fn static_oidc_keys_require_the_named_provider_without_call_context() {
        let schema = published_runtime_schema();
        let validator = jsonschema::JSONSchema::compile(&schema).unwrap();
        let mut runtime = runtime_example();
        let issuer = &mut runtime["authentication"]["oidc"]["issuers"]["primary"];
        issuer["jwksSource"] = json!({"type": "static", "documentRef": "secret:file/issuer-jwks"});
        assert!(validator.is_valid(&runtime));

        runtime["authentication"]["oidc"]["issuers"]["primary"]["jwksSource"]["documentRef"] =
            json!("secret:env/ISSUER_JWKS");
        assert_missing_provider(&validator, &runtime);

        runtime["secretProviders"]["environment"] = json!({});
        assert!(validator.is_valid(&runtime));
    }

    #[test]
    fn audit_schema_states_the_destination_rules_the_runtime_enforces() {
        let schema = super::runtime_config_schema().unwrap();
        let audit = json!({
            "$defs": schema["$defs"],
            "$ref": "#/$defs/RawAuditConfig"
        });
        let validator = jsonschema::JSONSchema::compile(&audit).unwrap();
        let key = "secret:env/AUDIT_HASH_KEY";
        for accepted in [
            json!({"hashKeyRef": key, "path": "/var/lib/breg/audit.jsonl", "retentionDays": 90}),
            json!({"hashKeyRef": key, "destination": "file", "path": "/audit.jsonl",
                "rotateBytes": 1_048_576, "retentionDays": 1}),
            json!({"hashKeyRef": key, "destination": "stdout"}),
        ] {
            assert!(validator.is_valid(&accepted), "{accepted}");
        }
        for refused in [
            json!({"hashKeyRef": key}),
            json!({"hashKeyRef": key, "path": "/var/lib/breg/audit.jsonl"}),
            json!({"hashKeyRef": key, "path": null}),
            json!({"hashKeyRef": key, "destination": "stdout", "path": null}),
            json!({"hashKeyRef": key, "path": "audit.jsonl"}),
            json!({"hashKeyRef": key, "destination": "stdout", "path": "/audit.jsonl"}),
            json!({"hashKeyRef": key, "destination": "stdout", "rotateBytes": 1_048_576}),
            json!({"hashKeyRef": key, "destination": "stdout", "retentionDays": 1}),
        ] {
            assert!(!validator.is_valid(&refused), "{refused}");
        }
    }

    #[test]
    fn schema_types_the_keys_of_a_map_as_the_identifier_the_reader_reads() {
        let schema = super::runtime_config_schema().unwrap();
        for (map, identifier) in [
            ("/$defs/RawOidcConfig/properties/issuers", "LocalId"),
            ("/$defs/RawDestinationsConfig/properties/hooks", "LocalId"),
            ("/properties/externalSources", "LocalId"),
            ("/$defs/ExternalRefreshConfig/properties/plans", "LocalId"),
            (
                "/$defs/ExternalRefreshPlan/properties/sourceChanges",
                "LocalId",
            ),
            (
                "/$defs/ExternalRefreshWorker/properties/rowClaims",
                "ExternalId",
            ),
            (
                "/$defs/RawAuthorityClaimsConfig/properties/trustedActors",
                "ExternalId",
            ),
            (
                "/$defs/RawOidcVerifierConfig/properties/assertionIssuers",
                "ExternalId",
            ),
        ] {
            assert_eq!(
                schema.pointer(&format!("{map}/propertyNames/$ref")),
                Some(&json!(format!("#/$defs/{identifier}"))),
                "{map}"
            );
            assert!(schema["$defs"][identifier].is_object(), "{identifier}");
        }
    }

    #[test]
    fn schema_renders_the_tagged_unions_the_reader_reads() {
        let schema = super::runtime_config_schema().unwrap();
        for (definition, accepted, refused) in [
            (
                "RuntimeCredential",
                json!({"type": "static-api-key", "valueRef": "secret:file/source-key"}),
                json!({"static-api-key": {"valueRef": "secret:file/source-key"}}),
            ),
            (
                "EvidenceAuthenticationPolicy",
                json!({"type": "static-api-key"}),
                json!({"static-api-key": {}}),
            ),
        ] {
            let document = json!({
                "$defs": schema["$defs"],
                "$ref": format!("#/$defs/{definition}")
            });
            let validator = jsonschema::JSONSchema::compile(&document).unwrap();
            assert!(validator.is_valid(&accepted), "{definition}: {accepted}");
            assert!(!validator.is_valid(&refused), "{definition}: {refused}");
        }
    }

    #[test]
    fn schema_refuses_a_client_listed_with_no_assertion_issuer() {
        let schema = super::runtime_config_schema().unwrap();
        assert_eq!(
            schema.pointer(
                "/$defs/RawOidcVerifierConfig/properties/assertionIssuers/additionalProperties/minItems"
            ),
            Some(&json!(1))
        );
    }
}
