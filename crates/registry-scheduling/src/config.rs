// SPDX-License-Identifier: Apache-2.0

//! The operator runtime configuration document and the package it
//! verifies.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use registry_platform_audit::{
    AuditDestination, AuditDestinationError, AuditDestinationKind, MAX_AUDIT_RETAIN_DAYS,
    MIN_AUDIT_ROTATE_BYTES,
};
pub(crate) use registry_platform_config::describe_secret_failure;
use registry_platform_config::identity_facts::valid_scope;
use registry_platform_config::package::is_envelope_file;
use registry_platform_config::{
    sha256_uri, url_hook_destinations, AllowedClients, CallContextVerifierConfig, CallerIssuerCore,
    CallerIssuerEntry, CallerIssuers, ConfigBlockError, ConfigBlockErrorKind,
    DatabaseTransportError, DeclaredPosture, DevelopmentWitness, FoundExplicitSetting,
    MetricsBindError, OidcClientsConfig, PackageDigestMismatch, PackageError, PackageErrorKind,
    PackageLimits, Posture, PostureReport, PostureSource, PrivateRanges, RemovedKey,
    RuntimeConfigLoader, RuntimeEnvelope, RuntimeFileCheck, SecretReference, SecretResolver,
    VerifiedPackage, DEFAULT_STAND_IN, REMOVED_DATABASE_TEST_ONLY_PLAINTEXT,
};
pub use registry_platform_config::{
    AuditKeyConfig, DatabaseConfig, EnvironmentSecretProviderConfig, FileSecretProviderConfig,
    JwksSource, ListenerNetworkExposure, MetricsListenerConfig, OidcIssuerConfig, PackageConfig,
    PooledDatabaseConfig, PrivateListenerConfig as ListenerConfig, SecretProvidersConfig,
    TaskGrantStatusConfig, TlsTermination, UrlHookDestinationConfig,
};
use registry_platform_httputil::destination::{
    validate_fixed_destination_path, EventDestinationPolicy, EventDestinationRequestTemplate,
};
use registry_platform_httputil::select::select_destination;
use registry_platform_oidc::call_context::{CallContextVerifier, CallContextVerifierConfigError};
use registry_platform_oidc::task_grant::{TaskGrantStatusEndpoint, TaskGrantStatusRegistry};
use registry_platform_oidc::{
    fetch_discovery_for_issuer, parse_static_jwks, AccessTokenAlgorithm, DeclaredKinds,
    IssuerNetworkPolicy, JwksFetcher, JwksFetcherConfig, OidcDiscoveryConfig, OidcError,
    TokenVerifierConfig,
};
use registry_platform_yaml::{
    escape_pointer_segment, Diagnostic, Invalid, LocalId, Report, RetiredApiVersion,
};
use registry_scheduling_core::{
    bounded_u32, ObserverHandler, SchedulingPolicy, AUTHORED_POLICY_FILE,
    RETIRED_SCHEDULING_RUNTIME_API_VERSION, SCHEDULING_RUNTIME_API_VERSION,
    SCHEDULING_RUNTIME_KIND,
};
use serde::{Deserialize, Deserializer};
use thiserror::Error;

use crate::auth::IssuerSource;
use crate::operational::{validate_operational_read_profiles, OperationalReadProfileConfig};
use crate::source_busy::{validate_busy_import_profiles, BusyImportProfileConfig};

const MAXIMUM_POLICY_FILE_BYTES: usize = 1024 * 1024;

/// The JSON Pointer of the `issuers` member.
const ISSUERS_POINTER: &str = "/authentication/oidc/issuers";
const CALL_CONTEXT_DOCUMENT_FIELD: &str = "authentication.callContext.jwksSource.documentRef";
const AVAILABILITY_SCOPE_MEMBER: &str = "authentication.oidc.availabilityScope";

/// The command that writes a Scheduling package, named by every package
/// refusal.
pub const PACKAGE_COMMAND: &str = "schedulingctl package";

/// The default number of days a stored idempotency receipt is replayable
/// before the retention sweep erases it. The default is a floor, not a
/// recommendation: a jurisdiction's retention schedule approves the deployed
/// value, and the deployed value is what the audit entries record.
pub const DEFAULT_RECEIPT_RETENTION_DAYS: u32 = 7;

/// The longest a stored idempotency receipt may stay replayable, in days.
pub const MAX_RECEIPT_RETENTION_DAYS: u32 = 365;

/// The longest raw ownership may remain after a claim ends, in days.
pub const MAX_CLAIM_OWNER_RETENTION_DAYS: u32 = 365;

/// The longest a canonical hook envelope may be retained for retry and
/// dead-letter inspection, in days.
pub const MAX_HOOK_PAYLOAD_RETENTION_DAYS: u32 = 30;

/// The hook destination bounds, from the shared URL hook destination block.
pub use registry_platform_config::{
    MAX_HOOK_ATTEMPTS, MAX_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS, MAX_HOOK_DESTINATIONS,
    MIN_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS,
};

/// The largest `audit.rotateBytes` the shared audit writer accepts.
const MAXIMUM_AUDIT_ROTATE_BYTES: u64 = u32::MAX as u64;

/// The envelope every Scheduling runtime configuration carries.
pub const SCHEDULING_RUNTIME_ENVELOPE: RuntimeEnvelope = RuntimeEnvelope {
    api_version: SCHEDULING_RUNTIME_API_VERSION,
    kind: SCHEDULING_RUNTIME_KIND,
};

/// Keys an earlier Scheduling runtime configuration accepted, each refused
/// with the key that replaced it.
pub const SCHEDULING_REMOVED_KEYS: &[RemovedKey] = &[
    RemovedKey {
        path: "destinations.reminders.bearerTokenRef",
        replacement: "Remove bearerTokenRef. Reminders are signed with destinations.reminders.hmacSha256KeyRef (Standard Webhooks).",
    },
    RemovedKey {
        path: "destinations.reminders.purposeUrls",
        replacement: "Move each purpose URL to destinations.reminders.purposes.<purpose>.url with its own hmacSha256KeyRef.",
    },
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
        path: "authentication.oidc.issuers.*.jwksSource.kind",
        replacement: "Write `jwksSource.type` with the same value.",
    },
    RemovedKey {
        path: "audit.retainDays",
        replacement: "Rename audit.retainDays to audit.retentionDays",
    },
    RemovedKey {
        path: "retention.attemptReceiptDays",
        replacement: "Rename retention.attemptReceiptDays to retention.receiptRetentionDays",
    },
    RemovedKey {
        path: "retention.attemptReceiptRetentionDays",
        replacement:
            "Rename retention.attemptReceiptRetentionDays to retention.receiptRetentionDays",
    },
    RemovedKey {
        path: "retention.hookPayloadDays",
        replacement: "Rename retention.hookPayloadDays to retention.hookPayloadRetentionDays",
    },
    RemovedKey {
        path: "taskGrantStatus.*.caseworkResource",
        replacement: "Rename caseworkResource to statusResource in each taskGrantStatus entry",
    },
    REMOVED_DATABASE_TEST_ONLY_PLAINTEXT,
];

/// The apiVersions an earlier Scheduling runtime configuration carried, each
/// refused with the one that replaced it.
pub const SCHEDULING_RETIRED_RUNTIME_API_VERSIONS: &[RetiredApiVersion<'static>] =
    &[RetiredApiVersion {
        api_version: RETIRED_SCHEDULING_RUNTIME_API_VERSION,
        replacement: "Write apiVersion: id.registrystack.org/formats/scheduling/runtime/v1alpha1.",
    }];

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
    /// The logical identity of the database this deployment owns. The first
    /// `schedulingctl apply` records it; every later apply and every startup
    /// refuses a database that recorded another.
    // Required. Optional here only so that a missing block is refused with a
    // diagnostic naming the key to add; the generated schema lists it as
    // required.
    #[cfg_attr(feature = "schema", schemars(required, with = "IdentityConfig"))]
    pub identity: Option<IdentityConfig>,
    pub package: PackageConfig,
    pub listener: ListenerConfig,
    /// The operator-private listener that serves `/metrics`. Omit it to
    /// serve no metrics.
    #[serde(default)]
    pub metrics_listener: Option<MetricsListenerConfig>,
    pub secret_providers: SecretProvidersConfig,
    pub database: PooledDatabaseConfig,
    pub authentication: AuthenticationConfig,
    /// How a task grant is checked before capacity work: a list of the task
    /// authorities whose fresh grant status every commitment and replay
    /// checks, or `unchecked-final-fifteen-minutes` to accept only a grant
    /// with at most fifteen minutes left, without a revocation check.
    // Required. Optional here only so that a missing member is refused with
    // a diagnostic naming both choices; the generated schema lists it as
    // required.
    #[cfg_attr(
        feature = "schema",
        schemars(required, with = "AuthoredTaskGrantStatus")
    )]
    pub task_grant_status: Option<TaskGrantStatus>,
    pub audit: AuditConfig,
    #[serde(default)]
    pub destinations: DestinationsConfig,
    pub retention: RetentionConfig,
}

/// The longest `identity.databaseId` accepted, in bytes.
pub const MAX_DATABASE_ID_BYTES: usize = 256;

/// How a deployment checks a task grant before capacity work, written as
/// `taskGrantStatus` (CFG-EMPTY-2): the keyword
/// `unchecked-final-fifteen-minutes`, or a list of at least one task
/// authority. An empty list is refused, because it reads as both "check no
/// authority" and "check every authority".
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TaskGrantStatus {
    /// Check no grant status: accept only a grant with at most fifteen
    /// minutes left at request entry, with no revocation check.
    UncheckedFinalFifteenMinutes,
    /// Check fresh grant status with the listed task authorities for every
    /// commitment and replay.
    Authorities(Vec<TaskGrantStatusConfig>),
}

const UNCHECKED_FINAL_FIFTEEN_MINUTES: &str = "unchecked-final-fifteen-minutes";

fn task_grant_status_refused<E: serde::de::Error>() -> E {
    Invalid::expected(
        "unchecked-final-fifteen-minutes, or a list of at least one task authority",
        "List the task authorities whose grant status Scheduling checks, or write unchecked-final-fifteen-minutes to accept only a grant with at most fifteen minutes left, without a revocation check.",
    )
    .into_error()
}

impl<'de> Deserialize<'de> for TaskGrantStatus {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match AuthoredTaskGrantStatus::deserialize(deserializer)? {
            AuthoredTaskGrantStatus::Unchecked(UncheckedFinalFifteenMinutes) => {
                Self::UncheckedFinalFifteenMinutes
            }
            AuthoredTaskGrantStatus::Authorities(TaskGrantStatusAuthorities(authorities)) => {
                Self::Authorities(authorities)
            }
        })
    }
}

/// The authored form of `taskGrantStatus`, chosen by node kind
/// (CFG-SCHEMA-8).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged, rename = "TaskGrantStatus"))]
enum AuthoredTaskGrantStatus {
    /// Accept only a grant with at most fifteen minutes left at request
    /// entry, with no revocation check.
    Unchecked(UncheckedFinalFifteenMinutes),
    /// Check fresh grant status with these task authorities for every
    /// commitment and replay.
    Authorities(TaskGrantStatusAuthorities),
}

registry_platform_yaml::shape_union!(AuthoredTaskGrantStatus {
    scalar => Unchecked,
    list => Authorities,
});

/// The keyword `unchecked-final-fifteen-minutes`.
struct UncheckedFinalFifteenMinutes;

impl<'de> Deserialize<'de> for UncheckedFinalFifteenMinutes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if String::deserialize(deserializer)? == UNCHECKED_FINAL_FIFTEEN_MINUTES {
            Ok(Self)
        } else {
            Err(task_grant_status_refused())
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for UncheckedFinalFifteenMinutes {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "UncheckedFinalFifteenMinutes".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "string", "const": UNCHECKED_FINAL_FIFTEEN_MINUTES})
    }
}

/// At least one task authority.
struct TaskGrantStatusAuthorities(Vec<TaskGrantStatusConfig>);

impl<'de> Deserialize<'de> for TaskGrantStatusAuthorities {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let authorities = Vec::<TaskGrantStatusConfig>::deserialize(deserializer)?;
        if authorities.is_empty() {
            return Err(task_grant_status_refused());
        }
        Ok(Self(authorities))
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for TaskGrantStatusAuthorities {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "TaskGrantStatusAuthorities".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema = generator.subschema_for::<Vec<TaskGrantStatusConfig>>();
        schema.insert("minItems".to_owned(), 1.into());
        schema
    }
}

/// The shared status transport's endpoints for `configs`, in order.
pub fn task_grant_status_endpoints(
    configs: &[TaskGrantStatusConfig],
) -> Vec<TaskGrantStatusEndpoint> {
    configs.iter().map(TaskGrantStatusEndpoint::from).collect()
}

/// The `identity.databaseId` grammar as a JSON Schema pattern: no control
/// character, and no leading or trailing Unicode whitespace. The schema's
/// `maxLength` counts characters, so the byte bound
/// [`MAX_DATABASE_ID_BYTES`] is enforced only when the document is loaded.
#[cfg(feature = "schema")]
const DATABASE_ID_PATTERN: &str = r"^[^\u0000-\u001f\u007f-\u009f \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000](?:[^\u0000-\u001f\u007f-\u009f]*[^\u0000-\u001f\u007f-\u009f \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000])?$";

/// The deployment identity block.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityConfig {
    /// An operator-chosen logical id for the database, for example
    /// `scheduling-production`. It is never derived from a URL or a
    /// PostgreSQL database name. It is at most 256 UTF-8 bytes, carries no
    /// control character, and has no leading or trailing whitespace.
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = MAX_DATABASE_ID_BYTES), regex(pattern = DATABASE_ID_PATTERN))
    )]
    pub database_id: String,
}

fn valid_database_id(value: &str) -> bool {
    !value.trim().is_empty()
        && value.trim() == value
        && value.len() <= MAX_DATABASE_ID_BYTES
        && !value.chars().any(char::is_control)
}

/// The policy and package identity produced by one verified package load.
#[derive(Clone, Debug)]
pub struct LoadedSchedulingPolicy {
    pub policy: SchedulingPolicy,
    pub package_digest: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthenticationConfig {
    pub oidc: OidcConfig,
    /// Verify Session's signed call context when present. If omitted, ignore
    /// the context. Every protected route still requires a bearer token.
    #[serde(default)]
    pub call_context: Option<CallContextVerifierConfig>,
}

/// The access tokens this runtime accepts: the issuers that sign them, and
/// the scopes each route family requires.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OidcConfig {
    /// The issuers whose access tokens are accepted, each with its keys, the
    /// clients it admits and the claim carrying their scopes.
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuers"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub issuers: CallerIssuers<IssuerConfig>,
    /// The scope for catalogue, ordinary owned-record, and availability reads.
    #[serde(default = "default_reads_scope")]
    pub reads_scope: String,
    /// An additional scope for GET /v1/availability alone. Omit it to admit
    /// availability through readsScope only. Use a distinct scope from every
    /// other Scheduling route authority.
    #[serde(default, deserialize_with = "present_availability_scope")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "availability_scope_schema")
    )]
    pub availability_scope: Option<String>,
    /// The scope the separately authorized explain path requires.
    #[serde(default = "default_explain_scope")]
    pub explain_scope: String,
    /// Opt-in cross-owner operational appointment read roles. An omitted or
    /// empty map grants no operational appointment authority.
    #[serde(
        default,
        deserialize_with = "local_id_keys",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "appointment_read_profiles_schema")
    )]
    pub appointment_read_profiles: BTreeMap<String, OperationalReadProfileConfig>,
    /// Opt-in source-owned busy import roles. Each selected profile binds one
    /// stable source id and an explicit resource ceiling.
    #[serde(
        default,
        deserialize_with = "local_id_keys",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "busy_import_profiles_schema")
    )]
    pub busy_import_profiles: BTreeMap<String, BusyImportProfileConfig>,
}

/// One issuer Scheduling accepts access tokens from: the shared caller-issuer
/// members and the assertion authorities each client may exchange from.
///
/// `allowedClients` is a list of at least one client. The keyword
/// `unrestricted`, which would admit every client the issuer verifies, is
/// read and then refused. A client belongs to one issuer.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssuerConfig {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuer-core"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    core: CallerIssuerCore<AllowedClients>,
    /// Assertion authorities each client may exchange a subject token from,
    /// keyed by client identifier. Omitted, no assertion-issuer rule applies
    /// and a token that arrived through an exchange is refused. Written, it
    /// lists at least one client, each with at least one authority. Once a
    /// client is listed, an assertion minted by an unrelated authority the
    /// issuer happens to federate cannot become a booking credential here.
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
    type Clients = AllowedClients;

    fn core(&self) -> &CallerIssuerCore<AllowedClients> {
        &self.core
    }
}

/// A mapping keyed by local identifiers (CFG-ID-1), with keys kept as
/// ordinary strings after the reader has checked them.
fn local_id_keys<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    BTreeMap::<LocalId, V>::deserialize(deserializer).map(|map| {
        map.into_iter()
            .map(|(key, value)| (key.into_string(), value))
            .collect()
    })
}

#[cfg(feature = "schema")]
fn appointment_read_profiles_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    local_id_map_schema::<OperationalReadProfileConfig>(generator)
}

#[cfg(feature = "schema")]
fn busy_import_profiles_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    local_id_map_schema::<BusyImportProfileConfig>(generator)
}

#[cfg(feature = "schema")]
fn local_id_map_schema<V: schemars::JsonSchema>(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<LocalId>(),
        "additionalProperties": generator.subschema_for::<V>()
    })
}

/// The access-token signature algorithms the service accepts.
const ACCESS_TOKEN_ALGORITHMS: [AccessTokenAlgorithm; 2] =
    [AccessTokenAlgorithm::RS256, AccessTokenAlgorithm::ES256];

fn default_reads_scope() -> String {
    "scheduling:read".to_owned()
}
fn default_explain_scope() -> String {
    "scheduling:explain".to_owned()
}

fn present_availability_scope<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let scope = String::deserialize(deserializer)?;
    if !valid_scope(&scope) {
        return Err(Invalid::expected(
            "one OAuth scope token of at most 128 ASCII characters without a wildcard",
            "Write the dedicated availability scope exactly as the authorization server issues it.",
        )
        .into_error());
    }
    Ok(Some(scope))
}

#[cfg(feature = "schema")]
fn availability_scope_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "minLength": 1,
        "maxLength": registry_platform_config::identity_facts::MAXIMUM_NAME_BYTES,
        "pattern": r"^[\x21\x23-\x29\x2b-\x5b\x5d-\x7e]+$"
    })
}

/// The audit journal: where it is written and the key its hashes use.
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
    /// The active audit file. Required for, and only allowed with, `file`.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Rotate the active file once it reaches this many bytes. Only allowed
    /// with `file`; omitted, the file rotates at 100 MiB.
    #[serde(
        default,
        deserialize_with = "registry_scheduling_core::optional_bounded_u64::<_, MIN_AUDIT_ROTATE_BYTES, MAXIMUM_AUDIT_ROTATE_BYTES>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = MIN_AUDIT_ROTATE_BYTES, max = MAXIMUM_AUDIT_ROTATE_BYTES))
    )]
    pub rotate_bytes: Option<u64>,
    /// Delete rotated files older than this many days. Only allowed with
    /// `file`; omitted, rotated files are kept 90 days.
    #[serde(
        default,
        deserialize_with = "registry_scheduling_core::optional_bounded_u32::<_, 1, MAX_AUDIT_RETAIN_DAYS>"
    )]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = MAX_AUDIT_RETAIN_DAYS)))]
    pub retention_days: Option<u32>,
}

impl AuditConfig {
    /// The destination this configuration names, with the shared defaults.
    pub fn destination(&self) -> Result<AuditDestination, RuntimeConfigError> {
        AuditDestination::from_settings(
            self.destination,
            self.path.clone(),
            self.rotate_bytes,
            self.retention_days,
        )
        .map_err(|error| match error {
            AuditDestinationError::RelativePath => {
                RuntimeConfigError::RelativeOperatedPath("audit.path")
            }
            error => RuntimeConfigError::InvalidAuditDestination(error),
        })
    }
}

/// Where due reminder and lifecycle-hook intents are dispatched. An absent
/// reminders destination and an empty hook map are supported: intents stay
/// local, so an operator can adopt the product before wiring delivery buses.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DestinationsConfig {
    #[serde(default)]
    pub reminders: Option<ReminderDestinationConfig>,
    /// Logical URL hook destinations. The governed policy names only these
    /// ids; URL, signing secret, and retry ceilings stay deployment-owned.
    /// At most 128 are bound, each keyed by a local identifier.
    #[serde(default, deserialize_with = "url_hook_destinations")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_config::url_hook_destinations_schema")
    )]
    pub hooks: BTreeMap<String, UrlHookDestinationConfig>,
}

/// Fallback destination for reminder delivery.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReminderDestinationConfig {
    /// A fixed absolute URL without user information, query, or fragment.
    #[serde(deserialize_with = "registry_scheduling_core::url")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub url: String,
    /// The private ranges allowed for the common origin. Empty admits none.
    #[serde(default)]
    pub allowed_private_cidrs: PrivateRanges,
    /// Reference to 32 to 64 exact key bytes used only for this destination.
    pub hmac_sha256_key_ref: SecretReference,
    /// Previous signing key during rotation.
    #[serde(default, deserialize_with = "present_reminder_key_reference")]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub previous_hmac_sha256_key_ref: Option<SecretReference>,
    /// Purpose-specific destinations on the fallback URL's origin.
    #[serde(default)]
    pub purposes: ReminderPurposes,
}

/// Destination for reminder delivery of one configured purpose.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReminderPurposeDestinationConfig {
    #[serde(deserialize_with = "registry_scheduling_core::url")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub url: String,
    /// Reference to 32 to 64 exact key bytes used only for this destination.
    pub hmac_sha256_key_ref: SecretReference,
    /// Previous signing key during rotation.
    #[serde(default, deserialize_with = "present_reminder_key_reference")]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub previous_hmac_sha256_key_ref: Option<SecretReference>,
}

/// Optional reminder destinations that override the fallback by purpose.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReminderPurposes {
    #[serde(default, deserialize_with = "present_reminder_purpose")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ReminderPurposeDestinationConfig")
    )]
    pub confirmation: Option<ReminderPurposeDestinationConfig>,
    #[serde(default, deserialize_with = "present_reminder_purpose")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ReminderPurposeDestinationConfig")
    )]
    pub change: Option<ReminderPurposeDestinationConfig>,
    #[serde(default, deserialize_with = "present_reminder_purpose")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ReminderPurposeDestinationConfig")
    )]
    pub cancellation: Option<ReminderPurposeDestinationConfig>,
    #[serde(default, deserialize_with = "present_reminder_purpose")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ReminderPurposeDestinationConfig")
    )]
    pub reminder: Option<ReminderPurposeDestinationConfig>,
}

impl ReminderPurposes {
    pub(crate) fn iter(
        &self,
    ) -> impl Iterator<Item = (&'static str, &ReminderPurposeDestinationConfig)> {
        [
            ("confirmation", self.confirmation.as_ref()),
            ("change", self.change.as_ref()),
            ("cancellation", self.cancellation.as_ref()),
            ("reminder", self.reminder.as_ref()),
        ]
        .into_iter()
        .filter_map(|(purpose, destination)| Some((purpose, destination?)))
    }
}

fn present_reminder_key_reference<'de, D>(
    deserializer: D,
) -> Result<Option<SecretReference>, D::Error>
where
    D: Deserializer<'de>,
{
    SecretReference::deserialize(deserializer).map(Some)
}

fn present_reminder_purpose<'de, D>(
    deserializer: D,
) -> Result<Option<ReminderPurposeDestinationConfig>, D::Error>
where
    D: Deserializer<'de>,
{
    ReminderPurposeDestinationConfig::deserialize(deserializer).map(Some)
}

/// Retention periods the retention sweep enforces. Every value is deployment
/// configuration, never policy: a jurisdiction's retention schedule approves
/// the deployed numbers, and changing one is an operational event.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetentionConfig {
    /// How long a stored idempotency receipt stays replayable, from one
    /// through 365 days.
    #[serde(
        default = "default_receipt_retention_days",
        deserialize_with = "bounded_u32::<_, 1, MAX_RECEIPT_RETENTION_DAYS>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = MAX_RECEIPT_RETENTION_DAYS))
    )]
    pub receipt_retention_days: u32,
    /// How long raw ownership remains after an appointment ends or is
    /// cancelled, or a hold expires, is released, or is consumed.
    #[serde(
        default = "default_claim_owner_retention_days",
        deserialize_with = "bounded_u32::<_, 1, MAX_CLAIM_OWNER_RETENTION_DAYS>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = MAX_CLAIM_OWNER_RETENTION_DAYS))
    )]
    pub claim_owner_retention_days: u32,
    /// Lifetime of canonical hook envelopes retained for retry and
    /// dead-letter inspection, from one through thirty days.
    #[serde(
        default = "default_hook_payload_retention_days",
        deserialize_with = "bounded_u32::<_, 1, MAX_HOOK_PAYLOAD_RETENTION_DAYS>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 1, max = MAX_HOOK_PAYLOAD_RETENTION_DAYS))
    )]
    pub hook_payload_retention_days: u32,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            receipt_retention_days: DEFAULT_RECEIPT_RETENTION_DAYS,
            claim_owner_retention_days: default_claim_owner_retention_days(),
            hook_payload_retention_days: default_hook_payload_retention_days(),
        }
    }
}

const fn default_receipt_retention_days() -> u32 {
    DEFAULT_RECEIPT_RETENTION_DAYS
}

const fn default_claim_owner_retention_days() -> u32 {
    7
}

const fn default_hook_payload_retention_days() -> u32 {
    7
}

/// The bounds a Scheduling package holds to: each file at most one MiB.
#[must_use]
pub fn package_limits() -> PackageLimits {
    PackageLimits {
        max_file_bytes: MAXIMUM_POLICY_FILE_BYTES as u64,
        ..PackageLimits::default()
    }
}

/// Verify the package at `package.root`: its `SHA256SUMS`, the
/// `package.expectedDigest` pin, and that it holds exactly `scheduling.yaml`.
/// Every listener mode serves a package: a directory without `SHA256SUMS` is
/// refused with the packaging command, whether or not a digest is pinned.
pub fn verify_scheduling_package(
    package: &PackageConfig,
) -> Result<VerifiedPackage, RuntimeConfigError> {
    let verified = package
        .verify_package(&package_limits(), PACKAGE_COMMAND)
        .map_err(|error| match error.kind() {
            PackageErrorKind::DigestMismatch(mismatch) => {
                RuntimeConfigError::PackageDigest(mismatch.clone())
            }
            _ => RuntimeConfigError::Package(error),
        })?;
    let extra = verified
        .files()
        .filter(|path| !is_envelope_file(path) && *path != AUTHORED_POLICY_FILE)
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    if verified.file_digest(AUTHORED_POLICY_FILE).is_none() || !extra.is_empty() {
        return Err(RuntimeConfigError::PackageContents { extra });
    }
    Ok(verified)
}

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

    /// Load and validate the operator document, reading the authored policy
    /// beside it. The bytes never re-enter a parser after startup.
    pub fn load(
        path: impl AsRef<Path>,
        declared: DeclaredPosture,
    ) -> Result<Self, RuntimeConfigError> {
        let path = path.as_ref();
        Self::finish_load(path, Self::loader(declared).load(path)?)
    }

    /// The shared runtime configuration loader under Scheduling's envelope,
    /// removed keys, and retired apiVersions.
    #[must_use]
    pub const fn loader(declared: DeclaredPosture) -> RuntimeConfigLoader {
        RuntimeConfigLoader::new(SCHEDULING_RUNTIME_ENVELOPE, declared)
            .removed_keys(SCHEDULING_REMOVED_KEYS)
            .retired_api_versions(SCHEDULING_RETIRED_RUNTIME_API_VERSIONS)
            .require_trusted_ownership()
    }

    #[must_use]
    pub fn policy_path(&self) -> PathBuf {
        self.package.root.join(AUTHORED_POLICY_FILE)
    }

    /// Read and validate the packaged policy this deployment runs.
    pub fn load_policy(&self) -> Result<LoadedSchedulingPolicy, RuntimeConfigError> {
        let package = verify_scheduling_package(&self.package)?;
        let path = self.policy_path();
        let bytes = read_policy(&path)?;
        // The policy is served only when the bytes just read are the bytes
        // the package lists; the digest the runtime publishes is the
        // package's.
        if package.file_digest(AUTHORED_POLICY_FILE).as_deref() != Some(sha256_uri(&bytes).as_str())
        {
            return Err(RuntimeConfigError::PolicyChanged);
        }
        let policy = SchedulingPolicy::read(&path.display().to_string(), &bytes)
            .map_err(RuntimeConfigError::Policy)?
            .value;
        Ok(LoadedSchedulingPolicy {
            policy,
            package_digest: package.digest().to_owned(),
        })
    }

    /// The configured `identity.databaseId`. [`RuntimeConfig::check`] has
    /// refused a document without one.
    #[must_use]
    pub fn database_id(&self) -> &str {
        self.identity
            .as_ref()
            .map_or("", |identity| identity.database_id.as_str())
    }

    /// The task authorities whose grant status this deployment checks, empty
    /// when it states no list.
    pub fn task_grant_status_authorities(&self) -> &[TaskGrantStatusConfig] {
        match &self.task_grant_status {
            Some(TaskGrantStatus::Authorities(authorities)) => authorities,
            Some(TaskGrantStatus::UncheckedFinalFifteenMinutes) | None => &[],
        }
    }

    /// Return the digest of the verified package this deployment serves.
    pub fn package_digest(&self) -> Result<String, RuntimeConfigError> {
        Ok(verify_scheduling_package(&self.package)?
            .digest()
            .to_owned())
    }

    /// Refuse the first rule this file breaks on its own, then read the
    /// packaged policy and refuse the first rule the file breaks against it.
    pub fn check(&self) -> Result<(), RuntimeConfigError> {
        first(self.findings(None))?;
        let policy = self.load_policy()?.policy;
        self.check_against_policy(&policy)
    }

    /// Refuse the first rule this file breaks against `policy`, the policy
    /// its package holds.
    pub fn check_against_policy(
        &self,
        policy: &SchedulingPolicy,
    ) -> Result<(), RuntimeConfigError> {
        let mut findings = Vec::new();
        for rule in POLICY_RULES {
            rule(self, policy, &mut findings);
        }
        first(findings)
    }

    /// Every rule this file breaks, in the order startup applies them. The
    /// rules about the policy the file binds run when `policy` is given.
    /// Each finding names the member it concerns and never a configured
    /// value.
    #[must_use]
    pub fn findings(&self, policy: Option<&SchedulingPolicy>) -> Vec<RuntimeConfigError> {
        let mut findings = Vec::new();
        for rule in FILE_RULES {
            rule(self, &mut findings);
        }
        if let Some(policy) = policy {
            for rule in POLICY_RULES {
                rule(self, policy, &mut findings);
            }
        }
        findings
    }

    fn check_envelope(&self, findings: &mut Vec<RuntimeConfigError>) {
        if self.api_version != SCHEDULING_RUNTIME_API_VERSION {
            findings.push(RuntimeConfigError::InvalidApiVersion);
        }
        if self.kind != SCHEDULING_RUNTIME_KIND {
            findings.push(RuntimeConfigError::InvalidKind);
        }
    }

    fn check_identity(&self, findings: &mut Vec<RuntimeConfigError>) {
        match &self.identity {
            None => findings.push(RuntimeConfigError::MissingIdentity),
            Some(identity) if !valid_database_id(&identity.database_id) => {
                findings.push(RuntimeConfigError::InvalidDatabaseId);
            }
            Some(_) => {}
        }
    }

    fn check_identifier_collisions(&self, findings: &mut Vec<RuntimeConfigError>) {
        if !registry_platform_yaml::lookalike_local_id_pairs(
            self.destinations.hooks.keys().map(String::as_str),
        )
        .is_empty()
        {
            findings.push(RuntimeConfigError::HookDestinationIdCollision);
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
            .map(|(field, reference)| (field.to_owned(), reference))
            .collect();
        references.push((
            "audit.hashKeyRef".to_owned(),
            self.audit.key.hash_key_ref.as_str(),
        ));
        if let Some(context) = &self.authentication.call_context {
            references.push((
                CALL_CONTEXT_DOCUMENT_FIELD.to_owned(),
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
        for (index, status) in self.task_grant_status_authorities().iter().enumerate() {
            references.push((
                format!("taskGrantStatus.{index}.privateKeyRef"),
                status.private_key_ref.as_str(),
            ));
            if let Some(reference) = &status.ca_bundle_ref {
                references.push((
                    format!("taskGrantStatus.{index}.caBundleRef"),
                    reference.as_str(),
                ));
            }
        }
        if let Some(reminders) = &self.destinations.reminders {
            let mut check =
                |prefix: &[&str], current: &SecretReference, previous: Option<&SecretReference>| {
                    self.check_binding_reference(
                        findings,
                        &[prefix, &["hmacSha256KeyRef"]].concat(),
                        current.as_str(),
                    );
                    if let Some(previous) = previous {
                        self.check_binding_reference(
                            findings,
                            &[prefix, &["previousHmacSha256KeyRef"]].concat(),
                            previous.as_str(),
                        );
                    }
                };
            check(
                &["destinations", "reminders"],
                &reminders.hmac_sha256_key_ref,
                reminders.previous_hmac_sha256_key_ref.as_ref(),
            );
            for (purpose, destination) in reminders.purposes.iter() {
                check(
                    &["destinations", "reminders", "purposes", purpose],
                    &destination.hmac_sha256_key_ref,
                    destination.previous_hmac_sha256_key_ref.as_ref(),
                );
            }
        }
        for (field, raw) in references {
            if let Err(error) = self.secret_providers.check_reference(&field, raw) {
                findings.push(error.into());
            }
        }
        for (id, destination) in &self.destinations.hooks {
            self.check_binding_reference(
                findings,
                &["destinations", "hooks", id, "hmacSha256KeyRef"],
                destination.hmac_sha256_key_ref.as_str(),
            );
            if let Some(reference) = &destination.previous_hmac_sha256_key_ref {
                self.check_binding_reference(
                    findings,
                    &["destinations", "hooks", id, "previousHmacSha256KeyRef"],
                    reference.as_str(),
                );
            }
        }
    }

    /// Check one secret reference of a member under a map keyed by an id the
    /// operator chose, located structurally.
    fn check_binding_reference(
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
            if let Err(cause) = check_metrics_address(metrics, exposure) {
                findings.push(RuntimeConfigError::InvalidMetricsListener(cause));
            } else if let Err(cause) =
                check_metrics_apart(metrics, self.listener.bind.socket_addr())
            {
                findings.push(RuntimeConfigError::MetricsListenerSharesSocket(cause));
            }
        }
    }

    fn check_oidc(&self, findings: &mut Vec<RuntimeConfigError>) {
        let oidc = &self.authentication.oidc;
        findings.extend(
            oidc.issuers
                .check(ISSUERS_POINTER)
                .into_iter()
                .map(|diagnostic| RuntimeConfigError::Issuer(Box::new(diagnostic))),
        );
        for (id, entry) in oidc.issuers.iter() {
            // `allowedClients: unrestricted` would admit every client the
            // issuer verifies. Development keeps no exception.
            // An empty client names no client.
            let empty_client = matches!(
                &entry.core().allowed_clients,
                AllowedClients::Listed(clients) if clients.iter().any(String::is_empty)
            );
            if empty_client || entry.core().allowed_clients == AllowedClients::Unrestricted {
                findings.push(RuntimeConfigError::AllowedClientsRequired {
                    issuer: id.as_str().to_owned(),
                });
            }
            let field = format!("authentication.oidc.issuers.{}", id.as_str());
            if let Err(error) = entry.core().provider.check(&field) {
                findings.push(error.into());
            }
            let assertions = OidcClientsConfig {
                allowed_clients: Vec::new(),
                assertion_issuers: entry.assertion_issuers.clone(),
            };
            if let Err(error) = assertions.check(&field) {
                findings.push(error.into());
            }
        }
        for (path, value) in [
            ("authentication.oidc.readsScope", &oidc.reads_scope),
            ("authentication.oidc.explainScope", &oidc.explain_scope),
        ] {
            if value.is_empty() {
                findings.push(RuntimeConfigError::InvalidOidcClaim {
                    path,
                    reason: "must not be empty",
                });
            }
        }
        // The explain path discloses why a slot is refused, so a token that
        // may only read availability must not also open it.
        if !oidc.explain_scope.is_empty() && oidc.explain_scope == oidc.reads_scope {
            findings.push(RuntimeConfigError::InvalidOidcClaim {
                path: "authentication.oidc.explainScope",
                reason: "must differ from authentication.oidc.readsScope",
            });
        }
        if let Some(availability_scope) = &oidc.availability_scope {
            for other in [
                ("readsScope", &oidc.reads_scope),
                ("explainScope", &oidc.explain_scope),
            ]
            .into_iter()
            .filter(|(_, scope)| *scope == availability_scope)
            .map(|(member, _)| format!("authentication.oidc.{member}"))
            .chain(
                oidc.appointment_read_profiles
                    .iter()
                    .filter(|(_, profile)| &profile.scope == availability_scope)
                    .map(|(id, _)| {
                        format!("authentication.oidc.appointmentReadProfiles.{id}.scope")
                    }),
            )
            .chain(
                oidc.busy_import_profiles
                    .iter()
                    .filter(|(_, profile)| &profile.scope == availability_scope)
                    .map(|(id, _)| format!("authentication.oidc.busyImportProfiles.{id}.scope")),
            ) {
                findings.push(RuntimeConfigError::AvailabilityScopeAlias { other });
            }
        }
        findings.extend(
            validate_operational_read_profiles(
                &oidc.appointment_read_profiles,
                &oidc.reads_scope,
                &oidc.explain_scope,
            )
            .into_iter()
            .map(|error| RuntimeConfigError::InvalidOperationalReadProfile {
                path: error.path().to_owned(),
                reason: error.reason(),
            }),
        );
        let reserved_scopes = std::iter::once(oidc.reads_scope.clone())
            .chain(std::iter::once(oidc.explain_scope.clone()))
            .chain(
                oidc.appointment_read_profiles
                    .values()
                    .map(|profile| profile.scope.clone()),
            );
        if validate_busy_import_profiles(&oidc.busy_import_profiles, reserved_scopes).is_err() {
            findings.push(RuntimeConfigError::InvalidBusyImportProfile);
        }
    }

    fn check_task_grant_status(&self, findings: &mut Vec<RuntimeConfigError>) {
        let authorities = match &self.task_grant_status {
            None => {
                findings.push(RuntimeConfigError::MissingTaskGrantStatus);
                return;
            }
            Some(TaskGrantStatus::UncheckedFinalFifteenMinutes) => return,
            Some(TaskGrantStatus::Authorities(authorities)) => authorities,
        };
        findings.extend(
            self.authentication
                .oidc
                .issuers
                .check_one_audience(ISSUERS_POINTER, "taskGrantStatus")
                .into_iter()
                .map(|diagnostic| RuntimeConfigError::Issuer(Box::new(diagnostic))),
        );
        if TaskGrantStatusRegistry::validate_configuration(
            &task_grant_status_endpoints(authorities),
            self.task_grant_resource(),
        )
        .is_err()
        {
            findings.push(RuntimeConfigError::InvalidTaskGrantStatus);
        }
    }

    fn check_database(&self, findings: &mut Vec<RuntimeConfigError>) {
        if self.database.runtime_url_ref.is_empty() || self.database.migration_url_ref.is_empty() {
            findings.push(RuntimeConfigError::InvalidDatabaseReference);
        }
    }

    fn check_reminder_destinations(&self, findings: &mut Vec<RuntimeConfigError>) {
        if let Some(reminders) = &self.destinations.reminders {
            findings.extend(
                reminders
                    .allowed_private_cidrs
                    .check(REMINDER_RANGES_POINTER)
                    .into_iter()
                    .map(|diagnostic| RuntimeConfigError::ReminderTransport(Box::new(diagnostic))),
            );
            if let Err(refusals) = reminders.prepare_routes(|_| false) {
                findings.extend(refusals);
            }
        }
    }

    fn check_hook_destinations(&self, findings: &mut Vec<RuntimeConfigError>) {
        for (id, destination) in &self.destinations.hooks {
            findings.extend(
                registry_platform_hooks::delivery::check_url_hook_destination(
                    destination,
                    &pointer_to(&["destinations", "hooks", id]),
                )
                .into_iter()
                .map(|diagnostic| RuntimeConfigError::HookDestination(Box::new(diagnostic))),
            );
        }
    }

    /// Every URL hook destination the policy names is bound under
    /// `destinations.hooks`.
    fn check_hook_inventory(
        &self,
        policy: &SchedulingPolicy,
        findings: &mut Vec<RuntimeConfigError>,
    ) {
        let declared = policy
            .hooks
            .iter()
            .map(|hook| {
                let ObserverHandler::Url { destination_id } = &hook.handler;
                destination_id.as_str()
            })
            .collect::<BTreeSet<_>>();
        if declared
            .iter()
            .any(|destination| !self.destinations.hooks.contains_key(*destination))
        {
            findings.push(RuntimeConfigError::HookDestinationInventoryMismatch);
        }
    }

    /// The audience a task grant is bound to when its status is checked: the
    /// audience of the first issuer entry, in issuer id order. Where status
    /// authorities are listed, [`RuntimeConfig::check`] refuses entries whose
    /// audiences differ, so this is the audience of every entry. It has also
    /// refused a document with no entry.
    #[must_use]
    pub fn task_grant_resource(&self) -> &str {
        self.authentication
            .oidc
            .issuers
            .iter()
            .next()
            .map_or("", |(_, entry)| entry.core().provider.audience.as_str())
    }

    /// The entry `id` names.
    fn issuer(&self, id: &str) -> Result<&IssuerConfig, RuntimeConfigError> {
        self.authentication
            .oidc
            .issuers
            .iter()
            .find_map(|(entry_id, entry)| (entry_id.as_str() == id).then_some(entry))
            .ok_or_else(|| RuntimeConfigError::InvalidIssuerSet {
                message: format!("the runtime names no issuer entry {id}"),
            })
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
        IssuerNetworkPolicy::new(provider.issuer.as_str(), provider.allow_insecure_http).map_err(
            |error| {
                let mut message =
                    format!("the issuer entry {id} names an issuer the network policy refuses");
                if let Some(refusal) = error.policy_refusal() {
                    message = format!("{message}: {refusal}");
                }
                RuntimeConfigError::InvalidIssuerSet { message }
            },
        )?;
        let fetcher = match &provider.jwks_source {
            source @ (JwksSource::Uri { .. } | JwksSource::Discovery {}) => {
                // A declared key endpoint is checked against the issuer
                // network policy now, as a discovered one is.
                let discovery_config = OidcDiscoveryConfig {
                    issuer: provider.issuer.to_string(),
                    jwks_uri_override: source.uri().map(ToOwned::to_owned),
                    discovery_timeout: Duration::from_secs(5),
                    max_doc_bytes: 1024 * 1024,
                };
                let (discovery, policy) =
                    fetch_discovery_for_issuer(&discovery_config, provider.allow_insecure_http)
                        .await
                        .map_err(oidc_refusal)?;
                JwksFetcher::new_with_fetch_url_policy(
                    discovery.jwks_uri,
                    JwksFetcherConfig::defaults(),
                    policy,
                )
            }
            JwksSource::Static { document_ref } | JwksSource::TestIssuer { document_ref } => {
                let document = secrets
                    .resolve_public_document(document_ref)
                    .map_err(|error| RuntimeConfigError::OidcJwksSecret {
                        issuer: id.to_owned(),
                        message: describe_secret_failure(&document_field, document_ref, &error),
                    })?;
                let jwks = parse_static_jwks(document.expose_secret()).map_err(|error| {
                    match error {
                        // The operator's document broke a key set rule: say
                        // which, so the fix does not start at the issuer.
                        OidcError::StaticKeySet(refusal) => RuntimeConfigError::OidcJwksSecret {
                            issuer: id.to_owned(),
                            message: format!(
                                "the document at {document_field} was refused: {refusal}"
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

    /// Load Session's public keys independently of the bearer issuers.
    pub fn call_context_verifier(
        &self,
        secrets: &SecretResolver,
    ) -> Result<Option<CallContextVerifier>, RuntimeConfigError> {
        self.authentication
            .call_context
            .as_ref()
            .map(|config| CallContextVerifier::from_config(config, secrets))
            .transpose()
            .map_err(RuntimeConfigError::from)
    }

    /// The access-token verifier profile of the issuer entry `id`.
    ///
    /// The entry's `accessTokenType` selects the token media type, `at+jwt`
    /// admitting the RFC 9068 pair of spellings and `JWT` admitting the one
    /// type. An ID token is refused under either.
    pub fn verifier_profile(&self, id: &str) -> Result<TokenVerifierConfig, RuntimeConfigError> {
        let entry = self.issuer(id)?;
        TokenVerifierConfig::for_caller_issuer(
            entry.core(),
            ACCESS_TOKEN_ALGORITHMS
                .into_iter()
                .map(AccessTokenAlgorithm::to_jsonwebtoken)
                .collect(),
            None,
        )
        .map(|profile| profile.with_assertion_issuers(entry.assertion_issuers.clone()))
        .map_err(|_| RuntimeConfigError::InvalidIssuerSet {
            message: format!("the verifier profile of the issuer entry {id} is refused"),
        })
    }

    /// Every issuer entry as the authenticator takes it: its verifier
    /// profile, its signing keys, the audience its task grants are bound to,
    /// and the caller kinds it declares.
    pub async fn issuer_sources(
        &self,
        secrets: &SecretResolver,
    ) -> Result<Vec<IssuerSource>, RuntimeConfigError> {
        let mut sources = Vec::new();
        for (id, entry) in self.authentication.oidc.issuers.iter() {
            let id = id.as_str();
            sources.push(IssuerSource::new(
                id,
                self.verifier_profile(id)?,
                self.jwks_fetcher(id, secrets).await?,
                DeclaredKinds::from_core(entry.core()).map_err(|_| {
                    RuntimeConfigError::Issuer(Box::new(Diagnostic::error(
                        "platform.oidc.actor-kind-twice",
                        pointer_to(&["authentication", "oidc", "issuers", id, "clientActorKinds"]),
                        "actorKind and clientActorKinds are both written",
                        "Declare one kind for the whole issuer with actorKind, or one per client with clientActorKinds.",
                    )))
                })?,
                entry.core().provider.audience.clone(),
            ));
        }
        Ok(sources)
    }

    /// The explicit production settings the document states, each with its
    /// position. A setting is never a finding: it records a choice the
    /// operator made on purpose.
    #[must_use]
    pub fn explicit_settings(&self) -> &[FoundExplicitSetting] {
        self.posture.explicit_settings()
    }
}

/// A rule a runtime file must satisfy on its own; it records every finding.
type FileRule = fn(&RuntimeConfig, &mut Vec<RuntimeConfigError>);
/// A rule a runtime file must satisfy against the policy it binds.
type PolicyRule = fn(&RuntimeConfig, &SchedulingPolicy, &mut Vec<RuntimeConfigError>);

/// The rules a runtime file satisfies on its own, in the order startup
/// applies them.
const FILE_RULES: &[FileRule] = &[
    RuntimeConfig::check_envelope,
    RuntimeConfig::check_identity,
    RuntimeConfig::check_identifier_collisions,
    RuntimeConfig::check_package_block,
    RuntimeConfig::check_secret_providers,
    RuntimeConfig::check_audit,
    RuntimeConfig::check_secret_references,
    RuntimeConfig::check_listeners,
    RuntimeConfig::check_oidc,
    RuntimeConfig::check_task_grant_status,
    RuntimeConfig::check_database,
    RuntimeConfig::check_reminder_destinations,
    RuntimeConfig::check_hook_destinations,
];

/// The rules a runtime file satisfies against the policy it binds.
const POLICY_RULES: &[PolicyRule] = &[RuntimeConfig::check_hook_inventory];

/// An issuer that could not be initialized, carrying the remedy when the
/// issuer network policy refused it.
fn oidc_refusal(error: OidcError) -> RuntimeConfigError {
    error
        .policy_refusal()
        .map_or(RuntimeConfigError::Oidc, RuntimeConfigError::OidcPolicy)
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

/// Read the packaged policy, at most one byte past its bound: a longer file
/// cannot match the digest its package lists.
fn read_policy(path: &Path) -> Result<Vec<u8>, RuntimeConfigError> {
    let file = std::fs::File::open(path).map_err(|_| RuntimeConfigError::PolicyUnreadable)?;
    let mut bytes = Vec::new();
    file.take(MAXIMUM_POLICY_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RuntimeConfigError::PolicyUnreadable)?;
    Ok(bytes)
}

const REMINDER_URL_POINTER: &str = "/destinations/reminders/url";
const REMINDER_RANGES_POINTER: &str = "/destinations/reminders/allowedPrivateCidrs";

pub(crate) const REMINDER_MAXIMUM_BODY_BYTES: usize = 16 * 1024;
const REMINDER_MAXIMUM_REQUEST_BYTES: usize = 32 * 1024;

pub(crate) struct ReminderRoutes {
    pub policy: EventDestinationPolicy,
    pub fallback: EventDestinationRequestTemplate,
    pub purposes: BTreeMap<&'static str, EventDestinationRequestTemplate>,
}

/// Check the path as written before URL parsing can normalize dot segments,
/// backslashes or whitespace. A URL with no written path targets the root.
fn written_reminder_url(value: &str) -> Option<url::Url> {
    if value
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
        || value.contains(['?', '#', '\\'])
    {
        return None;
    }
    let (_, authority_and_path) = value.split_once("://")?;
    let path = authority_and_path
        .find('/')
        .map_or("/", |i| &authority_and_path[i..]);
    validate_fixed_destination_path(path).ok()?;
    let parsed = url::Url::parse(value).ok()?;
    (parsed.path() == path
        && parsed.host().is_some()
        && !authority_and_path.split('/').next()?.contains('@')
        && parsed.port_or_known_default().is_some_and(|port| port != 0))
    .then_some(parsed)
}

impl ReminderDestinationConfig {
    /// Prepare the same fixed templates for offline admission and activation.
    /// Offline expressions may defer selection, while literal paths are still checked.
    pub(crate) fn prepare_routes(
        &self,
        defers: impl Fn(&str) -> bool,
    ) -> Result<Option<ReminderRoutes>, Vec<RuntimeConfigError>> {
        let fallback_path = ["destinations", "reminders", "url"];
        let mut refusals = Vec::new();
        let mut parse = |url: &str, segments: &[&str]| {
            if defers(&pointer_to(segments)) {
                return None;
            }
            let parsed = written_reminder_url(url);
            if parsed.is_none() {
                refusals.push(RuntimeConfigError::invalid_destination_url(segments));
            }
            parsed
        };
        let fallback = parse(&self.url, &fallback_path);
        let purposes: BTreeMap<_, _> = self
            .purposes
            .iter()
            .filter_map(|(purpose, entry)| {
                let segments = ["destinations", "reminders", "purposes", purpose, "url"];
                parse(&entry.url, &segments).map(|url| (purpose, url))
            })
            .collect();
        if let Some(fallback) = &fallback {
            for (purpose, url) in &purposes {
                if fallback.origin() != url.origin() {
                    refusals.push(RuntimeConfigError::reminder_destination_origin_mismatch(&[
                        "destinations",
                        "reminders",
                        "purposes",
                        purpose,
                        "url",
                    ]));
                }
            }
        }
        if !refusals.is_empty() {
            return Err(refusals);
        }
        let Some(fallback) = fallback else {
            return Ok(None);
        };
        let ranges = if defers(REMINDER_RANGES_POINTER) {
            None
        } else {
            self.allowed_private_cidrs.ranges().ok()
        };
        // Empty ranges let the selector check the authored scheme and host
        // without treating unresolved ranges as actual addresses.
        let selected = select_destination(&fallback, None, ranges.as_deref().unwrap_or(&[]))
            .map_err(|error| {
                vec![RuntimeConfigError::ReminderTransport(Box::new(
                    Diagnostic::error(
                        error.code(),
                        REMINDER_URL_POINTER,
                        error.to_string(),
                        "Use a verified HTTPS URL for the reminder receiver, or an HTTP URL on loopback.",
                    ),
                ))]
            })?;
        let mut origin = fallback.clone();
        origin.set_path("/");
        // Keep the reminder HTTPS profile. The event policy's from_selected
        // constructor promotes explicitly loopback HTTPS for observer delivery.
        let policy = EventDestinationPolicy::new(
            "scheduling-reminders",
            origin.as_str(),
            selected.profile(),
            selected.allowed_private_cidrs(),
        )
        .map_err(|_| vec![RuntimeConfigError::invalid_destination_url(&fallback_path)])?;
        let template = |url: &url::Url, segments: &[&str]| {
            let invalid = || vec![RuntimeConfigError::invalid_destination_url(segments)];
            let template = EventDestinationRequestTemplate::signed_event_delivery(
                url.path(),
                REMINDER_MAXIMUM_BODY_BYTES,
                REMINDER_MAXIMUM_REQUEST_BYTES,
            )
            .map_err(|_| invalid())?;
            selected
                .validate_request_template(&template)
                .map_err(|_| invalid())?;
            policy
                .validate_request_template(&template)
                .map_err(|_| invalid())?;
            Ok(template)
        };
        let fallback = template(&fallback, &fallback_path)?;
        let purposes = purposes
            .into_iter()
            .map(|(purpose, url)| {
                template(
                    &url,
                    &["destinations", "reminders", "purposes", purpose, "url"],
                )
                .map(|template| (purpose, template))
            })
            .collect::<Result<_, Vec<RuntimeConfigError>>>()?;
        Ok(ranges.map(|_| ReminderRoutes {
            policy,
            fallback,
            purposes,
        }))
    }
}

/// A logical hook destination id is a lowercase ASCII letter followed by up
/// to 63 lowercase letters, digits, `-`, or `_`. Hook compilation and
/// activation decide ids with this one check; the runtime configuration
/// reads them as local identifiers, the same grammar.
pub(crate) fn valid_logical_destination_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

/// What an offline check of one runtime file found (CFG-CHECK-1).
#[derive(Debug, Default)]
pub struct RuntimeCheck {
    /// Every finding, each naming the file as the path was given and each
    /// positioned at the member it concerns.
    pub diagnostics: Vec<Diagnostic>,
    /// The file could not be read at all, as opposed to read and refused.
    pub unavailable: bool,
    /// The explicit production settings the file states, each with its
    /// position, when the file loaded. A setting is never a finding: it
    /// records a choice the operator made on purpose.
    pub explicit_settings: Option<Vec<FoundExplicitSetting>>,
}

/// What hook activation would refuse in each bound destination, from the
/// shared hook destination check, at the destination's own pointer.
fn hook_destination_diagnostics(
    check: &RuntimeFileCheck<RuntimeConfig>,
    config: &RuntimeConfig,
) -> Vec<Diagnostic> {
    config
        .destinations
        .hooks
        .iter()
        .flat_map(|(id, destination)| {
            registry_platform_hooks::delivery::check_url_hook_destination_file(
                destination,
                &pointer_to(&["destinations", "hooks", id]),
                check,
                SCHEDULING_RUNTIME_KIND,
            )
        })
        .collect()
}

fn reminder_destination_diagnostics(
    check: &RuntimeFileCheck<RuntimeConfig>,
    config: &RuntimeConfig,
) -> Vec<Diagnostic> {
    let Some(reminders) = &config.destinations.reminders else {
        return Vec::new();
    };
    let mut diagnostics = reminders.allowed_private_cidrs.check_file(
        REMINDER_RANGES_POINTER,
        check,
        SCHEDULING_RUNTIME_KIND,
    );
    if let Err(refusals) = reminders.prepare_routes(|pointer| check.defers_within(pointer)) {
        diagnostics.extend(refusals.iter().map(|error| positioned(check, error)));
    }
    diagnostics
}

fn runtime_identifier_collision_diagnostics(
    check: &RuntimeFileCheck<RuntimeConfig>,
    config: &RuntimeConfig,
) -> Vec<Diagnostic> {
    let ids = config
        .destinations
        .hooks
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    registry_platform_yaml::lookalike_local_id_pairs(ids.iter().copied())
        .into_iter()
        .map(|(first, second)| {
            let first_pointer = format!(
                "/destinations/hooks/{}",
                escape_pointer_segment(ids[first])
            );
            let second_pointer = format!(
                "/destinations/hooks/{}",
                escape_pointer_segment(ids[second])
            );
            let mut diagnostic = check.error_at_key(
                SCHEDULING_RUNTIME_KIND,
                "scheduling.runtime.hook-destination-id-collision",
                &second_pointer,
                format!(
                    "local identifiers `{}` and `{}` differ only by `-` versus `_`",
                    ids[first], ids[second]
                ),
                "Rename one hook destination identifier so the definitions remain distinct after separator normalization.",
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

/// Check the runtime file at the absolute `path` as `scheduling` reads it,
/// with no package, database, network, or secret material, and report every
/// rule it breaks. The rules about the policy the file binds run against
/// `policy` when one is given.
///
/// With `substitute` set, `${NAME}` expressions are filled from the process
/// environment and every value is checked. Without it, each expression is
/// checked by syntax and position only, and a rule that reads its value is
/// left out.
#[must_use]
pub fn check_runtime(
    path: &Path,
    policy: Option<&SchedulingPolicy>,
    substitute: bool,
    declared: DeclaredPosture,
) -> RuntimeCheck {
    let check = RuntimeConfig::loader(declared).check_offline::<RuntimeConfig>(
        path,
        substitute,
        stand_in_for,
    );
    let mut diagnostics = Vec::new();
    let mut explicit_settings = None;
    if let Some(loaded) = &check.loaded {
        diagnostics.extend(
            loaded
                .config
                .findings(policy)
                .iter()
                .filter(|finding| !finding.is_identifier_collision())
                .filter(|finding| !finding.is_positioned_by_shared_check())
                .filter(|finding| !reads_deferred_value(&check, &loaded.config, finding))
                .map(|finding| positioned(&check, finding)),
        );
        diagnostics.extend(runtime_identifier_collision_diagnostics(
            &check,
            &loaded.config,
        ));
        diagnostics.extend(issuer_diagnostics(&loaded.config, &check));
        // `unrestricted` is a setting this runtime refuses in every posture,
        // so a file stating it is refused rather than listed as a choice.
        explicit_settings = Some(
            loaded
                .posture
                .explicit_settings()
                .iter()
                .filter(|found| found.setting.code != UNRESTRICTED_CLIENTS_SETTING)
                .cloned()
                .collect(),
        );
        diagnostics.extend(hook_destination_diagnostics(&check, &loaded.config));
        diagnostics.extend(reminder_destination_diagnostics(&check, &loaded.config));
    }
    let report = check.report_with(SCHEDULING_RUNTIME_KIND, diagnostics);
    RuntimeCheck {
        diagnostics: report.into_diagnostics(),
        unavailable: check.unavailable,
        explicit_settings,
    }
}

/// The report `scheduling` prints when it refuses the runtime file at
/// `path` with `error`: the shared loader's diagnostics, the packaged
/// policy's own report, or every rule the file breaks, each at its position.
/// A refusal of the package or of a dependency is one diagnostic at the member
/// that names it. `None` when the file itself cannot be read.
#[must_use]
pub fn startup_report(
    path: &Path,
    error: &RuntimeConfigError,
    declared: DeclaredPosture,
) -> Option<Report> {
    match error {
        RuntimeConfigError::Load(error) => return Some(Report::new(error.diagnostics().to_vec())),
        RuntimeConfigError::Policy(report) => return Some(report.clone()),
        _ => {}
    }
    let check =
        RuntimeConfig::loader(declared).check_offline::<RuntimeConfig>(path, true, stand_in_for);
    if !error.in_file() {
        check.loaded.as_ref()?;
        return Some(Report::new(vec![positioned(&check, error)]));
    }
    let config = &check.loaded.as_ref()?.config;
    let policy = config.load_policy().ok();
    let mut diagnostics: Vec<Diagnostic> = config
        .findings(policy.as_ref().map(|loaded| &loaded.policy))
        .iter()
        .filter(|finding| !finding.is_identifier_collision())
        .filter(|finding| !finding.is_positioned_by_shared_check())
        .map(|finding| positioned(&check, finding))
        .collect();
    diagnostics.extend(runtime_identifier_collision_diagnostics(&check, config));
    diagnostics.extend(issuer_diagnostics(config, &check));
    diagnostics.extend(hook_destination_diagnostics(&check, config));
    diagnostics.extend(reminder_destination_diagnostics(&check, config));
    let report = check.report_with(SCHEDULING_RUNTIME_KIND, diagnostics);
    (!report.is_empty()).then_some(report)
}

/// The findings of the shared issuer-set check over `config`, each positioned
/// in the file `check` read. Where status authorities are listed, the entries
/// must also name one audience.
fn issuer_diagnostics(
    config: &RuntimeConfig,
    check: &RuntimeFileCheck<RuntimeConfig>,
) -> Vec<Diagnostic> {
    let issuers = &config.authentication.oidc.issuers;
    let mut diagnostics = issuers.check_file(ISSUERS_POINTER, check, SCHEDULING_RUNTIME_KIND);
    if matches!(
        config.task_grant_status,
        Some(TaskGrantStatus::Authorities(_))
    ) {
        diagnostics.extend(issuers.check_one_audience_file(
            ISSUERS_POINTER,
            "taskGrantStatus",
            check,
            SCHEDULING_RUNTIME_KIND,
        ));
    }
    diagnostics
}

/// `finding` at the value of its member, or, for a member that is absent, at
/// the nearest mapping above it that is present.
fn positioned(check: &RuntimeFileCheck<RuntimeConfig>, finding: &RuntimeConfigError) -> Diagnostic {
    let pointer = finding.pointer();
    let mut diagnostic = check.error_at(
        SCHEDULING_RUNTIME_KIND,
        finding.code(),
        &pointer,
        finding.to_string(),
        finding.suggested_action(),
    );
    let mut located = pointer.as_str();
    while diagnostic
        .source
        .as_ref()
        .is_some_and(|source| source.line.is_none())
        && !located.is_empty()
    {
        located = &located[..located.rfind('/').unwrap_or(0)];
        diagnostic.source = check
            .error_at(SCHEDULING_RUNTIME_KIND, "", located, "", "")
            .source;
    }
    diagnostic
}

/// The metrics listener binds a concrete private address on a non-zero port
/// and never shares the public listener's socket: sharing it would publish
/// the series on the listener the public contract describes.
#[cfg(test)]
fn valid_metrics_listener(
    metrics: SocketAddr,
    exposure: ListenerNetworkExposure,
    listener: SocketAddr,
) -> bool {
    check_metrics_address(metrics, exposure).is_ok()
        && check_metrics_apart(metrics, listener).is_ok()
}

/// Check the metrics bind is a loopback or private address on a non-zero
/// port. This depends on the metrics bind alone.
fn check_metrics_address(
    metrics: SocketAddr,
    exposure: ListenerNetworkExposure,
) -> Result<(), MetricsBindError> {
    registry_platform_config::check_metrics_bind_address(metrics, exposure)
}

/// Check the metrics bind uses no socket the listener already holds.
fn check_metrics_apart(metrics: SocketAddr, listener: SocketAddr) -> Result<(), MetricsBindError> {
    registry_platform_config::check_metrics_bind_apart(metrics, &[("listener", listener)])
}

/// Whether `finding` reads the value of a member the check left as an
/// expression, so the stand-in, not the operator's value, decided it.
fn reads_deferred_value(
    check: &RuntimeFileCheck<RuntimeConfig>,
    config: &RuntimeConfig,
    finding: &RuntimeConfigError,
) -> bool {
    if matches!(finding, RuntimeConfigError::InvalidTaskGrantStatus)
        && config
            .authentication
            .oidc
            .issuers
            .iter()
            .any(|(id, _)| check.defers_within(&issuer_audience_pointer(id.as_str())))
    {
        return true;
    }
    if let RuntimeConfigError::AvailabilityScopeAlias { other } = finding {
        let other_pointer = pointer_to(&other.split('.').collect::<Vec<_>>());
        return check.defers_within(&finding.pointer()) || check.defers_within(&other_pointer);
    }
    let reads: &[&str] = match finding {
        RuntimeConfigError::InvalidListener => &["/listener"],
        RuntimeConfigError::InvalidMetricsListener(_) => &["/metricsListener/networkExposure"],
        RuntimeConfigError::MetricsListenerSharesSocket(_) => &["/listener/bind"],
        RuntimeConfigError::Block(error) if error.field().starts_with("authentication.oidc.") => {
            &["/listener/tlsTermination"]
        }
        RuntimeConfigError::InvalidOidcClaim { .. } => &[
            "/authentication/oidc/readsScope",
            "/authentication/oidc/explainScope",
        ],
        RuntimeConfigError::RelativeOperatedPath(_)
        | RuntimeConfigError::InvalidAuditDestination(_) => &["/audit"],
        RuntimeConfigError::HookDestinationInventoryMismatch => &["/destinations/hooks"],
        _ => &[],
    };
    check.defers_within(&finding.pointer())
        || reads.iter().any(|pointer| check.defers_within(pointer))
}

/// The explicit production setting the shared reader records for
/// `allowedClients: unrestricted`.
const UNRESTRICTED_CLIENTS_SETTING: &str = "platform.posture.unrestricted-clients";

/// The pointer of the audience the issuer entry `id` names.
fn issuer_audience_pointer(id: &str) -> String {
    pointer_to(&["authentication", "oidc", "issuers", id, "audience"])
}

/// A value for an expression the offline check does not substitute, chosen
/// so the member it fills decodes and passes the rules about its value.
fn stand_in_for(pointer: &str) -> &'static str {
    let segments: Vec<&str> = pointer.split('/').skip(1).collect();
    match segments.as_slice() {
        ["listener", "bind"] => "127.0.0.1:8100",
        ["metricsListener", "bind"] => "127.0.0.1:9100",
        ["metricsListener", "networkExposure"] => "private-address",
        ["listener", "tlsTermination"] => "loopback-plaintext",
        ["listener", "networkExposure"] => "private-address",
        ["audit", "destination"] => "file",
        ["package", "root"] | ["audit", "path"] | ["secretProviders", "file", "root"] => {
            "/deferred"
        }
        ["package", "expectedDigest"] => {
            "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        }
        ["taskGrantStatus", _, "statusPath"] => "/{grantId}",
        ["authentication", "callContext", "jwksSource", "type"] => "static",
        ["authentication", "callContext", "trustDomain"]
        | ["taskGrantStatus", _, "baseUrl"]
        | ["taskGrantStatus", _, "tokenEndpoint"]
        | ["authentication", "oidc", "issuers", _, "issuer"]
        | ["authentication", "oidc", "issuers", _, "jwksSource", "uri"]
        | ["destinations", "reminders", "url"]
        | ["destinations", "reminders", "purposes", _, "url"]
        | ["destinations", "hooks", _, "url"] => "https://deferred.invalid",
        ["destinations", "hooks", _, "transport"] => "verified-tls",
        ["taskGrantStatus", _, "sourceIssuer"]
        | ["taskGrantStatus", _, "statusResource"]
        | ["taskGrantStatus", _, "clientAssertionAudience"] => "urn:deferred:status",
        _ => DEFAULT_STAND_IN,
    }
}

#[derive(Debug, Error)]
pub enum RuntimeConfigError {
    #[error(transparent)]
    Load(#[from] registry_platform_config::RuntimeConfigError),
    #[error(transparent)]
    Block(#[from] ConfigBlockError),
    /// A secret reference of a member under a map keyed by an operator-chosen
    /// id, located structurally.
    #[error("{error}")]
    BindingSecret {
        pointer: String,
        #[source]
        error: ConfigBlockError,
    },
    #[error(
        "unsupported Scheduling runtime apiVersion; expected id.registrystack.org/formats/scheduling/runtime/v1alpha1"
    )]
    InvalidApiVersion,
    #[error("unsupported Scheduling runtime kind; expected SchedulingRuntimeConfig")]
    InvalidKind,
    #[error(
        "the runtime configuration must name the database it activates packages in; add `identity: {{databaseId: scheduling-production}}` with a logical id chosen for this deployment"
    )]
    MissingIdentity,
    #[error(
        "identity.databaseId must be non-empty, at most 256 bytes, without surrounding whitespace or control characters"
    )]
    InvalidDatabaseId,
    #[error("destinations.hooks contains identifiers that differ only by `-` versus `_`")]
    HookDestinationIdCollision,
    #[error("the operated runtime path {0} must be absolute")]
    RelativeOperatedPath(&'static str),
    /// The packaged policy's own report: every rule it breaks, each at its
    /// position in `scheduling.yaml`.
    #[error("package.root/scheduling.yaml does not pass its checks")]
    Policy(Report),
    #[error("package.root/scheduling.yaml could not be read")]
    PolicyUnreadable,
    #[error(transparent)]
    Package(PackageError),
    #[error(transparent)]
    PackageDigest(PackageDigestMismatch),
    #[error(
        "the package at package.root must hold exactly scheduling.yaml{}; rebuild it with `schedulingctl package`",
        extra_files(extra)
    )]
    PackageContents { extra: Vec<String> },
    #[error(
        "package.root/scheduling.yaml changed after its package was verified; deploy the whole package again"
    )]
    PolicyChanged,
    #[error("listener is not valid for its declared TLS termination and network exposure")]
    InvalidListener,
    #[error("metricsListener.bind is refused: {0}")]
    InvalidMetricsListener(MetricsBindError),
    /// The same refusal as `InvalidMetricsListener`, for a metrics bind that
    /// is acceptable alone but shares the listener's socket. It is separate so
    /// the offline check can defer it while the listener bind is an expression.
    #[error("metricsListener.bind is refused: {0}")]
    MetricsListenerSharesSocket(MetricsBindError),
    #[error("{path} {reason}")]
    InvalidOidcClaim {
        path: &'static str,
        reason: &'static str,
    },
    #[error("{AVAILABILITY_SCOPE_MEMBER} must differ from {other}")]
    AvailabilityScopeAlias { other: String },
    #[error("{path} {reason}")]
    InvalidOperationalReadProfile { path: String, reason: &'static str },
    #[error("authentication.oidc.busyImportProfiles must bind unique source ids, explicit resource sets, bounded coverage and freshness, and a write scope distinct from read profiles")]
    InvalidBusyImportProfile,
    /// A problem in the set of issuer entries that the shared check reports.
    #[error("{}", .0.message)]
    Issuer(Box<Diagnostic>),
    #[error(
        "authentication.oidc.issuers.{issuer}.allowedClients must name every client the entry admits; unrestricted would admit every client the issuer verifies"
    )]
    AllowedClientsRequired { issuer: String },
    /// The issuer entries do not make a set the authenticator accepts.
    #[error("the issuer entries are refused: {message}")]
    InvalidIssuerSet { message: String },
    #[error(
        "the runtime configuration must state how a task grant is checked before capacity work; add taskGrantStatus with the task authorities whose grant status Scheduling checks, or unchecked-final-fifteen-minutes"
    )]
    MissingTaskGrantStatus,
    #[error("taskGrantStatus must bind at most 32 unique absolute source issuers, safe service/token URLs, non-empty client and assertion audience, an absolute status resource, one status scope token, and a status path with one {{grantId}} segment")]
    InvalidTaskGrantStatus,
    #[error(
        "database.runtimeUrlRef and database.migrationUrlRef must be non-empty secret references"
    )]
    InvalidDatabaseReference,
    #[error("{}", audit_message(.0))]
    InvalidAuditDestination(#[source] AuditDestinationError),
    #[error(
        "{path} must be a fixed destination URL with a nonzero port, a safe written path, and no user information, query, or fragment"
    )]
    InvalidDestinationUrl { path: String, pointer: String },
    #[error("{}", .0.message)]
    ReminderTransport(Box<Diagnostic>),
    /// A refusal from the shared signed observer destination check.
    #[error("{}", .0.message)]
    HookDestination(Box<Diagnostic>),
    #[error("{path} must use the same origin as destinations.reminders.url")]
    ReminderDestinationOriginMismatch { path: String, pointer: String },
    #[error(
        "destinations.hooks must bind every destination scheduling.yaml hooks.*.handler.destinationId names"
    )]
    HookDestinationInventoryMismatch,
    #[error(transparent)]
    DatabaseTransport(DatabaseTransportError),
    #[error("the OIDC issuer could not be initialized")]
    Oidc,
    /// The issuer network policy refused the issuer or a configured key
    /// endpoint. The text names the endpoint and the remedy, never the
    /// address.
    #[error("the OIDC issuer could not be initialized: {0}")]
    OidcPolicy(String),
    #[error("the static OIDC signing keys could not be loaded: {message}")]
    OidcJwksSecret { issuer: String, message: String },
    #[error("{CALL_CONTEXT_DOCUMENT_FIELD} must name Session's public ES256 key set: {0}")]
    CallContext(#[from] CallContextVerifierConfigError),
}

/// The fix for a rebuilt package, named by every package refusal.
const REBUILD_PACKAGE: &str =
    "Rebuild the package with `schedulingctl package`, then point package.root at it.";

impl RuntimeConfigError {
    fn is_identifier_collision(&self) -> bool {
        matches!(self, Self::HookDestinationIdCollision)
    }

    fn invalid_destination_url(segments: &[&str]) -> Self {
        Self::InvalidDestinationUrl {
            path: segments.join("."),
            pointer: pointer_to(segments),
        }
    }

    fn reminder_destination_origin_mismatch(segments: &[&str]) -> Self {
        Self::ReminderDestinationOriginMismatch {
            path: segments.join("."),
            pointer: pointer_to(segments),
        }
    }

    /// The member this refusal concerns, as a dotted name (`listener.bind`).
    /// Three kinds of refusal return something else, and `pointer` answers
    /// them before it splits this name into a JSON Pointer: `Load` returns
    /// the JSON Pointer its diagnostic already carries, and the package
    /// refusals return a package path (`package.root`,
    /// `package.root/scheduling.yaml`).
    fn member(&self) -> &str {
        match self {
            Self::Load(error) => &error.deciding_diagnostic().path,
            Self::Block(error) | Self::BindingSecret { error, .. } => error.field(),
            Self::InvalidApiVersion => "apiVersion",
            Self::InvalidKind => "kind",
            Self::MissingIdentity | Self::InvalidDatabaseId => "identity.databaseId",
            Self::HookDestinationIdCollision => "destinations.hooks",
            Self::RelativeOperatedPath(path) => path,
            Self::InvalidOidcClaim { path, .. } => path,
            Self::AvailabilityScopeAlias { .. } => AVAILABILITY_SCOPE_MEMBER,
            Self::InvalidOperationalReadProfile { path, .. } => path,
            Self::InvalidBusyImportProfile => "authentication.oidc.busyImportProfiles",
            Self::InvalidDestinationUrl { path, .. } => path,
            Self::HookDestination(diagnostic) | Self::ReminderTransport(diagnostic) => {
                &diagnostic.path
            }
            Self::ReminderDestinationOriginMismatch { path, .. } => path,
            Self::Oidc | Self::OidcPolicy(_) => "authentication.oidc",
            Self::CallContext(_) => CALL_CONTEXT_DOCUMENT_FIELD,
            Self::MissingTaskGrantStatus | Self::InvalidTaskGrantStatus => "taskGrantStatus",
            Self::OidcJwksSecret { .. }
            | Self::Issuer(_)
            | Self::AllowedClientsRequired { .. }
            | Self::InvalidIssuerSet { .. } => "authentication.oidc.issuers",
            Self::InvalidListener => "listener.bind",
            Self::InvalidMetricsListener(_) | Self::MetricsListenerSharesSocket(_) => {
                "metricsListener.bind"
            }
            Self::InvalidDatabaseReference => "database",
            Self::DatabaseTransport(error) => error.database_field(),
            Self::InvalidAuditDestination(error) => audit_field(error),
            Self::HookDestinationInventoryMismatch => "destinations.hooks",
            Self::Policy(_) | Self::PolicyUnreadable | Self::PolicyChanged => {
                "package.root/scheduling.yaml"
            }
            Self::Package(_) | Self::PackageContents { .. } => "package.root",
            Self::PackageDigest(_) => "package.expectedDigest",
        }
    }

    /// The JSON Pointer, in the runtime file, of the member this refusal
    /// concerns. A member that is absent is located by the mapping that
    /// lacks it when the refusal is positioned.
    #[must_use]
    pub fn pointer(&self) -> String {
        match self {
            Self::Load(error) => error.deciding_diagnostic().path.clone(),
            Self::BindingSecret { pointer, .. }
            | Self::InvalidDestinationUrl { pointer, .. }
            | Self::ReminderDestinationOriginMismatch { pointer, .. } => pointer.clone(),
            Self::Issuer(diagnostic)
            | Self::HookDestination(diagnostic)
            | Self::ReminderTransport(diagnostic) => diagnostic.path.clone(),
            Self::AllowedClientsRequired { issuer } => pointer_to(&[
                "authentication",
                "oidc",
                "issuers",
                issuer,
                "allowedClients",
            ]),
            Self::OidcJwksSecret { issuer, .. } => pointer_to(&[
                "authentication",
                "oidc",
                "issuers",
                issuer,
                "jwksSource",
                "documentRef",
            ]),
            Self::MissingIdentity => "/identity".to_owned(),
            Self::Policy(_)
            | Self::PolicyUnreadable
            | Self::PolicyChanged
            | Self::Package(_)
            | Self::PackageContents { .. } => "/package/root".to_owned(),
            _ => pointer_to(&self.member().split('.').collect::<Vec<_>>()),
        }
    }

    /// The diagnostic code of this refusal.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::Load(error) => &error.deciding_diagnostic().code,
            Self::Block(error) | Self::BindingSecret { error, .. } => block_finding(error).0,
            Self::InvalidApiVersion => "scheduling.runtime.unsupported-api-version",
            Self::InvalidKind => "scheduling.runtime.wrong-kind",
            Self::MissingIdentity => "scheduling.runtime.missing-identity",
            Self::InvalidDatabaseId => "scheduling.runtime.invalid-database-id",
            Self::HookDestinationIdCollision => "scheduling.runtime.hook-destination-id-collision",
            Self::RelativeOperatedPath(_) => "scheduling.runtime.relative-path",
            Self::Policy(_) => "scheduling.package.invalid-project",
            Self::PolicyUnreadable => "scheduling.package.unreadable-project",
            Self::Package(_) => "scheduling.package.invalid",
            Self::PackageDigest(_) => "scheduling.package.digest-mismatch",
            Self::PackageContents { .. } => "scheduling.package.unexpected-contents",
            Self::PolicyChanged => "scheduling.package.file-changed",
            Self::InvalidListener => "scheduling.runtime.invalid-listener",
            Self::InvalidMetricsListener(_) | Self::MetricsListenerSharesSocket(_) => {
                "scheduling.runtime.invalid-metrics-listener"
            }
            Self::InvalidOidcClaim { .. } | Self::AvailabilityScopeAlias { .. } => {
                "scheduling.runtime.invalid-oidc-claim"
            }
            Self::InvalidOperationalReadProfile { .. } => {
                "scheduling.runtime.invalid-operational-read-profile"
            }
            Self::InvalidBusyImportProfile => "scheduling.runtime.invalid-busy-import-profile",
            Self::MissingTaskGrantStatus => "scheduling.runtime.missing-task-grant-status",
            Self::InvalidTaskGrantStatus => "scheduling.runtime.invalid-task-grant-status",
            Self::InvalidDatabaseReference => "scheduling.runtime.invalid-database-reference",
            Self::InvalidAuditDestination(_) => "scheduling.runtime.invalid-audit",
            Self::InvalidDestinationUrl { .. } => "scheduling.runtime.invalid-destination-url",
            Self::ReminderDestinationOriginMismatch { .. } => {
                "scheduling.runtime.reminder-destination-origin-mismatch"
            }
            Self::HookDestinationInventoryMismatch => "scheduling.runtime.unbound-hook-destination",
            Self::DatabaseTransport(error) => error.code(),
            Self::Oidc | Self::OidcPolicy(_) => "scheduling.runtime-dependency.unavailable",
            Self::OidcJwksSecret { .. } | Self::CallContext(_) => {
                "scheduling.runtime.unreadable-jwks-secret"
            }
            Self::Issuer(diagnostic)
            | Self::HookDestination(diagnostic)
            | Self::ReminderTransport(diagnostic) => &diagnostic.code,
            Self::AllowedClientsRequired { .. } => "scheduling.runtime.allowed-clients-required",
            Self::InvalidIssuerSet { .. } => "scheduling.runtime.invalid-issuer-set",
        }
    }

    /// What the operator does to clear this refusal.
    #[must_use]
    pub fn suggested_action(&self) -> String {
        let action = match self {
            Self::Load(error) => return error.deciding_diagnostic().suggested_action.clone(),
            Self::Block(error) | Self::BindingSecret { error, .. } => block_finding(error).1,
            Self::InvalidApiVersion => {
                "Write apiVersion: id.registrystack.org/formats/scheduling/runtime/v1alpha1."
            }
            Self::InvalidKind => "Write kind: SchedulingRuntimeConfig.",
            Self::MissingIdentity => {
                "Add `identity: {databaseId: scheduling-production}` with a logical id chosen for this deployment."
            }
            Self::InvalidDatabaseId => {
                "Write identity.databaseId as at most 256 bytes without surrounding whitespace or control characters."
            }
            Self::HookDestinationIdCollision => {
                "Rename one hook destination identifier so the definitions remain distinct after separator normalization."
            }
            Self::RelativeOperatedPath(path) => {
                return format!("Write {path} as an absolute path.");
            }
            Self::Policy(_) => {
                "Correct scheduling.yaml as `schedulingctl check` reports, then rebuild the package with `schedulingctl package`."
            }
            Self::PolicyUnreadable
            | Self::Package(_)
            | Self::PackageContents { .. }
            | Self::PolicyChanged => REBUILD_PACKAGE,
            Self::PackageDigest(_) => {
                "Set package.expectedDigest to the digest `schedulingctl package` reported for the package at package.root, or remove it."
            }
            Self::InvalidListener => {
                "Bind to a loopback address under loopback-plaintext; under operator-controlled-upstream bind to a loopback or private address, or to the unspecified address only with networkExposure: container-private."
            }
            Self::InvalidMetricsListener(cause) | Self::MetricsListenerSharesSocket(cause) => {
                return cause.remedy("metricsListener.networkExposure");
            }
            Self::InvalidOidcClaim { .. } => {
                "Name a non-empty value, with explainScope distinct from readsScope, or remove the member to use its default."
            }
            Self::AvailabilityScopeAlias { .. } => {
                "Give availabilityScope a dedicated OAuth scope, or omit it to require readsScope for availability."
            }
            Self::InvalidOperationalReadProfile { .. } => {
                "Give each profile one distinct OAuth scope, bounded time limits, explicit service/location/resource permissions, and an explicit projection; never reuse readsScope or explainScope."
            }
            Self::InvalidBusyImportProfile => {
                "Give each busy import profile one unique sourceId, at least one explicit resource, bounded past/future/span/freshness limits, and a write scope distinct from read scopes."
            }
            Self::MissingTaskGrantStatus => {
                "Add taskGrantStatus listing the task authorities whose grant status Scheduling checks, or write taskGrantStatus: unchecked-final-fifteen-minutes to accept only a grant with at most fifteen minutes left, without a revocation check."
            }
            Self::InvalidTaskGrantStatus => {
                "Configure at most 32 distinct absolute source issuers with safe service/token URLs, non-empty client and assertion audience, an absolute status resource, one statusScope token, and a statusPath that starts with / and holds exactly one {grantId} segment, then retry."
            }
            Self::InvalidDatabaseReference => {
                "Write database.runtimeUrlRef and database.migrationUrlRef as secret references."
            }
            Self::InvalidAuditDestination(error) => audit_action(error),
            Self::InvalidDestinationUrl { .. } => {
                "Use an absolute URL with a fixed slash-separated path and omit user information, query, and fragment."
            }
            Self::ReminderDestinationOriginMismatch { .. } => {
                "Use the same scheme, host, and effective port as destinations.reminders.url."
            }
            Self::HookDestinationInventoryMismatch => {
                "Add a destinations.hooks entry for each destination scheduling.yaml hooks.*.handler.destinationId names."
            }
            Self::DatabaseTransport(error) => error.suggested_action(),
            Self::Oidc => {
                "Restore access to the configured OIDC issuer or mounted JWKS, then retry."
            }
            Self::OidcPolicy(_) => {
                "Correct the issuer or jwksSource.uri of the authentication.oidc.issuers entry as the refusal says, then retry."
            }
            Self::OidcJwksSecret { issuer, .. } => {
                return format!(
                    "Make the secret authentication.oidc.issuers.{issuer}.jwksSource.documentRef names readable and hold a JWKS document."
                );
            }
            Self::CallContext(_) => {
                "Make authentication.callContext.jwksSource.documentRef point to a readable public ES256 JWKS from Session."
            }
            Self::Issuer(diagnostic) | Self::HookDestination(diagnostic) | Self::ReminderTransport(diagnostic) => {
                return diagnostic.suggested_action.clone();
            }
            Self::AllowedClientsRequired { issuer } => {
                return format!(
                    "List every client identifier the entry {issuer} admits in authentication.oidc.issuers.{issuer}.allowedClients, then retry."
                );
            }
            Self::InvalidIssuerSet { .. } => {
                "Correct the issuer entries so that each names its own issuer and one caller kind rule, then retry."
            }
        };
        action.to_owned()
    }

    /// Whether this refusal is a rule the runtime file itself breaks, which
    /// an offline check reports at its position in the file. A refusal of
    /// the package, of an unreachable dependency, or one the shared loader
    /// already positioned is not.
    #[must_use]
    pub fn in_file(&self) -> bool {
        !matches!(
            self,
            Self::Load(_)
                | Self::Policy(_)
                | Self::PolicyUnreadable
                | Self::Package(_)
                | Self::PackageDigest(_)
                | Self::PackageContents { .. }
                | Self::PolicyChanged
                | Self::Oidc
                | Self::OidcPolicy(_)
                | Self::OidcJwksSecret { .. }
                | Self::CallContext(_)
        )
    }

    /// Whether a shared file check supplies the positioned form of this refusal.
    fn is_positioned_by_shared_check(&self) -> bool {
        matches!(
            self,
            Self::Issuer(_)
                | Self::HookDestination(_)
                | Self::ReminderTransport(_)
                | Self::InvalidDestinationUrl { .. }
                | Self::ReminderDestinationOriginMismatch { .. }
        )
    }
}

fn extra_files(extra: &[String]) -> String {
    if extra.is_empty() {
        String::new()
    } else {
        format!(", not {}", extra.join(", "))
    }
}

/// The member of the audit block an audit destination refusal concerns.
/// Scheduling names the retention member `retentionDays` (CFG-NAME-5), so
/// this and [`audit_message`] say so rather than repeat the shared text.
fn audit_field(error: &AuditDestinationError) -> &'static str {
    match error {
        AuditDestinationError::FileOnlyField {
            field: "rotateBytes",
        }
        | AuditDestinationError::RotateBytesOutOfRange { .. } => "audit.rotateBytes",
        AuditDestinationError::MissingRetainDays
        | AuditDestinationError::FileOnlyField {
            field: "retainDays",
        }
        | AuditDestinationError::RetainDaysOutOfRange { .. } => "audit.retentionDays",
        AuditDestinationError::InvalidProcessRole
        | AuditDestinationError::ProcessRoleOverlapsStream => "audit",
        _ => "audit.path",
    }
}

/// An audit destination refusal in Scheduling's own member names, without
/// the configured path.
fn audit_message(error: &AuditDestinationError) -> String {
    match error {
        AuditDestinationError::FileOnlyField { .. } => format!(
            "{} applies only when audit.destination is file",
            audit_field(error)
        ),
        AuditDestinationError::RetainDaysOutOfRange { maximum } => {
            format!("audit.retentionDays must be between 1 and {maximum}")
        }
        AuditDestinationError::PathNamesReservedCompanion {
            suffix, companion, ..
        } => format!(
            "audit.path names the {companion} of another audit stream: a file name ending in `{suffix}` is reserved for it"
        ),
        error => error.to_string(),
    }
}

fn audit_action(error: &AuditDestinationError) -> &'static str {
    match error {
        AuditDestinationError::MissingPath => {
            "Add audit.path, the absolute path of the active audit file, or set audit.destination: stdout."
        }
        AuditDestinationError::RelativePath | AuditDestinationError::InvalidPathComponent => {
            "Write audit.path as an absolute path without `.` or `..` segments."
        }
        AuditDestinationError::NoFileName
        | AuditDestinationError::FileNameTooLong { .. }
        | AuditDestinationError::PathNamesReservedCompanion { .. } => {
            "End audit.path in a file name within the bound, without a suffix the audit writer reserves."
        }
        AuditDestinationError::FileOnlyField { .. } => {
            "Remove the member, or set audit.destination: file."
        }
        AuditDestinationError::MissingRetainDays => {
            "Add audit.retentionDays (1 to 36500), or set audit.destination: stdout."
        }
        AuditDestinationError::RotateBytesOutOfRange { .. } => {
            "Write a value within the range the message names, or remove the member to use its default."
        }
        AuditDestinationError::RetainDaysOutOfRange { .. } => {
            "Write a value within the range the message names."
        }
        _ => "Correct the audit block as the message describes.",
    }
}

/// The code and fix of a shared block refusal.
fn block_finding(error: &ConfigBlockError) -> (&'static str, &'static str) {
    match error.kind() {
        ConfigBlockErrorKind::RelativePath => (
            "scheduling.runtime.relative-path",
            "Write the path as an absolute path without `.` or `..` segments.",
        ),
        ConfigBlockErrorKind::NoSecretProvider => (
            "scheduling.runtime.no-secret-provider",
            "Enable secretProviders.file, secretProviders.environment, or both.",
        ),
        ConfigBlockErrorKind::InvalidSecretReference => (
            "scheduling.runtime.invalid-secret-reference",
            "Write the reference as secret:env/NAME or secret:file/name.",
        ),
        ConfigBlockErrorKind::SecretProviderDisabled => (
            "scheduling.runtime.secret-provider-disabled",
            "Enable the provider the reference names under secretProviders, or reference an enabled one.",
        ),
        ConfigBlockErrorKind::Empty => (
            "scheduling.runtime.empty-value",
            "Give the member a value.",
        ),
        ConfigBlockErrorKind::InvalidDigest => (
            "scheduling.runtime.invalid-digest",
            "Write the sha256: digest `schedulingctl package` reported, or remove the member.",
        ),
        ConfigBlockErrorKind::InvalidUri => (
            "scheduling.runtime.invalid-uri",
            "Write an absolute https URL without credentials, query, or fragment.",
        ),
        ConfigBlockErrorKind::InvalidAudience => (
            "scheduling.runtime.invalid-audience",
            "Write the audience as non-empty text without control characters, within the bound the message names.",
        ),
        ConfigBlockErrorKind::InvalidAssertionIssuers => (
            "scheduling.runtime.invalid-assertion-issuers",
            "Keep assertionIssuers within the bounds the message names, with non-empty clients and issuers and no issuer repeated for one client.",
        ),
    }
}

/// Test support: whether the shared reader accepts `block`, written as one
/// block of the runtime file, as `T`.
#[cfg(test)]
pub(crate) fn reads_block<T: serde::de::DeserializeOwned>(block: &serde_json::Value) -> bool {
    use registry_platform_yaml::{EnvelopeRule, Expect, FormatSpec};
    const BLOCK: FormatSpec<'static> = FormatSpec {
        kind: "RuntimeBlock",
        envelope: EnvelopeRule::Exempt {
            reason: "one block of a runtime file",
        },
        removed_keys: &[],
    };
    registry_platform_yaml::decode_document::<T>(
        "block.yaml",
        block.to_string().as_bytes(),
        &Expect::one(&BLOCK),
    )
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source_busy::{MAX_BUSY_IMPORT_FRESHNESS_MINUTES, MAX_BUSY_IMPORT_SPAN_DAYS};
    use registry_platform_config::package::write_sum_file;
    use registry_platform_config::SUM_FILE;
    use registry_platform_config::{
        MAX_ASSERTION_ISSUERS_PER_CLIENT, MAX_ASSERTION_ISSUER_BYTES, MAX_ASSERTION_ISSUER_CLIENTS,
        MAX_ASSERTION_ISSUER_CLIENT_BYTES,
    };
    use registry_platform_oidc::is_access_token_typ_pair;

    impl RuntimeConfig {
        /// The one issuer entry the test documents declare.
        fn main_entry(&self) -> &IssuerConfig {
            self.issuer("main")
                .expect("the test document declares `main`")
        }
    }

    const POLICY: &str = r#"apiVersion: id.registrystack.org/formats/scheduling/project/v1alpha1
kind: SchedulingProject
project:
  id: registry-updates
  version: "1"
services:
  registry-update:
    label: Registry record update
offerings:
  registry-update-30:
    service: registry-update
    label: 30-minute counter update
    mode: exact-time
    location: north-counter
    because: A 30-minute update at an interchangeable station.
    exactTime:
      durationMinutes: 30
      bufferBeforeMinutes: 5
      bufferAfterMinutes: 5
      leadTimeMinutes: 120
      horizonDays: 60
      pool: update-stations
      startIncrementMinutes: 30
      maximumRecipients: 1
    cancellationCutoffMinutes: 240
holidaySets:
  office-holidays:
    revision: 1
    label: Public holidays observed by the registry office.
    dates: ["2026-12-25"]
openings:
  counter-hours:
    location: north-counter
    holidaySet: office-holidays
    weekdays: [mon, tue, wed, thu, fri]
    startTime: "09:00"
    endTime: "12:30"
    effectiveFrom: "2026-10-01"
    effectiveUntil: "2026-12-31"
    because: Counter opening hours reviewed by the office manager.
channels: [public, assisted]
holdPolicy:
  ttlMinutes: 5
  maximumPerCaller: 3
  because: Holds are short because counter capacity is scarce.
"#;

    const OBSERVER: &str = "hooks:
  appointment-observer:
    phase: after
    trigger: appointment.confirmed
    projection: []
    handler:
      type: url
      destinationId: appointment-events
";

    /// A temporary directory named by its canonical path: the loader refuses
    /// a runtime configuration reached through a symbolic link, and the
    /// system temporary directory is one on some platforms.
    fn canonical_tempdir() -> tempfile::TempDir {
        tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap()
    }

    fn write_policy(root: &Path) {
        package_policy(root, POLICY);
    }

    /// Write `policy` as the package's `scheduling.yaml` and list it in a
    /// fresh `SHA256SUMS`, as `schedulingctl package` does.
    fn package_policy(root: &Path, policy: &str) {
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(root.join(AUTHORED_POLICY_FILE), policy).unwrap();
        if root.join(SUM_FILE).exists() {
            std::fs::remove_file(root.join(SUM_FILE)).unwrap();
        }
        write_sum_file(root, None, &package_limits(), PACKAGE_COMMAND).unwrap();
    }

    fn operator_value(package: &Path, tls: &str) -> serde_json::Value {
        let root = package.parent().expect("package parent");
        serde_json::json!({
            "apiVersion": SCHEDULING_RUNTIME_API_VERSION,
            "kind": SCHEDULING_RUNTIME_KIND,
            "identity": {"databaseId": "scheduling-test"},
            "package": {"root": package},
            "listener": {"bind": "127.0.0.1:8105", "tlsTermination": tls},
            "secretProviders": {"file": {"root": root.join("secrets")}, "environment": {}},
            "database": {
                "runtimeUrlRef": "secret:env/RUNTIME",
                "migrationUrlRef": "secret:env/MIGRATION"
            },
            "authentication": {"oidc": {"issuers": {"main": {
                "issuer": "https://identity.example.test",
                "audience": "urn:example:scheduling",
                "allowedClients": ["scheduling-booking-agent"]
            }}}},
            "taskGrantStatus": "unchecked-final-fifteen-minutes",
            "audit": {"path": root.join("audit.ndjson"), "retentionDays": 90, "hashKeyRef": "secret:file/audit"},
            "destinations": {},
            "retention": {"receiptRetentionDays": 7}
        })
    }

    fn operator_document(package: &Path, tls: &str) -> String {
        serde_norway::to_string(&operator_value(package, tls)).unwrap()
    }

    fn write_operator(root: &Path, document: serde_json::Value) -> PathBuf {
        let operator = root.join("runtime.yaml");
        std::fs::write(&operator, serde_norway::to_string(&document).unwrap()).unwrap();
        operator
    }

    #[cfg(unix)]
    fn write_ownership_test_runtime(directory: &Path) -> PathBuf {
        let path = directory.join("runtime.yaml");
        std::fs::write(
            &path,
            format!(
                "apiVersion: {SCHEDULING_RUNTIME_API_VERSION}\nkind: {SCHEDULING_RUNTIME_KIND}\n"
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

        let directory = tempfile::tempdir().unwrap();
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

        let directory = tempfile::tempdir().unwrap();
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

        let directory = tempfile::tempdir().unwrap();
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

    fn parse_runtime(document: &serde_json::Value) -> Result<RuntimeConfig, RuntimeConfigError> {
        let text = serde_norway::to_string(document).unwrap();
        RuntimeConfig::loader(DEFAULT_POSTURE)
            .parse_str::<RuntimeConfig>(&text, |_| None)
            .map(|loaded| loaded.config)
            .map_err(RuntimeConfigError::Load)
    }

    /// A packaged development deployment: the package directory and the
    /// runtime document that serves it.
    fn development(root: &Path) -> (PathBuf, serde_json::Value) {
        let package = root.join("package");
        write_policy(&package);
        let document = operator_value(&package, "development-loopback");
        (package, document)
    }

    /// The code and pointer of a refusal, the pair an operator acts on.
    fn refusal(error: &RuntimeConfigError) -> (String, String) {
        (error.code().to_owned(), error.pointer())
    }

    #[test]
    fn default_posture_refuses_all_selected_development_settings() {
        let mut document = operator_value(Path::new("/placeholder/package"), "loopback-plaintext");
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

    #[test]
    fn runtime_reads_the_explicit_http_issuer_opt_in() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["authentication"]["oidc"]["issuers"]["main"]["issuer"] =
            serde_json::json!("http://identity.example.test");
        document["authentication"]["oidc"]["issuers"]["main"]["allowInsecureHttp"] =
            serde_json::json!(true);
        let declared = DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        };
        let text = serde_norway::to_string(&document).unwrap();
        let loaded = RuntimeConfig::loader(declared)
            .parse_str::<RuntimeConfig>(&text, |_| None)
            .expect("explicit HTTP issuer opt-in in development");
        assert_eq!(
            loaded.posture.ready_member()["developmentSettings"][0]["code"],
            "platform.posture.insecure-issuer-http"
        );
        let config = loaded.config;
        assert!(config.main_entry().core().provider.allow_insecure_http);
    }

    #[test]
    fn claim_owner_retention_accepts_its_own_bounded_window() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        for days in [1, 7, 365] {
            document["retention"]["claimOwnerRetentionDays"] = serde_json::json!(days);
            let config = parse_runtime(&document)
                .expect("the claim owner window is independent of receipts");
            assert_eq!(config.retention.claim_owner_retention_days, days);
            assert_eq!(config.retention.receipt_retention_days, 7);
        }
        for days in [0, 366] {
            document["retention"]["claimOwnerRetentionDays"] = serde_json::json!(days);
            let error =
                parse_runtime(&document).expect_err("the owner retention window is bounded");
            assert_eq!(error.code(), "config.out-of-range");
            assert_eq!(error.pointer(), "/retention/claimOwnerRetentionDays");
        }
    }

    #[test]
    fn an_empty_assertion_issuer_map_is_refused_at_its_pointer() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] =
            serde_json::json!({});
        let error = parse_runtime(&document).expect_err("an empty map is refused");
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/assertionIssuers"
        );
    }

    #[test]
    fn a_listed_client_with_no_assertion_issuers_is_refused_at_that_client() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] =
            serde_json::json!({"case-portal": []});
        let error = parse_runtime(&document).expect_err("an empty issuer list is refused");
        assert_eq!(error.code(), "config.invalid-value", "{error}");
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/main/assertionIssuers/case-portal"
        );
    }

    #[test]
    fn a_development_configuration_loads_and_exposes_its_defaults() {
        let root = canonical_tempdir();
        let (_, document) = development(root.path());
        let config = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect("configuration is accepted");
        assert_eq!(
            config.main_entry().core().scope_claim.get().as_str(),
            "scope"
        );
        assert_eq!(config.authentication.oidc.reads_scope, "scheduling:read");
        assert_eq!(
            config.authentication.oidc.explain_scope,
            "scheduling:explain"
        );
        assert!(config
            .authentication
            .oidc
            .appointment_read_profiles
            .is_empty());
        assert_eq!(config.retention.receipt_retention_days, 7);
        assert_eq!(config.retention.hook_payload_retention_days, 7);
        assert!(config.destinations.reminders.is_none());
        assert!(config.destinations.hooks.is_empty());
        let policy = config.load_policy().expect("policy loads").policy;
        assert_eq!(&*policy.project.id, "registry-updates");
    }

    #[test]
    fn an_operational_read_profile_is_explicit_and_does_not_reuse_catalogue_scope() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["authentication"]["oidc"]["appointmentReadProfiles"] = serde_json::json!({
            "north-desk": {
                "scope": "scheduling:appointments:north",
                "maximumPastDays": 7,
                "maximumFutureDays": 31,
                "maximumSpanDays": 1,
                "permissions": [{
                    "service": "registry-update",
                    "location": "north-counter",
                    "resources": {"type": "exact", "ids": ["station-1", "station-2"]}
                }],
                "projection": {
                    "fields": ["resource", "units"],
                    "externalReferenceProducts": ["casework"]
                }
            }
        });
        let config = parse_runtime(&document).expect("the explicit profile decodes");
        assert!(config.findings(None).iter().all(|finding| !matches!(
            finding,
            RuntimeConfigError::InvalidOperationalReadProfile { .. }
        )));

        document["authentication"]["oidc"]["appointmentReadProfiles"]["north-desk"]["scope"] =
            serde_json::json!("scheduling:read");
        let config = parse_runtime(&document).expect("the structurally valid profile decodes");
        let error = config
            .findings(None)
            .into_iter()
            .find(|finding| {
                matches!(
                    finding,
                    RuntimeConfigError::InvalidOperationalReadProfile { .. }
                )
            })
            .expect("catalogue scope reuse is refused");
        assert_eq!(
            refusal(&error),
            (
                "scheduling.runtime.invalid-operational-read-profile".to_owned(),
                "/authentication/oidc/appointmentReadProfiles/north-desk/scope".to_owned()
            )
        );
    }

    #[test]
    fn availability_scope_must_stay_disjoint_from_other_oidc_authority() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        let oidc = &mut document["authentication"]["oidc"];
        oidc["availabilityScope"] = serde_json::json!("scheduling:public-availability");
        oidc["appointmentReadProfiles"] = serde_json::json!({
            "north-desk": {
                "scope": "scheduling:appointments:north",
                "maximumPastDays": 7,
                "maximumFutureDays": 31,
                "maximumSpanDays": 1,
                "permissions": [{
                    "service": "registry-update",
                    "location": "north-counter",
                    "resources": {"type": "exact", "ids": ["station-1"]}
                }],
                "projection": {"fields": ["resource"]}
            }
        });
        oidc["busyImportProfiles"] = serde_json::json!({
            "staff-calendar": {
                "scope": "scheduling:busy:staff",
                "sourceId": "staff-calendar",
                "resources": ["staff-a"],
                "maximumPastDays": 7,
                "maximumFutureDays": 62,
                "maximumSpanDays": 31,
                "maximumFreshnessMinutes": 240
            }
        });
        let config = parse_runtime(&document).expect("the distinct availability scope decodes");
        let findings = config.findings(None);
        assert!(findings.is_empty(), "{findings:?}");

        for alias in [
            "scheduling:read",
            "scheduling:explain",
            "scheduling:appointments:north",
            "scheduling:busy:staff",
        ] {
            document["authentication"]["oidc"]["availabilityScope"] = serde_json::json!(alias);
            let config = parse_runtime(&document).expect("the scope token decodes");
            assert!(config.findings(None).iter().any(|finding| {
                finding.code() == "scheduling.runtime.invalid-oidc-claim"
                    && finding.pointer() == "/authentication/oidc/availabilityScope"
            }));
        }

        for invalid in [
            serde_json::Value::Null,
            serde_json::json!(""),
            serde_json::json!("a b"),
            serde_json::json!("scheduling:*"),
            serde_json::json!("x".repeat(129)),
        ] {
            document["authentication"]["oidc"]["availabilityScope"] = invalid;
            let error = parse_runtime(&document).expect_err("the value is not one scope token");
            assert_eq!(error.pointer(), "/authentication/oidc/availabilityScope");
        }
    }

    #[test]
    fn runtime_profile_map_keys_are_local_identifiers() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        for member in ["appointmentReadProfiles", "busyImportProfiles"] {
            let mut document = base.clone();
            document["authentication"]["oidc"][member] = serde_json::json!({"North Desk": {}});
            let error = parse_runtime(&document).expect_err("an invalid profile id was accepted");
            assert_eq!(
                refusal(&error),
                (
                    "config.invalid-value".to_owned(),
                    format!("/authentication/oidc/{member}/North Desk")
                )
            );
        }
    }

    #[test]
    fn operational_projection_fields_refuse_duplicates_at_the_repeated_item() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["authentication"]["oidc"]["appointmentReadProfiles"] = serde_json::json!({
            "north-desk": {
                "scope": "scheduling:appointments:north",
                "maximumPastDays": 7,
                "maximumFutureDays": 31,
                "maximumSpanDays": 1,
                "permissions": [{
                    "service": "registry-update",
                    "location": "north-counter",
                    "resources": {"type": "unrestricted"}
                }],
                "projection": {"fields": ["resource", "resource"]}
            }
        });
        let error = parse_runtime(&document).expect_err("a repeated projection field was accepted");
        assert_eq!(
            refusal(&error),
            (
                "config.duplicate-item".to_owned(),
                "/authentication/oidc/appointmentReadProfiles/north-desk/projection/fields/1"
                    .to_owned()
            )
        );
    }

    #[test]
    fn runtime_identifier_sets_refuse_duplicates_at_the_repeated_item() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());

        let mut exact_resources = base.clone();
        exact_resources["authentication"]["oidc"]["appointmentReadProfiles"] = serde_json::json!({
            "north-desk": {
                "scope": "scheduling:appointments:north",
                "maximumPastDays": 7,
                "maximumFutureDays": 31,
                "maximumSpanDays": 1,
                "permissions": [{
                    "service": "registry-update",
                    "location": "north-counter",
                    "resources": {"type": "exact", "ids": ["station-1", "station-1"]}
                }],
                "projection": {"fields": ["resource"]}
            }
        });
        let error = parse_runtime(&exact_resources)
            .expect_err("a repeated exact resource identifier was accepted");
        assert_eq!(
            refusal(&error),
            (
                "config.duplicate-item".to_owned(),
                "/authentication/oidc/appointmentReadProfiles/north-desk/permissions/0/resources/ids/1"
                    .to_owned()
            )
        );

        let mut reference_products = base.clone();
        reference_products["authentication"]["oidc"]["appointmentReadProfiles"] = serde_json::json!({
            "north-desk": {
                "scope": "scheduling:appointments:north",
                "maximumPastDays": 7,
                "maximumFutureDays": 31,
                "maximumSpanDays": 1,
                "permissions": [{
                    "service": "registry-update",
                    "location": "north-counter",
                    "resources": {"type": "unrestricted"}
                }],
                "projection": {
                    "fields": ["resource"],
                    "externalReferenceProducts": ["casework", "casework"]
                }
            }
        });
        let error = parse_runtime(&reference_products)
            .expect_err("a repeated external reference product was accepted");
        assert_eq!(
            refusal(&error),
            (
                "config.duplicate-item".to_owned(),
                "/authentication/oidc/appointmentReadProfiles/north-desk/projection/externalReferenceProducts/1"
                    .to_owned()
            )
        );

        let mut busy_resources = base;
        busy_resources["authentication"]["oidc"]["busyImportProfiles"] = serde_json::json!({
            "staff-calendar": {
                "scope": "scheduling:busy:staff",
                "sourceId": "staff-calendar",
                "resources": ["staff-a", "staff-a"],
                "maximumPastDays": 7,
                "maximumFutureDays": 62,
                "maximumSpanDays": 31,
                "maximumFreshnessMinutes": 240
            }
        });
        let error =
            parse_runtime(&busy_resources).expect_err("a repeated busy resource was accepted");
        assert_eq!(
            refusal(&error),
            (
                "config.duplicate-item".to_owned(),
                "/authentication/oidc/busyImportProfiles/staff-calendar/resources/1".to_owned()
            )
        );
    }

    #[test]
    fn busy_import_quantities_are_bounded_by_the_reader() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        let profile = serde_json::json!({
            "scope": "scheduling:busy:staff",
            "sourceId": "staff-calendar",
            "resources": ["staff-a"],
            "maximumPastDays": 7,
            "maximumFutureDays": 62,
            "maximumSpanDays": 31,
            "maximumFreshnessMinutes": 240
        });
        for (member, value) in [
            (
                "maximumPastDays",
                registry_scheduling_core::MAXIMUM_HORIZON_DAYS + 1,
            ),
            (
                "maximumFutureDays",
                registry_scheduling_core::MAXIMUM_HORIZON_DAYS + 1,
            ),
            ("maximumSpanDays", MAX_BUSY_IMPORT_SPAN_DAYS + 1),
            (
                "maximumFreshnessMinutes",
                MAX_BUSY_IMPORT_FRESHNESS_MINUTES + 1,
            ),
        ] {
            let mut document = base.clone();
            let mut refused = profile.clone();
            refused[member] = serde_json::json!(value);
            document["authentication"]["oidc"]["busyImportProfiles"] =
                serde_json::json!({"staff-calendar": refused});
            let error =
                parse_runtime(&document).expect_err("an out-of-range quantity was accepted");
            assert_eq!(error.code(), "config.out-of-range", "{member}: {error}");
            assert_eq!(
                error.pointer(),
                format!("/authentication/oidc/busyImportProfiles/staff-calendar/{member}")
            );
        }
        for member in ["maximumSpanDays", "maximumFreshnessMinutes"] {
            let mut document = base.clone();
            let mut refused = profile.clone();
            refused[member] = serde_json::json!(0);
            document["authentication"]["oidc"]["busyImportProfiles"] =
                serde_json::json!({"staff-calendar": refused});
            let error = parse_runtime(&document).expect_err("a zero lower bound was accepted");
            assert_eq!(error.code(), "config.out-of-range", "{member}: {error}");
        }
    }

    #[test]
    fn operational_resource_scope_keeps_unknown_member_positions() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["authentication"]["oidc"]["appointmentReadProfiles"] = serde_json::json!({
            "north-desk": {
                "scope": "scheduling:appointments:north",
                "maximumPastDays": 7,
                "maximumFutureDays": 31,
                "maximumSpanDays": 1,
                "permissions": [{
                    "service": "registry-update",
                    "location": "north-counter",
                    "resources": {"type": "unrestricted", "ids": ["station-1"]}
                }],
                "projection": {"fields": ["resource"]}
            }
        });
        let error = parse_runtime(&document).expect_err("an unknown variant member was accepted");
        assert_eq!(
            refusal(&error),
            (
                "config.unknown-key".to_owned(),
                "/authentication/oidc/appointmentReadProfiles/north-desk/permissions/0/resources/ids"
                    .to_owned()
            )
        );
    }

    #[test]
    fn listener_diagnostics_use_the_current_plaintext_value() {
        assert_eq!(
            stand_in_for("/listener/tlsTermination"),
            "loopback-plaintext"
        );
        assert!(RuntimeConfigError::InvalidListener
            .suggested_action()
            .contains("loopback-plaintext"));
    }

    #[test]
    fn offline_check_refuses_task_status_structures_before_activation() {
        let root = canonical_tempdir();
        let package = root.path().join("package");
        write_policy(&package);
        let status = serde_json::json!({
            "sourceIssuer":"https://casework.example.test/task-authority",
            "baseUrl":"https://casework.example.test",
            "tokenEndpoint":"https://identity.example.test/oauth2/token",
            "clientAssertionAudience":"https://identity.example.test",
            "clientId":"scheduling-task-status",
            "privateKeyRef":"secret:file/missing-status-key",
            "statusResource":"urn:example:casework",
            "caBundleRef":"secret:file/missing-root-ca"
        });
        for (field, value) in [
            ("sourceIssuer", "relative-issuer"),
            ("sourceIssuer", "https://user@casework.test"),
            ("sourceIssuer", "https://casework.test/#fragment"),
            ("baseUrl", "not-a-url"),
            ("baseUrl", "http://casework.test"),
            ("baseUrl", "https://user@casework.test"),
            ("baseUrl", "https://casework.test/#fragment"),
            ("tokenEndpoint", "not-a-url"),
            ("tokenEndpoint", "http://identity.test/token"),
            ("tokenEndpoint", "https://user@identity.test/token"),
            ("tokenEndpoint", "https://identity.test/token#fragment"),
            ("clientId", ""),
            ("clientId", "  "),
            ("clientAssertionAudience", ""),
            ("statusResource", "relative-resource"),
            ("statusScope", "two scopes"),
            ("statusPath", "/v1/task-grants/status"),
            ("statusPath", "relative/{grantId}"),
        ] {
            let mut entry = status.clone();
            entry[field] = serde_json::json!(value);
            let mut document = operator_value(&package, "development-loopback");
            document["taskGrantStatus"] = serde_json::json!([entry]);
            let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
                .expect_err(&format!("offline check must refuse {field}"));
            assert!(error.pointer().starts_with("/taskGrantStatus"), "{error:?}");
            if !value.trim().is_empty() {
                assert!(
                    !error.to_string().contains(value),
                    "diagnostic must not echo refused configuration"
                );
            }
        }
        for count in [2, 33] {
            let mut document = operator_value(&package, "development-loopback");
            let entries: Vec<_> = (0..count)
                .map(|index| {
                    let mut entry = status.clone();
                    if count == 33 {
                        entry["sourceIssuer"] =
                            serde_json::json!(format!("urn:casework:source:{index}"));
                    }
                    entry
                })
                .collect();
            document["taskGrantStatus"] = serde_json::json!(entries);
            assert_eq!(
                RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
                    .unwrap_err()
                    .pointer(),
                "/taskGrantStatus"
            );
        }
        assert!(
            !root.path().join("secrets").exists(),
            "offline checks never resolve the missing signer or CA"
        );
    }

    #[test]
    fn offline_check_accepts_bounded_status_registry_without_secrets_or_network() {
        let root = canonical_tempdir();
        let package = root.path().join("package");
        write_policy(&package);
        let mut document = operator_value(&package, "development-loopback");
        document["taskGrantStatus"] = serde_json::json!((0..32)
            .map(|index| serde_json::json!({
                "sourceIssuer":format!("urn:casework:source:{index}"),
                "baseUrl":"https://nonexistent-status.invalid/path",
                "tokenEndpoint":"http://127.0.0.1:1/oauth2/token",
                "clientAssertionAudience":"urn:identity:test",
                "clientId":"scheduling-task-status",
                "privateKeyRef":"secret:file/missing-status-key",
                "statusResource":"urn:example:casework",
                "caBundleRef":"secret:file/missing-root-ca"
            }))
            .collect::<Vec<_>>());
        let config =
            RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE).unwrap();
        assert_eq!(config.task_grant_status_authorities().len(), 32);
        assert!(!root.path().join("secrets").exists());
    }

    #[test]
    fn cfg_check_1_status_structure_is_positioned_without_package_or_secrets() {
        let root = canonical_tempdir();
        let mut document =
            operator_value(&root.path().join("missing-package"), "development-loopback");
        document["taskGrantStatus"] = serde_json::json!([{
            "sourceIssuer": "relative-issuer",
            "baseUrl": "https://status.invalid",
            "tokenEndpoint": "https://identity.invalid/token",
            "clientAssertionAudience": "urn:identity:test",
            "clientId": "status-client",
            "privateKeyRef": "secret:file/missing-status-key",
            "statusResource": "urn:casework:test"
        }]);
        let path = write_operator(root.path(), document);
        let check = check_runtime(&path, None, false, DEFAULT_POSTURE);
        assert!(!check.unavailable);
        let [diagnostic] = check.diagnostics.as_slice() else {
            panic!("one positioned status finding: {:?}", check.diagnostics);
        };
        assert_eq!(
            diagnostic.code,
            "scheduling.runtime.invalid-task-grant-status"
        );
        assert_eq!(diagnostic.path, "/taskGrantStatus");
        assert!(diagnostic.source.as_ref().unwrap().line.is_some());
        assert!(!diagnostic.message.contains("relative-issuer"));
        assert!(!root.path().join("missing-package").exists());
        assert!(!root.path().join("secrets").exists());
    }

    /// The offline check runs the shared hook destination check, so it
    /// refuses at the destination's own URL what activation refuses.
    #[test]
    fn the_offline_check_refuses_what_hook_activation_refuses() {
        let found = |url: &str| {
            let root = canonical_tempdir();
            let mut document =
                operator_value(&root.path().join("missing-package"), "development-loopback");
            document["destinations"]["hooks"] = serde_json::json!({"appointment-events": {
                "url": url,
                "hmacSha256KeyRef": "secret:file/hook"
            }});
            let path = write_operator(root.path(), document);
            check_runtime(&path, None, false, DEFAULT_POSTURE)
                .diagnostics
                .iter()
                .map(|d| format!("{} {}", d.code, d.path))
                .collect::<Vec<_>>()
        };
        for refused in [
            "https://localhost.:9443/hooks",
            "https://receiver.localhost:9443/hooks",
        ] {
            assert_eq!(
                found(refused),
                ["config.invalid-value /destinations/hooks/appointment-events/url"],
                "{refused}"
            );
        }
        for admitted in [
            "https://localhost:9443/hooks",
            "https://127.0.0.1:9443/hooks",
            "https://[::1]:9443/hooks",
        ] {
            assert_eq!(found(admitted), Vec::<String>::new(), "{admitted}");
        }
    }

    /// Startup names the code and the pointer the offline check reports for
    /// the same runtime document. Activation independently uses that refusal
    /// when a decoded destination cannot be prepared.
    #[test]
    fn startup_reports_the_hook_refusal_the_offline_check_reports() {
        const URL: &str = "/destinations/hooks/appointment-events/url";
        let mut documents = Vec::new();
        for (id, url, expected) in [
            (
                "appointment-events",
                "https://localhost.:9443/hooks",
                Some(("config.invalid-value", URL)),
            ),
            (
                "appointment-events",
                "https://localhost:0/hooks",
                Some(("config.invalid-value", URL)),
            ),
            (
                "appointment-events",
                "https://receiver.localhost:9443/hooks",
                Some(("config.invalid-value", URL)),
            ),
            (
                "appointment-events",
                "ftp://receiver.example.test/hooks",
                None,
            ),
            (
                "a/b~c",
                "https://events.example.test/hooks",
                Some(("config.invalid-value", "/destinations/hooks/a~1b~0c")),
            ),
        ] {
            let hooks = serde_json::json!({id: {
                "url": url,
                "hmacSha256KeyRef": "secret:file/hook"
            }});
            let expected = expected.map(|(code, pointer)| vec![format!("{code} {pointer}")]);
            documents.push((hooks, expected));
        }
        for (hooks, expected) in documents {
            let root = canonical_tempdir();
            let mut document =
                operator_value(&root.path().join("missing-package"), "development-loopback");
            document["destinations"]["hooks"] = hooks.clone();
            let path = write_operator(root.path(), document.clone());
            let offline = check_runtime(&path, None, false, DEFAULT_POSTURE)
                .diagnostics
                .iter()
                .map(|d| format!("{} {}", d.code, d.path))
                .collect::<Vec<_>>();
            assert!(!offline.is_empty(), "{hooks}");
            if let Some(expected) = expected {
                assert_eq!(offline, expected, "{hooks}");
            }
            assert_eq!(hook_activation_refusal(&document), offline, "{hooks}");
        }
    }

    /// The reader's refusals, or the code and pointer of the hook activation refusal.
    fn hook_activation_refusal(document: &serde_json::Value) -> Vec<String> {
        let config = match parse_runtime(document) {
            Ok(config) => config,
            Err(RuntimeConfigError::Load(error)) => {
                return error
                    .diagnostics()
                    .iter()
                    .map(|diagnostic| format!("{} {}", diagnostic.code, diagnostic.path))
                    .collect();
            }
            Err(other) => panic!("an unexpected load refusal: {other}"),
        };
        let secrets = registry_platform_config::SecretResolver::new(
            [registry_platform_config::SecretProvider::Environment],
            "/",
        )
        .expect("the test secret resolver");
        let error = crate::hooks::activate_destinations(
            &std::collections::BTreeSet::new(),
            &config.destinations.hooks,
            &secrets,
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        )
        .map(drop)
        .expect_err("startup refuses the destination");
        match (error.code(), error.pointer()) {
            (Some(code), Some(pointer)) => vec![format!("{code} {pointer}")],
            _ => panic!("an unpositioned activation refusal: {error}"),
        }
    }

    #[test]
    fn cfg_check_1_deferred_status_values_leave_unrelated_rules_checked() {
        let root = canonical_tempdir();
        let mut document =
            operator_value(&root.path().join("missing-package"), "development-loopback");
        document["identity"]["databaseId"] = serde_json::json!(" padded ");
        document["taskGrantStatus"] = serde_json::json!([{
            "sourceIssuer": "${SCHEDULING_STATUS_CHECK_UNSET_SOURCE}",
            "baseUrl": "${SCHEDULING_STATUS_CHECK_UNSET_BASE}",
            "tokenEndpoint": "${SCHEDULING_STATUS_CHECK_UNSET_TOKEN}",
            "clientAssertionAudience": "${SCHEDULING_STATUS_CHECK_UNSET_AUDIENCE}",
            "clientId": "status-client",
            "privateKeyRef": "secret:file/missing-status-key",
            "statusResource": "${SCHEDULING_STATUS_CHECK_UNSET_RESOURCE}",
            "statusScope": "${SCHEDULING_STATUS_CHECK_UNSET_SCOPE}",
            "statusPath": "${SCHEDULING_STATUS_CHECK_UNSET_PATH}"
        }]);
        let path = write_operator(root.path(), document);
        let check = check_runtime(&path, None, false, DEFAULT_POSTURE);
        let found: Vec<_> = check
            .diagnostics
            .iter()
            .map(|d| (d.code.as_str(), d.path.as_str()))
            .collect();
        assert_eq!(
            found,
            [(
                "scheduling.runtime.invalid-database-id",
                "/identity/databaseId"
            )]
        );
        assert!(!root.path().join("secrets").exists());
    }

    #[test]
    fn a_task_grant_status_authority_loads_with_literal_secret_references() {
        let root = canonical_tempdir();
        let package = root.path().join("package");
        write_policy(&package);
        let mut document = operator_value(&package, "development-loopback");
        document["taskGrantStatus"] = serde_json::json!([{
            "sourceIssuer": "https://casework.example.test/task-authority",
            "baseUrl": "https://casework.example.test",
            "tokenEndpoint": "https://identity.example.test/oauth2/token",
            "clientAssertionAudience": "https://identity.example.test",
            "clientId": "scheduling-task-status",
            "privateKeyRef": "secret:file/task-status-private-jwk",
            "statusResource": "urn:example:casework",
            "caBundleRef": "secret:file/institution-root-ca"
        }]);
        let config = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect("the status authority configuration is accepted");
        assert_eq!(config.task_grant_status_authorities().len(), 1);
        let status = &config.task_grant_status_authorities()[0];
        assert_eq!(
            status.source_issuer.as_str(),
            "https://casework.example.test/task-authority"
        );
        assert_eq!(
            status.private_key_ref.as_str(),
            "secret:file/task-status-private-jwk"
        );
        assert_eq!(
            status.ca_bundle_ref.as_ref().map(SecretReference::as_str),
            Some("secret:file/institution-root-ca")
        );
    }

    #[test]
    fn status_scope_and_path_default_to_casework_and_accept_operator_values() {
        let root = canonical_tempdir();
        let package = root.path().join("package");
        write_policy(&package);
        let status = serde_json::json!({
            "sourceIssuer": "https://casework.example.test/task-authority",
            "baseUrl": "https://casework.example.test",
            "tokenEndpoint": "https://identity.example.test/oauth2/token",
            "clientAssertionAudience": "https://identity.example.test",
            "clientId": "scheduling-task-status",
            "privateKeyRef": "secret:file/task-status-private-jwk",
            "statusResource": "urn:example:casework"
        });
        let load = |entry: serde_json::Value| {
            let mut document = operator_value(&package, "development-loopback");
            document["taskGrantStatus"] = serde_json::json!([entry]);
            RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
                .expect("the status authority configuration is accepted")
        };

        let defaults = load(status.clone());
        let status_config = &defaults.task_grant_status_authorities()[0];
        assert_eq!(
            status_config.status_scope.as_str(),
            "casework:grants:status"
        );
        assert_eq!(
            status_config.status_path,
            "/v1/task-grants/{grantId}/status"
        );

        let mut entry = status;
        entry["statusScope"] = serde_json::json!("grants:status");
        entry["statusPath"] = serde_json::json!("/api/grants/{grantId}");
        let configured = load(entry);
        let status_config = &configured.task_grant_status_authorities()[0];
        assert_eq!(status_config.status_scope.as_str(), "grants:status");
        assert_eq!(status_config.status_path, "/api/grants/{grantId}");
    }

    #[test]
    fn a_missing_identity_block_is_refused_with_the_key_to_add() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document.as_object_mut().unwrap().remove("identity");
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect_err("a configuration without identity is refused");
        assert_eq!(
            refusal(&error),
            (
                "scheduling.runtime.missing-identity".to_owned(),
                "/identity".to_owned()
            )
        );
        assert!(
            error.suggested_action().contains("identity: {databaseId:"),
            "{error}"
        );
    }

    #[test]
    fn a_missing_task_grant_status_is_refused_naming_both_choices() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document.as_object_mut().unwrap().remove("taskGrantStatus");
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect_err("a configuration without taskGrantStatus is refused");
        assert_eq!(
            refusal(&error),
            (
                "scheduling.runtime.missing-task-grant-status".to_owned(),
                "/taskGrantStatus".to_owned()
            )
        );
        let action = error.suggested_action();
        assert!(action.contains("listing the task authorities"), "{action}");
        assert!(
            action.contains("taskGrantStatus: unchecked-final-fifteen-minutes"),
            "{action}"
        );
        assert!(action.contains("without a revocation check"), "{action}");
    }

    #[test]
    fn cfg_check_1_a_missing_task_grant_status_is_located_at_the_file() {
        let root = canonical_tempdir();
        let mut document = operator_value(&root.path().join("package"), "development-loopback");
        document.as_object_mut().unwrap().remove("taskGrantStatus");
        let path = write_operator(root.path(), document);
        let check = check_runtime(&path, None, false, DEFAULT_POSTURE);
        let [diagnostic] = check.diagnostics.as_slice() else {
            panic!("one missing-member finding: {:?}", check.diagnostics);
        };
        assert_eq!(
            diagnostic.code,
            "scheduling.runtime.missing-task-grant-status"
        );
        assert_eq!(diagnostic.path, "/taskGrantStatus");
        assert_eq!(diagnostic.source.as_ref().unwrap().line, Some(1));
        let action = &diagnostic.suggested_action;
        assert!(
            action.contains("unchecked-final-fifteen-minutes"),
            "{action}"
        );
    }

    #[test]
    fn an_empty_or_unknown_task_grant_status_is_refused_naming_both_choices() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        for value in [
            serde_json::json!([]),
            serde_json::json!("unchecked"),
            serde_json::json!("unrestricted"),
            serde_json::json!("Unchecked-Final-Fifteen-Minutes"),
        ] {
            let mut document = base.clone();
            document["taskGrantStatus"] = value.clone();
            let error = parse_runtime(&document)
                .expect_err(&format!("taskGrantStatus: {value} is refused"));
            assert_eq!(error.pointer(), "/taskGrantStatus", "{value}: {error}");
            assert_eq!(error.code(), "config.invalid-value", "{value}: {error}");
            assert!(
                error.to_string().contains(
                    "unchecked-final-fifteen-minutes, or a list of at least one task authority"
                ),
                "{value}: {error}"
            );
            let action = error.suggested_action();
            assert!(action.contains("List the task authorities"), "{action}");
            assert!(
                action.contains("write unchecked-final-fifteen-minutes"),
                "{action}"
            );
        }
    }

    #[test]
    fn the_unchecked_keyword_selects_the_offline_path() {
        let root = canonical_tempdir();
        let (_, document) = development(root.path());
        let config = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect("the keyword is accepted");
        assert_eq!(
            config.task_grant_status,
            Some(TaskGrantStatus::UncheckedFinalFifteenMinutes)
        );
        assert!(config.task_grant_status_authorities().is_empty());
    }

    #[test]
    fn identity_database_id_is_a_bounded_trimmed_printable_value() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        let load = |database_id: serde_json::Value| {
            let mut document = base.clone();
            document["identity"] = serde_json::json!({"databaseId": database_id});
            RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
        };
        let config = load(serde_json::json!("scheduling-production")).expect("valid id");
        assert_eq!(config.database_id(), "scheduling-production");
        load(serde_json::json!("x".repeat(MAX_DATABASE_ID_BYTES)))
            .expect("the bound itself is accepted");
        for invalid in [
            "   ".to_owned(),
            " scheduling-production".to_owned(),
            "scheduling-production ".to_owned(),
            "scheduling\nproduction".to_owned(),
            "x".repeat(MAX_DATABASE_ID_BYTES + 1),
        ] {
            let error = load(serde_json::json!(invalid)).expect_err("invalid id is refused");
            assert_eq!(
                refusal(&error),
                (
                    "scheduling.runtime.invalid-database-id".to_owned(),
                    "/identity/databaseId".to_owned()
                ),
                "{invalid:?}"
            );
        }
        let mut document = base.clone();
        document["identity"]["extra"] = serde_json::json!("value");
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect_err("identity refuses an unknown key");
        assert_eq!(
            refusal(&error),
            (
                "config.unknown-key".to_owned(),
                "/identity/extra".to_owned()
            )
        );
    }

    #[test]
    fn the_audit_block_takes_a_file_or_stdout_destination() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        let audit_file = root.path().join("audit.ndjson");
        let load = |audit: serde_json::Value| {
            let mut document = base.clone();
            document["audit"] = audit;
            RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
        };

        let config = load(serde_json::json!({
            "path": audit_file,
            "hashKeyRef": "secret:file/audit",
            "rotateBytes": MIN_AUDIT_ROTATE_BYTES,
            "retentionDays": MAX_AUDIT_RETAIN_DAYS,
        }))
        .expect("a file destination is the default");
        assert!(matches!(
            config.audit.destination(),
            Ok(AuditDestination::File(_))
        ));
        let config = load(serde_json::json!({
            "destination": "stdout",
            "hashKeyRef": "secret:file/audit",
        }))
        .expect("a stdout destination takes no path");
        assert!(matches!(
            config.audit.destination(),
            Ok(AuditDestination::Stdout)
        ));

        for (audit, code, pointer) in [
            (
                serde_json::json!({"destination": "stdout", "path": audit_file}),
                "scheduling.runtime.invalid-audit",
                "/audit/path",
            ),
            (
                serde_json::json!({"destination": "stdout", "rotateBytes": MIN_AUDIT_ROTATE_BYTES}),
                "scheduling.runtime.invalid-audit",
                "/audit/rotateBytes",
            ),
            (
                serde_json::json!({"destination": "stdout", "retentionDays": 30}),
                "scheduling.runtime.invalid-audit",
                "/audit/retentionDays",
            ),
            (
                serde_json::json!({"destination": "file"}),
                "scheduling.runtime.invalid-audit",
                "/audit/path",
            ),
            (
                serde_json::json!({"path": audit_file}),
                "scheduling.runtime.invalid-audit",
                "/audit/retentionDays",
            ),
            (
                serde_json::json!({"path": "audit.ndjson", "retentionDays": 90}),
                "scheduling.runtime.relative-path",
                "/audit/path",
            ),
            (
                serde_json::json!({"path": audit_file, "retentionDays": 90, "rotateBytes": 1024}),
                "config.out-of-range",
                "/audit/rotateBytes",
            ),
            (
                serde_json::json!({"path": audit_file, "retentionDays": MAX_AUDIT_RETAIN_DAYS + 1}),
                "config.out-of-range",
                "/audit/retentionDays",
            ),
            (
                serde_json::json!({"path": audit_file, "retentionDays": 0}),
                "config.out-of-range",
                "/audit/retentionDays",
            ),
        ] {
            let mut audit = audit;
            audit["hashKeyRef"] = serde_json::json!("secret:file/audit");
            let error = load(audit.clone()).expect_err("the audit block is refused");
            assert_eq!(
                refusal(&error),
                (code.to_owned(), pointer.to_owned()),
                "{audit}: {error}"
            );
            assert!(!error.suggested_action().is_empty(), "{audit}");
        }

        // Scheduling's audit refusals name its own member, retentionDays.
        let error = load(serde_json::json!({
            "destination": "stdout",
            "retentionDays": 30,
            "hashKeyRef": "secret:file/audit",
        }))
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "audit.retentionDays applies only when audit.destination is file"
        );
    }

    #[test]
    fn a_removed_runtime_key_names_the_key_that_replaced_it() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        for (member, value, pointer, replacement) in [
            (
                "audit",
                "retainDays",
                "/audit/retainDays",
                "audit.retentionDays",
            ),
            (
                "retention",
                "attemptReceiptDays",
                "/retention/attemptReceiptDays",
                "retention.receiptRetentionDays",
            ),
            (
                "retention",
                "attemptReceiptRetentionDays",
                "/retention/attemptReceiptRetentionDays",
                "retention.receiptRetentionDays",
            ),
            (
                "retention",
                "hookPayloadDays",
                "/retention/hookPayloadDays",
                "retention.hookPayloadRetentionDays",
            ),
        ] {
            let mut document = base.clone();
            document[member][value] = serde_json::json!(7);
            let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
                .unwrap_err();
            assert_eq!(
                refusal(&error),
                ("config.removed-key".to_owned(), pointer.to_owned())
            );
            assert!(
                error.suggested_action().contains(replacement),
                "{}",
                error.suggested_action()
            );
        }
    }

    #[test]
    fn a_task_status_casework_resource_is_refused_naming_status_resource() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["taskGrantStatus"] = serde_json::json!([{
            "sourceIssuer": "https://casework.example.test/task-authority",
            "baseUrl": "https://casework.example.test",
            "tokenEndpoint": "https://identity.example.test/oauth2/token",
            "clientAssertionAudience": "https://identity.example.test",
            "clientId": "scheduling-task-status",
            "privateKeyRef": "secret:file/missing-status-key",
            "caseworkResource": "urn:example:casework"
        }]);
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .unwrap_err();
        assert_eq!(
            refusal(&error),
            (
                "config.removed-key".to_owned(),
                "/taskGrantStatus/0/caseworkResource".to_owned()
            )
        );
        assert!(
            error.suggested_action().contains("statusResource"),
            "{}",
            error.suggested_action()
        );
    }

    #[test]
    fn a_retired_runtime_api_version_names_its_replacement() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["apiVersion"] = serde_json::json!(RETIRED_SCHEDULING_RUNTIME_API_VERSION);
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .unwrap_err();
        assert_eq!(
            refusal(&error),
            (
                "config.retired-api-version".to_owned(),
                "/apiVersion".to_owned()
            )
        );
        assert!(
            error
                .suggested_action()
                .contains(SCHEDULING_RUNTIME_API_VERSION),
            "{}",
            error.suggested_action()
        );
    }

    #[test]
    fn one_verified_load_supplies_the_policy_and_its_package_identity() {
        let root = canonical_tempdir();
        let package = root.path().join("package");
        write_policy(&package);
        let operator = write_operator(
            root.path(),
            operator_value(&package, "operator-controlled-upstream"),
        );
        let config =
            RuntimeConfig::load(&operator, DEFAULT_POSTURE).expect("configuration is accepted");

        let loaded = config
            .load_policy()
            .expect("policy and package load together");
        assert_eq!(&*loaded.policy.project.id, "registry-updates");
        assert_eq!(
            loaded.package_digest,
            sha256_uri(&std::fs::read(package.join(SUM_FILE)).unwrap())
        );
    }

    #[test]
    fn every_listener_mode_verifies_the_package_without_a_pin() {
        for tls in ["development-loopback", "operator-controlled-upstream"] {
            let root = canonical_tempdir();
            let package = root.path().join("package");
            write_policy(&package);
            let operator = write_operator(root.path(), operator_value(&package, tls));
            let config =
                RuntimeConfig::load(&operator, DEFAULT_POSTURE).expect("the package is admitted");
            assert_eq!(
                config.package_digest().unwrap(),
                sha256_uri(&std::fs::read(package.join(SUM_FILE)).unwrap())
            );

            let refused = |named: &str| {
                let error = RuntimeConfig::load(&operator, DEFAULT_POSTURE).unwrap_err();
                let message = error.to_string();
                assert_eq!(error.pointer(), "/package/root", "{tls}: {message}");
                assert!(!error.in_file(), "{tls}: {message}");
                assert!(message.contains(named), "{tls}: {message}");
                assert!(message.contains(PACKAGE_COMMAND), "{tls}: {message}");
                assert!(
                    error.suggested_action().contains(PACKAGE_COMMAND),
                    "{tls}: {message}"
                );
            };

            let policy = package.join(AUTHORED_POLICY_FILE);
            std::fs::write(&policy, format!("{POLICY}# changed\n")).unwrap();
            refused("changed: scheduling.yaml");
            std::fs::write(&policy, POLICY).unwrap();

            std::fs::write(package.join("notes.txt"), "stale\n").unwrap();
            refused("extra: notes.txt");
            std::fs::remove_file(package.join("notes.txt")).unwrap();

            std::fs::remove_file(&policy).unwrap();
            refused("missing: scheduling.yaml");
            std::fs::write(&policy, POLICY).unwrap();
            RuntimeConfig::load(&operator, DEFAULT_POSTURE)
                .expect("the restored package is admitted");

            // No unlisted file name is read as a manifest: a JSON manifest
            // beside the policy is one more extra file.
            std::fs::write(package.join("scheduling.package.json"), "{}").unwrap();
            refused("extra: scheduling.package.json");
            assert_eq!(
                RuntimeConfig::load(&operator, DEFAULT_POSTURE)
                    .unwrap_err()
                    .code(),
                "scheduling.package.invalid"
            );
            std::fs::remove_file(package.join("scheduling.package.json")).unwrap();

            std::fs::remove_file(package.join(SUM_FILE)).unwrap();
            refused("has no SHA256SUMS");
        }
    }

    #[test]
    fn scopes_retention_and_destinations_are_refused_at_their_member() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        let hook = |extra: serde_json::Value| {
            let mut binding = serde_json::json!({
                "url": "https://events.example.test/scheduling",
                "hmacSha256KeyRef": "secret:file/hook-key"
            });
            binding
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::json!({"hooks": {"appointment-events": binding}})
        };
        for (member, patch, code, pointer) in [
            (
                "oidc",
                serde_json::json!({"explainScope": "scheduling:read"}),
                "scheduling.runtime.invalid-oidc-claim",
                "/authentication/oidc/explainScope",
            ),
            (
                "issuer",
                serde_json::json!({"scopeClaim": ""}),
                "config.invalid-value",
                "/authentication/oidc/issuers/main/scopeClaim",
            ),
            (
                "retention",
                serde_json::json!({"receiptRetentionDays": 0}),
                "config.out-of-range",
                "/retention/receiptRetentionDays",
            ),
            (
                "retention",
                serde_json::json!({"receiptRetentionDays": 366}),
                "config.out-of-range",
                "/retention/receiptRetentionDays",
            ),
            (
                "retention",
                serde_json::json!({"hookPayloadRetentionDays": 0}),
                "config.out-of-range",
                "/retention/hookPayloadRetentionDays",
            ),
            (
                "retention",
                serde_json::json!({"hookPayloadRetentionDays": MAX_HOOK_PAYLOAD_RETENTION_DAYS + 1}),
                "config.out-of-range",
                "/retention/hookPayloadRetentionDays",
            ),
            (
                "destinations",
                serde_json::json!({"reminders": {"url": "not-a-url", "hmacSha256KeyRef": "secret:file/reminder"}}),
                "config.invalid-value",
                "/destinations/reminders/url",
            ),
            (
                "destinations",
                serde_json::json!({"reminders": {"url": "https://reminders.example.test/due?all=1", "hmacSha256KeyRef": "secret:file/reminder"}}),
                "scheduling.runtime.invalid-destination-url",
                "/destinations/reminders/url",
            ),
            (
                "destinations",
                serde_json::json!({"reminders": {"url": "http://reminders.example.test/due", "hmacSha256KeyRef": "secret:file/reminder"}}),
                "platform.destination.private-network-not-declared",
                "/destinations/reminders/url",
            ),
            (
                "destinations",
                serde_json::json!({"hooks": {"Appointment-Events": {
                    "url": "https://events.example.test/scheduling",
                    "hmacSha256KeyRef": "secret:file/hook-key"
                }}}),
                "config.invalid-value",
                "/destinations/hooks/Appointment-Events",
            ),
            (
                "destinations",
                hook(serde_json::json!({"maximumAttempts": MAX_HOOK_ATTEMPTS + 1})),
                "config.out-of-range",
                "/destinations/hooks/appointment-events/maximumAttempts",
            ),
            (
                "destinations",
                hook(serde_json::json!({"maximumAttempts": 0})),
                "config.out-of-range",
                "/destinations/hooks/appointment-events/maximumAttempts",
            ),
            (
                "destinations",
                hook(serde_json::json!({
                    "attemptTimeoutMilliseconds": MIN_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS - 1
                })),
                "config.out-of-range",
                "/destinations/hooks/appointment-events/attemptTimeoutMilliseconds",
            ),
            (
                "destinations",
                hook(serde_json::json!({"url": "https://events.example.test/hook#fragment"})),
                "config.invalid-value",
                "/destinations/hooks/appointment-events/url",
            ),
        ] {
            let mut document = base.clone();
            if member == "oidc" {
                document["authentication"]["oidc"]
                    .as_object_mut()
                    .unwrap()
                    .extend(patch.as_object().unwrap().clone());
            } else if member == "issuer" {
                document["authentication"]["oidc"]["issuers"]["main"]
                    .as_object_mut()
                    .unwrap()
                    .extend(patch.as_object().unwrap().clone());
            } else {
                document[member] = patch.clone();
            }
            let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
                .expect_err("the member is refused");
            assert_eq!(
                refusal(&error),
                (code.to_owned(), pointer.to_owned()),
                "{patch}: {error}"
            );
        }
    }

    #[test]
    fn a_reminder_destination_without_a_key_is_refused_with_its_fix() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["destinations"]["reminders"] = serde_json::json!({
            "url": "https://events.example.test/due"
        });
        let error = parse_runtime(&document).expect_err("a signing key is required");
        assert_eq!(error.code(), "config.missing-key");
        assert!(
            error.suggested_action().contains("hmacSha256KeyRef"),
            "{error}"
        );
    }

    #[test]
    fn a_reminder_bearer_token_names_its_replacement() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["destinations"]["reminders"] = serde_json::json!({
            "url": "https://events.example.test/due",
            "bearerTokenRef": "secret:file/bearer"
        });
        let error = parse_runtime(&document).expect_err("bearer authentication was removed");
        assert!(
            error.suggested_action().contains("Standard Webhooks"),
            "{error}"
        );
    }

    #[test]
    fn reminder_purpose_urls_name_their_replacement() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["destinations"]["reminders"] = serde_json::json!({
            "url": "https://events.example.test/due",
            "purposeUrls": {"confirmation": "https://events.example.test/confirmed"}
        });
        let error = parse_runtime(&document).expect_err("purposeUrls was removed");
        assert!(
            error.suggested_action().contains("purposes.<purpose>.url"),
            "{error}"
        );
    }

    #[test]
    fn a_reminder_purpose_without_its_own_key_is_refused() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["destinations"]["reminders"] = serde_json::json!({
            "url": "https://events.example.test/due",
            "hmacSha256KeyRef": "secret:file/reminder",
            "purposes": {"confirmation": {"url": "https://events.example.test/confirmed"}}
        });
        let error = parse_runtime(&document).expect_err("the confirmation needs its own key");
        assert_eq!(error.code(), "config.missing-key");
        assert_eq!(
            error.pointer(),
            "/destinations/reminders/purposes/confirmation"
        );
        assert!(
            error.suggested_action().contains("hmacSha256KeyRef"),
            "{error}"
        );
    }

    #[test]
    fn an_explicit_null_previous_reminder_key_is_refused() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["destinations"]["reminders"] = serde_json::json!({
            "url": "https://events.example.test/due",
            "hmacSha256KeyRef": "secret:file/reminder",
            "previousHmacSha256KeyRef": null
        });
        let error = parse_runtime(&document).expect_err("omit the previous key when absent");
        assert_eq!(error.code(), "config.null-value");
        assert_eq!(
            error.pointer(),
            "/destinations/reminders/previousHmacSha256KeyRef"
        );
    }

    #[test]
    fn a_hook_previous_key_naming_a_disabled_provider_is_refused_by_check() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["secretProviders"]
            .as_object_mut()
            .unwrap()
            .remove("environment");
        document["database"] = serde_json::json!({
            "runtimeUrlRef": "secret:file/runtime",
            "migrationUrlRef": "secret:file/migration"
        });
        document["destinations"]["hooks"] = serde_json::json!({"appointment-events": {
            "url": "https://events.example.test/hooks",
            "hmacSha256KeyRef": "secret:file/hook",
            "previousHmacSha256KeyRef": "secret:env/HOOK_PREVIOUS"
        }});
        let config = parse_runtime(&document).expect("the document decodes");
        assert_eq!(
            config
                .findings(None)
                .iter()
                .map(refusal)
                .collect::<Vec<_>>(),
            [(
                "scheduling.runtime.secret-provider-disabled".to_owned(),
                "/destinations/hooks/appointment-events/previousHmacSha256KeyRef".to_owned()
            )]
        );
    }

    #[test]
    fn signed_reminder_transport_applies_to_fallback_and_purposes_in_both_postures() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        for origin in ["https://receiver.example.test", "http://127.0.0.1:8080"] {
            document["destinations"]["reminders"] = serde_json::json!({
                "url": format!("{origin}/fallback"),
                "hmacSha256KeyRef": "secret:file/missing-reminder",
                "purposes": {
                    "confirmation": {
                        "url": format!("{origin}/confirmation"),
                        "hmacSha256KeyRef": "secret:file/missing-purpose"
                    }
                }
            });
            for posture in [Posture::Production, Posture::Development] {
                let declared = DeclaredPosture {
                    posture,
                    ..DEFAULT_POSTURE
                };
                let path = write_operator(root.path(), document.clone());
                assert!(check_runtime(&path, None, false, declared)
                    .diagnostics
                    .is_empty());
                RuntimeConfig::load(path, declared).expect("protected reminder routes load");
            }
        }
    }

    #[test]
    fn signed_reminder_offline_checks_defer_only_range_values() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        for ranges in [
            ["${REMINDER_RANGE_A}", "${REMINDER_RANGE_B}"],
            ["10.0.0.0/8", "${REMINDER_RANGE_A}"],
        ] {
            document["identity"]["databaseId"] = serde_json::json!(" padded ");
            document["destinations"]["reminders"] = serde_json::json!({
                "url": "http://receiver.example.test/fallback",
                "allowedPrivateCidrs": ranges,
                "hmacSha256KeyRef": "secret:file/missing-reminder",
            });
            let path = write_operator(root.path(), document.clone());
            let checked = check_runtime(&path, None, false, DEFAULT_POSTURE);
            let mut found: Vec<_> = checked
                .diagnostics
                .iter()
                .map(|d| (d.code.as_str(), d.path.as_str()))
                .collect();
            found.sort_unstable();
            assert_eq!(
                found,
                [
                    (
                        "platform.destination.private-network-not-declared",
                        "/destinations/reminders/url",
                    ),
                    (
                        "scheduling.runtime.invalid-database-id",
                        "/identity/databaseId",
                    ),
                ],
            );
        }
    }

    #[test]
    fn signed_reminder_transport_is_an_unknown_key_in_both_postures() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        for transport in [
            "verified-tls",
            "loopback-plaintext",
            "private-network-plaintext",
            "${SCHEDULING_REMINDER_TEST_UNSET_TRANSPORT}",
        ] {
            document["destinations"]["reminders"] = serde_json::json!({
                "url": "https://receiver.example.test/reminders",
                "transport": transport,
                "hmacSha256KeyRef": "secret:file/missing-reminder",
            });
            let path = write_operator(root.path(), document.clone());
            let code = "config.unknown-key";
            let pointer = "/destinations/reminders/transport";
            for posture in [Posture::Production, Posture::Development] {
                let declared = DeclaredPosture {
                    posture,
                    ..DEFAULT_POSTURE
                };
                let checked = check_runtime(&path, None, false, declared);
                let [diagnostic] = checked.diagnostics.as_slice() else {
                    panic!("{:?}", checked.diagnostics);
                };
                assert_eq!(diagnostic.code, code);
                assert_eq!(diagnostic.path, pointer);
                if !transport.starts_with('$') {
                    let error = RuntimeConfig::load(&path, declared).unwrap_err();
                    assert_eq!(refusal(&error), (code.to_owned(), pointer.to_owned()));
                }
            }
        }
    }

    #[test]
    fn signed_reminder_transport_refusals_match_offline_and_startup() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        for (url, ranges, code, member) in [
            (
                "http://10.20.0.2/fallback",
                Some("10.20.0.0/24"),
                "platform.destination.private-network-not-declared",
                "url",
            ),
            (
                "http://[fd00:ec2::254]/fallback",
                None,
                "platform.destination.private-network-not-declared",
                "url",
            ),
            (
                "https://receiver.example.test/fallback",
                Some("10.20.0.2/24"),
                "platform.destination.range-not-canonical",
                "allowedPrivateCidrs/0",
            ),
        ] {
            let mut document = base.clone();
            let mut reminders = serde_json::json!({
                "url": url,
                "hmacSha256KeyRef": "secret:file/missing-reminder",
            });
            if let Some(cidr) = ranges {
                reminders["allowedPrivateCidrs"] = serde_json::json!([cidr]);
            }
            document["destinations"]["reminders"] = reminders;
            let path = write_operator(root.path(), document);
            let pointer = format!("/destinations/reminders/{member}");
            for posture in [Posture::Production, Posture::Development] {
                let declared = DeclaredPosture {
                    posture,
                    ..DEFAULT_POSTURE
                };
                let checked = check_runtime(&path, None, false, declared);
                let [diagnostic] = checked.diagnostics.as_slice() else {
                    panic!("{:?}", checked.diagnostics);
                };
                assert_eq!((&*diagnostic.code, &diagnostic.path), (code, &pointer));
                assert!(diagnostic
                    .source
                    .as_ref()
                    .is_some_and(|source| { source.line.is_some() && source.column.is_some() }));
                assert!(!diagnostic.message.contains(url));
                if member == "url" {
                    assert!(diagnostic.suggested_action.contains("HTTPS"));
                    assert!(!diagnostic.suggested_action.contains("transport:"));
                }
                let error = RuntimeConfig::load(&path, declared).unwrap_err();
                assert_eq!(refusal(&error), (code.to_owned(), pointer.clone()));
            }
        }
    }

    #[test]
    fn signed_reminder_refuses_credential_and_header_configuration() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        for (member, value) in [
            ("bearerTokenRef", serde_json::json!("unused")),
            ("headers", serde_json::json!({"Authorization": "unused"})),
        ] {
            for scope in ["", "/purposes/reminder"] {
                let mut document = base.clone();
                let mut reminders = serde_json::json!({
                    "url": "https://receiver.example.test/fallback",
                    "hmacSha256KeyRef": "secret:file/missing-reminder",
                    "purposes": {
                        "reminder": {
                            "url": "https://receiver.example.test/reminder",
                            "hmacSha256KeyRef": "secret:file/missing-purpose"
                        }
                    }
                });
                let binding = if scope.is_empty() {
                    &mut reminders
                } else {
                    &mut reminders["purposes"]["reminder"]
                };
                binding[member] = value.clone();
                document["destinations"]["reminders"] = reminders;
                let path = write_operator(root.path(), document);
                let pointer = format!("/destinations/reminders{scope}/{member}");
                let code = if scope.is_empty() && member == "bearerTokenRef" {
                    "config.removed-key"
                } else {
                    "config.unknown-key"
                };
                for posture in [Posture::Production, Posture::Development] {
                    let declared = DeclaredPosture {
                        posture,
                        ..DEFAULT_POSTURE
                    };
                    let checked = check_runtime(&path, None, false, declared);
                    let [diagnostic] = checked.diagnostics.as_slice() else {
                        panic!("{:?}", checked.diagnostics);
                    };
                    assert_eq!(diagnostic.code, code);
                    assert_eq!(diagnostic.path, pointer);
                    let error = RuntimeConfig::load(&path, declared).unwrap_err();
                    assert_eq!(refusal(&error), (code.to_owned(), pointer.clone()));
                }
            }
        }
    }

    #[test]
    fn reminder_purposes_are_typed_and_optional() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["destinations"]["reminders"] = serde_json::json!({
            "url": "https://events.example.test:443/fallback",
            "hmacSha256KeyRef": "secret:file/reminder",
            "purposes": {
                "confirmation": {"url": "https://events.example.test/confirmed", "hmacSha256KeyRef": "secret:file/purpose"},
                "change": {"url": "https://events.example.test/rescheduled", "hmacSha256KeyRef": "secret:file/purpose"},
                "cancellation": {"url": "https://events.example.test/cancelled", "hmacSha256KeyRef": "secret:file/purpose"},
                "reminder": {"url": "https://events.example.test/reminder", "hmacSha256KeyRef": "secret:file/purpose"}
            }
        });
        let config = parse_runtime(&document).expect("purpose-specific URLs are accepted");
        let reminders = config.destinations.reminders.expect("reminder destination");
        assert_eq!(
            reminders
                .purposes
                .confirmation
                .as_ref()
                .map(|destination| destination.url.as_str()),
            Some("https://events.example.test/confirmed")
        );
        assert_eq!(
            reminders
                .purposes
                .change
                .as_ref()
                .map(|destination| destination.url.as_str()),
            Some("https://events.example.test/rescheduled")
        );
        assert_eq!(
            reminders
                .purposes
                .cancellation
                .as_ref()
                .map(|destination| destination.url.as_str()),
            Some("https://events.example.test/cancelled")
        );
        assert_eq!(
            reminders
                .purposes
                .reminder
                .as_ref()
                .map(|destination| destination.url.as_str()),
            Some("https://events.example.test/reminder")
        );
    }

    #[test]
    fn invalid_reminder_purpose_urls_are_refused_without_repeating_values() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        for (purpose_urls, code, pointer, canary) in [
            (
                serde_json::json!({"reminder": {"url": "https://events.example.test/reminder", "hmacSha256KeyRef": "secret:file/purpose", "transport": "verified-tls"}}),
                "config.unknown-key",
                "/destinations/reminders/purposes/reminder/transport",
                "verified-tls",
            ),
            (
                serde_json::json!({"unknown": "https://events.example.test/unknown-canary"}),
                "config.unknown-key",
                "/destinations/reminders/purposes/unknown",
                "unknown-canary",
            ),
            (
                serde_json::json!({"confirmation": {"url": "https://other.example.test/origin-canary", "hmacSha256KeyRef": "secret:file/purpose"}}),
                "scheduling.runtime.reminder-destination-origin-mismatch",
                "/destinations/reminders/purposes/confirmation/url",
                "other.example.test",
            ),
            (
                serde_json::json!({"change": {"url": "https://events.example.test/path?query-canary=1", "hmacSha256KeyRef": "secret:file/purpose"}}),
                "scheduling.runtime.invalid-destination-url",
                "/destinations/reminders/purposes/change/url",
                "query-canary",
            ),
            (
                serde_json::json!({"cancellation": {"url": "https://events.example.test/a/%2Funsafe-canary", "hmacSha256KeyRef": "secret:file/purpose"}}),
                "scheduling.runtime.invalid-destination-url",
                "/destinations/reminders/purposes/cancellation/url",
                "unsafe-canary",
            ),
        ] {
            let mut document = base.clone();
            document["destinations"]["reminders"] = serde_json::json!({
                "url": "https://events.example.test/fallback",
                "hmacSha256KeyRef": "secret:file/reminder",
            "purposes": purpose_urls
            });
            let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
                .expect_err("the purpose URL is refused");
            assert_eq!(
                refusal(&error),
                (code.to_owned(), pointer.to_owned()),
                "{error}"
            );
            assert!(!error.to_string().contains(canary), "{error}");
        }
    }

    #[test]
    fn more_hook_destinations_than_the_bound_are_refused_with_the_bound_named() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        let bound = |count: usize| {
            (0..count)
                .map(|index| {
                    (
                        format!("events-{index}"),
                        serde_json::json!({
                            "url": "https://events.example.test/scheduling",
                            "hmacSha256KeyRef": "secret:file/hook-key"
                        }),
                    )
                })
                .collect::<serde_json::Map<_, _>>()
        };
        document["destinations"]["hooks"] = bound(MAX_HOOK_DESTINATIONS).into();
        parse_runtime(&document).expect("the bound itself is accepted");
        document["destinations"]["hooks"] = bound(MAX_HOOK_DESTINATIONS + 1).into();
        let error = parse_runtime(&document).expect_err("one past the bound is refused");
        assert_eq!(error.pointer(), "/destinations/hooks");
        assert!(error.suggested_action().contains("128"), "{error}");
    }

    #[test]
    fn a_hook_binding_secret_is_checked_against_the_enabled_providers() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["secretProviders"]
            .as_object_mut()
            .unwrap()
            .remove("environment");
        document["destinations"]["hooks"] = serde_json::json!({
            "appointment-events": {
                "url": "https://events.example.test/scheduling",
                "hmacSha256KeyRef": "secret:env/HOOK_KEY"
            }
        });
        document["database"] = serde_json::json!({
            "runtimeUrlRef": "secret:file/runtime",
            "migrationUrlRef": "secret:file/migration"
        });
        let config = parse_runtime(&document).expect("the document decodes");
        let findings = config.findings(None);
        let found: Vec<(String, String)> = findings.iter().map(refusal).collect();
        assert_eq!(
            found,
            [(
                "scheduling.runtime.secret-provider-disabled".to_owned(),
                "/destinations/hooks/appointment-events/hmacSha256KeyRef".to_owned()
            )]
        );
    }

    #[test]
    fn a_reminder_signing_secret_is_checked_against_the_enabled_providers() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["secretProviders"]
            .as_object_mut()
            .unwrap()
            .remove("environment");
        document["destinations"]["reminders"] = serde_json::json!({
            "url": "https://reminders.example.test/due",
            "hmacSha256KeyRef": "secret:env/REMINDER_KEY"
        });
        document["database"] = serde_json::json!({
            "runtimeUrlRef": "secret:file/runtime",
            "migrationUrlRef": "secret:file/migration"
        });
        let config = parse_runtime(&document).expect("the document decodes");
        let findings = config.findings(None);
        let found: Vec<(String, String)> = findings.iter().map(refusal).collect();
        assert_eq!(
            found,
            [(
                "scheduling.runtime.secret-provider-disabled".to_owned(),
                "/destinations/reminders/hmacSha256KeyRef".to_owned()
            )]
        );
    }

    #[test]
    fn a_hook_policy_requires_and_accepts_its_deployment_binding() {
        let root = canonical_tempdir();
        let (package, mut document) = development(root.path());
        package_policy(&package, &format!("{POLICY}{OBSERVER}"));
        let error = RuntimeConfig::load(
            write_operator(root.path(), document.clone()),
            DEFAULT_POSTURE,
        )
        .expect_err("an unbound hook destination is refused");
        assert_eq!(
            refusal(&error),
            (
                "scheduling.runtime.unbound-hook-destination".to_owned(),
                "/destinations/hooks".to_owned()
            )
        );

        document["destinations"]["hooks"] = serde_json::json!({
            "appointment-events": {
                "url": "https://events.example.test/scheduling",
                "hmacSha256KeyRef": "secret:file/hook-key"
            }
        });
        let config = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect("the hook destination is bound");
        let binding = &config.destinations.hooks["appointment-events"];
        assert_eq!(binding.attempt_timeout_milliseconds, 5_000);
        assert_eq!(binding.maximum_attempts, 8);
        assert!(binding.within_delivery_budget());
    }

    #[test]
    fn signed_observer_private_transport_is_admitted_with_an_explicit_range() {
        let root = canonical_tempdir();
        let (package, mut document) = development(root.path());
        package_policy(&package, &format!("{POLICY}{OBSERVER}"));
        document["destinations"]["hooks"]["appointment-events"] = serde_json::json!({
            "url": "http://10.20.0.2:8080/scheduling",
            "transport": "private-network-plaintext",
            "allowedPrivateCidrs": ["10.20.0.0/24"],
            "hmacSha256KeyRef": "secret:file/missing-hook-key"
        });
        let path = write_operator(root.path(), document);
        for posture in [Posture::Production, Posture::Development] {
            let declared = DeclaredPosture {
                posture,
                ..DEFAULT_POSTURE
            };
            let checked = check_runtime(&path, None, false, declared);
            assert!(checked.diagnostics.is_empty(), "{:?}", checked.diagnostics);
            let config = RuntimeConfig::load(&path, declared)
                .expect("signed observer admission does not read the signing key");
            if posture == Posture::Production {
                let pointer = "/destinations/hooks/appointment-events/transport";
                for settings in [
                    checked.explicit_settings.as_deref().unwrap(),
                    config.posture_report().explicit_settings(),
                ] {
                    assert!(settings.iter().any(|setting| {
                        setting.pointer.as_deref() == Some(pointer)
                            && setting.setting.code
                                == "platform.posture.destination-private-plaintext"
                    }));
                }
            }
        }
    }

    #[test]
    fn signed_observer_private_transport_is_declared_per_hook_in_production() {
        let root = canonical_tempdir();
        let (package, mut document) = development(root.path());
        package_policy(
            &package,
            &format!(
                "{POLICY}{OBSERVER}{}",
                OBSERVER
                    .trim_start_matches("hooks:\n")
                    .replace("appointment-observer", "mirror-observer")
                    .replace("appointment-events", "mirror-events")
            ),
        );
        document["destinations"]["hooks"] = serde_json::json!({
            "appointment-events": {
                "url": "http://10.20.0.2:8080/scheduling",
                "transport": "private-network-plaintext",
                "allowedPrivateCidrs": ["10.20.0.0/24"],
                "hmacSha256KeyRef": "secret:file/missing-hook-key"
            },
            "mirror-events": {
                "url": "http://10.20.0.3:8080/scheduling",
                "allowedPrivateCidrs": ["10.20.0.0/24"],
                "hmacSha256KeyRef": "secret:file/missing-mirror-key"
            }
        });
        let declared = DeclaredPosture {
            posture: Posture::Production,
            ..DEFAULT_POSTURE
        };
        let code = "platform.destination.private-network-not-declared";
        let pointer = "/destinations/hooks/mirror-events/url";
        let path = write_operator(root.path(), document.clone());
        let checked = check_runtime(&path, None, false, declared);
        let [diagnostic] = checked.diagnostics.as_slice() else {
            panic!("{:?}", checked.diagnostics);
        };
        assert_eq!(diagnostic.code, code);
        assert_eq!(diagnostic.path, pointer);
        let error = RuntimeConfig::load(&path, declared).unwrap_err();
        assert_eq!(error.code(), code);
        assert_eq!(error.pointer(), pointer);
        assert_eq!(
            hook_activation_refusal(&document),
            [format!("{code} {pointer}")]
        );
    }

    #[test]
    fn signed_observer_admission_reports_shared_refusals_before_key_lookup() {
        let root = canonical_tempdir();
        let (package, base) = development(root.path());
        package_policy(&package, &format!("{POLICY}{OBSERVER}"));
        for (patch, code, member) in [
            (
                serde_json::json!({"url": "http://10.20.0.2:8080/scheduling"}),
                "platform.destination.private-network-not-declared",
                "url",
            ),
            (
                serde_json::json!({
                    "url": "http://10.20.0.2:8080/scheduling",
                    "transport": "private-network-plaintext"
                }),
                "platform.destination.private-network-requires-ranges",
                "transport",
            ),
            (
                serde_json::json!({
                    "transport": "private-network-plaintext",
                    "allowedPrivateCidrs": ["10.20.0.0/24"]
                }),
                "platform.destination.transport-scheme-mismatch",
                "transport",
            ),
            (
                serde_json::json!({
                    "url": "http://10.20.0.2:8080/scheduling",
                    "transport": "private-network-plaintext",
                    "allowedPrivateCidrs": ["10.21.0.0/24"]
                }),
                "platform.destination.literal-outside-ranges",
                "url",
            ),
            (
                serde_json::json!({"allowedPrivateCidrs": ["10.20.0.2/24"]}),
                "platform.destination.range-not-canonical",
                "allowedPrivateCidrs/0",
            ),
            (
                serde_json::json!({"url": "https://events.example.test/scheduling?version=1"}),
                "config.invalid-value",
                "url",
            ),
            (
                serde_json::json!({"url": "https://events.example.test/scheduling%20events"}),
                "config.invalid-value",
                "url",
            ),
            (
                serde_json::json!({
                    "url": "http://10.20.0.2:8080/scheduling",
                    "transport": "private-network-plaintext",
                    "allowedPrivateCidrs": ["10.20.0.0/24"],
                    "bearerTokenRef": "unused"
                }),
                "config.unknown-key",
                "bearerTokenRef",
            ),
            (
                serde_json::json!({
                    "url": "http://10.20.0.2:8080/scheduling",
                    "transport": "private-network-plaintext",
                    "allowedPrivateCidrs": ["10.20.0.0/24"],
                    "headers": {"Authorization": "unused"}
                }),
                "config.unknown-key",
                "headers",
            ),
        ] {
            let mut document = base.clone();
            let mut binding = serde_json::json!({
                "url": "https://events.example.test/scheduling",
                "hmacSha256KeyRef": "secret:file/missing-hook-key"
            });
            binding
                .as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            document["destinations"]["hooks"]["appointment-events"] = binding;
            let path = write_operator(root.path(), document.clone());
            let pointer = format!("/destinations/hooks/appointment-events/{member}");
            assert_eq!(
                hook_activation_refusal(&document),
                [format!("{code} {pointer}")]
            );
            for posture in [Posture::Production, Posture::Development] {
                let declared = DeclaredPosture {
                    posture,
                    ..DEFAULT_POSTURE
                };
                let error = RuntimeConfig::load(&path, declared).unwrap_err();
                assert_eq!(error.code(), code);
                assert_eq!(error.pointer(), pointer);
                let offline = check_runtime(&path, None, false, declared);
                let startup = startup_report(&path, &error, declared).unwrap();
                for diagnostics in [offline.diagnostics.as_slice(), startup.diagnostics()] {
                    let [diagnostic] = diagnostics else {
                        panic!("one observer refusal expected: {diagnostics:?}");
                    };
                    assert_eq!(diagnostic.code, code);
                    assert_eq!(diagnostic.path, pointer);
                    let source = diagnostic.source.as_ref().unwrap();
                    assert!(source.line.is_some() && source.column.is_some());
                }
            }
        }
    }

    #[test]
    fn signed_observer_offline_check_defers_an_unsubstituted_url() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["destinations"]["hooks"]["appointment-events"] = serde_json::json!({
            "url": "${SCHEDULING_OBSERVER_TEST_UNSET_URL}",
            "transport": "private-network-plaintext",
            "allowedPrivateCidrs": ["10.20.0.0/24"],
            "hmacSha256KeyRef": "secret:file/missing-hook-key"
        });
        let path = write_operator(root.path(), document);
        let check = check_runtime(&path, None, false, DEFAULT_POSTURE);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
    }

    #[test]
    fn signed_observer_deferred_transport_keeps_unrelated_checks_and_resolves_explicitly() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["identity"]["databaseId"] = serde_json::json!(" padded ");
        document["destinations"]["hooks"]["appointment-events"] = serde_json::json!({
            "url": "http://10.20.0.2:8080/scheduling",
            "transport": "${SCHEDULING_OBSERVER_TEST_UNSET_TRANSPORT:-private-network-plaintext}",
            "allowedPrivateCidrs": ["10.20.0.0/24"],
            "hmacSha256KeyRef": "secret:file/missing-hook-key"
        });
        let path = write_operator(root.path(), document);
        for substitute in [false, true] {
            let check = check_runtime(&path, None, substitute, DEFAULT_POSTURE);
            let found: Vec<_> = check
                .diagnostics
                .iter()
                .map(|d| (d.code.as_str(), d.path.as_str()))
                .collect();
            assert_eq!(
                found,
                [(
                    "scheduling.runtime.invalid-database-id",
                    "/identity/databaseId"
                )]
            );
            assert_eq!(
                check.explicit_settings.unwrap().iter().any(|setting| {
                    setting.pointer.as_deref()
                        == Some("/destinations/hooks/appointment-events/transport")
                        && setting.setting.code == "platform.posture.destination-private-plaintext"
                }),
                substitute
            );
        }
    }

    #[test]
    fn typed_parse_path_does_not_echo_the_rejected_value() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        let canary = "DO_NOT_DISCLOSE_RUNTIME_VALUE";
        document["database"]["testOnlyPlaintext"] = serde_json::json!(canary);
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .unwrap_err();
        assert!(
            !format!("{error:?} {error}").contains(canary),
            "canary leaked in rendered error"
        );
        assert_eq!(error.code(), "config.removed-key");
        assert_eq!(error.pointer(), "/database/testOnlyPlaintext");
        assert!(
            error.suggested_action().contains("database.transport"),
            "missing database.transport guidance"
        );
        let RuntimeConfigError::Load(load) = &error else {
            panic!("a reader refusal");
        };
        let retired = load
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.path == "/database/testOnlyPlaintext")
            .expect("retired key diagnostic");
        assert_eq!(retired.code, "config.removed-key");
        assert!(
            retired
                .source
                .as_ref()
                .is_some_and(|source| source.line.is_some() && source.column.is_some()),
            "missing source location"
        );
        for diagnostic in load.diagnostics() {
            assert!(
                !diagnostic.message.contains(canary),
                "canary leaked in diagnostic message"
            );
            assert!(
                !diagnostic.suggested_action.contains(canary),
                "canary leaked in diagnostic suggested action"
            );
        }
    }

    #[test]
    fn runtime_refuses_the_retired_plaintext_key() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["database"]["transport"] = serde_json::json!("loopback-plaintext");
        document["database"]["testOnlyPlaintext"] = serde_json::json!(true);
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .unwrap_err();
        assert_eq!(
            refusal(&error),
            (
                "config.removed-key".to_owned(),
                "/database/testOnlyPlaintext".to_owned()
            )
        );
        assert!(
            error.suggested_action().contains("database.transport"),
            "missing database.transport guidance"
        );
        let RuntimeConfigError::Load(load) = &error else {
            panic!("expected a reader refusal");
        };
        let diagnostic = load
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
    fn a_runtime_document_refused_whole_is_reported_at_the_root() {
        let root = canonical_tempdir();
        let operator = root.path().join("runtime.yaml");
        let canary = "DO_NOT_DISCLOSE_RUNTIME_VALUE";
        std::fs::write(&operator, format!("{canary}\n")).unwrap();

        let error = RuntimeConfig::load(&operator, DEFAULT_POSTURE).unwrap_err();
        assert!(matches!(error, RuntimeConfigError::Load(_)), "{error}");
        assert_eq!(error.pointer(), "");
        assert!(!error.to_string().contains(canary), "{error}");
    }

    #[test]
    fn the_runtime_configuration_is_read_through_the_shared_loader() {
        let error = RuntimeConfig::load("runtime.yaml", DEFAULT_POSTURE).unwrap_err();
        assert!(matches!(error, RuntimeConfigError::Load(_)), "{error}");
        assert!(error.to_string().contains("absolute"), "{error}");

        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["listener"].as_object_mut().unwrap().remove("bind");
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .unwrap_err();
        assert_eq!(
            refusal(&error),
            ("config.missing-key".to_owned(), "/listener".to_owned())
        );
        assert!(error.to_string().contains("bind"), "{error}");
    }

    #[test]
    fn a_runtime_document_the_reader_stops_on_names_the_line_and_column() {
        let root = canonical_tempdir();
        let operator = root.path().join("runtime.yaml");
        // A tab can never open an indented line, so the reader stops on it.
        std::fs::write(&operator, "apiVersion: v1\n\tkind: x\n").unwrap();

        let error = RuntimeConfig::load(&operator, DEFAULT_POSTURE).unwrap_err();
        let RuntimeConfigError::Load(load) = &error else {
            panic!("a reader refusal: {error}");
        };
        let source = load
            .deciding_diagnostic()
            .source
            .as_ref()
            .expect("a positioned refusal");
        assert_eq!(source.file, operator.display().to_string());
        assert_eq!(source.line, Some(2));
    }

    /// The document with a second issuer entry beside `main`.
    fn with_second_issuer(root: &Path, clients: serde_json::Value) -> serde_json::Value {
        let (_, mut document) = development(root);
        document["authentication"]["oidc"]["issuers"]["second"] = serde_json::json!({
            "issuer": "https://second.example.test",
            "audience": "urn:example:scheduling",
            "allowedClients": clients,
        });
        document
    }

    #[test]
    fn each_issuer_entry_reads_its_own_settings_with_the_shared_defaults() {
        let root = canonical_tempdir();
        let mut document = with_second_issuer(root.path(), serde_json::json!(["second-agent"]));
        document["authentication"]["oidc"]["issuers"]["second"]["scopeClaim"] =
            serde_json::json!("scp");
        document["authentication"]["oidc"]["issuers"]["second"]["accessTokenType"] =
            serde_json::json!("JWT");
        let config = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect("two issuer entries are accepted");
        let main = config.issuer("main").unwrap().core();
        let second = config.issuer("second").unwrap().core();
        assert_eq!(main.scope_claim.get().as_str(), "scope");
        assert_eq!(second.scope_claim.get().as_str(), "scp");
        assert_eq!(
            config.verifier_profile("main").unwrap().allowed_typ,
            vec!["at+jwt".to_owned(), "application/at+jwt".to_owned()]
        );
        assert_eq!(
            config.verifier_profile("second").unwrap().allowed_typ,
            vec!["JWT".to_owned()]
        );
        assert_eq!(
            config.verifier_profile("second").unwrap().scope_claim,
            "scp"
        );
        assert_eq!(
            config.verifier_profile("second").unwrap().allowed_clients,
            vec!["second-agent".to_owned()]
        );
    }

    #[test]
    fn two_issuers_with_the_same_iss_refuse_at_startup() {
        let root = canonical_tempdir();
        let mut document = with_second_issuer(root.path(), serde_json::json!(["second-agent"]));
        document["authentication"]["oidc"]["issuers"]["second"]["issuer"] =
            serde_json::json!("https://identity.example.test");
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect_err("two entries cannot name one issuer");
        assert_eq!(error.code(), "platform.oidc.duplicate-issuer", "{error}");
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/second/issuer"
        );
        assert!(
            !error.to_string().contains("identity.example.test"),
            "{error}"
        );
    }

    #[test]
    fn a_client_listed_by_two_issuer_entries_is_refused_at_startup() {
        let root = canonical_tempdir();
        let document =
            with_second_issuer(root.path(), serde_json::json!(["scheduling-booking-agent"]));
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect_err("a client belongs to one issuer");
        assert_eq!(
            error.code(),
            "platform.oidc.client-in-two-issuers",
            "{error}"
        );
        assert_eq!(
            error.pointer(),
            "/authentication/oidc/issuers/second/allowedClients/0"
        );
    }

    /// A status authority the status registry accepts.
    fn status_authority() -> serde_json::Value {
        serde_json::json!({
            "sourceIssuer": "https://casework.example.test/task-authority",
            "baseUrl": "https://casework.example.test",
            "tokenEndpoint": "https://identity.example.test/oauth2/token",
            "clientAssertionAudience": "https://identity.example.test",
            "clientId": "scheduling-task-status",
            "privateKeyRef": "secret:file/task-status-private-jwk",
            "statusResource": "urn:example:casework"
        })
    }

    /// Two issuer entries whose audiences differ, with `task_grant_status`
    /// written as given.
    fn differing_audiences(root: &Path, task_grant_status: serde_json::Value) -> serde_json::Value {
        let mut document = with_second_issuer(root, serde_json::json!(["second-agent"]));
        document["authentication"]["oidc"]["issuers"]["second"]["audience"] =
            serde_json::json!("urn:example:another-audience");
        document["taskGrantStatus"] = task_grant_status;
        document
    }

    #[test]
    fn status_authorities_need_one_audience_across_the_issuer_entries() {
        let root = canonical_tempdir();
        let document = differing_audiences(root.path(), serde_json::json!([status_authority()]));
        let path = write_operator(root.path(), document);
        let error = RuntimeConfig::load(&path, DEFAULT_POSTURE)
            .expect_err("a status registry checks every grant against one audience");
        assert_eq!(
            refusal(&error),
            (
                "platform.oidc.audiences-differ".to_owned(),
                "/authentication/oidc/issuers/second/audience".to_owned()
            ),
            "{error}"
        );

        // The offline check reports the same finding, positioned, with the
        // entry that names the first audience beside it.
        let check = check_runtime(&path, None, false, DEFAULT_POSTURE);
        let found = check
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "platform.oidc.audiences-differ")
            .unwrap_or_else(|| panic!("{:?}", check.diagnostics));
        assert_eq!(found.path, "/authentication/oidc/issuers/second/audience");
        assert!(found.source.as_ref().is_some_and(|s| s.line.is_some()));
        assert_eq!(
            found.related[0].path,
            "/authentication/oidc/issuers/main/audience"
        );
    }

    #[test]
    fn differing_audiences_load_where_no_status_authority_is_listed_or_the_audiences_are_equal() {
        let root = canonical_tempdir();
        let document = differing_audiences(
            root.path(),
            serde_json::json!("unchecked-final-fifteen-minutes"),
        );
        RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect("no status authority needs one audience");

        let mut equal = differing_audiences(root.path(), serde_json::json!([status_authority()]));
        equal["authentication"]["oidc"]["issuers"]["second"]["audience"] =
            equal["authentication"]["oidc"]["issuers"]["main"]["audience"].clone();
        let config = RuntimeConfig::load(write_operator(root.path(), equal), DEFAULT_POSTURE)
            .expect("equal audiences share one status resource");
        assert_eq!(
            config.task_grant_resource(),
            config
                .issuer("second")
                .unwrap()
                .core()
                .provider
                .audience
                .as_str()
        );
    }

    #[test]
    fn an_expression_in_another_member_does_not_skip_the_task_grant_status_check() {
        let root = canonical_tempdir();
        let invalid = {
            let mut authority = status_authority();
            authority["statusResource"] = serde_json::json!("not-an-absolute-resource");
            authority
        };
        let check = |member: &str| {
            let mut document = operator_value(&root.path().join("package"), "development-loopback");
            document["authentication"]["oidc"]["issuers"]["main"][member] =
                serde_json::json!("${SCHEDULING_OFFLINE_CHECK_UNSET_VALUE}");
            document["taskGrantStatus"] = serde_json::json!([invalid.clone()]);
            let path = write_operator(root.path(), document);
            check_runtime(&path, None, false, DEFAULT_POSTURE)
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic.code.clone())
                .collect::<Vec<_>>()
        };
        // The status check reads the entries' audiences and nothing else of
        // the issuer map, so an expression elsewhere defers nothing.
        assert!(
            check("issuer").contains(&"scheduling.runtime.invalid-task-grant-status".to_owned())
        );
        assert!(
            !check("audience").contains(&"scheduling.runtime.invalid-task-grant-status".to_owned())
        );
    }

    #[test]
    fn an_issuer_set_refusal_is_a_refusal_of_the_file_with_its_own_code() {
        let error = RuntimeConfigError::InvalidIssuerSet {
            message: "an entry names both actorKind and clientActorKinds".to_owned(),
        };
        assert_eq!(error.code(), "scheduling.runtime.invalid-issuer-set");
        assert_eq!(error.pointer(), ISSUERS_POINTER);
        assert!(error.in_file());
        assert!(error.to_string().contains("actorKind"), "{error}");
    }

    #[test]
    fn the_moved_oidc_keys_are_refused_with_their_new_home() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        for (key, value) in [
            ("issuer", serde_json::json!("https://identity.example.test")),
            ("audience", serde_json::json!("urn:example:scheduling")),
            ("allowInsecureHttp", serde_json::json!(true)),
            (
                "allowedClients",
                serde_json::json!(["scheduling-booking-agent"]),
            ),
            (
                "assertionIssuers",
                serde_json::json!({"scheduling-booking-agent": ["https://authority.example.test"]}),
            ),
            ("scopeClaim", serde_json::json!("scope")),
            (
                "jwksSource",
                serde_json::json!({"type": "uri", "uri": "https://identity.example.test/jwks"}),
            ),
        ] {
            let mut document = base.clone();
            document["authentication"]["oidc"][key] = value;
            let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
                .expect_err("a moved key is refused");
            assert_eq!(
                refusal(&error),
                (
                    "config.removed-key".to_owned(),
                    format!("/authentication/oidc/{key}")
                ),
                "{key}"
            );
            assert!(
                error
                    .suggested_action()
                    .contains("authentication.oidc.issuers.ISSUER_ID"),
                "{key}: {error}"
            );
        }
    }

    #[test]
    fn a_removed_jwks_uri_names_its_replacement() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        let mut document = base.clone();
        document["authentication"]["oidc"]["jwksUri"] =
            serde_json::json!("https://identity.example.test/jwks");
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .unwrap_err();
        assert_eq!(
            refusal(&error),
            (
                "config.removed-key".to_owned(),
                "/authentication/oidc/jwksUri".to_owned()
            )
        );
        assert!(
            error
                .suggested_action()
                .contains("authentication.oidc.issuers.ISSUER_ID"),
            "{error}"
        );

        let mut document = base;
        document["authentication"]["oidc"]["issuers"]["main"]["jwksSource"] =
            serde_json::json!({"type": "uri", "uri": "https://identity.example.test/jwks"});
        let config =
            RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE).unwrap();
        assert_eq!(
            config.main_entry().core().provider.jwks_source.uri(),
            Some("https://identity.example.test/jwks")
        );
    }

    #[test]
    fn a_jwks_source_tagged_by_kind_names_type() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["authentication"]["oidc"]["issuers"]["main"]["jwksSource"] =
            serde_json::json!({"kind": "uri", "uri": "https://identity.example.test/jwks"});
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .unwrap_err();
        assert_eq!(
            refusal(&error),
            (
                "config.removed-key".to_owned(),
                "/authentication/oidc/issuers/main/jwksSource/kind".to_owned()
            )
        );
        assert!(
            error.suggested_action().contains("jwksSource.type"),
            "{error}"
        );
        assert!(
            !error.to_string().contains("identity.example.test"),
            "{error}"
        );
    }

    #[test]
    fn environment_expressions_substitute_values_but_never_secret_references() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        let mut document = base.clone();
        document["authentication"]["oidc"]["issuers"]["main"]["audience"] =
            serde_json::json!("${SCHEDULING_TEST_AUDIENCE:-urn:example:substituted}");
        let config =
            RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE).unwrap();
        assert_eq!(
            config.main_entry().core().provider.audience,
            "urn:example:substituted"
        );

        let mut document = base;
        document["database"]["runtimeUrlRef"] =
            serde_json::json!("${SCHEDULING_TEST_REFERENCE:-secret:env/RUNTIME}");
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .unwrap_err();
        assert_eq!(
            refusal(&error),
            (
                "config.substitution-not-allowed".to_owned(),
                "/database/runtimeUrlRef".to_owned()
            )
        );
    }

    /// The `pointer code` pairs of a packaged policy's own report.
    fn policy_refusal(error: &RuntimeConfigError) -> Vec<String> {
        let RuntimeConfigError::Policy(report) = error else {
            panic!("a packaged policy refusal: {error}");
        };
        report
            .diagnostics()
            .iter()
            .map(|diagnostic| format!("{} {}", diagnostic.path, diagnostic.code))
            .collect()
    }

    #[test]
    fn a_packaged_policy_carrying_an_environment_expression_is_refused() {
        let root = canonical_tempdir();
        let (package, document) = development(root.path());
        package_policy(
            &package,
            &POLICY.replace(
                "    because: Counter opening hours reviewed by the office manager.\n",
                "    because: ${OPENING_REASON}\n",
            ),
        );
        let path = write_operator(root.path(), document);
        let error = RuntimeConfig::load(&path, DEFAULT_POSTURE).unwrap_err();
        assert_eq!(
            policy_refusal(&error),
            ["/openings/counter-hours/because config.substitution-not-allowed"]
        );
        assert_eq!(error.code(), "scheduling.package.invalid-project");
        assert!(!error.in_file());
        let report =
            startup_report(&path, &error, DEFAULT_POSTURE).expect("the policy's own report");
        assert_eq!(report.error_count(), 1);
    }

    #[test]
    fn a_refused_packaged_policy_names_the_member_and_its_position() {
        let root = canonical_tempdir();
        let (package, document) = development(root.path());
        let canary = "DO_NOT_DISCLOSE_POLICY_VALUE";
        package_policy(
            &package,
            &POLICY.replace("ttlMinutes: 5", &format!("ttlMinutes: {canary}")),
        );
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .unwrap_err();
        assert_eq!(
            policy_refusal(&error),
            ["/holdPolicy/ttlMinutes config.expected-integer"]
        );
        let RuntimeConfigError::Policy(report) = &error else {
            unreachable!();
        };
        for diagnostic in report.diagnostics() {
            assert!(!diagnostic.message.contains(canary), "{diagnostic:?}");
            assert!(
                !diagnostic.suggested_action.contains(canary),
                "{diagnostic:?}"
            );
        }
        assert!(!error.to_string().contains(canary), "{error}");
        let source = report.diagnostics()[0].source.as_ref().unwrap();
        assert!(source.file.ends_with(AUTHORED_POLICY_FILE), "{source:?}");
        assert!(
            source.line.is_some() && source.column.is_some(),
            "{source:?}"
        );
        assert!(error.suggested_action().contains("schedulingctl check"));
    }

    #[test]
    fn a_pinned_package_digest_must_match_the_verified_package() {
        let root = canonical_tempdir();
        let package = root.path().join("package");
        write_policy(&package);
        let digest = sha256_uri(&std::fs::read(package.join(SUM_FILE)).unwrap());

        let mut document = operator_value(&package, "operator-controlled-upstream");
        document["package"]["expectedDigest"] = serde_json::json!(digest);
        let config = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect("the pin matches");
        assert_eq!(config.package_digest().unwrap(), digest);

        let mut document = operator_value(&package, "operator-controlled-upstream");
        let expected = format!("sha256:{}", "0".repeat(64));
        document["package"]["expectedDigest"] = serde_json::json!(&expected);
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .unwrap_err();
        assert_eq!(
            refusal(&error),
            (
                "scheduling.package.digest-mismatch".to_owned(),
                "/package/expectedDigest".to_owned()
            )
        );
        assert_eq!(
            error.to_string(),
            format!(
                "package.expectedDigest is {expected} but the package at package.root is \
                 {digest}; deploy the pinned package or update package.expectedDigest"
            )
        );
    }

    #[test]
    fn a_rejected_runtime_member_names_the_cause_without_the_value() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        let canary = "DO_NOT_DISCLOSE_RUNTIME_VALUE";
        document["retention"]["receiptRetentionDays"] = serde_json::json!(canary);

        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .unwrap_err();
        assert_eq!(error.pointer(), "/retention/receiptRetentionDays");
        let RuntimeConfigError::Load(load) = &error else {
            panic!("a reader refusal: {error}");
        };
        for diagnostic in load.diagnostics() {
            assert!(!diagnostic.message.contains(canary), "{diagnostic:?}");
            assert!(
                !diagnostic.suggested_action.contains(canary),
                "{diagnostic:?}"
            );
        }
        assert!(!error.to_string().contains(canary), "{error}");
    }

    #[test]
    fn every_deployment_must_name_the_clients_it_admits() {
        let root = canonical_tempdir();
        let package = root.path().join("package");
        write_policy(&package);
        // `unrestricted` is a keyword the reader accepts and the runtime
        // refuses, as it refuses a list that does not name a client.
        let expected = (
            "scheduling.runtime.allowed-clients-required".to_owned(),
            "/authentication/oidc/issuers/main/allowedClients".to_owned(),
        );

        // The decision is written in every file, in either listener mode: an
        // omitted member, an empty list, and a repeated client are refused
        // by the reader, and `unrestricted` by the runtime, development
        // loopback included (CFG-EMPTY-2).
        for termination in ["operator-controlled-upstream", "development-loopback"] {
            let mut omitted = operator_value(&package, termination);
            omitted["authentication"]["oidc"]["issuers"]["main"]
                .as_object_mut()
                .unwrap()
                .remove("allowedClients");
            let error = RuntimeConfig::load(write_operator(root.path(), omitted), DEFAULT_POSTURE)
                .expect_err("a deployment with no allowedClients was accepted");
            assert_eq!(error.code(), "config.missing-key", "{termination}: {error}");
            assert!(error.to_string().contains("allowedClients"), "{error}");

            let mut empty = operator_value(&package, termination);
            empty["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
                serde_json::json!([]);
            let error = RuntimeConfig::load(write_operator(root.path(), empty), DEFAULT_POSTURE)
                .expect_err("a deployment with an empty allowedClients was accepted");
            assert_eq!(
                refusal(&error),
                (
                    "config.invalid-value".to_owned(),
                    "/authentication/oidc/issuers/main/allowedClients".to_owned()
                ),
                "{termination}: {error}"
            );

            let mut repeated = operator_value(&package, termination);
            repeated["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
                serde_json::json!(["scheduling-booking-agent", "scheduling-booking-agent"]);
            let error = RuntimeConfig::load(write_operator(root.path(), repeated), DEFAULT_POSTURE)
                .expect_err("a repeated client was accepted");
            assert_eq!(
                refusal(&error),
                (
                    "config.duplicate-item".to_owned(),
                    "/authentication/oidc/issuers/main/allowedClients/1".to_owned()
                ),
                "{termination}: {error}"
            );

            let mut unrestricted = operator_value(&package, termination);
            unrestricted["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
                serde_json::json!("unrestricted");
            let path = write_operator(root.path(), unrestricted);
            let error = RuntimeConfig::load(&path, DEFAULT_POSTURE)
                .expect_err("a deployment admitting every client was accepted");
            assert_eq!(refusal(&error), expected, "{termination}");
            assert!(
                check_runtime(&path, None, false, DEFAULT_POSTURE)
                    .diagnostics
                    .iter()
                    .any(
                        |diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()) == expected
                    ),
                "{termination}: the offline check reports it too"
            );
            // Refused outright, it is no explicit production setting.
            let listed = check_runtime(&path, None, false, DEFAULT_POSTURE)
                .explicit_settings
                .unwrap_or_default();
            assert!(
                listed
                    .iter()
                    .all(|found| found.setting.code != "platform.posture.unrestricted-clients"),
                "{termination}: {:?}",
                listed
                    .iter()
                    .map(|found| found.setting.code)
                    .collect::<Vec<_>>()
            );

            RuntimeConfig::load(
                write_operator(root.path(), operator_value(&package, termination)),
                DEFAULT_POSTURE,
            )
            .expect("a named client list is accepted");
        }
    }

    #[test]
    fn an_empty_client_in_the_list_is_refused_as_the_schema_refuses_it() {
        let root = canonical_tempdir();
        let package = root.path().join("package");
        write_policy(&package);
        let mut document = operator_value(&package, "operator-controlled-upstream");
        document["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
            serde_json::json!(["scheduling-booking-agent", ""]);
        let path = write_operator(root.path(), document);
        let expected = (
            "scheduling.runtime.allowed-clients-required".to_owned(),
            "/authentication/oidc/issuers/main/allowedClients".to_owned(),
        );
        let error = RuntimeConfig::load(&path, DEFAULT_POSTURE)
            .expect_err("an empty client names no client");
        assert_eq!(refusal(&error), expected, "{error}");
        assert!(
            check_runtime(&path, None, false, DEFAULT_POSTURE)
                .diagnostics
                .iter()
                .any(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()) == expected),
            "the offline check reports it too"
        );
    }

    #[test]
    fn a_declared_assertion_authority_binds_the_client_that_may_exchange_from_it() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] = serde_json::json!({
            "scheduling-booking-agent": ["https://authority.example.test"]
        });
        let config = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect("an assertion authority is declarable");
        assert_eq!(
            config.verifier_profile("main").unwrap().assertion_issuers,
            BTreeMap::from([(
                "scheduling-booking-agent".to_owned(),
                vec!["https://authority.example.test".to_owned()]
            )]),
            "the declared assertion authorities never reached the verifier"
        );
    }

    #[test]
    fn an_assertion_issuer_map_outside_its_bounds_is_refused() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        let oversized_client = "c".repeat(MAX_ASSERTION_ISSUER_CLIENT_BYTES + 1);
        let oversized_issuer = format!("https://{}", "a".repeat(MAX_ASSERTION_ISSUER_BYTES));
        let too_many_clients: serde_json::Map<String, serde_json::Value> = (0
            ..=MAX_ASSERTION_ISSUER_CLIENTS)
            .map(|index| {
                (
                    format!("client-{index}"),
                    serde_json::json!(["https://a.test"]),
                )
            })
            .collect();
        let too_many_issuers: Vec<String> = (0..=MAX_ASSERTION_ISSUERS_PER_CLIENT)
            .map(|index| format!("https://authority-{index}.test"))
            .collect();
        for refused in [
            serde_json::json!({"": ["https://a.test"]}),
            serde_json::json!({oversized_client: ["https://a.test"]}),
            serde_json::json!({"client": [""]}),
            serde_json::json!({"client": [oversized_issuer]}),
            serde_json::json!({"client": ["https://a.test", "https://a.test"]}),
            serde_json::Value::Object(too_many_clients),
            serde_json::json!({"client": too_many_issuers}),
        ] {
            let mut document = base.clone();
            document["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"] =
                refused.clone();
            let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
                .expect_err(&format!(
                    "an assertion-issuer map outside its bounds was accepted: {refused}"
                ));
            assert_eq!(
                refusal(&error),
                (
                    "scheduling.runtime.invalid-assertion-issuers".to_owned(),
                    "/authentication/oidc/issuers/main/assertionIssuers".to_owned()
                ),
                "{refused}"
            );
        }
    }

    #[test]
    fn the_oidc_issuer_and_clients_are_the_shared_blocks() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());

        let mut document = base.clone();
        document["authentication"]["oidc"]["issuers"]["main"]["issuer"] =
            serde_json::json!("http://identity.example.test");
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect_err("a remote http issuer");
        assert_eq!(error.pointer(), "/authentication/oidc/issuers/main/issuer");

        // The shared blocks leave the enclosing block closed.
        let mut document = base;
        document["authentication"]["oidc"]["issuerr"] =
            serde_json::json!("https://identity.example.test");
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect_err("an unknown oidc member");
        assert_eq!(
            refusal(&error),
            (
                "config.unknown-key".to_owned(),
                "/authentication/oidc/issuerr".to_owned()
            )
        );
    }

    /// The platform blocks are read through the shared-block recipe rather
    /// than serde `flatten`, so every unknown key inside one is reported, each
    /// at its own line and column, not only the first.
    #[test]
    fn two_unknown_keys_inside_each_shared_block_are_all_reported_with_positions() {
        let root = canonical_tempdir();
        let document = operator_document(&root.path().join("package"), "development-loopback");
        let insert_after = |text: String, line: &str, added: &str| {
            assert!(text.contains(line), "the fixture holds {line:?}");
            text.replacen(line, &format!("{line}{added}"), 1)
        };
        let text = insert_after(
            document,
            "        issuer: https://identity.example.test\n",
            "        issuers: canary-a\n        allowedClient: canary-b\n",
        );
        let text = insert_after(
            text,
            "  hashKeyRef: secret:file/audit\n",
            "  hashKey: canary-c\n  paths: canary-d\n",
        );
        let error = RuntimeConfig::loader(DEFAULT_POSTURE)
            .parse_str::<RuntimeConfig>(&text, |_| None)
            .expect_err("unknown keys inside the shared blocks are refused");
        let line_of = |key: &str| {
            text.lines()
                .position(|line| line.trim_start().starts_with(&format!("{key}: canary-")))
                .map(|index| index + 1)
                .expect("the fixture holds the key")
        };
        let reported: Vec<(String, String, Option<usize>, Option<usize>)> = error
            .diagnostics()
            .iter()
            .map(|diagnostic| {
                let source = diagnostic
                    .source
                    .as_ref()
                    .expect("a reader diagnostic has a source");
                (
                    diagnostic.code.clone(),
                    diagnostic.path.clone(),
                    source.line,
                    source.column,
                )
            })
            .collect();
        for (path, key, column) in [
            ("/authentication/oidc/issuers/main/issuers", "issuers", 9),
            (
                "/authentication/oidc/issuers/main/allowedClient",
                "allowedClient",
                9,
            ),
            ("/audit/hashKey", "hashKey", 3),
            ("/audit/paths", "paths", 3),
        ] {
            let expected = (
                "config.unknown-key".to_owned(),
                path.to_owned(),
                Some(line_of(key)),
                Some(column),
            );
            assert!(reported.contains(&expected), "{expected:?} in {reported:?}");
        }
        let human = error.to_string();
        assert!(!human.contains("canary-"), "{human}");
    }

    /// A `taskGrantStatus` entry is the platform's shared status block, so
    /// every unknown key inside one is reported at its own line and column,
    /// and the refusal never repeats the value.
    #[test]
    fn unknown_keys_inside_a_task_grant_status_entry_are_reported_with_positions() {
        let root = canonical_tempdir();
        let mut document = operator_value(&root.path().join("package"), "development-loopback");
        document["taskGrantStatus"] = serde_json::json!([{
            "sourceIssuer": "urn:casework:source",
            "baseUrl": "https://status.example.test",
            "tokenEndpoint": "https://identity.example.test/token",
            "clientAssertionAudience": "urn:identity:test",
            "clientId": "scheduling-status",
            "privateKeyRef": "secret:file/status-key",
            "statusResource": "urn:casework:test",
            "statusScopes": "canary-a",
            "scopes": "canary-b"
        }]);
        let text = serde_norway::to_string(&document).unwrap();
        let error = RuntimeConfig::loader(DEFAULT_POSTURE)
            .parse_str::<RuntimeConfig>(&text, |_| None)
            .expect_err("unknown keys inside a status entry are refused");
        let position_of = |key: &str| {
            text.lines()
                .enumerate()
                .find_map(|(index, line)| {
                    line.find(&format!("{key}: canary-"))
                        .map(|column| (index + 1, column + 1))
                })
                .expect("the fixture holds the key")
        };
        let reported: Vec<(String, String, Option<usize>, Option<usize>)> = error
            .diagnostics()
            .iter()
            .map(|diagnostic| {
                let source = diagnostic
                    .source
                    .as_ref()
                    .expect("a reader diagnostic has a source");
                (
                    diagnostic.code.clone(),
                    diagnostic.path.clone(),
                    source.line,
                    source.column,
                )
            })
            .collect();
        for (path, key) in [
            ("/taskGrantStatus/0/statusScopes", "statusScopes"),
            ("/taskGrantStatus/0/scopes", "scopes"),
        ] {
            let (line, column) = position_of(key);
            let expected = (
                "config.unknown-key".to_owned(),
                path.to_owned(),
                Some(line),
                Some(column),
            );
            assert!(reported.contains(&expected), "{expected:?} in {reported:?}");
        }
        let human = error.to_string();
        assert!(!human.contains("canary-"), "{human}");
    }

    #[test]
    fn an_explicit_null_is_refused_where_an_omitted_member_would_load() {
        let root = canonical_tempdir();
        let mut document = operator_value(&root.path().join("package"), "development-loopback");
        document["audit"] = serde_json::json!({
            "hashKeyRef": "secret:env/AUDIT_HASH_KEY",
            "destination": "stdout"
        });
        let audit = parse_runtime(&document)
            .expect("an omitted path loads")
            .audit;
        assert_eq!(
            audit.destination().expect("stdout takes no file settings"),
            AuditDestination::Stdout
        );

        for (nulled, pointer) in [
            (&["audit", "path"][..], "/audit/path"),
            (
                &["authentication", "oidc", "issuers", "main", "scopeClaim"][..],
                "/authentication/oidc/issuers/main/scopeClaim",
            ),
            (
                &["destinations", "reminders"][..],
                "/destinations/reminders",
            ),
        ] {
            let mut document = document.clone();
            let (last, parents) = nulled.split_last().unwrap();
            let mut member = &mut document;
            for parent in parents {
                member = &mut member[*parent];
            }
            member[*last] = serde_json::Value::Null;
            let error = parse_runtime(&document).expect_err("an explicit null is refused");
            assert_eq!(error.pointer(), pointer, "{error}");
        }
    }

    #[test]
    fn the_metrics_listener_must_be_private_and_apart_from_the_listener() {
        let root = canonical_tempdir();
        for bind in [
            "127.0.0.1:8105",
            "0.0.0.0:9090",
            "[::]:9090",
            "203.0.113.4:9090",
            "127.0.0.1:0",
            "[2001:db8::1]:9090",
        ] {
            let (_, mut document) = development(root.path());
            document["metricsListener"] = serde_json::json!({"bind": bind});
            let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
                .expect_err("the metrics listener is refused");
            assert!(
                matches!(
                    error,
                    RuntimeConfigError::InvalidMetricsListener(_)
                        | RuntimeConfigError::MetricsListenerSharesSocket(_)
                ),
                "{bind}: {error}"
            );
            assert!(!format!("{error:?}").contains(bind));
        }
        let (_, mut document) = development(root.path());
        document["metricsListener"] = serde_json::json!({"bind": "127.0.0.1:9100"});
        let config = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect("a private metrics listener is accepted");
        assert!(config.metrics_listener.is_some());
        let (_, document) = development(root.path());
        let config =
            RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE).unwrap();
        assert!(config.metrics_listener.is_none());
    }

    #[test]
    fn the_metrics_wildcard_needs_container_private_exposure() {
        let root = canonical_tempdir();
        let load = |metrics: serde_json::Value| {
            let (_, mut document) = development(root.path());
            document["metricsListener"] = metrics;
            RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
        };
        assert!(matches!(
            load(serde_json::json!({"bind": "0.0.0.0:9100"})),
            Err(RuntimeConfigError::InvalidMetricsListener(
                MetricsBindError::Unspecified
            ))
        ));
        assert!(load(
            serde_json::json!({"bind": "0.0.0.0:9100", "networkExposure": "container-private"})
        )
        .is_ok());
        assert!(matches!(
            load(
                serde_json::json!({"bind": "203.0.113.4:9100", "networkExposure": "container-private"})
            ),
            Err(RuntimeConfigError::InvalidMetricsListener(
                MetricsBindError::NotPrivate
            ))
        ));
        assert!(matches!(
            load(
                serde_json::json!({"bind": "0.0.0.0:8105", "networkExposure": "container-private"})
            ),
            Err(RuntimeConfigError::MetricsListenerSharesSocket(
                MetricsBindError::OverlapsServedSocket("listener")
            ))
        ));
    }

    #[test]
    fn a_metrics_refusal_names_its_cause_and_remedy() {
        let root = canonical_tempdir();
        let refusal = |bind: &str| {
            let (_, mut document) = development(root.path());
            document["metricsListener"] = serde_json::json!({"bind": bind});
            let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
                .expect_err("the metrics listener is refused");
            (error.to_string(), error.suggested_action())
        };
        let (message, action) = refusal("203.0.113.4:9100");
        assert!(message.contains("must be loopback or private"), "{message}");
        assert!(
            action.contains("keep metrics off public addresses"),
            "{action}"
        );
        assert!(!action.contains("container-private"), "{action}");
        let (_, action) = refusal("127.0.0.1:0");
        assert!(action.contains("non-zero port"), "{action}");
        assert!(!action.contains("container-private"), "{action}");
        let (_, action) = refusal("127.0.0.1:8105");
        assert!(action.contains("its own port"), "{action}");
        assert!(!action.contains("container-private"), "{action}");
        let (_, action) = refusal("0.0.0.0:9100");
        assert!(
            action.contains("metricsListener.networkExposure: container-private"),
            "{action}"
        );
    }

    #[test]
    fn cfg_check_1_a_deferred_exposure_defers_the_wildcard_judgement() {
        let root = canonical_tempdir();
        let mut document = operator_value(&root.path().join("package"), "development-loopback");
        document["metricsListener"] = serde_json::json!({
            "bind": "0.0.0.0:9464",
            "networkExposure": "${SCHEDULING_OFFLINE_CHECK_UNSET_EXPOSURE}"
        });
        let path = write_operator(root.path(), document);
        assert!(check_runtime(&path, None, false, DEFAULT_POSTURE)
            .diagnostics
            .is_empty());
    }

    #[test]
    fn the_metrics_listener_may_not_share_a_wildcard_listener_port() {
        assert!(!valid_metrics_listener(
            "10.0.0.5:8100".parse().unwrap(),
            ListenerNetworkExposure::PrivateAddress,
            "0.0.0.0:8100".parse().unwrap()
        ));
        assert!(!valid_metrics_listener(
            "10.0.0.5:8100".parse().unwrap(),
            ListenerNetworkExposure::PrivateAddress,
            "[::]:8100".parse().unwrap()
        ));
        assert!(valid_metrics_listener(
            "[fd00::5]:8100".parse().unwrap(),
            ListenerNetworkExposure::PrivateAddress,
            "0.0.0.0:8100".parse().unwrap()
        ));
    }

    #[test]
    fn the_access_token_profile_accepts_exactly_rs256_and_es256() {
        let root = canonical_tempdir();
        let (_, document) = development(root.path());
        let config = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect("configuration is accepted");
        assert_eq!(
            config.verifier_profile("main").unwrap().allowed_algorithms,
            vec![
                jsonwebtoken::Algorithm::RS256,
                jsonwebtoken::Algorithm::ES256
            ]
        );
    }

    #[test]
    fn the_access_token_profile_admits_only_the_rfc_9068_pair() {
        let root = canonical_tempdir();
        let (_, document) = development(root.path());
        let config = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .expect("configuration is accepted");
        let profile = config.verifier_profile("main").unwrap();
        assert!(
            is_access_token_typ_pair(&profile.allowed_typ),
            "the access-token profile is not the RFC 9068 pair: {:?}",
            profile.allowed_typ
        );
        assert!(
            !profile
                .allowed_typ
                .iter()
                .any(|value| value.eq_ignore_ascii_case("JWT")),
            "a plain JWT reaches the access-token profile: {:?}",
            profile.allowed_typ
        );
    }

    #[test]
    fn listener_requires_a_private_address_or_explicit_container_network() {
        let listener = |bind: &str, exposure, tls_termination| ListenerConfig {
            bind: bind.parse().unwrap(),
            tls_termination,
            network_exposure: exposure,
        };
        assert!(listener(
            "127.0.0.1:8105",
            ListenerNetworkExposure::PrivateAddress,
            TlsTermination::OperatorControlledUpstream,
        )
        .is_valid());
        assert!(!listener(
            "203.0.113.10:8105",
            ListenerNetworkExposure::ContainerPrivate,
            TlsTermination::OperatorControlledUpstream,
        )
        .is_valid());
        assert!(listener(
            "[::]:8105",
            ListenerNetworkExposure::ContainerPrivate,
            TlsTermination::OperatorControlledUpstream,
        )
        .is_valid());
        assert!(!listener(
            "10.20.30.40:8105",
            ListenerNetworkExposure::PrivateAddress,
            TlsTermination::DevelopmentLoopback,
        )
        .is_valid());

        // The runtime refuses the same listener at load.
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["listener"]["bind"] = serde_json::json!("10.20.30.40:8105");
        let error = RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
            .unwrap_err();
        assert_eq!(
            refusal(&error),
            (
                "scheduling.runtime.invalid-listener".to_owned(),
                "/listener/bind".to_owned()
            )
        );
    }

    /// `loopback-plaintext` places the listener on loopback in every posture
    /// and either spelling admits a loopback HTTP issuer in production.
    #[test]
    fn loopback_plaintext_places_the_listener_and_relaxes_nothing() {
        let root = canonical_tempdir();
        let (_, base) = development(root.path());
        let load = |tls: &str, bind: &str, issuer: Option<&str>| {
            let mut document = base.clone();
            document["listener"]["tlsTermination"] = serde_json::json!(tls);
            document["listener"]["bind"] = serde_json::json!(bind);
            if let Some(issuer) = issuer {
                document["authentication"]["oidc"]["issuers"]["main"]["issuer"] =
                    serde_json::json!(issuer);
            }
            RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
        };

        load("loopback-plaintext", "127.0.0.1:8105", None).expect("a loopback bind is admitted");
        for tls in ["development-loopback", "loopback-plaintext"] {
            let error = load(tls, "10.20.30.40:8105", None).unwrap_err();
            assert_eq!(
                refusal(&error),
                (
                    "scheduling.runtime.invalid-listener".to_owned(),
                    "/listener/bind".to_owned()
                ),
                "{tls}"
            );
        }

        let issuer = "http://127.0.0.1:8082";
        load("development-loopback", "127.0.0.1:8105", Some(issuer))
            .expect("development-loopback admits a loopback http issuer");
        load("loopback-plaintext", "127.0.0.1:8105", Some(issuer))
            .expect("loopback-plaintext admits a loopback http issuer");
    }

    #[test]
    fn offline_check_defers_call_context_settings_without_loading_the_keys() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        document["authentication"]["callContext"] = serde_json::json!({
            "trustDomain": "${SCHEDULING_TEST_SESSION_ORIGIN}",
            "jwksSource": {
                "type": "${SCHEDULING_TEST_SESSION_KEY_SOURCE}",
                "documentRef": "secret:file/session.json"
            }
        });
        let path = write_operator(root.path(), document);
        let check = check_runtime(&path, None, false, DEFAULT_POSTURE);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
        assert!(!root.path().join("secrets").exists());
    }

    #[test]
    fn call_context_verifier_loads_only_the_configured_session_keys() {
        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        let directory = root.path().join("secrets");
        std::fs::create_dir(&directory).unwrap();
        let config = parse_runtime(&document).unwrap();
        let secrets = config
            .secret_providers
            .resolver(config.development_witness())
            .unwrap();
        assert!(config.call_context_verifier(&secrets).unwrap().is_none());

        document["authentication"]["callContext"] = serde_json::json!({
            "trustDomain": "https://session.example.test",
            "jwksSource": {"type": "static", "documentRef": "secret:file/session.json"}
        });
        let config =
            RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE).unwrap();
        let error = config.call_context_verifier(&secrets).unwrap_err();
        assert_eq!(
            error.pointer(),
            "/authentication/callContext/jwksSource/documentRef"
        );

        let key = registry_platform_testing::access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let keys = registry_platform_testing::jwks_from_private_jwk(&key);
        std::fs::write(directory.join("session.json"), keys.to_string()).unwrap();
        let verifier = config.call_context_verifier(&secrets).unwrap().unwrap();
        assert_eq!(verifier.trust_domain(), "https://session.example.test");
        assert_eq!(
            verifier.key_set().key_ids().collect::<Vec<_>>(),
            [key.kid.as_deref().unwrap()]
        );
    }

    /// An issuer or declared key endpoint the issuer network policy refuses
    /// stops startup with the endpoint and the remedy, never the address.
    #[tokio::test]
    async fn startup_names_the_remedy_when_the_policy_refuses_the_issuer_or_declared_keys() {
        for (issuer, jwks_source, endpoint) in [
            (
                "https://169.254.169.254",
                serde_json::json!({"type": "discovery"}),
                "issuer endpoint",
            ),
            (
                "https://identity.example.test",
                serde_json::json!({"type": "uri", "uri": "https://169.254.169.254/keys"}),
                "configured JWKS endpoint",
            ),
        ] {
            let root = canonical_tempdir();
            let (_, mut document) = development(root.path());
            document["authentication"]["oidc"]["issuers"]["main"]["issuer"] =
                serde_json::json!(issuer);
            document["authentication"]["oidc"]["issuers"]["main"]["jwksSource"] = jwks_source;
            let config =
                RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE)
                    .unwrap();
            let secrets = config
                .secret_providers
                .resolver(config.development_witness())
                .unwrap();
            let error = config
                .jwks_fetcher("main", &secrets)
                .await
                .map(|_| ())
                .expect_err("the issuer network policy refuses the endpoint");
            assert_eq!(error.code(), "scheduling.runtime-dependency.unavailable");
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

    /// The runtime's static JWKS arm hands the resolved document to the
    /// shared parser and refuses a key set it cannot trust before any
    /// verifier exists: a symmetric key, an unnamed key, two keys sharing a
    /// name, a private key member, or no key at all. The operator is told
    /// which rule the file broke, under the code for an unusable key file
    /// and never the issuer-unreachable one.
    #[cfg(unix)]
    #[tokio::test]
    async fn static_jwks_requires_unique_named_asymmetric_keys() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = canonical_tempdir();
        let (_, mut document) = development(root.path());
        let secrets_root = root.path().join("secrets");
        std::fs::create_dir(&secrets_root).unwrap();
        document["authentication"]["oidc"]["issuers"]["main"]["jwksSource"] =
            serde_json::json!({"type": "static", "documentRef": "secret:file/jwks.json"});
        let config =
            RuntimeConfig::load(write_operator(root.path(), document), DEFAULT_POSTURE).unwrap();
        let secrets = config
            .secret_providers
            .resolver(config.development_witness())
            .unwrap();
        let jwks = secrets_root.join("jwks.json");

        let write_jwks = |bytes: &[u8]| {
            std::fs::write(&jwks, bytes).unwrap();
            std::fs::set_permissions(&jwks, std::fs::Permissions::from_mode(0o600)).unwrap();
        };

        write_jwks(br#"{"keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB"}]}"#);
        config
            .jwks_fetcher("main", &secrets)
            .await
            .expect("one named asymmetric key is accepted");

        // Members the key set rule does not name are not inspected.
        write_jwks(
            br#"{"issuer":"https://issuer.test","keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB","ext":true,"x5c":["AA=="],"x5t":"AA","x5u":"https://issuer.test/chain"}]}"#,
        );
        config
            .jwks_fetcher("main", &secrets)
            .await
            .expect("unknown public members are ignored");

        for (case, invalid, text) in [
            (
                "symmetric",
                br#"{"keys":[{"kty":"oct","kid":"one","k":"AA"}]}"#.as_slice(),
                "symmetric key",
            ),
            (
                "unnamed",
                br#"{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}"#,
                "has no \"kid\"",
            ),
            (
                "duplicate name",
                br#"{"keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB"},{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB"}]}"#,
                "repeats the \"kid\"",
            ),
            ("empty", br#"{"keys":[]}"#, "holds no keys"),
            (
                "private member",
                br#"{"keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB","d":"AQAB"}]}"#,
                "private-key member \"d\"",
            ),
            (
                "repeated member name",
                br#"{"keys":[{"kty":"RSA","kid":"one","kid":"two","n":"AQAB","e":"AQAB"}]}"#,
                "repeats a member name",
            ),
        ] {
            write_jwks(invalid);
            let error = config
                .jwks_fetcher("main", &secrets)
                .await
                .map(|_| ())
                .expect_err(case);
            assert_eq!(
                refusal(&error),
                (
                    "scheduling.runtime.unreadable-jwks-secret".to_owned(),
                    "/authentication/oidc/issuers/main/jwksSource/documentRef".to_owned()
                ),
                "{case}"
            );
            assert!(error.to_string().contains(text), "{case}: {error}");
            assert!(!error.in_file(), "{case}");
        }
    }

    #[test]
    fn a_destination_url_splits_into_origin_and_fixed_path() {
        for (url, origin, path) in [
            (
                "https://bus.example/reminders",
                "https://bus.example",
                "/reminders",
            ),
            (
                "http://127.0.0.1:9000/outbox",
                "http://127.0.0.1:9000",
                "/outbox",
            ),
            ("https://bus.example", "https://bus.example", "/"),
        ] {
            let parsed = written_reminder_url(url).unwrap();
            assert_eq!(parsed.origin().ascii_serialization(), origin);
            assert_eq!(parsed.path(), path);
        }
        for refused in [
            "https://bus.example/alpha/../reminders",
            "https://bus.example/r?wide=1",
            "https://bus.example/r#f",
            "\u{0001}https://bus.example/reminders",
            "not a url",
        ] {
            assert!(written_reminder_url(refused).is_none());
        }
    }

    /// Without a transport declaration, plain HTTP is admitted only on a loopback
    /// host: any address of 127.0.0.0/8, `::1`, a mapped loopback address, or
    /// the exact name `localhost`. Another host, or another spelling of the
    /// name, is refused.
    #[test]
    fn plain_http_destinations_take_only_loopback_hosts() {
        for accepted in [
            "http://127.0.0.1:8080/hook",
            "http://127.0.0.2:8080/hook",
            "http://[::1]:8080/hook",
            "http://[::ffff:127.0.0.1]:8080/hook",
            "http://localhost:8080/hook",
            "http://LOCALHOST:8080/hook",
            "https://example.test/hook",
        ] {
            assert!(
                select_destination(&url::Url::parse(accepted).unwrap(), None, &[]).is_ok(),
                "{accepted}"
            );
        }
        for refused in [
            "http://10.0.0.1:8080/hook",
            "http://[::ffff:10.0.0.1]:8080/hook",
            "http://0.0.0.0:8080/hook",
            "http://[::]:8080/hook",
            "http://169.254.169.254/hook",
            "http://a.localhost:8080/hook",
            "http://localhost.:8080/hook",
            "http://example.test/hook",
        ] {
            assert!(
                select_destination(&url::Url::parse(refused).unwrap(), None, &[]).is_err(),
                "{refused}"
            );
        }
    }

    /// A runtime file that breaks three rules, each away from the others.
    fn file_breaking_three_rules(root: &Path) -> PathBuf {
        let mut document = operator_value(&root.join("package"), "development-loopback");
        document["identity"]["databaseId"] = serde_json::json!(" padded ");
        document["listener"]["bind"] = serde_json::json!("10.0.0.5:8100");
        document["destinations"] = serde_json::json!({
            "reminders": {"url": "http://reminders.example.test/due", "hmacSha256KeyRef": "secret:file/reminder"}
        });
        write_operator(root, document)
    }

    #[test]
    fn cfg_check_1_every_rule_a_runtime_file_breaks_is_reported_at_its_position() {
        let root = canonical_tempdir();
        let path = file_breaking_three_rules(root.path());
        let check = check_runtime(&path, None, false, DEFAULT_POSTURE);
        assert!(!check.unavailable);
        let found: Vec<(&str, &str)> = check
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                (
                    "platform.destination.private-network-not-declared",
                    "/destinations/reminders/url"
                ),
                (
                    "scheduling.runtime.invalid-database-id",
                    "/identity/databaseId"
                ),
                ("scheduling.runtime.invalid-listener", "/listener/bind"),
            ]
        );
        for diagnostic in &check.diagnostics {
            assert_eq!(
                diagnostic.artifact.as_deref(),
                Some(SCHEDULING_RUNTIME_KIND)
            );
            let source = diagnostic.source.as_ref().expect("a positioned finding");
            assert_eq!(source.file, path.display().to_string());
            assert!(source.line.is_some(), "{diagnostic:?}");
            assert!(!diagnostic.suggested_action.is_empty(), "{diagnostic:?}");
            for value in ["padded", "10.0.0.5", "reminders.example.test"] {
                assert!(!diagnostic.message.contains(value), "{diagnostic:?}");
                assert!(
                    !diagnostic.suggested_action.contains(value),
                    "{diagnostic:?}"
                );
            }
        }
    }

    #[test]
    fn hook_destination_ids_refuse_separator_lookalikes_at_both_keys() {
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

        let root = canonical_tempdir();
        let mut document = operator_value(&root.path().join("package"), "development-loopback");
        document["destinations"]["hooks"] = serde_json::json!({
            "reminder-hook": {
                "url": "https://events.example.test/scheduling",
                "hmacSha256KeyRef": "secret:file/reminder-hook"
            },
            "reminder_hook": {
                "url": "https://events.example.test/scheduling",
                "hmacSha256KeyRef": "secret:file/other-hook"
            }
        });
        let config = parse_runtime(&document).expect("typed runtime remains available");
        assert!(config
            .findings(None)
            .iter()
            .any(RuntimeConfigError::is_identifier_collision));
        let path = write_operator(root.path(), document);
        let text = std::fs::read_to_string(&path).unwrap();
        let check = check_runtime(&path, None, false, DEFAULT_POSTURE);
        let collisions = check
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code.ends_with("-id-collision"))
            .collect::<Vec<_>>();
        assert_eq!(collisions.len(), 1, "{collisions:?}");
        let diagnostic = collisions[0];
        assert_eq!(
            diagnostic.code,
            "scheduling.runtime.hook-destination-id-collision"
        );
        assert_eq!(diagnostic.path, "/destinations/hooks/reminder_hook");
        assert_eq!(diagnostic.related.len(), 1);
        assert_eq!(
            diagnostic.related[0].path,
            "/destinations/hooks/reminder-hook"
        );
        let source = diagnostic.source.as_ref().expect("primary source");
        assert_eq!(
            (source.line.unwrap(), source.column.unwrap()),
            key_position(&text, "reminder_hook")
        );
        assert_eq!(
            (
                diagnostic.related[0].line.unwrap(),
                diagnostic.related[0].column.unwrap(),
            ),
            key_position(&text, "reminder-hook")
        );
        let mut independent = operator_value(&root.path().join("package"), "development-loopback");
        independent["destinations"]["hooks"] = serde_json::json!({
            "reminder-hook": {
                "url": "https://events.example.test/scheduling",
                "hmacSha256KeyRef": "secret:file/reminder-hook"
            }
        });
        let path = write_operator(root.path(), independent);
        assert!(check_runtime(&path, None, false, DEFAULT_POSTURE)
            .diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.code.ends_with("-id-collision")));
    }

    #[test]
    fn cfg_check_1_an_absent_member_is_located_at_the_mapping_that_lacks_it() {
        let root = canonical_tempdir();
        let mut document = operator_value(&root.path().join("package"), "development-loopback");
        document.as_object_mut().unwrap().remove("identity");
        let path = write_operator(root.path(), document);
        let check = check_runtime(&path, None, false, DEFAULT_POSTURE);
        assert_eq!(check.diagnostics.len(), 1, "{:?}", check.diagnostics);
        let diagnostic = &check.diagnostics[0];
        assert_eq!(diagnostic.code, "scheduling.runtime.missing-identity");
        assert_eq!(diagnostic.path, "/identity");
        assert_eq!(diagnostic.source.as_ref().unwrap().line, Some(1));
    }

    #[test]
    fn cfg_check_1_a_deferred_listener_defers_only_the_metrics_socket_comparison() {
        let root = canonical_tempdir();
        let check = |bind: &str| {
            let mut document = operator_value(&root.path().join("package"), "development-loopback");
            document["listener"]["bind"] =
                serde_json::json!("${SCHEDULING_OFFLINE_CHECK_UNSET_BIND}");
            document["metricsListener"] = serde_json::json!({"bind": bind});
            let path = write_operator(root.path(), document);
            check_runtime(&path, None, false, DEFAULT_POSTURE)
                .diagnostics
                .iter()
                .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
                .collect::<Vec<_>>()
        };
        // The stand-in listener is 127.0.0.1:8100: a metrics bind on it is not
        // judged until the environment supplies the real listener.
        assert!(check("127.0.0.1:8100").is_empty());
        for bind in ["169.254.1.1:9464", "203.0.113.4:9464", "0.0.0.0:9464"] {
            assert_eq!(
                check(bind),
                [(
                    "scheduling.runtime.invalid-metrics-listener".to_owned(),
                    "/metricsListener/bind".to_owned()
                )],
                "{bind}"
            );
        }
    }

    #[test]
    fn cfg_check_1_a_rule_reading_a_deferred_expression_is_left_out() {
        let root = canonical_tempdir();
        let mut document = operator_value(&root.path().join("package"), "development-loopback");
        document["listener"]["bind"] = serde_json::json!("${SCHEDULING_OFFLINE_CHECK_UNSET_BIND}");
        // Under operator-controlled-upstream an empty client list is refused;
        // the rule reads the deferred termination, so the check leaves it out.
        document["listener"]["tlsTermination"] =
            serde_json::json!("${SCHEDULING_OFFLINE_CHECK_UNSET_TLS}");
        let path = write_operator(root.path(), document);
        let deferred = check_runtime(&path, None, false, DEFAULT_POSTURE);
        assert!(
            deferred.diagnostics.is_empty(),
            "{:?}",
            deferred.diagnostics
        );

        let substituted = check_runtime(&path, None, true, DEFAULT_POSTURE);
        let found: Vec<(&str, &str)> = substituted
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                ("config.substitution", "/listener/bind"),
                ("config.substitution", "/listener/tlsTermination"),
            ]
        );
    }

    #[test]
    fn cfg_check_1_a_member_after_a_value_of_two_expressions_is_still_checked() {
        let root = canonical_tempdir();
        let mut document = operator_value(&root.path().join("package"), "development-loopback");
        document["listener"]["bind"] = serde_json::json!(
            "${SCHEDULING_OFFLINE_CHECK_UNSET_HOST}:${SCHEDULING_OFFLINE_CHECK_UNSET_PORT}"
        );
        document["retention"]["hookPayloadRetentionDays"] = serde_json::json!(0);
        let path = write_operator(root.path(), document);
        let check = check_runtime(&path, None, false, DEFAULT_POSTURE);
        let found: Vec<(&str, &str)> = check
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect();
        assert_eq!(
            found,
            [("config.out-of-range", "/retention/hookPayloadRetentionDays")]
        );
    }

    #[test]
    fn cfg_check_1_the_policy_rules_run_against_the_given_policy() {
        let root = canonical_tempdir();
        let document = operator_value(&root.path().join("package"), "development-loopback");
        let path = write_operator(root.path(), document);
        assert!(check_runtime(&path, None, false, DEFAULT_POSTURE)
            .diagnostics
            .is_empty());

        let policy = SchedulingPolicy::read(
            AUTHORED_POLICY_FILE,
            format!("{POLICY}{OBSERVER}").as_bytes(),
        )
        .unwrap()
        .value;
        let check = check_runtime(&path, Some(&policy), false, DEFAULT_POSTURE);
        let found: Vec<(&str, &str)> = check
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect();
        assert_eq!(
            found,
            [(
                "scheduling.runtime.unbound-hook-destination",
                "/destinations/hooks"
            )]
        );
        assert!(check.diagnostics[0].source.as_ref().unwrap().line.is_some());
    }

    #[test]
    fn a_startup_refusal_reports_every_rule_the_runtime_file_breaks() {
        let root = canonical_tempdir();
        let path = file_breaking_three_rules(root.path());
        let error = RuntimeConfig::load(&path, DEFAULT_POSTURE).unwrap_err();
        assert_eq!(error.code(), "scheduling.runtime.invalid-database-id");
        let report = startup_report(&path, &error, DEFAULT_POSTURE).expect("a rule of the file");
        assert_eq!(report.error_count(), 3);
        assert!(report.diagnostics().iter().all(|diagnostic| diagnostic
            .source
            .as_ref()
            .unwrap()
            .line
            .is_some()));

        let mut document = operator_value(&root.path().join("package"), "development-loopback");
        document["listener"]["unknownOne"] = serde_json::json!(1);
        document["retention"]["unknownTwo"] = serde_json::json!(2);
        let path = write_operator(root.path(), document);
        let error = RuntimeConfig::load(&path, DEFAULT_POSTURE).unwrap_err();
        let report = startup_report(&path, &error, DEFAULT_POSTURE).expect("a loader refusal");
        let unknown: Vec<&str> = report
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.path.as_str())
            .collect();
        assert_eq!(unknown, ["/listener/unknownOne", "/retention/unknownTwo"]);
    }

    #[test]
    fn a_package_refusal_is_reported_at_the_package_root_member() {
        let root = canonical_tempdir();
        let document = operator_value(&root.path().join("package"), "development-loopback");
        let path = write_operator(root.path(), document);
        let error = RuntimeConfig::load(&path, DEFAULT_POSTURE).expect_err("no package exists");
        assert!(!error.in_file(), "{error}");
        let report =
            startup_report(&path, &error, DEFAULT_POSTURE).expect("a positioned package refusal");
        let [diagnostic] = report.diagnostics() else {
            panic!("one diagnostic expected: {report:?}");
        };
        assert_eq!(diagnostic.code, error.code());
        assert_eq!(diagnostic.path, "/package/root");
        let source = diagnostic.source.as_ref().expect("the file is named");
        assert!(source.line.is_some(), "{source:?}");
        assert!(!diagnostic.suggested_action.is_empty());
    }

    #[test]
    fn an_audit_path_refusal_never_repeats_the_configured_path() {
        let error = RuntimeConfigError::InvalidAuditDestination(
            AuditDestinationError::PathNamesReservedCompanion {
                stream: "registry-scheduling".to_owned(),
                suffix: ".state",
                companion: "state file",
            },
        );
        assert_eq!(error.pointer(), "/audit/path");
        assert!(
            !error.to_string().contains("registry-scheduling"),
            "{error}"
        );
    }
}
