// SPDX-License-Identifier: Apache-2.0
//! Startup ordering gate for one verified Registry package.

pub use registry_platform_oidc::StaticJwksError;
use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use axum::{middleware, Router};
use registry_platform_audit::AuditWriter;
use registry_platform_oidc::JwksFetcher;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_postgres::{Client, GenericClient};
use tracing_subscriber::filter::LevelFilter;

use crate::api::{
    authenticated_router_with_listener, HttpService, ReadRuntimeIdentity, ReadinessProbe,
    ServiceFuture,
};
use crate::attachment_verification_worker::AttachmentVerificationWorker;
use crate::audit::RegistryAudit;
use crate::auth::{AuthenticationConfigError, AuthenticatorIssuer, RegistryAuthenticator};
use crate::field_encryption::FieldEncryptionService;
use crate::hooks::{
    HookBlockedDeliveries, HookDeliveryService, HookRetainedBindingError, HookWorker,
};
use crate::metrics::{self, LastSuccess, Metrics, ProgressWorker};
use crate::migration::RowPolicyRemedy;
#[cfg(all(feature = "runtime", feature = "tooling"))]
use crate::model::CompiledRegistry;
use crate::package::{
    load_verified_package_for_startup, PackageError, PackageLoadContext, VerifiedPackage,
};
use crate::postgres::{
    catalog_drift_objects, inspect_baseline, verify_catalog_identity_for_catalog, AdvisorySeverity,
    BaselineAdvisory, DatabaseConnectionCause, ExpectedManagedCatalog, ExpectedRegistryIdentity,
    PostgresRecordMutationService, PostgresRecordReadService, PostgresRevisionReadService,
    PostgresSnapshotReadService, RecordTimerWorker, RegistryLockKey, RoleMode, RuntimePool,
    SqlIdentifier,
};
use crate::runtime_config::{load_verified_startup_config, RuntimeConfig, RuntimeConfigError};

/// Bounded startup refusal. Package paths, request identifiers, stored review
/// values, and physical catalog details are intentionally unavailable through
/// Display and Debug. A missing review authority may expose its authored
/// logical id and an aggregate retained-submission count to operator tooling;
/// production operational logs still render only the closed refusal class.
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum StartupError {
    #[error("{}", crate::migration::posture_mismatch_message(*.recorded))]
    PostureMismatch {
        recorded: registry_platform_config::Posture,
        declared: registry_platform_config::Posture,
    },
    #[error("the Registry runtime configuration was refused")]
    RuntimeConfig(RuntimeConfigError),
    #[error("the Registry package was refused")]
    PackageRefused(PackageError),
    #[error("{0}")]
    PackageEnvelopeRefused(String),
    #[error("the Registry database connection was refused")]
    DatabaseConnection(DatabaseConnectionCause),
    #[error("the Registry database is not ready for this package")]
    DatabaseUnready,
    /// A derived policy role the active package runs requests under is missing
    /// or was changed. The text names the cause without the role, which
    /// `bregctl plan` names.
    #[error("the Registry database is not ready for this package: {0}")]
    PolicyRole(crate::postgres::PolicyRoleFault),
    /// PostGIS, or the bbox role a spatial package needs, is missing or was
    /// changed. The text is the kernel's fixed, value-free invariant.
    #[error("the Registry database is not ready for this package: {0}")]
    PrerequisiteMissing(&'static str),
    /// Schema-test preparation refused a role or catalog prerequisite. The
    /// text is the kernel's fixed, value-free invariant, which names the cause
    /// without any role name, catalog value, or connection detail.
    #[error("the schema-test database setup was refused: {0}")]
    SchemaTestSetupRefused(&'static str),
    /// Managed database object names only. No catalog values, role names, or
    /// connection details are included.
    #[error("the Registry database catalog differs from the runtime package")]
    DatabaseCatalogDrift { objects: Vec<String> },
    /// An apply that did not finish left its target pinned.
    #[error("the Registry database is in maintenance after an apply that did not finish")]
    DatabaseInMaintenance,
    /// Only the schema fingerprint differs, so a definition or a column does,
    /// and there is no missing or added object to name.
    #[error("a definition or a column in the Registry database differs from the runtime package")]
    DefinitionsChanged,
    /// Installed row policies this release computes differently for the
    /// runtime package, as schema, table and policy name, and what installs
    /// the computed ones.
    #[error("the Registry database row policies differ from the runtime package")]
    RowPoliciesOutdated {
        policies: Vec<String>,
        remedy: RowPolicyRemedy,
    },
    /// One managed index cannot be used. Its rows are intact, so `repair`, a
    /// SQL statement, restores the catalog without a backup.
    #[error("the Registry database index `{index}` cannot be used; run `{repair}`")]
    DatabaseIndexInvalid { index: String, repair: String },
    /// The database holds no registry state: no package was ever applied.
    #[error(
        "the Registry database records no activated package; run `bregctl apply --package DIR \
         --initial` to activate the first package"
    )]
    DatabaseUninitialized,
    /// The database holds registry state this release does not recognise,
    /// such as the state a release before the activation ledger installed.
    #[error(
        "the Registry database holds registry state this release does not recognise; a release \
         reads only the state its predecessor wrote, so upgrade the database one release at a time"
    )]
    UnrecognizedDatabase,
    /// The database carries the attachment verification shape a pre-1.0
    /// release installed, which this release cannot upgrade in place.
    #[error(
        "the Registry database uses the attachment verification schema of a pre-1.0 release; \
         this release supports fresh installs only. Create a fresh database, rebuild the \
         package with this release's `bregctl test` and `bregctl package`, and run `bregctl \
         apply --package DIR --initial`"
    )]
    Pre1_0Schema,
    /// The database records a database id other than the runtime file's
    /// `identity.databaseId`.
    #[error(
        "the Registry database records a different database id than identity.databaseId; point \
         the runtime file at the database it names or correct identity.databaseId"
    )]
    DatabaseIdentityMismatch,
    /// The database records another package as active than the one at
    /// `package.root`.
    #[error(
        "the Registry database has not activated the package at package.root; run `bregctl plan \
         --package DIR` then `bregctl apply --package DIR`"
    )]
    ActivePackageMismatch,
    /// The database is not the physical instance the Registry's instance
    /// claim names, as a restored copy is until an operator adopts it.
    #[error("the Registry database is not the instance its claim names")]
    InstanceClaimMismatch,
    /// A separate runtime role can write the activation ledger or the
    /// registry state. The apply names the object and the exact fix, so the
    /// serving log carries no catalog detail.
    #[error(
        "the Registry runtime role can write the activation ledger or the registry state; run \
         `bregctl apply --package DIR` to name the fix"
    )]
    RuntimeWriteAuthority,
    /// A separate runtime role lacks a grant the active package gives it.
    #[error(
        "the Registry runtime role is missing grants the active package gives it; run `bregctl \
         apply --package DIR` to reissue them"
    )]
    RuntimeGrantsMissing,
    /// The runtime file names one role for a database the ledger records as
    /// activated for a separate runtime role.
    #[error(
        "the Registry database was activated for a separate runtime role but the runtime file \
         names one role; run `bregctl apply --package DIR` to activate it for one role"
    )]
    RoleModeChanged,
    /// Authored field address only, never the expression or database diagnostic.
    #[error("a persisted field pattern has invalid PostgreSQL syntax")]
    FieldPatternSyntax { entity_id: String, field_id: String },
    #[error("the Registry audit profile or destination was refused")]
    Audit,
    /// The audit writer refused the destination. The reason is the writer's
    /// own rule and recovery sentence, never a path or a secret.
    #[error("the Registry audit destination was refused: {0}")]
    AuditDestination(String),
    #[error("the Registry cursor profile was refused")]
    Cursor,
    #[error("the external source binding list or the external projection store was refused")]
    ExternalSources,
    #[error(
        "indexed external projections require separate migration and runtime PostgreSQL roles"
    )]
    ExternalProjectionRoleMode,
    #[error("the Registry OIDC key source was refused")]
    Oidc,
    /// The shared static key set rule refused the pinned key set. The cause
    /// names the rule and the key's position, never a key value.
    #[error("the Registry OIDC key source was refused")]
    StaticKeySet(StaticJwksError),
    #[error("the Registry authentication profile was refused")]
    Authentication,
    /// The project names clients that no `authentication.oidc.issuers` entry
    /// lists in `allowedClients`. `unrestricted` lists none.
    #[error(
        "the project names clients that no authentication.oidc.issuers entry lists in \
         allowedClients. List each client named in requesterClients, trusted actors, or consent \
         recipients in the allowedClients of the entry whose issuer signs its tokens"
    )]
    AuthenticationClientsUnlisted,
    #[error("the Registry event destination bindings were refused")]
    EventDestinations(String),
    /// Retained local deliveries whose program this package does not hold.
    /// The worker would dead-letter them, so startup refuses first. A `url`
    /// delivery without its destination never refuses startup: it is held.
    #[error(
        "{retained_deliveries} retained local hook deliveries need a program this package does \
         not hold; inspect them with `bregctl hook list` and either start the package they were \
         captured under until they drain or explicitly discard each delivery"
    )]
    RetainedHookBindings { retained_deliveries: u64 },
    /// Pending or leased hook deliveries were captured under an event
    /// source other than the one `identity.instanceId` derives. The worker
    /// would refuse each stored envelope and dead-letter it, so startup
    /// refuses first. Both values are deployment identifiers, not secrets.
    #[error(
        "{pending_deliveries} pending hook deliveries were captured under event source \
         {stored_source}, but identity.instanceId {configured_instance_id} derives another; \
         restore the previous identity.instanceId until those deliveries drain, then change it"
    )]
    InstanceIdChangedWithPendingDeliveries {
        stored_source: String,
        configured_instance_id: String,
        pending_deliveries: u64,
    },
    #[error("the Registry retained review bindings were refused")]
    ReviewBindings,
    #[error("{}", crate::review_store::REVIEW_INITIATOR_UPGRADE_ADVICE)]
    ReviewInitiatorUpgrade,
    #[error(
        "review authority {authority} is required by {retained_submissions} retained submissions"
    )]
    ReviewAuthorityMissing {
        authority: String,
        retained_submissions: u64,
    },
    #[error("the Registry attachment storage or verification binding was refused")]
    AttachmentStorage,
    #[error("the Registry field-encryption key state was refused")]
    FieldEncryption,
    #[error("the Registry listener could not be started")]
    Listener,
    #[error("the Registry shutdown signal failed")]
    Shutdown,
    #[error("a Registry background task stopped before shutdown was requested")]
    BackgroundTaskStopped,
    #[error("the record-timer native test control was refused")]
    TimerTestControl,
    #[error("the Registry operational log level was refused")]
    Logging,
}

pub type Result<T> = std::result::Result<T, StartupError>;

/// The closed severity vocabulary emitted by Base Registry Engine operational
/// events. Audit and Registry provenance use separate channels and types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationalLogLevel {
    Info,
    Warn,
    Error,
}

/// Closed hook state-transition failure codes. These codes identify only
/// the failed transition class and never carry destination or event values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HookStateTransitionCode {
    ClaimIdentityRefused,
    ClaimRecoveryFailed,
    ClaimSelectFailed,
    ClaimPolicyRefused,
    ClaimUpdateFailed,
    ClaimAuditFailed,
    ClaimCommitFailed,
}

impl HookStateTransitionCode {
    /// Every allowed state-transition code, used by exhaustive operational-log
    /// contract tests.
    pub const ALL: [Self; 7] = [
        Self::ClaimIdentityRefused,
        Self::ClaimRecoveryFailed,
        Self::ClaimSelectFailed,
        Self::ClaimPolicyRefused,
        Self::ClaimUpdateFailed,
        Self::ClaimAuditFailed,
        Self::ClaimCommitFailed,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaimIdentityRefused => "hook.claim.identity_refused",
            Self::ClaimRecoveryFailed => "hook.claim.recovery_failed",
            Self::ClaimSelectFailed => "hook.claim.select_failed",
            Self::ClaimPolicyRefused => "hook.claim.policy_refused",
            Self::ClaimUpdateFailed => "hook.claim.update_failed",
            Self::ClaimAuditFailed => "hook.claim.audit_failed",
            Self::ClaimCommitFailed => "hook.claim.commit_failed",
        }
    }
}

/// Closed Record-timer iteration failure causes. A cause names only the class
/// of the failed step and never carries record, SQL, or handler values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordTimerIterationCause {
    /// A pool checkout, query, or other runtime dependency failed.
    RuntimeUnavailable,
    /// A concurrent change won first: PostgreSQL aborted the transaction for
    /// serialization or deadlock, or a peer replica already settled the
    /// timer step this iteration had discovered.
    ConcurrencyConflict,
    /// The transaction reached its commit and its outcome is not proven.
    CommitUnresolved,
    HandlerFailure,
    FieldEncryptionUnavailable,
    /// Any other refusal of a timer step.
    Refused,
}

impl RecordTimerIterationCause {
    /// Every allowed cause, used by exhaustive operational-log contract tests.
    pub const ALL: [Self; 6] = [
        Self::RuntimeUnavailable,
        Self::ConcurrencyConflict,
        Self::CommitUnresolved,
        Self::HandlerFailure,
        Self::FieldEncryptionUnavailable,
        Self::Refused,
    ];

    const fn operational_message(self) -> &'static str {
        match self {
            Self::RuntimeUnavailable => "PostgreSQL or another runtime dependency was unavailable",
            Self::ConcurrencyConflict => "a concurrent change conflicted with this timer step",
            Self::CommitUnresolved => "the commit outcome is not proven",
            Self::HandlerFailure => "an action handler failed",
            Self::FieldEncryptionUnavailable => "field-encryption key state was unavailable",
            Self::Refused => "a timer step was refused",
        }
    }
}

/// The closed set of background tasks `serve` runs beside the HTTP listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackgroundTask {
    HookWorker,
    RecordTimerWorker,
    AttachmentVerificationWorker,
    ReviewWorker,
    SubjectAccessLogRetention,
    EvidenceRetention,
    ExternalProjectionRetention,
    ExternalRefresh,
    MetricsListener,
}

impl BackgroundTask {
    /// Every supervised task, used by exhaustive operational-log contract
    /// tests.
    pub const ALL: [Self; 9] = [
        Self::HookWorker,
        Self::RecordTimerWorker,
        Self::AttachmentVerificationWorker,
        Self::ReviewWorker,
        Self::SubjectAccessLogRetention,
        Self::EvidenceRetention,
        Self::ExternalProjectionRetention,
        Self::ExternalRefresh,
        Self::MetricsListener,
    ];

    /// The name an operator reads in the log.
    const fn as_str(self) -> &'static str {
        match self {
            Self::HookWorker => "hook delivery",
            Self::RecordTimerWorker => "Record timers",
            Self::AttachmentVerificationWorker => "attachment verification",
            Self::ReviewWorker => "reviews",
            Self::SubjectAccessLogRetention => "subject access log retention",
            Self::EvidenceRetention => "Evidence retention",
            Self::ExternalProjectionRetention => "external projection retention",
            Self::ExternalRefresh => "external refresh",
            Self::MetricsListener => "metrics listener",
        }
    }
}

/// The external views startup stages that can refuse `serve` or a check.
/// Each refusal logs its own code before startup returns
/// [`StartupError::ExternalSources`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalViewsStage {
    /// The runtime file's secret references could not be resolved.
    SourceSecrets,
    /// The external source binding list was refused.
    SourceLoad,
    /// The external projection store could not bind its scopes.
    StoreInstall,
    /// The external refresh plans could not be registered.
    RefreshRegister,
    /// The external projection status could not be read for a check.
    StoreStatus,
    /// The external refresh plan status could not be read for a check.
    RefreshStatus,
}

impl ExternalViewsStage {
    /// Every stage, used by exhaustive operational-log contract tests.
    pub const ALL: [Self; 6] = [
        Self::SourceSecrets,
        Self::SourceLoad,
        Self::StoreInstall,
        Self::RefreshRegister,
        Self::StoreStatus,
        Self::RefreshStatus,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceSecrets => "external_source.secrets",
            Self::SourceLoad => "external_source.load",
            Self::StoreInstall => "external_store.install",
            Self::RefreshRegister => "external_refresh.register",
            Self::StoreStatus => "external_store.status",
            Self::RefreshStatus => "external_refresh.status",
        }
    }
}

/// Log the refused external views stage by its code, then refuse startup.
fn external_views_refused<E>(stage: ExternalViewsStage) -> impl FnOnce(E) -> StartupError {
    move |_| {
        OperationalEvent::ExternalViewsRefused(stage).emit();
        StartupError::ExternalSources
    }
}

/// How a supervised background task ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackgroundTaskStop {
    Panicked,
    Returned,
}

impl BackgroundTaskStop {
    /// Both ways a task can end, used by exhaustive operational-log contract
    /// tests.
    pub const ALL: [Self; 2] = [Self::Panicked, Self::Returned];
}

const fn background_task_stop_code(task: BackgroundTask, stop: BackgroundTaskStop) -> &'static str {
    match (task, stop) {
        (BackgroundTask::HookWorker, BackgroundTaskStop::Panicked) => "hook.worker.panicked",
        (BackgroundTask::HookWorker, BackgroundTaskStop::Returned) => "hook.worker.returned",
        (BackgroundTask::RecordTimerWorker, BackgroundTaskStop::Panicked) => {
            "record_timer.worker.panicked"
        }
        (BackgroundTask::RecordTimerWorker, BackgroundTaskStop::Returned) => {
            "record_timer.worker.returned"
        }
        (BackgroundTask::AttachmentVerificationWorker, BackgroundTaskStop::Panicked) => {
            "attachment_verification.worker.panicked"
        }
        (BackgroundTask::AttachmentVerificationWorker, BackgroundTaskStop::Returned) => {
            "attachment_verification.worker.returned"
        }
        (BackgroundTask::ReviewWorker, BackgroundTaskStop::Panicked) => "review.worker.panicked",
        (BackgroundTask::ReviewWorker, BackgroundTaskStop::Returned) => "review.worker.returned",
        (BackgroundTask::SubjectAccessLogRetention, BackgroundTaskStop::Panicked) => {
            "subject_access_log.retention.panicked"
        }
        (BackgroundTask::SubjectAccessLogRetention, BackgroundTaskStop::Returned) => {
            "subject_access_log.retention.returned"
        }
        (BackgroundTask::EvidenceRetention, BackgroundTaskStop::Panicked) => {
            "evidence.retention.panicked"
        }
        (BackgroundTask::EvidenceRetention, BackgroundTaskStop::Returned) => {
            "evidence.retention.returned"
        }
        (BackgroundTask::ExternalProjectionRetention, BackgroundTaskStop::Panicked) => {
            "external_projection.retention.panicked"
        }
        (BackgroundTask::ExternalProjectionRetention, BackgroundTaskStop::Returned) => {
            "external_projection.retention.returned"
        }
        (BackgroundTask::ExternalRefresh, BackgroundTaskStop::Panicked) => {
            "external_refresh.worker.panicked"
        }
        (BackgroundTask::ExternalRefresh, BackgroundTaskStop::Returned) => {
            "external_refresh.worker.returned"
        }
        (BackgroundTask::MetricsListener, BackgroundTaskStop::Panicked) => {
            "metrics.listener.panicked"
        }
        (BackgroundTask::MetricsListener, BackgroundTaskStop::Returned) => {
            "metrics.listener.returned"
        }
    }
}

/// A rendered operational event. Its fields are an allowlist of low-cardinality,
/// value-free process state. It is deliberately unrelated to Registry audit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationalLogRecord {
    level: OperationalLogLevel,
    target: &'static str,
    message: &'static str,
    error: Option<&'static str>,
    code: Option<&'static str>,
}

impl OperationalLogRecord {
    #[must_use]
    pub const fn level(self) -> OperationalLogLevel {
        self.level
    }

    #[must_use]
    pub const fn target(self) -> &'static str {
        self.target
    }

    #[must_use]
    pub const fn message(self) -> &'static str {
        self.message
    }

    #[must_use]
    pub const fn error(self) -> Option<&'static str> {
        self.error
    }

    #[must_use]
    pub const fn code(self) -> Option<&'static str> {
        self.code
    }
}

/// The complete production operational-event vocabulary. Variants accept only
/// closed errors or codes, so request, record, SQL, secret, path, destination,
/// payload, upstream, and caller trace values cannot reach the renderer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OperationalEvent {
    StartupBegan,
    Listening,
    Stopped,
    StoppedWithError(StartupError),
    HookWorkerIterationFailed,
    /// Retained deliveries wait for a hook destination this deployment does
    /// not have, logged once at startup. `bregctl doctor` names it.
    HookDeliveriesBlocked,
    RecordTimerIterationFailed(RecordTimerIterationCause),
    AttachmentVerificationIterationFailed,
    AttachmentVerificationRetryPending,
    ReviewWorkerIterationFailed,
    /// At least one due review result lookup could not reach its authority on
    /// this pass.
    ReviewResultLookupsUnavailable,
    /// The queue ages could not be read for one metrics scrape, so that
    /// scrape publishes none.
    MetricsQueueSampleFailed,
    /// Record-timer state could not be read for one metrics scrape. Other
    /// independently sampled metrics remain available.
    MetricsTimerSampleFailed,
    /// Hook delivery counts could not be read for one metrics scrape.
    MetricsHookDeliverySampleFailed,
    /// Import run counts could not be read for one metrics scrape.
    MetricsIngestionRunSampleFailed,
    HookStateTransitionFailed(HookStateTransitionCode),
    /// One PostgreSQL baseline advisory, logged once at startup. It carries a
    /// closed code and message plus the server's observed setting counts.
    PostgresBaselineAdvisory(BaselineAdvisory),
    /// The role mode the runtime file selects, logged once at startup.
    RoleMode(RoleMode),
    /// An `authentication.oidc.issuers` entry leaves `allowedClients`
    /// unrestricted, logged once at startup. It names the member only.
    ClientsUnrestricted,
    /// A supervised background task panicked, or returned before shutdown
    /// was requested. The code names the task and how it ended.
    BackgroundTaskStopped(BackgroundTask, BackgroundTaskStop),
    /// An external views startup stage was refused. The code names the
    /// stage; startup then stops with [`StartupError::ExternalSources`].
    ExternalViewsRefused(ExternalViewsStage),
}

impl OperationalEvent {
    #[must_use]
    pub const fn record(&self) -> OperationalLogRecord {
        match self {
            Self::StartupBegan => OperationalLogRecord {
                level: OperationalLogLevel::Info,
                target: "registry_breg::startup",
                message: "Base Registry Engine startup began",
                error: None,
                code: None,
            },
            Self::Listening => OperationalLogRecord {
                level: OperationalLogLevel::Info,
                target: "registry_breg::startup",
                message: "Base Registry Engine is listening",
                error: None,
                code: None,
            },
            Self::Stopped => OperationalLogRecord {
                level: OperationalLogLevel::Error,
                target: "registry_breg::startup",
                message: "Base Registry Engine stopped",
                error: None,
                code: None,
            },
            Self::StoppedWithError(error) => OperationalLogRecord {
                level: OperationalLogLevel::Error,
                target: "registry_breg::startup",
                message: "Base Registry Engine stopped",
                error: Some(error.operational_message()),
                code: error.operational_code(),
            },
            Self::RoleMode(RoleMode::Single) => OperationalLogRecord {
                level: OperationalLogLevel::Info,
                target: "registry_breg::startup",
                message: "Base Registry Engine serves with the migration role (roleMode single); \
                          the activation ledger check catches mistakes but not someone holding \
                          that credential",
                error: None,
                code: Some("startup.role_mode.single"),
            },
            Self::RoleMode(RoleMode::Split) => OperationalLogRecord {
                level: OperationalLogLevel::Info,
                target: "registry_breg::startup",
                message: "Base Registry Engine serves with a separate runtime role (roleMode split)",
                error: None,
                code: Some("startup.role_mode.split"),
            },
            Self::ClientsUnrestricted => OperationalLogRecord {
                level: OperationalLogLevel::Info,
                target: "registry_breg::startup",
                message: "an authentication.oidc.issuers entry leaves allowedClients unrestricted: a token from any client of its issuer is accepted",
                error: None,
                code: Some("startup.authentication.clients_unrestricted"),
            },
            Self::HookWorkerIterationFailed => OperationalLogRecord {
                level: OperationalLogLevel::Warn,
                target: "registry_breg::hooks",
                message: "hook worker iteration failed",
                error: None,
                code: Some("hook.worker.iteration_failed"),
            },
            Self::HookDeliveriesBlocked => OperationalLogRecord {
                level: OperationalLogLevel::Warn,
                target: "registry_breg::hooks",
                message: "retained hook deliveries are blocked because their destination changed or is gone; run `bregctl doctor` to name it",
                error: None,
                code: Some("hook.deliveries.destination_blocked"),
            },
            Self::RecordTimerIterationFailed(cause) => OperationalLogRecord {
                level: OperationalLogLevel::Warn,
                target: "registry_breg::record_timer",
                message: "record timer worker iteration failed",
                error: Some(cause.operational_message()),
                code: Some("record_timer.worker.iteration_failed"),
            },
            Self::AttachmentVerificationIterationFailed => OperationalLogRecord {
                level: OperationalLogLevel::Warn,
                target: "registry_breg::attachment_verification",
                message: "attachment verification worker iteration failed",
                error: None,
                code: Some("attachment_verification.worker.iteration_failed"),
            },
            Self::AttachmentVerificationRetryPending => OperationalLogRecord {
                level: OperationalLogLevel::Warn,
                target: "registry_breg::attachment_verification",
                message: "attachment verification retry is pending",
                error: None,
                code: Some("attachment_verification.retry_pending"),
            },
            Self::ReviewWorkerIterationFailed => OperationalLogRecord {
                level: OperationalLogLevel::Warn,
                target: "registry_breg::review",
                message: "review worker iteration failed",
                error: None,
                code: Some("review.worker.iteration_failed"),
            },
            Self::ReviewResultLookupsUnavailable => OperationalLogRecord {
                level: OperationalLogLevel::Warn,
                target: "registry_breg::review",
                message: "BReg review result lookups are temporarily unavailable",
                error: None,
                code: Some("review.result_lookups.unavailable"),
            },
            Self::MetricsQueueSampleFailed => OperationalLogRecord {
                level: OperationalLogLevel::Warn,
                target: "registry_breg::metrics",
                message: "queue ages could not be sampled for this metrics scrape",
                error: None,
                code: Some("metrics.queue_sample.failed"),
            },
            Self::MetricsTimerSampleFailed => OperationalLogRecord {
                level: OperationalLogLevel::Warn,
                target: "registry_breg::metrics",
                message: "record timer state could not be sampled for this metrics scrape",
                error: None,
                code: Some("metrics.timer_sample.failed"),
            },
            Self::MetricsHookDeliverySampleFailed => OperationalLogRecord {
                level: OperationalLogLevel::Warn,
                target: "registry_breg::metrics",
                message: "hook delivery counts could not be sampled for this metrics scrape",
                error: None,
                code: Some("metrics.hook_delivery_sample.failed"),
            },
            Self::MetricsIngestionRunSampleFailed => OperationalLogRecord {
                level: OperationalLogLevel::Warn,
                target: "registry_breg::metrics",
                message: "import run counts could not be sampled for this metrics scrape",
                error: None,
                code: Some("metrics.ingestion_run_sample.failed"),
            },
            Self::HookStateTransitionFailed(code) => OperationalLogRecord {
                level: OperationalLogLevel::Warn,
                target: "registry_breg::hooks",
                message: "hook state transition failed",
                error: None,
                code: Some(code.as_str()),
            },
            Self::BackgroundTaskStopped(task, stop) => OperationalLogRecord {
                level: OperationalLogLevel::Error,
                target: "registry_breg::startup",
                message: match stop {
                    BackgroundTaskStop::Panicked => {
                        "a Base Registry Engine background task panicked"
                    }
                    BackgroundTaskStop::Returned => {
                        "a Base Registry Engine background task returned before shutdown was requested"
                    }
                },
                error: None,
                code: Some(background_task_stop_code(*task, *stop)),
            },
            Self::ExternalViewsRefused(stage) => OperationalLogRecord {
                level: OperationalLogLevel::Error,
                target: "registry_breg::startup",
                message: "an external views startup stage was refused",
                error: None,
                code: Some(stage.as_str()),
            },
            Self::PostgresBaselineAdvisory(advisory) => OperationalLogRecord {
                level: match advisory.severity() {
                    AdvisorySeverity::Warning => OperationalLogLevel::Warn,
                    AdvisorySeverity::Information => OperationalLogLevel::Info,
                },
                target: "registry_breg::postgres",
                message: advisory.message(),
                error: None,
                code: Some(advisory.code()),
            },
        }
    }

    /// Emit one of the metrics sample failure events with the error class of
    /// the failed read (a closed token such as `timeout`, `pool` or
    /// `sqlstate-<code>`, never query text or row data).
    pub fn emit_metrics_sample_failure(&self, class: &str) {
        let record = self.record();
        let code = record.code.expect("metrics warning records have a code");
        tracing::warn!(target: "registry_breg::metrics", code, class, message = record.message);
    }

    /// Emit one record through the production JSON tracing subscriber. This is
    /// the entry point for the closed operational event vocabulary. It is not
    /// the only production tracing call in Base Registry Engine: some modules
    /// call `tracing` macros directly, and those records are outside this
    /// vocabulary and its value-free contract test.
    pub fn emit(&self) {
        let record = self.record();
        match self {
            Self::StartupBegan | Self::Listening => {
                tracing::info!(target: "registry_breg::startup", message = record.message);
            }
            Self::RoleMode(_) | Self::ClientsUnrestricted => {
                let code = record.code.expect("startup notes have a code");
                tracing::info!(target: "registry_breg::startup", code, message = record.message);
            }
            Self::Stopped => {
                tracing::error!(target: "registry_breg::startup", message = record.message);
            }
            Self::BackgroundTaskStopped(..) | Self::ExternalViewsRefused(_) => {
                let code = record
                    .code
                    .expect("background task stop and stage refusal records have a code");
                tracing::error!(target: "registry_breg::startup", code, message = record.message);
            }
            Self::StoppedWithError(
                StartupError::AuditDestination(reason) | StartupError::EventDestinations(reason),
            ) => {
                let error = record
                    .error
                    .expect("stopped-with-error records have a closed error");
                tracing::error!(
                    target: "registry_breg::startup",
                    error,
                    reason = reason.as_str(),
                    message = record.message
                );
            }
            // An issuer network policy refusal names the endpoint and the
            // remedy, never the address.
            Self::StoppedWithError(StartupError::RuntimeConfig(cause))
                if matches!(
                    cause,
                    RuntimeConfigError::InvalidDeliveryKey { .. }
                        | RuntimeConfigError::DuplicateCompletionRecipient { .. }
                        | RuntimeConfigError::MissingAuditRetention
                ) || matches!(
                    cause,
                    RuntimeConfigError::IssuerEntry { refusal, .. }
                        if matches!(**refusal, RuntimeConfigError::InvalidOidcPolicy(_))
                ) =>
            {
                let error = record
                    .error
                    .expect("stopped-with-error records have a closed error");
                let reason = cause.to_string();
                tracing::error!(target: "registry_breg::startup", error, reason, message = record.message);
            }
            Self::StoppedWithError(StartupError::StaticKeySet(cause)) => {
                let error = record
                    .error
                    .expect("stopped-with-error records have a closed error");
                let reason = cause.to_string();
                tracing::error!(
                    target: "registry_breg::startup",
                    error,
                    reason = reason.as_str(),
                    message = record.message
                );
            }
            Self::StoppedWithError(StartupError::DatabaseConnection(_)) => {
                let error = record
                    .error
                    .expect("stopped-with-error records have a closed error");
                let code = record
                    .code
                    .expect("database connection records have a closed cause code");
                tracing::error!(target: "registry_breg::startup", code, error, message = record.message);
            }
            Self::StoppedWithError(StartupError::PostureMismatch { recorded, .. }) => {
                let error = crate::migration::posture_mismatch_message(*recorded);
                let action = crate::migration::posture_mismatch_action(*recorded);
                tracing::error!(target: "registry_breg::startup", code = crate::migration::POSTURE_MISMATCH_CODE, error, action, message = record.message);
            }
            Self::StoppedWithError(_) => {
                let error = record
                    .error
                    .expect("stopped-with-error records have a closed error");
                if let Some(code) = record.code {
                    tracing::error!(target: "registry_breg::startup", code, error, message = record.message);
                } else {
                    tracing::error!(target: "registry_breg::startup", error, message = record.message);
                }
            }
            Self::AttachmentVerificationIterationFailed
            | Self::AttachmentVerificationRetryPending => {
                let code = record
                    .code
                    .expect("verification warning records have a code");
                tracing::warn!(target: "registry_breg::attachment_verification", code, message = record.message);
            }
            Self::ReviewWorkerIterationFailed | Self::ReviewResultLookupsUnavailable => {
                let code = record.code.expect("review warning records have a code");
                tracing::warn!(target: "registry_breg::review", code, message = record.message);
            }
            Self::MetricsQueueSampleFailed
            | Self::MetricsTimerSampleFailed
            | Self::MetricsHookDeliverySampleFailed
            | Self::MetricsIngestionRunSampleFailed => {
                let code = record.code.expect("metrics warning records have a code");
                tracing::warn!(target: "registry_breg::metrics", code, message = record.message);
            }
            Self::HookWorkerIterationFailed
            | Self::HookDeliveriesBlocked
            | Self::HookStateTransitionFailed(_) => {
                let code = record.code.expect("hook warning records have a code");
                tracing::warn!(target: "registry_breg::hooks", code, message = record.message);
            }
            Self::RecordTimerIterationFailed(_) => {
                let code = record
                    .code
                    .expect("record timer warning records have a code");
                let error = record
                    .error
                    .expect("record timer warning records have a closed cause");
                tracing::warn!(target: "registry_breg::record_timer", code, error, message = record.message);
            }
            Self::PostgresBaselineAdvisory(advisory) => {
                let code = record.code.expect("baseline advisory records have a code");
                let observed = advisory
                    .observed()
                    .iter()
                    .map(|(name, value)| format!("{name}={value}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                match advisory.severity() {
                    AdvisorySeverity::Warning => {
                        tracing::warn!(target: "registry_breg::postgres", code, observed, message = record.message);
                    }
                    AdvisorySeverity::Information => {
                        tracing::info!(target: "registry_breg::postgres", code, observed, message = record.message);
                    }
                }
            }
        }
    }
}

impl StartupError {
    const fn operational_code(&self) -> Option<&'static str> {
        match self {
            Self::DatabaseConnection(cause) => Some(cause.code()),
            Self::PostureMismatch { .. } => Some(crate::migration::POSTURE_MISMATCH_CODE),
            _ => None,
        }
    }

    const fn operational_message(&self) -> &'static str {
        match self {
            Self::RuntimeConfig(_) => "the Registry runtime configuration was refused",
            Self::PostureMismatch { recorded, .. } => crate::migration::posture_mismatch_message(*recorded),
            Self::PackageRefused(PackageError::RetiredApiVersion) => {
                crate::package::RETIRED_PACKAGE_PATH
            }
            Self::PackageRefused(PackageError::EngineFeatureUpgradeRequired) => {
                "the Registry package was built before this release and predates the required Record timer store; it cannot be upgraded in place. Create a fresh database, rebuild the package with this release's `bregctl test` and `bregctl package`, and run `bregctl apply --package DIR --initial`"
            }
            Self::PackageRefused(PackageError::GeneratedArtifactsMismatch) => {
                crate::package::REBUILD_SUCCESSOR_PATH
            }
            Self::PackageRefused(PackageError::PredecessorAuthoredDisplay) => {
                crate::package::PREDECESSOR_SUCCESSOR_PATH
            }
            Self::PackageRefused(PackageError::PredecessorReleaseUnmarked) => {
                crate::package::PREDECESSOR_UNMARKED_V1_BRIDGE_PATH
            }
            Self::PackageRefused(PackageError::PreviousReleaseSources(_)) => {
                "the Registry package was built before this release and its stored sources are not read by it; it cannot be upgraded in place. Create a fresh database, rebuild the package with this release's `bregctl test` and `bregctl package`, and run `bregctl apply --package DIR --initial`; run `bregctl doctor` to name the first source diagnostics"
            }
            Self::PackageRefused(_) => "the Registry package was refused",
            Self::PackageEnvelopeRefused(_) => "the Registry package was refused",
            Self::DatabaseConnection(cause) => cause.message(),
            Self::DatabaseUnready => "the Registry database is not ready for this package",
            Self::PolicyRole(fault) => fault.reason(),
            Self::PrerequisiteMissing(reason) => reason,
            Self::SchemaTestSetupRefused(_) => "the schema-test database setup was refused",
            Self::DatabaseCatalogDrift { .. } => {
                "the Registry database catalog differs from the runtime package; run `bregctl doctor` to name the objects"
            }
            Self::DatabaseInMaintenance => {
                "the Registry database is in maintenance after an apply that did not finish; run `bregctl doctor` for the next step"
            }
            Self::DefinitionsChanged => {
                "a definition or a column in the Registry database differs from the runtime package; run `bregctl doctor` for the next step"
            }
            Self::RowPoliciesOutdated {
                remedy: RowPolicyRemedy::ActivateSuccessor,
                ..
            } => {
                "the installed row policies differ from the ones this release computes for the runtime package; the check wrote nothing and the previous release still serves this database, so start it again, then run `bregctl doctor` to name the policies and the next step"
            }
            Self::RowPoliciesOutdated {
                remedy: RowPolicyRemedy::ApplyActivePackage,
                ..
            } => {
                "the installed row policies differ from the ones this release computes for the runtime package; the check wrote nothing; run `bregctl doctor` to name the policies and the next step"
            }
            Self::RowPoliciesOutdated {
                remedy: RowPolicyRemedy::FindTheChange,
                ..
            } => {
                "the Registry database catalog and the installed row policies differ from the runtime package; the check wrote nothing; run `bregctl doctor` to name the policies and the next step"
            }
            Self::DatabaseIndexInvalid { .. } => {
                "a Registry database index cannot be used; run `bregctl doctor` to name the index and the statement that repairs it"
            }
            Self::DatabaseUninitialized => {
                "the Registry database records no activated package; run `bregctl apply --package DIR --initial` to activate the first package"
            }
            Self::UnrecognizedDatabase => {
                "the Registry database holds registry state this release does not recognise; a release reads only the state its predecessor wrote, so upgrade the database one release at a time"
            }
            Self::Pre1_0Schema => {
                "the Registry database uses the attachment verification schema of a pre-1.0 release; this release supports fresh installs only. Create a fresh database, rebuild the package with this release's `bregctl test` and `bregctl package`, and run `bregctl apply --package DIR --initial`"
            }
            Self::DatabaseIdentityMismatch => {
                "the Registry database records a different database id than identity.databaseId; point the runtime file at the database it names or correct identity.databaseId"
            }
            Self::ActivePackageMismatch => {
                "the Registry database has not activated the package at package.root; run `bregctl plan --package DIR` then `bregctl apply --package DIR`"
            }
            Self::InstanceClaimMismatch => {
                "the Registry database is not the instance its claim names; in a restored copy whose original is retired, run bregctl instance-claim adopt with the release that built the active package"
            }
            Self::RuntimeWriteAuthority => {
                "the Registry runtime role can write the activation ledger or the registry state; run `bregctl apply --package DIR` to name the fix"
            }
            Self::RuntimeGrantsMissing => {
                "the Registry runtime role is missing grants the active package gives it; run `bregctl apply --package DIR` to reissue them"
            }
            Self::RoleModeChanged => {
                "the Registry database was activated for a separate runtime role but the runtime file names one role; run `bregctl apply --package DIR` to activate it for one role"
            }
            Self::FieldPatternSyntax { .. } => {
                "a persisted field pattern has invalid PostgreSQL syntax"
            }
            Self::Audit => "the Registry audit profile or destination was refused",
            Self::AuditDestination(_) => "the Registry audit destination was refused",
            Self::Cursor => "the Registry cursor profile was refused",
            Self::ExternalSources => "the external source binding list or the external projection store was refused",
            Self::ExternalProjectionRoleMode => "indexed external projections require separate migration and runtime PostgreSQL roles",
            Self::Oidc | Self::StaticKeySet(_) => "the Registry OIDC key source was refused",
            Self::Authentication => "the Registry authentication profile was refused",
            Self::AuthenticationClientsUnlisted => {
                crate::auth::NAMED_CLIENT_NOT_LISTED_MESSAGE
            }
            Self::AttachmentStorage => {
                "the Registry attachment storage or verification binding was refused"
            }
            Self::EventDestinations(_) => "the Registry event destination bindings were refused",
            Self::RetainedHookBindings { .. } => {
                "retained local hook deliveries need a program this package does not hold; run `bregctl doctor` to name the recovery"
            }
            Self::InstanceIdChangedWithPendingDeliveries { .. } => {
                "pending hook deliveries were captured under a different identity.instanceId; restore the previous identity.instanceId until they drain, and run `bregctl doctor` to name it"
            }
            Self::FieldEncryption => "the Registry field-encryption key state was refused",
            Self::ReviewBindings | Self::ReviewAuthorityMissing { .. } => {
                "the Registry retained review bindings were refused"
            }
            Self::ReviewInitiatorUpgrade => crate::review_store::REVIEW_INITIATOR_UPGRADE_ADVICE,
            Self::Listener => "the Registry listener could not be started",
            Self::Shutdown => "the Registry shutdown signal failed",
            Self::BackgroundTaskStopped => {
                "a Registry background task stopped before shutdown was requested"
            }
            Self::TimerTestControl => "the record-timer native test control was refused",
            Self::Logging => "the Registry operational log level was refused",
        }
    }
}

/// Unforgeable listener gate produced only after package closure and database
/// readiness verification. Listener construction must consume this object.
pub struct VerifiedStartup {
    recorded_posture: registry_platform_config::Posture,
    package: VerifiedPackage,
    expected: ExpectedRegistryIdentity,
    expected_catalog: ExpectedManagedCatalog,
    lock_key: RegistryLockKey,
    unactivated_unique_indexes: Vec<String>,
}

impl VerifiedStartup {
    pub fn package(&self) -> &VerifiedPackage {
        &self.package
    }

    pub fn into_package(self) -> VerifiedPackage {
        self.package
    }

    pub fn expected_identity(&self) -> &ExpectedRegistryIdentity {
        &self.expected
    }

    pub fn expected_catalog(&self) -> &ExpectedManagedCatalog {
        &self.expected_catalog
    }

    pub fn lock_key(&self) -> RegistryLockKey {
        self.lock_key
    }
}

/// Fully verified server state. Fields are private so production listeners can
/// only be created by consuming this value through [`serve`].
pub struct PreparedServer {
    recorded_posture: registry_platform_config::Posture,
    unactivated_unique_indexes: Vec<String>,
    bind: SocketAddr,
    app: Router,
    shutdown_grace: Duration,
    hook_worker: Option<HookWorker>,
    record_timer_worker: Option<RecordTimerWorker>,
    attachment_verification_worker: Option<AttachmentVerificationWorker>,
    review_worker: Option<crate::review_store::ReviewWorker>,
    access_log_retention: Option<(RuntimePool, Arc<LastSuccess>)>,
    evidence_retention: Option<crate::action_evidence_retention::EvidenceRetentionWorker>,
    external_projection_retention: Option<(
        Arc<crate::postgres::external_runtime::PostgresExternalViewService>,
        Arc<LastSuccess>,
    )>,
    external_refresh: Option<(Arc<HttpService>, Arc<LastSuccess>)>,
    metrics: Option<PreparedMetricsListener>,
    postgres_advisories: Vec<BaselineAdvisory>,
    blocked_hook_deliveries: Vec<HookBlockedDeliveries>,
    unavailable_external_projections: BTreeMap<String, String>,
    external_projection_status: Vec<ExternalProjectionStatus>,
    external_refresh_status: Vec<ExternalRefreshPlanStatus>,
    role_mode: RoleMode,
    /// Whether sending is held, shared with the metrics registry.
    held: Arc<AtomicBool>,
    #[cfg(all(feature = "postgres-test", feature = "tooling"))]
    fixture_pool: Option<RuntimePool>,
}

/// The operator-private metrics listener assembled by the verified startup
/// path, served on its own binding beside the Registry listener.
pub struct PreparedMetricsListener {
    bind: SocketAddr,
    app: Router,
}

impl PreparedServer {
    /// Unique indexes an apply built for a package that is not active yet.
    #[must_use]
    pub fn unactivated_unique_indexes(&self) -> &[String] {
        &self.unactivated_unique_indexes
    }

    pub fn app(&self) -> Router {
        self.app.clone()
    }

    #[must_use]
    pub fn bind(&self) -> SocketAddr {
        self.bind
    }

    /// The PostgreSQL baseline advisories decided while this server was
    /// prepared. They never refused startup.
    #[must_use]
    pub fn postgres_advisories(&self) -> &[BaselineAdvisory] {
        &self.postgres_advisories
    }

    /// Retained deliveries this deployment holds because it does not have
    /// the destination they were captured for. Everything else serves.
    #[must_use]
    pub fn blocked_hook_deliveries(&self) -> &[HookBlockedDeliveries] {
        &self.blocked_hook_deliveries
    }

    /// External projections this server cannot serve, with the reason. Their
    /// views answer unavailable while every other view serves.
    #[must_use]
    pub fn unavailable_external_projections(&self) -> &BTreeMap<String, String> {
        &self.unavailable_external_projections
    }

    /// The role mode the runtime file selects and startup verified.
    #[must_use]
    pub fn role_mode(&self) -> RoleMode {
        self.role_mode
    }

    /// Serve without the work this process does on its own, for a start after
    /// a restore: until a start without this, no hook is delivered, no Record
    /// timer runs, no review is sent, read or applied, no automatic Proposal
    /// is applied, no attachment is checked, no external source is refreshed,
    /// and nothing is erased except expired audit files.
    /// Requests run, with the calls that answer them. Deadlines keep running:
    /// the next ordinary start runs the timers and erases the data due by
    /// then.
    #[must_use]
    pub fn without_sending(self) -> Self {
        self.held.store(true, Ordering::Relaxed);
        self
    }

    /// Whether [`Self::without_sending`] applies to this server.
    #[must_use]
    pub fn sending_held(&self) -> bool {
        self.held.load(Ordering::Relaxed)
    }

    /// The runtime pool the verified startup path built, so a test can check
    /// the session settings its connections carry.
    #[cfg(all(feature = "postgres-test", feature = "tooling"))]
    #[doc(hidden)]
    #[must_use]
    pub fn runtime_pool_for_test(&self) -> Option<RuntimePool> {
        self.fixture_pool.clone()
    }

    /// The metrics listener's Router, when the runtime file configured one,
    /// so a test can scrape the registry the verified startup path built.
    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn metrics_app_for_test(&self) -> Option<Router> {
        self.metrics.as_ref().map(|metrics| metrics.app.clone())
    }

    /// Return the Router and PostgreSQL pool only when both were assembled by
    /// the verified startup path. Raw test-part constructors deliberately
    /// carry no such capability, so fixture receipt code cannot attest canned
    /// Routers or a caller-selected database.
    #[cfg(all(feature = "postgres-test", feature = "tooling"))]
    pub(crate) fn fixture_runtime(
        &self,
    ) -> Option<(Router, RuntimePool, registry_platform_config::Posture)> {
        self.fixture_pool
            .as_ref()
            .map(|pool| (self.app.clone(), pool.clone(), self.recorded_posture))
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn from_parts_for_test(bind: SocketAddr, app: Router, shutdown_grace: Duration) -> Self {
        Self {
            recorded_posture: registry_platform_config::Posture::Production,
            unactivated_unique_indexes: Vec::new(),
            bind,
            app,
            shutdown_grace,
            hook_worker: None,
            record_timer_worker: None,
            attachment_verification_worker: None,
            review_worker: None,
            access_log_retention: None,
            evidence_retention: None,
            external_projection_retention: None,
            external_refresh: None,
            metrics: None,
            postgres_advisories: Vec::new(),
            blocked_hook_deliveries: Vec::new(),
            unavailable_external_projections: BTreeMap::new(),
            external_projection_status: Vec::new(),
            external_refresh_status: Vec::new(),
            role_mode: RoleMode::Split,
            held: Arc::default(),
            #[cfg(feature = "tooling")]
            fixture_pool: None,
        }
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_evidence_retention_for_test(
        mut self,
        worker: crate::action_evidence_retention::EvidenceRetentionWorker,
    ) -> Self {
        self.evidence_retention = Some(worker);
        self
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn from_parts_with_hook_worker_for_test(
        bind: SocketAddr,
        app: Router,
        shutdown_grace: Duration,
        hook_worker: HookWorker,
    ) -> Self {
        Self {
            recorded_posture: registry_platform_config::Posture::Production,
            unactivated_unique_indexes: Vec::new(),
            bind,
            app,
            shutdown_grace,
            hook_worker: Some(hook_worker),
            record_timer_worker: None,
            attachment_verification_worker: None,
            review_worker: None,
            access_log_retention: None,
            evidence_retention: None,
            external_projection_retention: None,
            external_refresh: None,
            metrics: None,
            postgres_advisories: Vec::new(),
            blocked_hook_deliveries: Vec::new(),
            unavailable_external_projections: BTreeMap::new(),
            external_projection_status: Vec::new(),
            external_refresh_status: Vec::new(),
            role_mode: RoleMode::Split,
            held: Arc::default(),
            #[cfg(feature = "tooling")]
            fixture_pool: None,
        }
    }
}

/// Configuration and verified package admitted by the deployment posture.
pub struct StartupInputs {
    config: RuntimeConfig,
    package: VerifiedPackage,
    held: bool,
}

impl StartupInputs {
    pub fn load(path: &Path, declared: registry_platform_config::DeclaredPosture) -> Result<Self> {
        let (config, package) = load_verified_startup_config(path, declared, None)?;
        Ok(Self {
            config,
            package,
            held: false,
        })
    }

    fn load_mapped(
        path: &Path,
        declared: registry_platform_config::DeclaredPosture,
    ) -> Result<Self> {
        Self::load(path, declared).map_err(|error| match error {
            StartupError::RuntimeConfig(error) => map_runtime_config_error(error),
            other => other,
        })
    }

    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    /// Load a candidate selected by an activation command. The runtime's
    /// package pin continues to bind the configured active package.
    pub fn load_for_activation(
        path: &Path,
        declared: registry_platform_config::DeclaredPosture,
        selected_package: &Path,
    ) -> Result<Self> {
        let (config, package) =
            load_verified_startup_config(path, declared, Some(selected_package))?;
        Ok(Self {
            config,
            package,
            held: false,
        })
    }

    pub fn package(&self) -> &VerifiedPackage {
        &self.package
    }

    pub fn into_parts(self) -> (RuntimeConfig, VerifiedPackage) {
        (self.config, self.package)
    }

    /// Inspect startup and retain the database posture when later checks refuse.
    pub async fn check_observing_posture(
        self,
        recorded_posture: &mut Option<registry_platform_config::Posture>,
    ) -> Result<CheckedStartup> {
        check_inputs(self, AuditOpening::ObservePosture, Some(recorded_posture)).await
    }

    /// Prepare a server that [`PreparedServer::without_sending`] applies to.
    #[must_use]
    pub fn without_sending(mut self) -> Self {
        self.held = true;
        self
    }

    /// Whether [`Self::without_sending`] applies to this start.
    #[must_use]
    pub fn sending_held(&self) -> bool {
        self.held
    }

    pub async fn prepare(self) -> Result<PreparedServer> {
        let prepared = prepare_verified_package_with_connection(
            self.config,
            self.package,
            None,
            AuditOpening::Serve,
            None,
        )
        .await?;
        Ok(if self.held {
            prepared.without_sending()
        } else {
            prepared
        })
    }

    fn from_loaded(mut config: RuntimeConfig) -> Result<Self> {
        let shared = config
            .verify_package_envelope()
            .map_err(|error| StartupError::PackageEnvelopeRefused(error.to_string()))?;
        let package = load_verified_package_for_startup(
            config.package().root(),
            &config.package_load_context(),
            &shared,
        )
        .map_err(StartupError::PackageRefused)?;
        config
            .decide_package_posture(&package)
            .map_err(map_runtime_config_error)?;
        Ok(Self {
            config,
            package,
            held: false,
        })
    }
}

fn default_startup_posture() -> registry_platform_config::DeclaredPosture {
    registry_platform_config::DeclaredPosture {
        posture: registry_platform_config::Posture::Production,
        source: registry_platform_config::PostureSource::Default,
    }
}

/// Production startup. The package is verified before any secret resolution,
/// database connection, OIDC discovery, audit profile, or listener bind.
pub async fn prepare(config_path: &Path) -> Result<PreparedServer> {
    StartupInputs::load_mapped(config_path, default_startup_posture())?
        .prepare()
        .await
}

/// Startup over a runtime configuration the caller already loaded.
pub async fn prepare_loaded(config: RuntimeConfig) -> Result<PreparedServer> {
    StartupInputs::from_loaded(config)?.prepare().await
}

/// Check every dependency [`prepare`] opens, then discard the unbound state,
/// keeping only the PostgreSQL baseline advisories it decided.
///
/// The audit destination is checked with `check_writable` instead of being
/// opened, so the check takes no writer lock, creates no audit file, and can
/// run beside a serving process that holds the destination. The discarded
/// state is built over a writer that refuses every entry, so nothing it holds
/// can append.
pub async fn check(config_path: &Path) -> Result<CheckedStartup> {
    check_inputs(
        StartupInputs::load_mapped(config_path, default_startup_posture())?,
        AuditOpening::CheckOnly,
        None,
    )
    .await
}

/// Startup check over a runtime configuration the caller already loaded.
pub async fn check_loaded(config: RuntimeConfig) -> Result<CheckedStartup> {
    check_inputs(
        StartupInputs::from_loaded(config)?,
        AuditOpening::CheckOnly,
        None,
    )
    .await
}

/// Inspect all startup dependencies and report the recorded posture even
/// when it differs from the configuration. The prepared state is discarded.
pub async fn check_loaded_observing_posture(config: RuntimeConfig) -> Result<CheckedStartup> {
    check_inputs(
        StartupInputs::from_loaded(config)?,
        AuditOpening::ObservePosture,
        None,
    )
    .await
}

async fn check_inputs(
    inputs: StartupInputs,
    opening: AuditOpening,
    recorded_posture: Option<&mut Option<registry_platform_config::Posture>>,
) -> Result<CheckedStartup> {
    let StartupInputs {
        config, package, ..
    } = inputs;
    let unbound_review_authorities = config.unbound_review_authorities(package.registry());
    prepare_verified_package_with_connection(config, package, None, opening, recorded_posture)
        .await
        .map(|prepared| CheckedStartup {
            recorded_posture: prepared.recorded_posture,
            postgres_advisories: prepared.postgres_advisories().to_vec(),
            blocked_hook_deliveries: prepared.blocked_hook_deliveries().to_vec(),
            role_mode: prepared.role_mode(),
            unbound_review_authorities,
            unavailable_external_projections: prepared.unavailable_external_projections().clone(),
            external_projections: prepared.external_projection_status.clone(),
            external_refresh_plans: prepared.external_refresh_status.clone(),
            unactivated_unique_indexes: prepared.unactivated_unique_indexes().to_vec(),
        })
}

/// What a startup check that passed decided without refusing: the
/// PostgreSQL baseline advisories, the hook deliveries a server would hold,
/// the role mode it verified, the external projections a server would start without, with the reason, and the status
/// of each projection it would serve.
#[derive(Debug, Clone)]
pub struct CheckedStartup {
    pub recorded_posture: registry_platform_config::Posture,
    pub postgres_advisories: Vec<BaselineAdvisory>,
    pub blocked_hook_deliveries: Vec<HookBlockedDeliveries>,
    pub role_mode: RoleMode,
    pub unbound_review_authorities: Vec<String>,
    pub unavailable_external_projections: BTreeMap<String, String>,
    pub external_projections: Vec<ExternalProjectionStatus>,
    pub external_refresh_plans: Vec<ExternalRefreshPlanStatus>,
    /// Unique indexes an apply built for a package that is not active yet.
    /// PostgreSQL enforces them already.
    pub unactivated_unique_indexes: Vec<String>,
}

/// Value-free operational state for one configured refresh plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalRefreshPlanStatus {
    pub plan: String,
    pub registered: bool,
    pub due: bool,
    pub leased: bool,
    pub pending: u64,
    pub ready: u64,
    pub oldest_ready_age_seconds: Option<u64>,
    pub last_attempt_at: Option<i64>,
    pub last_completed_at: Option<i64>,
    pub last_outcome: Option<String>,
}

/// One external projection a server would serve, as a startup check sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalProjectionStatus {
    pub projection: String,
    /// Whether the projection serves from cached snapshots rather than live.
    pub indexed: bool,
    /// When the source grant this deployment binds expires, in Unix seconds.
    pub grant_valid_until: i64,
    /// When the newest snapshot the projection holds was observed, in Unix
    /// seconds. `None` when it holds none or reads live.
    pub newest_publication: Option<i64>,
}

/// Prepare the clean database capability consumed by the production pre-sign
/// schema-test executor. This is not a serving path and returns no listener,
/// router, pool, or client.
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub async fn prepare_schema_test_database(
    config: &RuntimeConfig,
    candidate: &crate::package::PreparedPackage,
) -> Result<crate::postgres::PreparedSchemaTestDatabase> {
    validate_schema_test_candidate_binding(candidate)?;
    let migration = config
        .migration_database_connection_config()
        .map_err(map_runtime_config_error)?;
    let runtime = config
        .runtime_database_connection_config()
        .map_err(map_runtime_config_error)?;
    prepare_schema_test_database_with_connection_configs(config, candidate, &migration, &runtime)
        .await
}

/// Rehearse the managed schema fingerprint for one production-compiled
/// Registry using the configured migration and runtime roles. This boundary
/// validates deployment bindings before resolving database secrets and returns
/// only the measured fingerprint.
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub async fn rehearse_schema_fingerprint(
    config: &RuntimeConfig,
    registry: &CompiledRegistry,
) -> Result<String> {
    measure_schema_install(config, registry)
        .await
        .map(|measurement| measurement.fingerprint)
}

/// The same rehearsal as [`rehearse_schema_fingerprint`], also returning the
/// server's PostgreSQL major version, which a rehearsal receipt records.
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub async fn measure_schema_install(
    config: &RuntimeConfig,
    registry: &CompiledRegistry,
) -> Result<crate::postgres::SchemaMeasurement> {
    validate_rehearsal_registry_binding(registry)?;
    let migration = config
        .migration_database_connection_config()
        .map_err(map_runtime_config_error)?;
    rehearse_schema_fingerprint_with_connection_config(config, registry, &migration).await
}

/// Rehearse a successor candidate's migration over an empty reproduction of
/// its verified predecessor schema, using the configured migration role
/// against the clean schema-test database. The outer error is a deployment
/// binding or configuration refusal; the inner one is the rehearsal's own
/// value-free refusal. The rehearsal always rolls back.
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub async fn rehearse_successor_migration(
    config: &RuntimeConfig,
    rehearsal: crate::postgres::SuccessorMigrationRehearsal<'_>,
) -> Result<
    std::result::Result<
        crate::postgres::RehearsalOutcome,
        crate::postgres::MigrationRehearsalError,
    >,
> {
    validate_schema_test_candidate_binding(rehearsal.candidate)?;
    let migration = config
        .migration_database_connection_config()
        .map_err(map_runtime_config_error)?;
    Ok(crate::postgres::rehearse_successor_migration(
        &migration,
        config.database().roles().migration(),
        config.database().roles().runtime(),
        rehearsal,
    )
    .await)
}

#[cfg(all(feature = "runtime", feature = "tooling", feature = "postgres-test"))]
#[doc(hidden)]
pub async fn rehearse_schema_fingerprint_with_connection_config_for_test(
    config: &RuntimeConfig,
    registry: &CompiledRegistry,
    migration: &crate::postgres::ConnectionConfig,
) -> Result<String> {
    validate_rehearsal_registry_binding(registry)?;
    rehearse_schema_fingerprint_with_connection_config(config, registry, migration)
        .await
        .map(|measurement| measurement.fingerprint)
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
async fn rehearse_schema_fingerprint_with_connection_config(
    config: &RuntimeConfig,
    registry: &CompiledRegistry,
    migration: &crate::postgres::ConnectionConfig,
) -> Result<crate::postgres::SchemaMeasurement> {
    crate::postgres::rehearse_schema_fingerprint_with_connection(
        migration,
        config.database().roles().migration(),
        config.database().roles().runtime(),
        registry,
    )
    .await
    .map_err(schema_rehearsal_error)
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
fn schema_rehearsal_error(error: crate::postgres::SchemaRehearsalError) -> StartupError {
    match error {
        crate::postgres::SchemaRehearsalError::Connection(cause) => {
            StartupError::DatabaseConnection(cause)
        }
        crate::postgres::SchemaRehearsalError::Kernel(error) => schema_preparation_error(error),
    }
}

#[cfg(all(feature = "runtime", feature = "tooling", feature = "postgres-test"))]
#[doc(hidden)]
pub async fn prepare_schema_test_database_with_connection_configs_for_test(
    config: &RuntimeConfig,
    candidate: &crate::package::PreparedPackage,
    migration: &crate::postgres::ConnectionConfig,
    runtime: &crate::postgres::ConnectionConfig,
) -> Result<crate::postgres::PreparedSchemaTestDatabase> {
    validate_schema_test_candidate_binding(candidate)?;
    prepare_schema_test_database_with_connection_configs(config, candidate, migration, runtime)
        .await
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
async fn prepare_schema_test_database_with_connection_configs(
    config: &RuntimeConfig,
    candidate: &crate::package::PreparedPackage,
    migration: &crate::postgres::ConnectionConfig,
    runtime: &crate::postgres::ConnectionConfig,
) -> Result<crate::postgres::PreparedSchemaTestDatabase> {
    // The scratch database records the candidate's package digest as its
    // active package, so the schema test executes only the package it was
    // prepared for.
    let package_digest = candidate
        .package_digest()
        .map_err(StartupError::PackageRefused)?;
    crate::postgres::prepare_schema_test_database_with_connections(
        migration,
        runtime,
        config.database().roles().migration(),
        config.database().roles().runtime(),
        candidate.registry(),
        crate::postgres::SchemaTestDatabaseIdentity {
            database_id: config.identity().database_id(),
            package_digest: &package_digest,
        },
    )
    .await
    .map_err(schema_preparation_error)
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
fn schema_preparation_error(error: crate::postgres::PostgresKernelError) -> StartupError {
    match error {
        crate::postgres::PostgresKernelError::FieldPatternSyntax {
            entity_id,
            field_id,
        } => StartupError::FieldPatternSyntax {
            entity_id,
            field_id,
        },
        crate::postgres::PostgresKernelError::RoleInvariant(invariant)
        | crate::postgres::PostgresKernelError::CatalogInvariant(invariant) => {
            StartupError::SchemaTestSetupRefused(invariant)
        }
        crate::postgres::PostgresKernelError::PolicyRole { fault, .. } => {
            StartupError::SchemaTestSetupRefused(fault.reason())
        }
        _ => StartupError::DatabaseUnready,
    }
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
fn validate_schema_test_candidate_binding(
    candidate: &crate::package::PreparedPackage,
) -> Result<()> {
    if candidate.registry().registry_id() != candidate.manifest().package_id {
        return Err(StartupError::PackageRefused(PackageError::Binding));
    }
    Ok(())
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
/// A rehearsal measures a production-compiled Registry, which always names
/// its package source.
fn validate_rehearsal_registry_binding(registry: &CompiledRegistry) -> Result<()> {
    registry
        .package()
        .map(|_| ())
        .ok_or(StartupError::PackageRefused(PackageError::Binding))
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn prepare_with_connection_config_for_test(
    config_path: &Path,
    connection: crate::postgres::ConnectionConfig,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<PreparedServer> {
    let StartupInputs {
        config, package, ..
    } = StartupInputs::load_mapped(config_path, declared)?;
    prepare_verified_package_with_connection(
        config,
        package,
        Some(connection),
        AuditOpening::Serve,
        None,
    )
    .await
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn check_with_connection_config_for_test(
    config_path: &Path,
    connection: crate::postgres::ConnectionConfig,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<()> {
    let StartupInputs {
        config, package, ..
    } = StartupInputs::load_mapped(config_path, declared)?;
    prepare_verified_package_with_connection(
        config,
        package,
        Some(connection),
        AuditOpening::CheckOnly,
        None,
    )
    .await
    .map(drop)
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn prepare_with_connection_and_key_source_for_test(
    config_path: &Path,
    connection: crate::postgres::ConnectionConfig,
    key_source: Arc<JwksFetcher>,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<PreparedServer> {
    let StartupInputs {
        config, package, ..
    } = StartupInputs::load_mapped(config_path, declared)?;
    let issuers = config
        .authentication()
        .oidc()
        .issuers()
        .map(|entry| entry.authenticator_issuer(Arc::clone(&key_source)))
        .collect();
    prepare_verified_package_with_key_source(config, package, connection, issuers).await
}

/// Whether startup opens the configured audit destination for serving or only
/// checks that a writer could open it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AuditOpening {
    Serve,
    CheckOnly,
    ObservePosture,
}

async fn prepare_verified_package_with_connection(
    config: RuntimeConfig,
    package: VerifiedPackage,
    connection: Option<crate::postgres::ConnectionConfig>,
    opening: AuditOpening,
    recorded_posture: Option<&mut Option<registry_platform_config::Posture>>,
) -> Result<PreparedServer> {
    config.log_startup_posture();
    let connection = match connection {
        Some(connection) => connection,
        None => config
            .runtime_database_connection_config()
            .map_err(map_runtime_config_error)?,
    };
    let (pool, startup, postgres_advisories) = prepare_database_startup(
        package,
        &connection,
        config.identity().database_id(),
        config.database().roles().migration(),
        config.database().roles().runtime(),
        if opening == AuditOpening::ObservePosture {
            StartupPurpose::ObservePosture(recorded_posture)
        } else {
            StartupPurpose::Serve
        },
    )
    .await?;
    let audit = match opening {
        AuditOpening::Serve => open_registry_audit(&config).await?,
        AuditOpening::CheckOnly | AuditOpening::ObservePosture => check_registry_audit(&config)?,
    };
    let cursor_codec = Arc::new(config.cursor_codec().map_err(|_| StartupError::Cursor)?);
    let issuers = config
        .authenticator_issuers()
        .await
        .map_err(map_runtime_config_error)?;
    finish_prepared_server(
        config,
        startup,
        pool,
        postgres_advisories,
        issuers,
        audit,
        cursor_codec,
        opening,
    )
    .await
}

#[cfg(feature = "postgres-test")]
async fn prepare_verified_package_with_key_source(
    config: RuntimeConfig,
    package: VerifiedPackage,
    connection: crate::postgres::ConnectionConfig,
    issuers: Vec<AuthenticatorIssuer>,
) -> Result<PreparedServer> {
    config.log_startup_posture();
    let (pool, startup, postgres_advisories) = prepare_database_startup(
        package,
        &connection,
        config.identity().database_id(),
        config.database().roles().migration(),
        config.database().roles().runtime(),
        StartupPurpose::Serve,
    )
    .await?;
    let audit = open_registry_audit(&config).await?;
    let cursor_codec = Arc::new(config.cursor_codec().map_err(|_| StartupError::Cursor)?);
    finish_prepared_server(
        config,
        startup,
        pool,
        postgres_advisories,
        issuers,
        audit,
        cursor_codec,
        AuditOpening::Serve,
    )
    .await
}

/// Resolve the keyed reference profile and open the one audit writer this
/// process appends to for its whole lifetime. The file destination takes the
/// single-writer lock here, so a second process configured with the same path
/// refuses to start instead of interleaving entries.
async fn open_registry_audit(config: &RuntimeConfig) -> Result<RegistryAudit> {
    let profile = config.audit_profile().map_err(|_| StartupError::Audit)?;
    let writer = AuditWriter::open(config.audit().destination().clone(), config.posture())
        .await
        .map_err(|error| StartupError::AuditDestination(error.operator_description()))?;
    Ok(RegistryAudit::new(profile, writer))
}

/// Resolve the keyed reference profile and check, without opening it, that a
/// writer could open the configured destination. The returned handle refuses
/// every entry.
///
/// This also checks the `bregctl` companion destination operator commands
/// append to beside the runtime (see [`crate::audit::RegistryAudit::open_companion`]):
/// an unwritable or loosely owned directory, a lock or active file that is not
/// an owner-only regular file, an active file that does not open with a
/// current-format entry, a final line longer than any entry, or a torn final
/// line whose `<path>.torn` side file already holds other bytes blocks an
/// operator command exactly as it would in the runtime's own destination, so
/// doctor must refuse it too instead of reporting a clean audit dependency. A
/// torn final line the writer can move to its side file at open blocks
/// neither.
fn check_registry_audit(config: &RuntimeConfig) -> Result<RegistryAudit> {
    let profile = config.audit_profile().map_err(|_| StartupError::Audit)?;
    let destination = config.audit().destination();
    destination
        .check_writable()
        .map_err(|error| StartupError::AuditDestination(error.operator_description()))?;
    destination
        .for_process(crate::audit::COMPANION_PROCESS_ROLE)
        .map_err(|_| StartupError::Audit)?
        .check_writable()
        .map_err(|error| StartupError::AuditDestination(error.operator_description()))?;
    Ok(RegistryAudit::new(
        profile,
        AuditWriter::from_line_sink(Box::new(RefuseEveryEntry), config.posture()),
    ))
}

/// A line sink that refuses every write, so a checked-only startup state
/// fails closed if anything in it tries to append.
struct RefuseEveryEntry;

impl std::io::Write for RefuseEveryEntry {
    fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other(
            "a checked-only startup appends no audit entry",
        ))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// How long a server session may sit idle inside an open transaction before
/// PostgreSQL ends it and rolls the transaction back.
///
/// Every request, including the transactions it holds, is abandoned after the
/// configured request timeout, at most one minute. Outside a request, the
/// longest wait a server transaction holds open is one object-store read by
/// the attachment verification worker, also capped at one minute; hook,
/// review, Evidence, and verifier calls run between transactions. A pool
/// checkout waits at most one minute too. The bound is twice the largest of
/// those caps, so it only ends a transaction that nothing is still bounding.
const SERVER_IDLE_IN_TRANSACTION_TIMEOUT: Duration = Duration::from_secs(120);
const _: () = {
    let bound = SERVER_IDLE_IN_TRANSACTION_TIMEOUT.as_millis();
    assert!(bound >= 2 * crate::runtime_config::MAX_HTTP_REQUEST_TIMEOUT_MILLISECONDS as u128);
    assert!(bound >= 2 * crate::attachment_storage::MAXIMUM_TIMEOUT_MILLISECONDS as u128);
    assert!(bound >= 2 * crate::postgres::MAX_POOL_TIMEOUT.as_millis());
};

async fn prepare_database_startup(
    package: VerifiedPackage,
    connection: &crate::postgres::ConnectionConfig,
    database_id: &str,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
    purpose: StartupPurpose<'_>,
) -> Result<(RuntimePool, VerifiedStartup, Vec<BaselineAdvisory>)> {
    let pool = connection
        .clone()
        .with_jit_disabled()
        .with_idle_in_transaction_session_timeout(SERVER_IDLE_IN_TRANSACTION_TIMEOUT)
        .map_err(|_| StartupError::DatabaseConnection(DatabaseConnectionCause::Configuration))?
        .build_pool()
        .map_err(|_| StartupError::DatabaseConnection(DatabaseConnectionCause::Configuration))?;
    let mut client = pool
        .get_for_startup()
        .await
        .map_err(StartupError::DatabaseConnection)?;
    let startup = verify_opened_startup(
        package,
        database_id,
        &mut client,
        migration_role,
        runtime_role,
        purpose,
    )
    .await?;
    let advisories = inspect_baseline(&client, pool.status().max_size).await;
    drop(client);
    Ok((pool, startup, advisories))
}

#[allow(clippy::too_many_arguments)]
async fn finish_prepared_server(
    config: RuntimeConfig,
    startup: VerifiedStartup,
    pool: RuntimePool,
    postgres_advisories: Vec<BaselineAdvisory>,
    issuers: Vec<AuthenticatorIssuer>,
    audit: RegistryAudit,
    cursor_codec: Arc<crate::cursor::CursorCodec>,
    opening: AuditOpening,
) -> Result<PreparedServer> {
    // Every issuer's keys are needed before the server is ready.
    let key_sources = issuers
        .iter()
        .map(|issuer| Arc::clone(issuer.key_source()))
        .collect::<Vec<_>>();
    for key_source in &key_sources {
        key_source
            .ensure_key_set()
            .await
            .map_err(|_| StartupError::Oidc)?;
    }

    let registry = Arc::new(startup.package().registry().clone());
    if crate::postgres::external_projection::enabled(&registry)
        && RoleMode::from_roles(
            config.database().roles().migration(),
            config.database().roles().runtime(),
        ) != RoleMode::Split
    {
        return Err(StartupError::ExternalProjectionRoleMode);
    }
    if registry
        .queries()
        .operations
        .iter()
        .any(|operation| operation.gis_collection_id().is_some())
        && config.listener().public_origin().is_none()
    {
        return Err(StartupError::RuntimeConfig(
            RuntimeConfigError::InvalidListener,
        ));
    }
    #[cfg(all(feature = "postgres-test", feature = "tooling"))]
    let fixture_pool = pool.clone();
    // Captured before `pool` moves into the mutation service, so the metrics
    // listener can sample live pool gauges at scrape time.
    let telemetry_pool = pool.clone();
    // Every verified database holds the subject access-log storage, so
    // retention always runs.
    let access_log_retention = Some((pool.clone(), Arc::<LastSuccess>::default()));
    let review_authorities = config
        .activate_review_authorities(&registry)
        .map_err(StartupError::RuntimeConfig)?;
    let event_destinations = Arc::new(
        config
            .activate_event_destinations_with_review_authorities(
                &registry,
                review_authorities.as_deref(),
            )
            .map_err(|error| StartupError::EventDestinations(error.to_string()))?,
    );
    let authenticator = Arc::new(
        RegistryAuthenticator::with_issuers(
            &registry,
            issuers,
            config.authentication().authority_claim_config(),
        )
        .map_err(|error| match error {
            AuthenticationConfigError::NamedClientNotListed => {
                StartupError::AuthenticationClientsUnlisted
            }
            _ => StartupError::Authentication,
        })?
        .with_peer_policy(config.peer_policy())
        .with_call_context_verifier(
            config
                .call_context_verifier()
                .map_err(StartupError::RuntimeConfig)?,
        ),
    );
    let expected = startup.expected_identity().clone();
    let expected_catalog = startup.expected_catalog().clone();
    let evidence_retention = Some(
        crate::action_evidence_retention::EvidenceRetentionWorker::new(
            pool.clone(),
            expected.clone(),
            startup.lock_key(),
            audit.clone(),
        ),
    );
    let lock_key = startup.lock_key();
    let readiness = Arc::new(DynamicRuntimeReadiness {
        pool: pool.clone(),
        expected: expected.clone(),
        expected_catalog: expected_catalog.clone(),
        migration_role: config.database().roles().migration().clone(),
        runtime_role: config.database().roles().runtime().clone(),
        policy_roles: crate::postgres::required_policy_roles(
            &registry,
            config.database().roles().runtime(),
        ),
        lock_key,
        key_sources,
        requires_postgis: registry.ddl().requires_postgis,
        requires_spatial_bbox: registry.ddl().requires_spatial_bbox(),
        audit_writer: audit.writer().clone(),
    });
    if !readiness.is_ready().await {
        return Err(StartupError::DatabaseUnready);
    }

    let attachment_storage = config
        .activate_attachment_storage(registry.registry_id())
        .await
        .map_err(|_| StartupError::AttachmentStorage)?;
    let attachment_verification = config
        .activate_attachment_verification()
        .map_err(|_| StartupError::AttachmentStorage)?;
    verify_attachment_storage(
        &pool,
        &expected,
        lock_key,
        config.operational_timeouts().record_lock,
        &attachment_storage.binding_digest(),
        &attachment_verification.binding_digest(),
    )
    .await?;
    // Field-encryption key state is required exactly when the active package
    // declares an encrypted field. Without one the service stays absent and
    // per-entity admission never engages.
    let declares_encrypted_fields = registry.entities().values().any(|entity| {
        entity
            .fields
            .values()
            .any(|field| field.encryption.is_some())
    });
    let field_encryption = if declares_encrypted_fields {
        let provider = config
            .field_encryption()
            .provider()
            .ok_or(StartupError::FieldEncryption)?;
        let secrets = config
            .secret_resolver()
            .map_err(|_| StartupError::FieldEncryption)?;
        let key_client = pool
            .get()
            .await
            .map_err(|_| StartupError::FieldEncryption)?;
        let service = FieldEncryptionService::open_existing(
            provider,
            registry.registry_id(),
            &secrets,
            &**key_client,
        )
        .await
        .map_err(|_| StartupError::FieldEncryption)?;
        drop(key_client);
        Some(Arc::new(service))
    } else {
        None
    };
    let mut unavailable_external_projections = BTreeMap::new();
    let mut external_projection_status = Vec::new();
    let mut external_refresh_status = Vec::new();
    let external_views =
        if registry.external_views().views.is_empty() && config.external_sources().is_empty() {
            None
        } else {
            let sources = crate::external_source::ExternalSourceService::load(
                &registry,
                config.external_sources(),
                Arc::new(
                    config
                        .secret_resolver()
                        .map_err(external_views_refused(ExternalViewsStage::SourceSecrets))?,
                ),
            )
            .map_err(external_views_refused(ExternalViewsStage::SourceLoad))?;
            for (projection, reason) in sources.unavailable_projections() {
                tracing::warn!(
                    projection = %projection,
                    reason = %reason,
                    "external projection is unavailable; its views answer source.unavailable"
                );
            }
            let mut external = crate::postgres::external_runtime::PostgresExternalViewService::new(
                pool.clone(),
                Arc::clone(&registry),
                expected.clone(),
                lock_key,
                config.operational_timeouts().record_lock,
                audit.clone(),
                Arc::clone(&cursor_codec),
                sources,
            )
            .with_event_destinations(
                Some(Arc::clone(&event_destinations)),
                config.identity().instance_id(),
            );
            // A check binds and rolls back, so it never rotates a serving scope.
            external
                .bind_configured_scopes(opening == AuditOpening::Serve)
                .await
                .map_err(external_views_refused(ExternalViewsStage::StoreInstall))?;
            external
                .configure_managed_refresh(
                    config.resolve_external_refresh(&registry),
                    opening == AuditOpening::Serve,
                )
                .await
                .map_err(external_views_refused(ExternalViewsStage::RefreshRegister))?;
            unavailable_external_projections = external.unavailable_projections().clone();
            if opening != AuditOpening::Serve {
                external_projection_status = external
                    .projection_status()
                    .await
                    .map_err(external_views_refused(ExternalViewsStage::StoreStatus))?;
                external_refresh_status = external
                    .managed_refresh_status()
                    .await
                    .map_err(external_views_refused(ExternalViewsStage::RefreshStatus))?;
            }
            Some(Arc::new(external))
        };
    let records = PostgresRecordReadService::new(
        pool.clone(),
        Arc::clone(&registry),
        expected.clone(),
        lock_key,
        config.operational_timeouts().record_lock,
        audit.clone(),
        Arc::clone(&cursor_codec),
    )
    .with_event_destinations(
        Some(Arc::clone(&event_destinations)),
        config.identity().instance_id(),
    )
    .with_attachment_storage(attachment_storage.clone());
    let records = Arc::new(match field_encryption.clone() {
        Some(field_encryption) => records.with_field_encryption(field_encryption),
        None => records,
    });
    let read_identity = ReadRuntimeIdentity {
        package_revision: expected.activation_id.clone(),
        schema_fingerprint: expected.schema_fingerprint.clone(),
    };
    let revisions = PostgresRevisionReadService::new(
        pool.clone(),
        Arc::clone(&registry),
        expected.clone(),
        lock_key,
        config.operational_timeouts().record_lock,
        audit.clone(),
    )
    .with_event_destinations(
        Some(Arc::clone(&event_destinations)),
        config.identity().instance_id(),
    );
    let revisions = Arc::new(match field_encryption.clone() {
        Some(field_encryption) => revisions.with_field_encryption(field_encryption),
        None => revisions,
    });
    let snapshots = PostgresSnapshotReadService::new(
        pool.clone(),
        Arc::clone(&registry),
        expected.clone(),
        lock_key,
        config.operational_timeouts().record_lock,
        audit.clone(),
        Arc::clone(&cursor_codec),
    )
    .with_event_destinations(
        Some(Arc::clone(&event_destinations)),
        config.identity().instance_id(),
    );
    let snapshots = Arc::new(match field_encryption.clone() {
        Some(field_encryption) => snapshots.with_field_encryption(field_encryption),
        None => snapshots,
    });
    let hook_handlers = crate::hooks::local_hook_handlers(&registry, &expected.activation_id);
    let hook_handlers = Arc::new(hook_handlers);
    // A caller spends idempotency keys under the issuer of the entry that
    // verified its token. A write no token verified, such as one the engine
    // starts itself, spends them under the issuer of the first entry in
    // issuer id order. Responses are held for the configured receipt horizon.
    let idempotency = config
        .idempotency_policy()
        .map_err(StartupError::RuntimeConfig)?;
    let timer_coordinator = crate::mutation::MutationTransaction::new_with_event_destinations(
        lock_key,
        config.operational_timeouts().record_lock,
        expected.clone(),
        config.identity().instance_id(),
        audit.clone(),
        Some(Arc::clone(&event_destinations)),
    )
    .with_idempotency_policy(idempotency.clone());
    let timer_coordinator = match field_encryption.clone() {
        Some(field_encryption) => timer_coordinator.with_field_encryption(field_encryption),
        None => timer_coordinator,
    };
    let record_timer_worker_required = if registry.timers().next().is_some() {
        true
    } else {
        crate::postgres::retained_record_timer_state_exists(
            &pool,
            &expected,
            lock_key,
            config.operational_timeouts().record_lock,
        )
        .await
        .map_err(|_| StartupError::DatabaseUnready)?
    };
    let record_timer_worker = if record_timer_worker_required {
        let worker = RecordTimerWorker::new(
            pool.clone(),
            Arc::clone(&registry),
            timer_coordinator,
            expected.clone(),
            lock_key,
            config.operational_timeouts().record_lock,
        );
        #[cfg(feature = "postgres-test")]
        let worker = worker
            .with_native_test_controls_from_env(config.identity().instance_id())
            .map_err(|_| StartupError::TimerTestControl)?;
        Some(worker)
    } else {
        None
    };
    let hook_delivery = HookDeliveryService::new_with_runtime_bindings(
        pool.clone(),
        Arc::clone(&event_destinations),
        hook_handlers,
        Arc::clone(&registry),
        expected.clone(),
        config.identity().instance_id(),
        lock_key,
        config.operational_timeouts().record_lock,
        audit.clone(),
        field_encryption.clone(),
        idempotency.clone(),
    );
    verify_pending_delivery_source(&pool, &expected.package_id, config.identity().instance_id())
        .await?;
    let blocked_hook_deliveries =
        hook_delivery
            .verify_retained_bindings()
            .await
            .map_err(|error| match error {
                HookRetainedBindingError::Mismatch {
                    retained_deliveries,
                } => StartupError::RetainedHookBindings {
                    retained_deliveries,
                },
                HookRetainedBindingError::Unavailable => StartupError::EventDestinations(
                    "retained hook bindings could not be read".to_owned(),
                ),
            })?;
    // The worker also owns payload expiry, so it runs even when the active
    // package declares no events. Retained local work is checked above.
    let hook_progress = hook_delivery.last_success();
    let hook_worker = Some(HookWorker::new(hook_delivery));
    let evidence = config
        .activate_evidence(&registry)
        .map_err(StartupError::RuntimeConfig)?;
    crate::review_store::verify_retained_bindings(&pool, &registry, review_authorities.as_deref())
        .await
        .map_err(review_binding_startup_error)?;
    let review_completion_receiver = review_authorities.as_ref().map(|authorities| {
        Arc::new(crate::review_store::ReviewCompletionReceiver::new(
            pool.clone(),
            Arc::clone(authorities),
        ))
    });
    let task_status = config
        .activate_task_status(&registry)
        .map_err(StartupError::RuntimeConfig)?;
    let attachment_verification_worker = if matches!(
        attachment_verification,
        crate::attachment_verification::AttachmentVerification::Disabled
    ) {
        None
    } else {
        Some(AttachmentVerificationWorker::new(
            pool.clone(),
            expected.clone(),
            lock_key,
            config.operational_timeouts().record_lock,
            audit.clone(),
            attachment_storage.clone(),
            attachment_verification.clone(),
        ))
    };
    let statistics = Arc::new(
        crate::postgres::PostgresStatisticsService::new(
            pool.clone(),
            Arc::clone(&registry),
            expected.clone(),
            lock_key,
            config.operational_timeouts().record_lock,
            audit.clone(),
        )
        .with_idempotency_policy(idempotency.clone())
        .with_event_destinations(
            Some(Arc::clone(&event_destinations)),
            config.identity().instance_id(),
        ),
    );
    let mutations = PostgresRecordMutationService::new_with_event_destinations(
        pool.clone(),
        Arc::clone(&registry),
        expected,
        config.identity().instance_id(),
        lock_key,
        config.operational_timeouts().record_lock,
        audit,
        Some(event_destinations),
    )
    .with_http_request_timeout(config.operational_timeouts().http_request)
    .with_idempotency_policy(idempotency)
    .with_task_status(task_status)
    .with_attachment_storage(attachment_storage)
    .with_attachment_verification(attachment_verification);
    #[cfg(feature = "postgres-test")]
    let mutations = mutations.with_native_mutation_checkpoint(
        native_mutation_checkpoint_from_env(config.identity().instance_id())
            .map_err(|_| StartupError::TimerTestControl)?,
    );
    let mutations = match field_encryption.clone() {
        Some(field_encryption) => mutations.with_field_encryption(field_encryption),
        None => mutations,
    };
    let mutations = match review_authorities.clone() {
        Some(authorities) => mutations.with_review_result_source(authorities),
        None => mutations,
    };
    let mutations = Arc::new(match evidence {
        Some(evaluator) => mutations
            .with_evidence_evaluator(evaluator)
            .with_evidence_timeout(config.operational_timeouts().http_request),
        None => mutations,
    });
    // Both no-review and reviewed automatic Proposals use the engine's typed
    // current-package grant; no configured bearer executor calls BReg itself.
    let review_worker = Some(crate::review_store::ReviewWorker::new(
        pool,
        review_authorities,
        Arc::clone(&mutations),
    ));
    let external_projection_retention = external_views
        .as_ref()
        .filter(|_| crate::postgres::external_projection::enabled(&registry))
        .map(|backend| (Arc::clone(backend), Arc::new(LastSuccess::default())));
    // The refresh worker runs only when the runtime file configures a plan.
    let external_refresh_progress = external_views
        .as_ref()
        .filter(|backend| backend.has_managed_refresh())
        .map(|_| Arc::new(LastSuccess::default()));
    let mut service = HttpService::new(registry, read_identity, records, readiness, cursor_codec)
        .with_posture(config.posture_report().clone())
        .with_postgres_revisions(revisions)
        .with_snapshots(snapshots)
        .with_postgres_mutations(mutations)
        .with_statistics(statistics);
    if let Some(external_views) = external_views {
        service = service.with_external_views(external_views);
    }
    if let Some(receiver) = review_completion_receiver {
        service = service.with_review_completions(receiver);
    }
    if let Some(origin) = config.listener().public_origin() {
        service = service.with_public_origin(origin.clone());
    }
    if let Some(field_encryption) = field_encryption {
        service = service.with_field_encryption(field_encryption);
    }
    let service = Arc::new(service);
    let external_refresh =
        external_refresh_progress.map(|last_success| (Arc::clone(&service), last_success));
    let held = Arc::new(AtomicBool::new(false));
    // The metrics registry exists only when the operator configured the
    // separate metrics listener; when absent, no series are recorded and no
    // metrics surface is served at all.
    let telemetry_metrics = config.metrics_listener().map(|_| {
        let mut registry = Metrics::new(telemetry_pool)
            .with_active_package(startup.package().package_digest())
            .with_proposal_actions(startup.package().registry())
            .with_sending_held(Arc::clone(&held))
            .with_worker_progress(ProgressWorker::Hook, hook_progress);
        if let Some(worker) = &record_timer_worker {
            registry =
                registry.with_worker_progress(ProgressWorker::RecordTimer, worker.last_success());
        }
        if let Some(worker) = &attachment_verification_worker {
            registry = registry.with_worker_progress(
                ProgressWorker::AttachmentVerification,
                worker.last_success(),
            );
        }
        if let Some(worker) = &review_worker {
            registry = registry.with_worker_progress(ProgressWorker::Review, worker.last_success());
        }
        if let Some((_, last_success)) = &external_projection_retention {
            registry = registry.with_worker_progress(
                ProgressWorker::ExternalProjectionRetention,
                Arc::clone(last_success),
            );
        }
        if let Some((_, last_success)) = &external_refresh {
            registry = registry
                .with_worker_progress(ProgressWorker::ExternalRefresh, Arc::clone(last_success));
        }
        if let Some((_, last_success)) = &access_log_retention {
            registry = registry.with_worker_progress(
                ProgressWorker::SubjectAccessLogRetention,
                Arc::clone(last_success),
            );
        }
        Arc::new(registry)
    });
    // The request-timeout layer owns the correlation boundary and renders
    // the final problem body, so the development `failedCheck` member is
    // added outside it as well as inside the router.
    let app = serving_router(
        authenticated_router_with_listener(
            service,
            authenticator,
            config.listener().bind().ip().to_canonical().is_loopback(),
        ),
        config.operational_timeouts().http_request,
        telemetry_metrics.clone(),
        config.posture(),
    );
    let metrics = config
        .metrics_listener()
        .zip(telemetry_metrics)
        .map(|(listener, registry)| PreparedMetricsListener {
            bind: listener.bind(),
            app: metrics::metrics_app(registry, config.posture()),
        });
    Ok(PreparedServer {
        recorded_posture: startup.recorded_posture,
        unactivated_unique_indexes: startup.unactivated_unique_indexes,
        bind: config.listener().bind(),
        app,
        shutdown_grace: config.operational_timeouts().shutdown_grace,
        hook_worker,
        record_timer_worker,
        attachment_verification_worker,
        review_worker,
        access_log_retention,
        evidence_retention,
        external_projection_retention,
        external_refresh,
        metrics,
        postgres_advisories,
        blocked_hook_deliveries,
        unavailable_external_projections,
        external_projection_status,
        external_refresh_status,
        role_mode: RoleMode::from_roles(
            config.database().roles().migration(),
            config.database().roles().runtime(),
        ),
        held,
        #[cfg(all(feature = "postgres-test", feature = "tooling"))]
        fixture_pool: Some(fixture_pool),
    })
}

#[cfg(feature = "postgres-test")]
fn native_mutation_checkpoint_from_env(
    instance_id: &str,
) -> std::result::Result<Option<crate::mutation::NativeMutationCheckpoint>, ()> {
    let observed = std::env::var_os("BREG_MUTATION_TEST_BEFORE_COMMIT_OBSERVED_PATH");
    let release = std::env::var_os("BREG_MUTATION_TEST_BEFORE_COMMIT_RELEASE_PATH");
    match (observed, release) {
        (None, None) => Ok(None),
        (Some(observed), Some(release)) => crate::mutation::NativeMutationCheckpoint::new(
            instance_id,
            std::path::PathBuf::from(observed),
            std::path::PathBuf::from(release),
        )
        .map(Some)
        .map_err(|_| ()),
        _ => Err(()),
    }
}

/// Startup may inspect storage binding identities, never attachment bytes. This
/// closed system context is installed only after exact package admission, under
/// the same shared registry interlock that excludes activation and maintenance.
async fn verify_attachment_storage(
    pool: &RuntimePool,
    expected: &ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    lock_timeout: Duration,
    backend: &str,
    verification_policy: &str,
) -> Result<()> {
    let mut client = pool
        .get()
        .await
        .map_err(|_| StartupError::AttachmentStorage)?;
    let tx = client
        .transaction()
        .await
        .map_err(|_| StartupError::AttachmentStorage)?;
    tx.execute(
        "SELECT set_config('lock_timeout', $1, true), set_config('statement_timeout', '30s', true)",
        &[&format!("{}ms", lock_timeout.as_millis())],
    )
    .await
    .map_err(|_| StartupError::AttachmentStorage)?;
    tx.execute(
        "SELECT pg_advisory_xact_lock_shared($1)",
        &[&lock_key.get()],
    )
    .await
    .map_err(|_| StartupError::AttachmentStorage)?;
    let row = tx
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM registry_internal.registry_state WHERE singleton
         AND package_id=$1 AND database_id=$2 AND active_package_digest=$3
         AND active_activation_id::text=$4 AND schema_fingerprint=$5
         AND maintenance_status='ready'
         AND coalesce(to_jsonb(registry_state) ->> 'posture', 'production')=$6),
         coalesce((SELECT coalesce(to_jsonb(registry_state) ->> 'policy_layout', 'legacy')
           FROM registry_internal.registry_state WHERE singleton), 'legacy')",
            &[
                &expected.package_id,
                &expected.database_id,
                &expected.package_digest,
                &expected.activation_id,
                &expected.schema_fingerprint,
                &lock_key.posture().as_str(),
            ],
        )
        .await
        .map_err(|_| StartupError::AttachmentStorage)?;
    let ready: bool = row.get(0);
    let policy_layout: String = row.get(1);
    crate::postgres::PolicyLayout::parse(&policy_layout)
        .map_err(|_| StartupError::AttachmentStorage)?;
    if !ready {
        return Err(StartupError::AttachmentStorage);
    }
    tx.execute(
        "SELECT set_config('registry.active_package_revision', $1, true),
                       set_config('registry.principal', 'breg:startup:attachment-binding', true)",
        &[&expected.activation_id],
    )
    .await
    .map_err(|_| StartupError::AttachmentStorage)?;
    crate::attachment_store::verify_backend_binding(&*tx, backend, verification_policy)
        .await
        .map_err(|_| StartupError::AttachmentStorage)?;
    tx.commit()
        .await
        .map_err(|_| StartupError::AttachmentStorage)
}

/// The startup refusal class a runtime configuration refusal reports under in
/// the operational log.
pub fn map_runtime_config_error(error: RuntimeConfigError) -> StartupError {
    match error {
        RuntimeConfigError::InvalidDatabase => {
            StartupError::DatabaseConnection(DatabaseConnectionCause::Configuration)
        }
        RuntimeConfigError::Secret => {
            StartupError::DatabaseConnection(DatabaseConnectionCause::Secret)
        }
        RuntimeConfigError::InvalidMetricsListener(_) => StartupError::Listener,
        RuntimeConfigError::InvalidAudit => StartupError::Audit,
        RuntimeConfigError::InvalidCursor => StartupError::Cursor,
        RuntimeConfigError::InvalidOidc => StartupError::Oidc,
        RuntimeConfigError::InvalidStaticJwks(cause) => StartupError::StaticKeySet(cause),
        // A policy refusal is the operator's configuration to correct, so it
        // keeps the entry it names and reaches the operator as a diagnostic.
        RuntimeConfigError::IssuerEntry { refusal, .. }
            if !matches!(*refusal, RuntimeConfigError::InvalidOidcPolicy(_)) =>
        {
            map_runtime_config_error(*refusal)
        }
        other => StartupError::RuntimeConfig(other),
    }
}

fn review_binding_startup_error(
    error: crate::review_store::RetainedReviewBindingError,
) -> StartupError {
    match error {
        crate::review_store::RetainedReviewBindingError::MissingAuthority {
            authority,
            retained_submissions,
        } => StartupError::ReviewAuthorityMissing {
            authority,
            retained_submissions,
        },
        crate::review_store::RetainedReviewBindingError::ReviewInitiatorUpgrade => {
            StartupError::ReviewInitiatorUpgrade
        }
        crate::review_store::RetainedReviewBindingError::Refused
        | crate::review_store::RetainedReviewBindingError::Unavailable => {
            StartupError::ReviewBindings
        }
    }
}

#[doc(hidden)]
pub fn with_request_timeout_for_test(app: Router, timeout: Duration) -> Router {
    with_request_timeout(app, timeout, None)
}

#[doc(hidden)]
pub fn with_request_timeout_and_metrics_for_test(
    app: Router,
    timeout: Duration,
    metrics: Option<Arc<Metrics>>,
) -> Router {
    with_request_timeout(app, timeout, metrics)
}

/// The router as startup serves it. The request-timeout layer owns the
/// correlation boundary and renders the final problem body, so the
/// development-only `failedCheck` member is added outside it, and the posture
/// mark outside that.
fn serving_router(
    app: Router,
    timeout: Duration,
    metrics: Option<Arc<Metrics>>,
    posture: registry_platform_config::Posture,
) -> Router {
    with_request_timeout(app, timeout, metrics)
        .layer(registry_platform_httpsec::refusal_detail::name_failed_check(posture))
        .layer(registry_platform_httpsec::posture_mark(posture))
}

#[doc(hidden)]
pub fn serving_router_for_test(
    app: Router,
    timeout: Duration,
    posture: registry_platform_config::Posture,
) -> Router {
    serving_router(app, timeout, None, posture)
}

/// State of the request-timeout boundary: the HTTP deadline plus the metrics
/// registry, which exists only when the operator configured the metrics
/// listener.
#[derive(Clone)]
struct RequestTelemetry {
    timeout: Duration,
    metrics: Option<Arc<Metrics>>,
}

fn with_request_timeout(app: Router, timeout: Duration, metrics: Option<Arc<Metrics>>) -> Router {
    app.layer(middleware::from_fn_with_state(
        RequestTelemetry { timeout, metrics },
        request_timeout,
    ))
}

async fn request_timeout(
    axum::extract::State(telemetry): axum::extract::State<RequestTelemetry>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let method = crate::correlation::method_name(request.method());
    let route = metrics::route_template(&request).to_owned();
    let started = std::time::Instant::now();
    let (correlation, owns_boundary) = crate::correlation::begin_request(&mut request);
    request
        .extensions_mut()
        .insert(crate::correlation::RequestDeadline(
            tokio::time::Instant::now() + telemetry.timeout,
        ));
    let response = match tokio::time::timeout(telemetry.timeout, next.run(request)).await {
        Ok(response) => response,
        Err(_) => timeout_problem(),
    };
    let status = crate::correlation::status_class(response.status());
    let elapsed = started.elapsed();
    let response = if owns_boundary {
        crate::correlation::finish_response(response, &correlation, method, started)
    } else {
        response
    };
    if let Some(metrics) = &telemetry.metrics {
        metrics.record_http(&route, method, status, elapsed);
    }
    response
}

fn timeout_problem() -> Response {
    let mut response = crate::correlation::problem_response(
        StatusCode::GATEWAY_TIMEOUT,
        "Gateway Timeout",
        "The request timed out.",
        "request.timeout",
    );
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

/// One background worker, not started yet.
type BackgroundWork = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Bind and serve a previously prepared server. Binding consumes the
/// preparation gate, which prevents production from accepting an externally
/// opened database connection before package verification.
pub async fn serve(prepared: PreparedServer) -> Result<()> {
    // The handlers are installed before the listener is bound: a failure
    // refuses startup instead of leaving a server that SIGTERM ends abruptly.
    let signal = shutdown_after(registry_platform_httpsec::shutdown_signal)?;
    serve_until_shutdown(prepared, async move {
        signal.await;
        Ok(())
    })
    .await
}

pub async fn serve_until_shutdown(
    prepared: PreparedServer,
    shutdown: impl Future<Output = Result<()>>,
) -> Result<()> {
    let PreparedServer {
        bind,
        app,
        shutdown_grace,
        hook_worker,
        record_timer_worker,
        attachment_verification_worker,
        review_worker,
        access_log_retention,
        evidence_retention,
        external_projection_retention,
        external_refresh,
        metrics,
        held,
        ..
    } = prepared;
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|_| StartupError::Listener)?;
    // Bound before the listening event so a configured metrics listener is
    // either serving or startup has already refused.
    let metrics = match metrics {
        Some(metrics) => {
            let listener = TcpListener::bind(metrics.bind)
                .await
                .map_err(|_| StartupError::Listener)?;
            Some((metrics.app, listener))
        }
        None => None,
    };
    OperationalEvent::Listening.emit();
    let (worker_shutdown_tx, worker_shutdown_rx) = watch::channel(false);
    let (task_stopped_tx, mut task_stopped_rx) = mpsc::unbounded_channel();
    let mut work: Vec<(BackgroundTask, BackgroundWork)> = Vec::new();
    if let Some(worker) = attachment_verification_worker {
        work.push((
            BackgroundTask::AttachmentVerificationWorker,
            Box::pin(worker.run(worker_shutdown_rx.clone())),
        ));
    }
    if let Some(worker) = record_timer_worker {
        work.push((
            BackgroundTask::RecordTimerWorker,
            Box::pin(worker.run(worker_shutdown_rx.clone())),
        ));
    }
    if let Some(worker) = review_worker {
        work.push((
            BackgroundTask::ReviewWorker,
            Box::pin(worker.run(worker_shutdown_rx.clone())),
        ));
    }
    if let Some(worker) = evidence_retention {
        work.push((
            BackgroundTask::EvidenceRetention,
            Box::pin(worker.run(worker_shutdown_rx.clone())),
        ));
    }
    if let Some((backend, last_success)) = external_projection_retention {
        work.push((
            BackgroundTask::ExternalProjectionRetention,
            Box::pin(backend.run_retention(last_success, worker_shutdown_rx.clone())),
        ));
    }
    if let Some((service, last_success)) = external_refresh {
        work.push((
            BackgroundTask::ExternalRefresh,
            Box::pin(crate::api::external_views::run_managed_refresh(
                service,
                last_success,
                worker_shutdown_rx.clone(),
            )),
        ));
    }
    if let Some((pool, last_success)) = access_log_retention {
        work.push((
            BackgroundTask::SubjectAccessLogRetention,
            Box::pin(crate::subject_access_log::run_retention(
                pool,
                last_success,
                worker_shutdown_rx.clone(),
            )),
        ));
    }
    if let Some(worker) = hook_worker {
        work.push((
            BackgroundTask::HookWorker,
            Box::pin(worker.run(worker_shutdown_rx.clone())),
        ));
    }
    // A held start runs none of it, so other work waits by default.
    if held.load(Ordering::Relaxed) {
        let waiting: Vec<_> = work.drain(..).map(|(task, _)| task.as_str()).collect();
        tracing::warn!(
            target: "registry_breg::startup",
            waiting = %waiting.join(", "),
            "Base Registry Engine started without sending after a restore; this work does not run until an ordinary start"
        );
    }
    let mut workers: Vec<_> = work
        .into_iter()
        .map(|(task, worker)| {
            SupervisedTask::spawn(
                task,
                worker,
                worker_shutdown_rx.clone(),
                Some(task_stopped_tx.clone()),
            )
        })
        .collect();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (metrics_shutdown_tx, metrics_shutdown_rx) = oneshot::channel::<()>();
    let mut metrics_server = metrics.map(|(metrics_app, metrics_listener)| {
        SupervisedTask::spawn(
            BackgroundTask::MetricsListener,
            async move {
                axum::serve(metrics_listener, metrics_app)
                    .with_graceful_shutdown(async move {
                        let _ = metrics_shutdown_rx.await;
                    })
                    .await
            },
            worker_shutdown_rx.clone(),
            Some(task_stopped_tx.clone()),
        )
    });
    // Only the supervisors hold senders, so the stop branch below is disabled
    // once every supervised task has finished, and absent when none runs.
    drop(worker_shutdown_rx);
    drop(task_stopped_tx);
    let mut server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });
    let exit = tokio::select! {
        result = &mut server => ServeExit::BReg(result),
        signal = shutdown => ServeExit::Signal(signal),
        Some(_) = task_stopped_rx.recv() => ServeExit::TaskStopped,
    };
    let mut server_joined = matches!(exit, ServeExit::BReg(_));
    worker_shutdown_tx.send_replace(true);
    let _ = shutdown_tx.send(());
    let _ = metrics_shutdown_tx.send(());
    let graceful = async {
        let result = match exit {
            ServeExit::BReg(result) => map_server_result(result),
            ServeExit::Signal(signal) => {
                let server_result = map_server_result((&mut server).await);
                server_joined = true;
                signal.and(server_result)
            }
            ServeExit::TaskStopped => {
                let server_result = map_server_result((&mut server).await);
                server_joined = true;
                server_result.and(Err(StartupError::BackgroundTaskStopped))
            }
        };
        for worker in &mut workers {
            worker.join().await;
        }
        if let Some(metrics_server) = metrics_server.as_mut() {
            metrics_server.join().await;
        }
        result
    };
    let outcome = match tokio::time::timeout(shutdown_grace, graceful).await {
        Ok(result) => result,
        Err(_) => {
            if !server_joined {
                server.abort();
                let _ = (&mut server).await;
            }
            if let Some(metrics_server) = metrics_server.as_mut() {
                metrics_server.abort_and_join().await;
            }
            for worker in &mut workers {
                worker.abort_and_join().await;
            }
            Err(StartupError::Shutdown)
        }
    };
    outcome
}

enum ServeExit {
    BReg(std::result::Result<std::result::Result<(), std::io::Error>, tokio::task::JoinError>),
    Signal(Result<()>),
    TaskStopped,
}

/// One owned background task. The supervisor reports how it ended. Joining
/// the supervisor also proves the task stopped.
pub(crate) struct SupervisedTask {
    task: BackgroundTask,
    supervisor: tokio::task::JoinHandle<()>,
    cancel: tokio::task::AbortHandle,
    joined: bool,
}

impl SupervisedTask {
    /// Run `future` under a supervisor. A panic is always reported. A return
    /// before `shutdown` turns true is reported and sent to the optional
    /// owner notification channel. A return after it is the requested stop.
    /// A task's own output, such as the metrics listener's accept error,
    /// counts as a return.
    pub(crate) fn spawn<F>(
        task: BackgroundTask,
        future: F,
        shutdown: watch::Receiver<bool>,
        stopped: Option<mpsc::UnboundedSender<BackgroundTask>>,
    ) -> Self
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let running = tokio::spawn(future);
        let cancel = running.abort_handle();
        let supervisor = tokio::spawn(async move {
            let stop = match running.await {
                Ok(_) => BackgroundTaskStop::Returned,
                Err(error) if error.is_panic() => BackgroundTaskStop::Panicked,
                Err(_) => return,
            };
            let requested = *shutdown.borrow();
            if requested && stop == BackgroundTaskStop::Returned {
                return;
            }
            OperationalEvent::BackgroundTaskStopped(task, stop).emit();
            if let Some(stopped) = stopped.filter(|_| !requested) {
                // Serve holds the receiver until its supervisors join.
                // A refused send means serve is already stopping.
                let _ = stopped.send(task);
            }
        });
        Self {
            task,
            supervisor,
            cancel,
            joined: false,
        }
    }

    /// Wait for the supervisor once. A supervisor that panicked is reported
    /// as its task panicking.
    pub(crate) async fn join(&mut self) {
        if self.joined {
            return;
        }
        let joined = (&mut self.supervisor).await;
        self.joined = true;
        if joined.is_err() {
            OperationalEvent::BackgroundTaskStopped(self.task, BackgroundTaskStop::Panicked).emit();
        }
    }

    pub(crate) async fn abort_and_join(&mut self) {
        self.cancel.abort();
        self.join().await;
    }
}

impl Drop for SupervisedTask {
    fn drop(&mut self) {
        self.cancel.abort();
    }
}

/// Install the stop-signal handlers with `install`. A failure refuses startup
/// with [`StartupError::Shutdown`], so the runtime never serves with no way to
/// be stopped by a signal.
fn shutdown_after<I, S>(install: I) -> Result<S>
where
    I: FnOnce() -> std::io::Result<S>,
{
    install().map_err(|_| StartupError::Shutdown)
}

fn map_server_result(
    result: std::result::Result<std::result::Result<(), std::io::Error>, tokio::task::JoinError>,
) -> Result<()> {
    match result {
        Ok(Ok(())) => Ok(()),
        _ => Err(StartupError::Listener),
    }
}

pub fn operational_log_level(value: Option<&str>) -> Result<LevelFilter> {
    match value.unwrap_or("info") {
        "error" => Ok(LevelFilter::ERROR),
        "warn" => Ok(LevelFilter::WARN),
        "info" => Ok(LevelFilter::INFO),
        _ => Err(StartupError::Logging),
    }
}

/// Select the process environment override, then the authored runtime level.
/// Both inputs use the same closed vocabulary and an invalid value refuses
/// startup rather than falling back.
pub fn select_operational_log_level(
    environment: Option<&str>,
    configured: &str,
) -> Result<LevelFilter> {
    operational_log_level(environment.or(Some(configured)))
}

/// Verify the complete local package first, then require the configured
/// database id, the package digest as the active package, the schema
/// fingerprint, ready maintenance state, ownership, RLS, and ACL catalog
/// before returning a listener gate.
pub async fn prepare_startup(
    package_root: &Path,
    context: &PackageLoadContext,
    database_id: &str,
    client: &mut Client,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<VerifiedStartup> {
    let shared = registry_platform_config::package::verify_package(
        package_root,
        &crate::package::shared_package_limits(),
        "bregctl package",
    )
    .map_err(|error| StartupError::PackageEnvelopeRefused(error.to_string()))?;
    // Ordering is security-relevant: no database call precedes package closure
    // and compiler-derivation verification.
    let package = load_verified_package_for_startup(package_root, context, &shared)
        .map_err(StartupError::PackageRefused)?;
    let mut report =
        registry_platform_config::PostureReport::new(registry_platform_config::DeclaredPosture {
            posture: context.posture,
            source: registry_platform_config::PostureSource::Default,
        });
    crate::runtime_config::decide_startup_posture(
        &mut report,
        &package,
        package_root,
        package_root,
    )
    .map_err(map_runtime_config_error)?;
    prepare_loaded_startup(package, database_id, client, migration_role, runtime_role).await
}

/// Verify database readiness for a package already loaded through the runtime
/// configuration's retained shared envelope.
pub(crate) async fn prepare_loaded_startup(
    package: VerifiedPackage,
    database_id: &str,
    client: &mut Client,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<VerifiedStartup> {
    verify_opened_startup(
        package,
        database_id,
        client,
        migration_role,
        runtime_role,
        StartupPurpose::Inspect,
    )
    .await
}

/// Verify database readiness for an instance claim command, which compares the
/// schema fingerprint in its own transaction: an adoption may write again what
/// a logical restore changed before it does.
#[cfg(feature = "tooling")]
pub(crate) async fn prepare_loaded_claim(
    package: VerifiedPackage,
    database_id: &str,
    client: &mut Client,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<VerifiedStartup> {
    verify_opened_startup(
        package,
        database_id,
        client,
        migration_role,
        runtime_role,
        StartupPurpose::Claim,
    )
    .await
}

/// Who opens the verified startup, which decides whether the instance claim
/// is checked.
enum StartupPurpose<'a> {
    /// The serving runtime, which refuses a database its claim does not name.
    Serve,
    /// Operator tooling, which must keep working on a copy so the copy can be
    /// inspected, verified, and adopted.
    Inspect,
    /// The instance claim commands, which work on a copy too and verify the
    /// catalog themselves.
    #[cfg(feature = "tooling")]
    Claim,
    /// Doctor checks dependencies and reports an activation posture mismatch.
    ObservePosture(Option<&'a mut Option<registry_platform_config::Posture>>),
}

async fn verify_opened_startup(
    package: VerifiedPackage,
    database_id: &str,
    client: &mut Client,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
    mut purpose: StartupPurpose<'_>,
) -> Result<VerifiedStartup> {
    let manifest = package.manifest();
    let lock_key = RegistryLockKey::derive(&manifest.package_id)
        .map_err(|_| StartupError::DatabaseUnready)?
        .for_posture(package.posture());
    let expected_catalog = ExpectedManagedCatalog::of_package(&package);
    let transaction = client
        .transaction()
        .await
        .map_err(|_| StartupError::DatabaseUnready)?;
    transaction
        .batch_execute("SET LOCAL lock_timeout = '5s'")
        .await
        .map_err(|_| StartupError::DatabaseUnready)?;
    crate::postgres::verify_postgres_17_or_newer(&transaction)
        .await
        .map_err(|_| StartupError::DatabaseUnready)?;
    transaction
        .execute(
            "SELECT pg_advisory_xact_lock_shared($1)",
            &[&lock_key.get()],
        )
        .await
        .map_err(|_| StartupError::DatabaseUnready)?;
    // A database no package was applied to, or one holding registry state
    // this release does not recognise, is named before any check that reads
    // the state it lacks.
    match crate::postgres::registry_state_shape(&transaction)
        .await
        .map_err(|_| StartupError::DatabaseUnready)?
    {
        crate::postgres::RegistryStateShape::Absent => {
            return Err(StartupError::DatabaseUninitialized);
        }
        crate::postgres::RegistryStateShape::Unrecognized => {
            return Err(StartupError::UnrecognizedDatabase);
        }
        crate::postgres::RegistryStateShape::Ledger => {}
    }
    // A pre-1.0 attachment verification shape is named before the role and
    // catalog checks, which would otherwise report it as missing grants or
    // drift whose recovery a backup of the same database cannot provide.
    if crate::postgres::pre_1_0_attachment_verification_present(&transaction)
        .await
        .map_err(|_| StartupError::DatabaseUnready)?
    {
        return Err(StartupError::Pre1_0Schema);
    }
    verify_configured_runtime_role(&transaction, migration_role, runtime_role).await?;
    // A separate runtime role missing its grants may not even read the state
    // the checks below read, so the grants are checked first.
    verify_runtime_grants(
        &transaction,
        &expected_catalog,
        migration_role,
        runtime_role,
    )
    .await?;
    if package.registry().ddl().requires_postgis {
        crate::postgres::verify_postgis_prerequisites(
            &transaction,
            migration_role,
            runtime_role,
            package.registry().ddl().requires_spatial_bbox(),
        )
        .await
        .map_err(|error| match error {
            crate::postgres::PostgresKernelError::CatalogInvariant(reason)
            | crate::postgres::PostgresKernelError::RoleInvariant(reason) => {
                StartupError::PrerequisiteMissing(reason)
            }
            _ => StartupError::DatabaseUnready,
        })?;
    }
    // The physical claim is checked before the recorded identity, so a
    // restored copy is named as a copy whatever package or database id it
    // records.
    if matches!(
        purpose,
        StartupPurpose::Serve | StartupPurpose::ObservePosture(_)
    ) {
        verify_instance_claim(&transaction).await?;
    }
    let observer = match &mut purpose {
        StartupPurpose::ObservePosture(observer) => observer.as_deref_mut(),
        _ => None,
    };
    let (expected, recorded, policy_layout) =
        recorded_startup_identity(&transaction, &package, database_id, observer).await?;
    let declared = package.posture();
    if !matches!(purpose, StartupPurpose::ObservePosture(_)) && recorded != declared {
        return Err(StartupError::PostureMismatch { recorded, declared });
    }
    verify_single_role_activation(&transaction, &expected, migration_role, runtime_role).await?;
    if policy_layout == crate::postgres::PolicyLayout::RoleScoped {
        let required = crate::postgres::required_policy_roles(package.registry(), runtime_role);
        crate::postgres::verify_policy_roles(
            &transaction,
            migration_role,
            runtime_role,
            &required,
            package.registry().ddl().requires_postgis,
        )
        .await
        .map_err(|error| match error {
            crate::postgres::PostgresKernelError::PolicyRole { fault, .. } => {
                StartupError::PolicyRole(fault)
            }
            _ => StartupError::DatabaseUnready,
        })?;
    }
    let changed = match verify_catalog_identity_for_catalog(
        &transaction,
        &expected,
        &expected_catalog,
        migration_role,
        runtime_role,
    )
    .await
    {
        Ok(_) => None,
        Err(crate::postgres::PostgresKernelError::IndexInvalid { index, repair }) => {
            return Err(StartupError::DatabaseIndexInvalid { index, repair });
        }
        Err(crate::postgres::PostgresKernelError::PreparedIndexMismatch { index }) => {
            return Err(StartupError::DatabaseIndexInvalid {
                repair: crate::postgres::drop_index_statement(&index),
                index,
            });
        }
        Err(error) => {
            let objects =
                catalog_drift_objects(&transaction, package.registry(), &expected_catalog)
                    .await
                    .map_err(|_| StartupError::DatabaseUnready)?;
            if !objects.is_empty() {
                return Err(StartupError::DatabaseCatalogDrift { objects });
            }
            Some(match error {
                crate::postgres::PostgresKernelError::SchemaFingerprintMismatch { .. } => {
                    StartupError::DefinitionsChanged
                }
                _ => StartupError::DatabaseUnready,
            })
        }
    };
    // Compare the installed row policies with the ones this release computes
    // for the package.
    let outdated = crate::postgres::outdated_policies(
        &transaction,
        package.registry(),
        migration_role,
        runtime_role,
    )
    .await
    .map_err(|_| StartupError::DatabaseUnready)?;
    if !outdated.is_empty() {
        return Err(StartupError::RowPoliciesOutdated {
            policies: outdated
                .iter()
                .map(crate::postgres::RecordPolicy::qualified_name)
                .collect(),
            remedy: RowPolicyRemedy::of(&package, changed.is_none()),
        });
    }
    #[cfg(feature = "tooling")]
    let changed = changed.filter(|_| !matches!(purpose, StartupPurpose::Claim));
    if let Some(changed) = changed {
        return Err(changed);
    }
    let unactivated_unique_indexes =
        crate::postgres::unactivated_unique_indexes(&transaction, &expected.package_digest)
            .await
            .map_err(|_| StartupError::DatabaseUnready)?;
    transaction
        .commit()
        .await
        .map_err(|_| StartupError::DatabaseUnready)?;
    Ok(VerifiedStartup {
        recorded_posture: recorded,
        package,
        expected,
        expected_catalog,
        lock_key: lock_key.for_posture(recorded),
        unactivated_unique_indexes,
    })
}

/// Read the registry state the database records and bind it to this
/// deployment and package.
///
/// Threat: a runtime pointed at another database, or at a package the
/// database never activated, would serve one registry's rows under another
/// package's contract. Enforcement: the recorded database id must equal the
/// runtime file's `identity.databaseId`, and the recorded active package must
/// be this package's digest; each mismatch has its own refusal. The recorded
/// activation is the database's own and is carried unchanged into the
/// expected identity every later check compares.
async fn recorded_startup_identity(
    client: &impl GenericClient,
    package: &VerifiedPackage,
    database_id: &str,
    observer: Option<&mut Option<registry_platform_config::Posture>>,
) -> Result<(
    ExpectedRegistryIdentity,
    registry_platform_config::Posture,
    crate::postgres::PolicyLayout,
)> {
    let row = client
        .query_opt(
            "SELECT package_id, database_id, active_package_digest,
                    active_activation_id::text, maintenance_status,
                    coalesce(to_jsonb(state) ->> 'posture', 'production'),
                    coalesce(to_jsonb(state) ->> 'policy_layout', 'legacy')
             FROM registry_internal.registry_state state
             WHERE singleton",
            &[],
        )
        .await
        .map_err(|_| StartupError::DatabaseUnready)?
        .ok_or(StartupError::DatabaseUnready)?;
    let manifest = package.manifest();
    if row.get::<_, String>(0) != manifest.package_id {
        return Err(StartupError::DatabaseUnready);
    }
    if row.get::<_, String>(1) != database_id {
        return Err(StartupError::DatabaseIdentityMismatch);
    }
    let recorded = crate::postgres::catalog::recorded_posture(row.get(5));
    if let Some(observer) = observer {
        *observer = recorded.as_ref().ok().copied();
    }
    if row.get::<_, String>(2) != package.package_digest() {
        return Err(StartupError::ActivePackageMismatch);
    }
    if row.get::<_, String>(4) != "ready" {
        return Err(StartupError::DatabaseInMaintenance);
    }
    let recorded = recorded.map_err(|_| StartupError::DatabaseUnready)?;
    let policy_layout = crate::postgres::PolicyLayout::parse(row.get::<_, &str>(6))
        .map_err(|_| StartupError::DatabaseUnready)?;
    Ok((
        ExpectedRegistryIdentity {
            package_id: manifest.package_id.clone(),
            database_id: database_id.to_owned(),
            package_digest: package.package_digest().to_owned(),
            activation_id: row.get(3),
            schema_fingerprint: manifest.schema_fingerprint.clone(),
        },
        recorded,
        policy_layout,
    ))
}

struct DynamicRuntimeReadiness {
    pool: RuntimePool,
    expected: ExpectedRegistryIdentity,
    expected_catalog: ExpectedManagedCatalog,
    migration_role: SqlIdentifier,
    runtime_role: SqlIdentifier,
    /// The policy roles the active package's requests run under.
    policy_roles: BTreeMap<crate::generated_ddl::PolicyRoleKey, SqlIdentifier>,
    lock_key: RegistryLockKey,
    /// The key source of every issuer entry.
    key_sources: Vec<Arc<JwksFetcher>>,
    requires_postgis: bool,
    requires_spatial_bbox: bool,
    audit_writer: AuditWriter,
}

impl DynamicRuntimeReadiness {
    async fn check(&self) -> Result<()> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|_| StartupError::DatabaseUnready)?;
        let transaction = client
            .transaction()
            .await
            .map_err(|_| StartupError::DatabaseUnready)?;
        transaction
            .batch_execute("SET LOCAL lock_timeout = '5s'")
            .await
            .map_err(|_| StartupError::DatabaseUnready)?;
        crate::postgres::verify_postgres_17_or_newer(&*transaction)
            .await
            .map_err(|_| StartupError::DatabaseUnready)?;
        transaction
            .execute(
                "SELECT pg_advisory_xact_lock_shared($1)",
                &[&self.lock_key.get()],
            )
            .await
            .map_err(|_| StartupError::DatabaseUnready)?;
        verify_configured_runtime_role(&*transaction, &self.migration_role, &self.runtime_role)
            .await
            .map_err(|_| StartupError::DatabaseUnready)?;
        if self.requires_postgis {
            crate::postgres::verify_postgis_prerequisites(
                &*transaction,
                &self.migration_role,
                &self.runtime_role,
                self.requires_spatial_bbox,
            )
            .await
            .map_err(|_| StartupError::DatabaseUnready)?;
        }
        let state_row = transaction
            .query_opt(
                "SELECT maintenance_status,
                        coalesce(to_jsonb(registry_state) ->> 'policy_layout', 'legacy')
                 FROM registry_internal.registry_state
                 WHERE singleton",
                &[],
            )
            .await
            .map_err(|_| StartupError::DatabaseUnready)?
            .ok_or(StartupError::DatabaseUnready)?;
        let maintenance: String = state_row.get(0);
        if maintenance != "ready" {
            return Err(StartupError::DatabaseUnready);
        }
        let policy_layout = crate::postgres::PolicyLayout::parse(state_row.get::<_, &str>(1))
            .map_err(|_| StartupError::DatabaseUnready)?;
        if policy_layout == crate::postgres::PolicyLayout::RoleScoped {
            // Every request runs under one of these roles, so an attribute or
            // a membership added while the service runs widens the row
            // policies. The service then stops answering ready.
            crate::postgres::verify_policy_roles(
                &*transaction,
                &self.migration_role,
                &self.runtime_role,
                &self.policy_roles,
                self.requires_postgis,
            )
            .await
            .map_err(|_| StartupError::DatabaseUnready)?;
        }
        verify_catalog_identity_for_catalog(
            &*transaction,
            &self.expected,
            &self.expected_catalog,
            &self.migration_role,
            &self.runtime_role,
        )
        .await
        .map_err(|_| StartupError::DatabaseUnready)?;
        verify_instance_claim(&*transaction).await?;
        let timer_protocol = crate::postgres::read_timer_protocol(&transaction)
            .await
            .map_err(|_| StartupError::DatabaseUnready)?;
        if timer_protocol.protocol_version != crate::postgres::SUPPORTED_TIMER_PROTOCOL_VERSION
            || timer_protocol.bound_instance_epoch != timer_protocol.registry_instance_epoch
        {
            return Err(StartupError::DatabaseUnready);
        }
        transaction
            .commit()
            .await
            .map_err(|_| StartupError::DatabaseUnready)?;
        for key_source in &self.key_sources {
            key_source
                .ensure_key_set()
                .await
                .map_err(|_| StartupError::Oidc)?;
        }
        // A writer that refused an append refuses every later one, so every
        // audited request would answer audit-unavailable until a restart.
        if !self.audit_writer.ready().await {
            return Err(StartupError::Audit);
        }
        Ok(())
    }
}

/// Bind retained hook work to the event source this deployment stamps.
///
/// Threat: the delivery worker accepts a stored envelope only when its
/// `source` equals the source `identity.instanceId` derives, so renaming the
/// instance while deliveries are pending would dead-letter each of them
/// silently, one attempt at a time. Enforcement: startup refuses while any
/// pending or leased delivery with an unexpired payload names another source,
/// naming the stored source, the configured instance id, and how many wait.
/// Delivered, dead-lettered, and expired work never reaches the worker again,
/// so it does not hold the rename back.
async fn verify_pending_delivery_source(
    pool: &RuntimePool,
    package_id: &str,
    instance_id: &str,
) -> Result<()> {
    let expected_source = crate::hooks::delivery_source(package_id, instance_id);
    let client = pool
        .get()
        .await
        .map_err(|_| StartupError::DatabaseUnready)?;
    let row = client
        .query_opt(
            "SELECT left(captured.source, 512), count(*)
               FROM (
                   SELECT convert_from(outbox.payload, 'UTF8')::jsonb ->> 'source' AS source
                     FROM registry_internal.registry_webhook_delivery_state AS state
                     JOIN registry_internal.registry_outbox AS outbox
                       ON outbox.event_id = state.event_id
                    WHERE state.state IN ('pending', 'leased')
                      AND outbox.payload IS NOT NULL
                      AND outbox.payload_expires_at > transaction_timestamp()
               ) AS captured
              WHERE captured.source IS NOT NULL
                AND captured.source <> $1
              GROUP BY captured.source
              ORDER BY count(*) DESC, captured.source
              LIMIT 1",
            &[&expected_source],
        )
        .await
        .map_err(|_| StartupError::DatabaseUnready)?;
    let Some(row) = row else {
        return Ok(());
    };
    let stored_source: String = row.try_get(0).map_err(|_| StartupError::DatabaseUnready)?;
    let pending_deliveries: i64 = row.try_get(1).map_err(|_| StartupError::DatabaseUnready)?;
    Err(StartupError::InstanceIdChangedWithPendingDeliveries {
        stored_source,
        configured_instance_id: instance_id.to_owned(),
        pending_deliveries: u64::try_from(pending_deliveries)
            .map_err(|_| StartupError::DatabaseUnready)?,
    })
}

/// Refuse a database the instance claim does not name, by name.
async fn verify_instance_claim(client: &impl GenericClient) -> Result<()> {
    match crate::instance_claim::check(client).await {
        crate::instance_claim::ClaimCheck::Current => Ok(()),
        crate::instance_claim::ClaimCheck::Mismatch
        | crate::instance_claim::ClaimCheck::Unrecorded => Err(StartupError::InstanceClaimMismatch),
        crate::instance_claim::ClaimCheck::Unavailable => Err(StartupError::DatabaseUnready),
    }
}

impl ReadinessProbe for DynamicRuntimeReadiness {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async move { self.check().await.is_ok() })
    }
}

/// Bind a separate runtime role to the grants the active package gives it.
///
/// Threat: a separate runtime role serving without the grants the package
/// issues, as after a one-role activation or a reassignment, would fail
/// request by request instead of refusing. Enforcement: the role must hold
/// every runtime grant the compiled package issues; the refusal names the
/// apply that reissues them. The separate runtime role cannot read the
/// activation ledger, so its grants are what bind it to the activation.
async fn verify_runtime_grants(
    client: &impl GenericClient,
    expected_catalog: &ExpectedManagedCatalog,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    if migration_role == runtime_role {
        return Ok(());
    }
    if crate::postgres::runtime_grants_missing(client, runtime_role, expected_catalog)
        .await
        .map_err(|_| StartupError::DatabaseUnready)?
    {
        return Err(StartupError::RuntimeGrantsMissing);
    }
    Ok(())
}

/// Bind a one-role runtime file to an activation recorded for one role.
///
/// Threat: one role serving a database the ledger records as guarded by a
/// separate runtime role would drop that separation without an activation
/// recording it. Enforcement: the active activation must record the single
/// role mode; the refusal names the apply that activates it for one role.
async fn verify_single_role_activation(
    client: &impl GenericClient,
    expected: &ExpectedRegistryIdentity,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    if migration_role != runtime_role {
        return Ok(());
    }
    let recorded: String = client
        .query_opt(
            "SELECT role_mode
               FROM registry_internal.registry_migrations
              WHERE activation_id = $1::text::uuid",
            &[&expected.activation_id],
        )
        .await
        .map_err(|_| StartupError::DatabaseUnready)?
        .ok_or(StartupError::DatabaseUnready)?
        .get(0);
    if recorded != RoleMode::Single.as_str() {
        return Err(StartupError::RoleModeChanged);
    }
    Ok(())
}

async fn verify_configured_runtime_role(
    client: &impl GenericClient,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    let row = client
        .query_one(
            "SELECT current_user,
                    rolsuper,
                    rolbypassrls,
                    rolcreatedb,
                    rolcreaterole,
                    current_user = $1,
                    pg_has_role(current_user, $1, 'MEMBER'),
                    has_database_privilege(current_user, current_database(), 'CREATE'),
                    has_schema_privilege(current_user, 'registry_internal', 'CREATE'),
                    has_schema_privilege(current_user, 'registry_data', 'CREATE'),
                    has_schema_privilege(current_user, 'registry_source', 'CREATE'),
                    has_schema_privilege(current_user, 'registry_derived', 'CREATE'),
                    has_schema_privilege(current_user, 'registry_context', 'CREATE'),
                    EXISTS (
                        SELECT 1
                        FROM pg_catalog.pg_class c
                        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                        WHERE n.nspname IN (
                            'registry_internal',
                            'registry_data',
                            'registry_source',
                            'registry_derived',
                            'registry_context'
                        )
                          AND c.relowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user)
                    )
             FROM pg_catalog.pg_roles
             WHERE rolname = current_user",
            &[&migration_role.as_str()],
        )
        .await
        .map_err(|_| StartupError::DatabaseUnready)?;
    let actual_role: String = row.get(0);
    if actual_role != runtime_role.as_str() {
        return Err(StartupError::DatabaseUnready);
    }
    // A separate runtime role that can write the activation ledger or the
    // registry state is named, so the operator runs the apply that names the
    // object and the fix.
    if migration_role != runtime_role
        && crate::postgres::find_runtime_write_authority(client, migration_role, runtime_role)
            .await
            .map_err(|_| StartupError::DatabaseUnready)?
            .is_some()
    {
        return Err(StartupError::RuntimeWriteAuthority);
    }
    // Superuser, row-security bypass, role and database creation are refused in
    // either role mode. In single-role mode the runtime role is the migration
    // role, so it owns the managed schemas and their objects by design.
    let refused: &[usize] = if migration_role == runtime_role {
        &[1, 2, 3, 4, 7]
    } else {
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
    };
    if refused.iter().any(|index| row.get::<_, bool>(*index)) {
        return Err(StartupError::DatabaseUnready);
    }
    Ok(())
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;

    #[test]
    fn a_stop_signal_install_failure_refuses_startup() {
        let error = shutdown_after(|| -> std::io::Result<std::future::Pending<()>> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "install refused",
            ))
        })
        .expect_err("an install failure is an error, never a silent wait");
        assert_eq!(error, StartupError::Shutdown);
    }

    #[tokio::test]
    async fn an_installed_stop_signal_resolves_when_it_fires() {
        let signal = shutdown_after(|| Ok(std::future::ready(()))).expect("installs");
        tokio::time::timeout(Duration::from_secs(5), signal)
            .await
            .expect("a fired signal resolves");
    }
}

#[cfg(test)]
mod external_views_stage_tests {
    use super::*;

    #[test]
    fn a_missing_audit_retention_at_startup_names_the_setting_in_the_log() {
        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        tracing::dispatcher::with_default(&captured.subscriber(), || {
            OperationalEvent::StoppedWithError(map_runtime_config_error(
                RuntimeConfigError::MissingAuditRetention,
            ))
            .emit();
        });
        let logs = captured.text();
        assert!(logs.contains("audit.retentionDays is required"), "{logs}");
    }

    #[test]
    fn a_store_install_failure_at_startup_logs_its_category() {
        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        let error = tracing::dispatcher::with_default(&captured.subscriber(), || {
            Err::<(), ()>(()).map_err(external_views_refused(ExternalViewsStage::StoreInstall))
        })
        .expect_err("a refused stage is an error");
        assert_eq!(error, StartupError::ExternalSources);
        let logs = captured.text();
        assert_eq!(logs.lines().count(), 1, "{logs}");
        for expected in [r#""level":"ERROR""#, r#""code":"external_store.install""#] {
            assert!(logs.contains(expected), "{logs}");
        }
    }
}

#[cfg(all(test, feature = "runtime", feature = "tooling"))]
mod schema_preparation_error_tests {
    use super::*;
    use crate::postgres::PostgresKernelError;

    #[test]
    fn role_and_catalog_invariants_keep_their_cause() {
        assert_eq!(
            schema_preparation_error(PostgresKernelError::RoleInvariant(
                "schema-test runtime connection uses unexpected authority"
            )),
            StartupError::SchemaTestSetupRefused(
                "schema-test runtime connection uses unexpected authority"
            )
        );
        assert_eq!(
            schema_preparation_error(PostgresKernelError::CatalogInvariant(
                "administrator-installed btree_gist is required"
            )),
            StartupError::SchemaTestSetupRefused("administrator-installed btree_gist is required")
        );
    }

    #[test]
    fn connection_failures_stay_database_unready() {
        assert_eq!(
            schema_preparation_error(PostgresKernelError::Connection),
            StartupError::DatabaseUnready
        );
    }

    #[test]
    fn classified_connection_refusals_keep_their_value_free_cause() {
        for cause in [
            DatabaseConnectionCause::Unreachable,
            DatabaseConnectionCause::Capacity,
            DatabaseConnectionCause::Tls,
            DatabaseConnectionCause::Authentication,
            DatabaseConnectionCause::DatabaseMissing,
            DatabaseConnectionCause::Timeout,
            DatabaseConnectionCause::Configuration,
            DatabaseConnectionCause::Secret,
        ] {
            assert_eq!(
                schema_rehearsal_error(crate::postgres::SchemaRehearsalError::Connection(cause)),
                StartupError::DatabaseConnection(cause)
            );
        }
    }

    #[test]
    fn a_retired_package_keeps_its_database_at_startup_and_in_the_refusal() {
        let message =
            StartupError::PackageRefused(PackageError::RetiredApiVersion).operational_message();
        assert_eq!(message, crate::package::RETIRED_PACKAGE_PATH);
        let refusal = PackageError::RetiredApiVersion.to_string();
        assert!(refusal.contains(message), "{refusal}");
        for step in [
            crate::package::RETIRED_PACKAGE_API_VERSION,
            "Keep its database for reconciliation",
            "release line that sealed it",
            crate::package::FRESH_DATABASE_PATH,
        ] {
            assert!(message.contains(step), "{step}: {message}");
        }
    }

    #[test]
    fn a_package_of_another_release_keeps_its_database_and_names_the_rebuild() {
        let message = StartupError::PackageRefused(PackageError::GeneratedArtifactsMismatch)
            .operational_message();
        assert_eq!(
            PackageError::GeneratedArtifactsMismatch.to_string(),
            message
        );
        for step in [
            "Keep the database",
            "bregctl test",
            "bregctl package",
            "--baseline-package",
            "bregctl plan",
            "bregctl apply",
        ] {
            assert!(message.contains(step), "{step}: {message}");
        }
        assert!(!message.contains("--initial"), "{message}");
    }

    #[test]
    fn a_retained_predecessor_in_the_authored_display_format_keeps_its_database() {
        let message = StartupError::PackageRefused(PackageError::PredecessorAuthoredDisplay)
            .operational_message();
        assert_eq!(message, crate::package::PREDECESSOR_SUCCESSOR_PATH);
        assert_eq!(
            PackageError::PredecessorAuthoredDisplay.to_string(),
            crate::package::PREDECESSOR_SUCCESSOR_PATH
        );
        for step in [
            "authored `display` format",
            "Keep the database",
            "convert-display.py",
            "--baseline-package",
            "bregctl verify",
            "bregctl plan",
            "bregctl apply",
        ] {
            assert!(message.contains(step), "{step}: {message}");
        }
        assert!(
            !message.to_lowercase().contains("fresh database"),
            "{message}"
        );
        assert!(!message.contains("--initial"), "{message}");
    }

    #[test]
    fn an_unmarked_v1_seal_directs_startup_to_the_v0551_bridge() {
        let message = StartupError::PackageRefused(PackageError::PredecessorReleaseUnmarked)
            .operational_message();
        assert_eq!(message, crate::package::PREDECESSOR_UNMARKED_V1_BRIDGE_PATH);
        assert_eq!(
            PackageError::PredecessorReleaseUnmarked.to_string(),
            crate::package::PREDECESSOR_UNMARKED_V1_BRIDGE_PATH
        );
        for step in ["v0.53.0 or v0.54.0", "Retain the database", "v0.55.1"] {
            assert!(message.contains(step), "{step}: {message}");
        }
        assert!(
            !message.to_lowercase().contains("fresh database"),
            "{message}"
        );
        assert!(!message.contains("--initial"), "{message}");
    }

    #[test]
    fn legacy_timer_store_packages_name_the_governed_upgrade_path() {
        for cause in [
            PackageError::EngineFeatureUpgradeRequired,
            PackageError::PreviousReleaseSources(String::new()),
        ] {
            let message = StartupError::PackageRefused(cause).operational_message();
            assert!(
                message
                    .to_lowercase()
                    .contains(&crate::package::FRESH_DATABASE_PATH.to_lowercase()),
                "{message}"
            );
            assert!(!message.contains("--baseline-package"), "{message}");
        }
    }
}
