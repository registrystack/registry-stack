// SPDX-License-Identifier: Apache-2.0
//! Verified package apply coordinator.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use registry_platform_audit::{AuditEntry, AuditRequest, OperatorReference};
use registry_platform_config::Posture;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::activation_notice::ActivationNotice;
use crate::audit::RegistryAudit;
use crate::event_destination::EventDestinationCompatibilityInventory;
use crate::generated_ddl::{DdlObjectOwner, DdlStatement, DdlStatementKind};
use crate::history_schema::HistorySchemaDescriptor;
use crate::migration_plan::{
    read_backup_binding_document, ExternalBackupBinding, ReviewedMigrationStepDescriptor,
    ValidatedReviewedMigrationPlan,
};
use crate::open_work_report::{
    open_proposal_impacts_reading, read_open_hook_answers, unfinished_hook_answers,
    BlockedOpenWork, OpenHookAnswers, OpenImportRunImpact, OpenProposalImpact, OpenWorkBlocked,
};
use crate::package::{
    CompiledRegistryChangeClass, CompiledRegistryChangeCode, CompiledRegistryMigrationBaseline,
    PackageFileRole, VerifiedPackage, VerifiedPredecessorPackage,
};
use crate::postgres::{
    read_timer_activation_previews, statement_checksum, ActivationPlanKind, BackupReference,
    ConnectionConfig, DroppedObjects, ExpectedManagedCatalog, ExpectedRegistryIdentity,
    MaintenanceTransition, MigrationArtifactBinding, MigrationKind, MigrationLedgerEntry,
    MigrationLedgerStep, MigrationLedgerStepKind, PackageDdlStatement, PostgresFailure,
    PostgresKernelError, RegistryLockKey, ReviewedExecutionOutcome, ReviewedFieldEncryptionContext,
    ReviewedPackageExecutionRequest, RoleMode, SqlIdentifier, SuccessorCatalogCheck,
    VerifiedPackageApplyConnection,
};
pub use crate::postgres::{IndexPreparationEvent, IndexPreparationStatus, PlannedIndexPreparation};
use crate::proposal_retention::RecordReads;
use crate::timer_activation_preview::{
    timer_activation_preview_definitions, TimerActivationPreview,
};
#[cfg(feature = "tooling")]
use crate::unattended::{
    text_sorting_reason, unattended_record, NeededTrial, RecordedTrial, SuccessorTrial,
};

const MAX_LOCK_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_STATEMENT_TIMEOUT: Duration = Duration::from_secs(60 * 60);
pub(crate) const MAX_BACKUP_AGE_SECONDS: u64 = 31 * 24 * 60 * 60;
const MAX_BACKUP_BINDING_BYTES: u64 = 64 * 1024;
const ACTIVATION_AUDIT_OPERATION_ID: &str = "breg.activation";
/// The audit schema of each activation's request and response entries.
pub const ACTIVATION_AUDIT_SCHEMA: &str = "breg-activation-audit/v1";

pub const POSTURE_MISMATCH_CODE: &str = "platform.activation.posture-mismatch";

/// Diagnostic code emitted when existing rows violate a new or changed
/// conditional field rule (`requiredWhen` / `allowedWhen`, #3523 D12).
pub const FIELD_RULE_VIOLATIONS_CODE: &str = "breg.activation.field-rule-violations";

/// Metadata and rendered predicates for one new or changed Record field rule.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldRulePlanEntry {
    pub entity_id: String,
    pub table: String,
    pub field_id: String,
    pub api_name: String,
    pub kind: String,
    pub rule_id: String,
    pub constraint_name: String,
    pub check_sql: String,
    pub violation_filter: Option<String>,
}

/// Violation count observation for one new or changed Record field rule.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldRuleImpact {
    pub record_type: String,
    pub field: String,
    pub api_name: String,
    pub kind: String,
    pub rule_id: String,
    pub constraint_name: String,
    /// Stored Records that break the rule, reading a field the package adds as
    /// empty. `None` when the Record type is new, or when a reviewed migration
    /// converts a column the rule reads.
    pub violating_rows: Option<u64>,
    /// `None` when the active package does not declare a field the rule reads.
    pub violation_filter: Option<String>,
}

pub fn format_field_rule_violations(violations: &[FieldRuleImpact]) -> String {
    let details = violations
        .iter()
        .map(|item| {
            let count = item.violating_rows.unwrap_or(0);
            let filter = item.violation_filter.as_deref().map_or_else(
                || "no $filter, because the rule reads a field this package adds".to_owned(),
                |filter| format!("$filter: {filter}"),
            );
            format!(
                "record type `{}`, field `{}`, rule `{}`: {} violating row(s) ({filter})",
                item.record_type, item.field, item.rule_id, count
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    format!("{FIELD_RULE_VIOLATIONS_CODE}: existing rows violate new or changed conditional field rule(s): {details}")
}

/// Diagnostic code emitted when stored Records violate a new or changed
/// constraint or field pattern.
pub const CONSTRAINT_VIOLATIONS_CODE: &str = "breg.activation.constraint-violations";

/// Violation count observation for one new or changed constraint, or field
/// pattern, of a Record type the active package already has.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConstraintImpact {
    pub record_type: String,
    /// The ID of the constraint. A field pattern has the ID `<field>.pattern`.
    pub constraint: String,
    /// The `type` of the constraint, or `pattern`.
    pub kind: String,
    pub constraint_name: String,
    /// Stored Records that break the constraint, with tombstoned Records
    /// unless the constraint leaves them out. A field the package adds reads
    /// as empty. `None` when a reviewed migration converts a column the
    /// constraint reads, or adds one before the constraint.
    pub violating_rows: Option<u64>,
    /// Whether `apply` refuses while a Record breaks the constraint. `false`
    /// when the steps of the reviewed migration run before the constraint and
    /// can correct the Records.
    pub refuses_apply: bool,
}

pub fn format_constraint_violations(violations: &[ConstraintImpact]) -> String {
    let details = violations
        .iter()
        .map(|item| {
            format!(
                "record type `{}`, constraint `{}` ({}): {} violating row(s)",
                item.record_type,
                item.constraint,
                item.kind,
                item.violating_rows.unwrap_or(0)
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    format!("{CONSTRAINT_VIOLATIONS_CODE}: existing rows violate new or changed constraint(s): {details}")
}

pub const fn posture_mismatch_message(recorded: Posture) -> &'static str {
    match recorded {
        Posture::Production => "this database is recorded as production; a development process never opens it",
        Posture::Development => "this database was activated in the development posture; development data and settings are never promoted in place",
    }
}

pub const fn posture_mismatch_action(recorded: Posture) -> &'static str {
    match recorded {
        Posture::Production => {
            "Start it as production. To develop, use a fresh database: a fresh apply is the way."
        }
        Posture::Development => {
            "Create a fresh database and apply the package as production: a fresh apply is the way."
        }
    }
}

/// Value-free apply failures. Authored identifiers cross this boundary, and
/// a refused statement adds its SQLSTATE and the object names PostgreSQL
/// reported; SQL, PostgreSQL messages, and stored values do not.
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum MigrationError {
    #[error("{}", posture_mismatch_message(*.recorded))]
    PostureMismatch {
        recorded: Posture,
        declared: Posture,
    },
    #[error("the verified package is not a valid activation successor")]
    PackageBinding,
    /// The database already records this package digest as active.
    #[error("the database already records this package as active")]
    AlreadyActive,
    /// The active package was applied again, and startup would refuse the
    /// database. Refused before maintenance began.
    #[error("this release does not serve the active package from this database: {0}")]
    ActivePackageNotServable(String),
    /// The request accepts only a database that is already at the target,
    /// and an activation would start or resume.
    #[error("the database is not at the target, and this apply starts no activation")]
    NotAtTarget,
    /// The request accepts only the state one plan was made for, and the
    /// database is in another one. Refused before the activation began.
    #[error("the database is not in the state the expected plan was made for")]
    PlanOutdated,
    /// The trial installation the request repeats before its activation ended
    /// before its last check, for the given reason. Refused before the
    /// activation began.
    #[error("{0}")]
    TrialNotFinished(String),
    /// The runtime identity names a different database than the one the
    /// registry state records.
    #[error("the runtime identity names a different database than the registry records")]
    DatabaseMismatch,
    #[error("the verified package has no additive migration work")]
    EmptyPlan,
    #[error("the Registry package apply failed")]
    ApplyFailed,
    /// PostgreSQL refused a statement after maintenance began. The target
    /// stays pinned in maintenance, as for [`Self::ApplyFailed`].
    #[error("PostgreSQL refused an apply statement: {0}")]
    StatementFailed(PostgresFailure),
    /// The database, read under the exclusive apply lock, does not record the
    /// presented package as its active package with maintenance ready.
    #[error("the database does not record this package as its active, ready package")]
    ActivePackageMismatch,
    /// Refused before maintenance began: retained history coverage does not
    /// admit a successor until an erasure lifecycle finishes or a rebaseline
    /// restores it.
    #[error("retained history coverage does not admit a successor package")]
    HistoryCoverage,
    /// Refused before maintenance: local deliveries still need the active
    /// package. The bounded inventory contains compiled identifiers only.
    #[error("retained local hook deliveries prevent activation")]
    RetainedLocalHooks(crate::postgres::RetainedLocalHookDeliveries),
    /// Refused before maintenance: retained deliveries were captured for a
    /// destination this deployment no longer has.
    #[error("retained hook deliveries wait for a destination this deployment does not have")]
    RetainedHookBindings(crate::postgres::RetainedHookDestinations),
    /// Refused before maintenance: the package would block more open work
    /// than the operator accepted.
    #[error("{0}")]
    OpenWorkBlocked(OpenWorkBlocked),
    /// Retained Review requests must settle on the release that created them.
    #[error("{}", crate::review_store::REVIEW_INITIATOR_UPGRADE_ADVICE)]
    ReviewInitiatorUpgrade,
    /// Refused before maintenance: legacy data contains more than one run
    /// which still occupies an import authority. Each creator can recover it
    /// through the authenticated run routes of the still-serving runtime.
    #[error(
        "multiple non-terminal import runs share one live import authority; use `bregctl data runs list --record-route <API_ROUTE>` and `bregctl data runs cancel --record-route <API_ROUTE>` as each run creator, then retry plan or apply"
    )]
    ConflictingImportRuns,
    /// Refused before maintenance began: the migration database could not be
    /// reached. Nothing was changed, so the same apply may simply be retried.
    #[error("the migration database was unavailable before maintenance began")]
    DatabaseUnavailable,
    /// Refused before maintenance began: another session held the exclusive
    /// migration lock past the lock timeout, so an apply, an instance claim
    /// adoption, or a reconciliation is in progress. Nothing was changed, so
    /// the same apply may be retried once that session releases the lock.
    #[error("another session held the migration lock before maintenance began")]
    MigrationLockHeld,
    /// Refused before maintenance began: the package id derives no migration
    /// lock key. Nothing was changed.
    #[error("the package id derives no migration lock key")]
    LockKeyRefused,
    /// Refused before maintenance began: the migration connection is not the
    /// configured migration role, the role holds database-level
    /// administrative authority, or it does not own every managed schema.
    /// Only the kernel's fixed reason crosses this boundary. Nothing was
    /// changed.
    #[error("the migration role was refused before maintenance began: {0}")]
    MigrationRoleRefused(&'static str),
    /// Refused before maintenance began: the migration database configuration
    /// or the activation request is outside what the kernel accepts. Only the
    /// kernel's fixed reason crosses this boundary. Nothing was changed.
    #[error("the migration database configuration was refused before maintenance began: {0}")]
    DatabaseConfigurationRefused(&'static str),
    /// Refused before maintenance began: an administrator-owned prerequisite
    /// the package requires, such as an extension or the spatial role, is
    /// missing or does not match. Nothing was changed.
    #[error("a database prerequisite is missing: {0}")]
    PrerequisiteMissing(&'static str),
    /// Refused before maintenance began: a derived policy role the package
    /// requires is missing or does not have the shape and the grants
    /// provisioning gives it. Nothing was changed.
    #[error("a database prerequisite is missing: {fault} (role `{role}`)")]
    PolicyRoleRefused {
        role: String,
        fault: crate::postgres::PolicyRoleFault,
    },
    /// Refused before maintenance began: the managed catalog or registry state
    /// does not admit the activation. Only the kernel's fixed reason crosses
    /// this boundary. Nothing was changed.
    #[error("the database catalog was refused before maintenance began: {0}")]
    CatalogRefused(&'static str),
    /// Refused before maintenance began: the schema fingerprint the package
    /// declares differs from the one its DDL installs on this database, as
    /// when the package was built by another release. Nothing was changed.
    #[error("the package declares schema fingerprint {declared}, but its DDL installs {measured}")]
    SchemaFingerprintMismatch { declared: String, measured: String },
    /// The target catalog differed after maintenance began. Plain successor
    /// DDL is rolled back before commit, while reviewed plans may have durable
    /// checkpoints. The exact target remains pinned in either case.
    #[error("the pinned package declares schema fingerprint {declared}, but the catalog measures {measured}")]
    SchemaFingerprintMismatchAfterMaintenance { declared: String, measured: String },
    /// Refused before maintenance began: PostgreSQL refused a statement of
    /// a fresh initial activation when apply rehearsed its begin, DDL, and
    /// grants in a transaction that rolled back. Only the SQLSTATE and the
    /// object names the server reported cross this boundary. Nothing was
    /// changed.
    #[error("PostgreSQL refused the package's initial DDL before maintenance began: {0}")]
    PackageDdlRefused(PostgresFailure),
    /// Refused before maintenance began: PostgreSQL rejected the syntax of a
    /// persisted field pattern when apply rehearsed a fresh initial
    /// activation's DDL. Nothing was changed.
    #[error("a persisted field pattern has invalid PostgreSQL syntax")]
    FieldPatternSyntaxRefused { entity_id: String, field_id: String },
    #[error("a persisted field pattern has invalid PostgreSQL syntax")]
    FieldPatternSyntax { entity_id: String, field_id: String },
    #[error("existing rows do not conform to a persisted field pattern")]
    FieldPatternExistingRows { entity_id: String, field_id: String },
    /// Refused before maintenance began: existing rows violate one or more new
    /// or changed conditional field rules (`requiredWhen` / `allowedWhen`).
    #[error("{}", format_field_rule_violations(.0))]
    FieldRuleViolations(Vec<FieldRuleImpact>),
    /// Refused before maintenance began: existing rows violate one or more new
    /// or changed constraints or field patterns.
    #[error("{}", format_constraint_violations(.0))]
    ConstraintViolations(Vec<ConstraintImpact>),
    /// Refused before maintenance began: PostgreSQL stopped a statement that
    /// counts stored records against the package's rules, for example because
    /// another session holds the table past the lock timeout.
    #[error("PostgreSQL stopped the count of stored records with {0}")]
    StoredRecordCountStopped(PostgresFailure),
    /// Existing active rows of a membership source repeat a key and
    /// principal, so its unique live-row index cannot build.
    /// Authored identifiers only.
    /// Existing rows of a hierarchy contain a cycle. Authored identifiers only.
    #[error("existing rows of hierarchy `{entity_id}` contain a cycle")]
    HierarchyCycle { entity_id: String },
    /// Existing rows of a hierarchy exceed the maximum depth. Authored identifiers only.
    #[error("existing rows of hierarchy `{entity_id}` exceed maximum depth")]
    HierarchyTooDeep { entity_id: String },
    #[error("existing active rows of membership source `{entity_id}` repeat a key and principal")]
    MembershipDuplicateLiveRows { entity_id: String },
    /// Existing active rows of a membership source have `from >= until`, so its
    /// validity-order check constraint cannot build. Authored identifiers only.
    #[error(
        "existing active rows of membership source `{entity_id}` have invalid validity bounds"
    )]
    MembershipInvalidValidityWindow { entity_id: String },
    /// Authored record identifiers only; field values never cross this boundary.
    #[error("field-encryption backfill would collide blind indexes of existing records")]
    FieldEncryptionLookupCollision {
        entity_id: String,
        record_ids: Vec<String>,
    },
    #[error(
        "retain-plaintext-history requires clearing retained Proposal snapshots before encrypting field `{field_id}` on entity `{entity_id}`"
    )]
    FieldEncryptionRetainedProposalSnapshots { entity_id: String, field_id: String },
    /// Refused before any write: the re-index would stop partway with mixed
    /// digests. Authored identifiers and row counts only.
    #[error(
        "blind-index re-index step `{step_id}` on entity `{entity_id}` would walk {row_count} rows, more than its reviewed maxTotalRows of {maximum_total_rows}"
    )]
    BlindIndexReindexRowLimit {
        entity_id: String,
        step_id: String,
        row_count: u64,
        maximum_total_rows: u64,
    },
    /// Refused before maintenance began: the candidate would strand the
    /// open Proposals each entry names.
    #[error("the candidate package would strand open Proposals with no recovery path")]
    ActiveProposalRecoveryUnavailable(Vec<crate::proposal_retention::UnrecoverableProposals>),
    /// Refused before maintenance began: activation would block open
    /// Proposals on these Actions, whose hooks deliver `blocked` events to a
    /// `url` destination the runtime configuration does not bind.
    #[error(
        "activation would block open Proposals whose blocked events have no bound destination"
    )]
    BlockedProposalEventDestinationUnavailable(Vec<String>),
    #[error("destructive backup evidence is invalid")]
    BackupEvidence,
    /// The shared reader refused the backup binding document; the report
    /// carries each diagnostic with its position.
    #[error("the backup binding is not a valid document")]
    BackupBindingDocument(Box<registry_platform_yaml::Report>),
    /// The activation committed, but the audit refused a record it owed:
    /// the activation stands and its audit trail is incomplete.
    #[error("the activation committed but the audit refused a record it owed")]
    ActivationAuditIncomplete,
    /// The database was at the target and nothing was changed, and the
    /// response entry of that answer was refused.
    #[error("the database is at the target, but the response entry of this apply was refused")]
    UnchangedAuditIncomplete,
    /// The request entry was accepted, but its pre-maintenance refusal
    /// response was not recorded. The registry remains ready with no target.
    #[error("the activation was refused but its audit response was not recorded")]
    ActivationRefusalAuditIncomplete,
    /// Refused before the activation changed any state: the audit refused
    /// the activation's request entry.
    #[error("the audit refused the activation's request entry")]
    ActivationAuditUnavailable,
    /// The operator reference does not match the shared `OperatorReference`
    /// grammar (1 to 64 ASCII letters, digits, and `. _ : / # -`, starting with
    /// a letter or a digit), or the audit profile derives no keyed hash to
    /// record it under.
    #[error("the operator reference is refused")]
    OperatorReference,
    /// The database holds registry state this release does not recognise,
    /// such as the state a release before the activation ledger installed.
    /// A release reads only the state its predecessor wrote. Nothing was
    /// changed.
    #[error("the database holds registry state this release does not recognise")]
    UnrecognizedDatabase,
    /// The database carries the attachment verification shape a pre-1.0
    /// release installed, which this release cannot upgrade in place: only a
    /// fresh database recovers, and a backup carries the same shape. Nothing
    /// was changed.
    #[error("the database uses the attachment verification schema of a pre-1.0 release")]
    Pre1_0Schema,
    /// The split-role runtime role could write the activation ledger or the
    /// registry state; the finding names the statement that removes it.
    #[error("{0}")]
    RuntimeWriteAuthority(crate::postgres::RuntimeWriteAuthority),
    /// Refused before the retry changed anything: the unfinished activation
    /// of this package was started with other database roles. Only the role
    /// mode and the runtime role name cross this boundary.
    #[error(
        "the unfinished activation of this package was started with {role_mode} database roles and runtime role `{runtime_role}`; rerun the apply with the database roles it started with, or, for a new package, assess it with `bregctl migration reconcile`"
    )]
    ResumeRolesDiffer {
        role_mode: String,
        runtime_role: String,
    },
    /// Refused before maintenance: a successor serves with the roles the
    /// active activation records, because only a role change retires a
    /// recorded runtime role. Only the role mode and the runtime role name
    /// cross this boundary.
    #[error(
        "the active activation serves with {role_mode} database roles and runtime role `{runtime_role}`; apply the active package with the new roles first, then apply this successor"
    )]
    SuccessorRolesDiffer {
        role_mode: String,
        runtime_role: String,
    },
    /// An index in a managed schema is invalid, unready, or not live.
    /// `repair` is the SQL statement that makes the catalog usable again.
    #[error("managed index `{index}` is invalid; run `{repair}`")]
    IndexInvalid { index: String, repair: String },
    /// A prepared index exists with a different definition or statement checksum.
    #[error("prepared index `{index}` does not match the expected definition")]
    PreparedIndexMismatch { index: String },
    /// Objects outside the managed schemas depend on objects this activation
    /// drops. `objects` names the first of them and `total` counts them all.
    #[error("{}", crate::postgres::dependent_objects_message(.objects, *.total))]
    DependentObjects { objects: Vec<String>, total: usize },
    /// Another session holds the index preparation advisory lock.
    #[error("another session is already preparing indexes for this registry")]
    PreparationInProgress,
    /// Preparing (building or dropping) a concurrent index failed before activation began.
    /// `refuses_duplicates` marks a unique index that build left and that
    /// could not be dropped: PostgreSQL may still enforce it.
    #[error("preparing index `{index}` failed: {failure}")]
    IndexPreparationFailed {
        index: String,
        failure: Box<PostgresFailure>,
        refuses_duplicates: bool,
    },
}

pub type Result<T> = std::result::Result<T, MigrationError>;

/// A compiler release transition can carry no statements or model changes.
pub fn successor_plan_is_empty_with_predecessor(
    package: &VerifiedPackage,
    predecessor: &VerifiedPredecessorPackage,
) -> bool {
    successor_plan_content(package, Some(predecessor)) == SuccessorPlanContent::Empty
}

/// Whether the verified package alone describes any governed changes or
/// engine-store installation.
pub fn successor_plan_is_empty(package: &VerifiedPackage) -> bool {
    successor_plan_content(package, None) == SuccessorPlanContent::Empty
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SuccessorPlanContent {
    Empty,
    MetadataOnly,
    LegacyDisplayOnly,
    V051ProposalStoreUpgrade,
    Other,
}

fn successor_plan_content(
    package: &VerifiedPackage,
    predecessor: Option<&VerifiedPredecessorPackage>,
) -> SuccessorPlanContent {
    let plan = &package.manifest().migration_plan;
    if !plan.statements.is_empty()
        || package.reviewed_migration_plan().is_some()
        || installs_record_timer_store(package)
    {
        return SuccessorPlanContent::Other;
    }
    // Historical Proposal grant spelling can change the raw digest without
    // producing a governed change. Check the bound archive before that fallback.
    if let Some(archive) = predecessor
        .filter(|archive| plan.changes.is_empty() && archive.matches_engine_only_successor(package))
    {
        return if archive.crosses_compiler_release(package) {
            // The ordinary successor installer reconciles engine-owned schema
            // and verifies the exact target, including the v0.54 Proposal index.
            SuccessorPlanContent::MetadataOnly
        } else if archive.schema_fingerprint() != package.manifest().schema_fingerprint {
            SuccessorPlanContent::V051ProposalStoreUpgrade
        } else if archive.converts_legacy_display_in_same_release(package) {
            SuccessorPlanContent::LegacyDisplayOnly
        } else {
            SuccessorPlanContent::Empty
        };
    }
    if verified_metadata_only_plan(package) {
        SuccessorPlanContent::MetadataOnly
    } else {
        SuccessorPlanContent::Empty
    }
}

fn verified_metadata_only_plan(package: &VerifiedPackage) -> bool {
    let plan = &package.manifest().migration_plan;
    plan.statements.is_empty()
        && plan.reviewed_descriptors.is_empty()
        && (!plan.changes.is_empty()
            || plan.prior_baseline.as_ref().is_some_and(|prior| {
                // In-memory baselines carry the compiler revision; loaded
                // predecessors carry the packaged governed-model digest.
                prior.registry_revision != package.registry().revision()
                    && package.manifest().files.iter().any(|file| {
                        file.role == PackageFileRole::GovernedModel
                            && prior.registry_revision != file.sha256
                    })
            }))
        && plan.changes.iter().all(|change| {
            change.class == CompiledRegistryChangeClass::AccessOrDisclosureChange
                || (change.class == CompiledRegistryChangeClass::CompatibleAdditive
                    && change.code == CompiledRegistryChangeCode::RecordAttachmentSlotAdded)
        })
}

fn installs_record_timer_store(package: &VerifiedPackage) -> bool {
    package
        .manifest()
        .migration_plan
        .changes
        .iter()
        .any(|change| change.code == CompiledRegistryChangeCode::RecordTimerStoreAdded)
}

/// Where one package activates: the runtime identity's environment,
/// instance, and database. A package names none of them, so the same package
/// activates into every environment of its chain.
#[derive(Clone, Copy, Debug)]
pub struct ActivationDeployment<'a> {
    environment: &'a str,
    instance_id: &'a str,
    database_id: &'a str,
}

impl<'a> ActivationDeployment<'a> {
    #[must_use]
    pub fn new(environment: &'a str, instance_id: &'a str, database_id: &'a str) -> Self {
        Self {
            environment,
            instance_id,
            database_id,
        }
    }

    #[must_use]
    pub fn database_id(&self) -> &'a str {
        self.database_id
    }

    #[must_use]
    pub fn environment(&self) -> &'a str {
        self.environment
    }

    #[must_use]
    pub fn instance_id(&self) -> &'a str {
        self.instance_id
    }
}

/// The exact registry identity one verified package activates to: the
/// database the runtime identity names, the package digest, and the
/// activation the apply lock resolved for it.
pub(crate) fn target_package_identity(
    package: &VerifiedPackage,
    database_id: &str,
    activation_id: uuid::Uuid,
) -> ExpectedRegistryIdentity {
    let manifest = package.manifest();
    ExpectedRegistryIdentity {
        package_id: manifest.package_id.clone(),
        database_id: database_id.to_owned(),
        package_digest: package.package_digest().to_owned(),
        activation_id: activation_id.hyphenated().to_string(),
        schema_fingerprint: manifest.schema_fingerprint.clone(),
    }
}

/// Confirms a verified package is the exact activation successor of one active
/// identity, so no other package can be presented as that identity's target.
///
/// Threat: an operator presents a package that skips a link of the chain, an
/// older package, the active package again, a package of another registry,
/// or the right package against the wrong database. Enforcement: the
/// deployment names the database the active identity records, the package
/// digest differs from the active digest, the registry package id is equal,
/// and the package's `fromPackageDigest` is the active digest.
pub(crate) fn verify_successor_package_binding(
    package: &VerifiedPackage,
    database_id: &str,
    current: &ExpectedRegistryIdentity,
) -> Result<()> {
    current
        .validate()
        .map_err(|_| MigrationError::PackageBinding)?;
    if database_id != current.database_id {
        return Err(MigrationError::DatabaseMismatch);
    }
    if package.package_digest() == current.package_digest {
        return Err(MigrationError::AlreadyActive);
    }
    let manifest = package.manifest();
    if manifest.package_id != current.package_id
        || manifest.migration_plan.from_package_digest.as_deref()
            != Some(current.package_digest.as_str())
    {
        return Err(MigrationError::PackageBinding);
    }
    Ok(())
}

/// Binds a role change to the active package: the same database, the same
/// package id, and the very package the database records as active.
fn verify_role_change_binding(
    package: &VerifiedPackage,
    database_id: &str,
    current: &ExpectedRegistryIdentity,
) -> Result<()> {
    current
        .validate()
        .map_err(|_| MigrationError::PackageBinding)?;
    if database_id != current.database_id {
        return Err(MigrationError::DatabaseMismatch);
    }
    if package.package_digest() != current.package_digest
        || package.manifest().package_id != current.package_id
    {
        return Err(MigrationError::PackageBinding);
    }
    Ok(())
}

/// The ledger entry of a role change: a metadata-only successor of the
/// active package to itself, under the roles the apply names.
fn role_change_ledger_entry(
    package: &VerifiedPackage,
    current: &ExpectedRegistryIdentity,
    roles: ApplyRoles<'_>,
) -> MigrationLedgerEntry {
    MigrationLedgerEntry {
        posture: package.posture(),
        activation_id: uuid::Uuid::nil(),
        package_digest: package.package_digest().to_owned(),
        predecessor_package_digest: Some(current.package_digest.clone()),
        registry_revision: package.registry().revision().to_owned(),
        plan_kind: ActivationPlanKind::Successor,
        migration_kind: MigrationKind::MetadataOnly,
        role_mode: RoleMode::from_roles(roles.migration, roles.runtime),
        runtime_role: roles.runtime.as_str().to_owned(),
        operator_reference_hash: None,
        statement_checksums: Vec::new(),
        artifact_bindings: Vec::new(),
        backup_references: Vec::new(),
        steps: Vec::new(),
    }
}

/// The checksums of the compiler-owned DDL statements, in plan order.
pub(crate) fn compiler_statement_checksums(statements: &[DdlStatement]) -> Vec<String> {
    statements
        .iter()
        .map(|statement| statement_checksum(&statement.sql))
        .collect()
}

/// The durable ledger entry one verified package binds for its activation.
/// Its activation id is left nil: the apply resolves it under the apply lock,
/// where a retry of the same target finds the activation it resumes.
pub(crate) fn package_ledger_entry(
    package: &VerifiedPackage,
    current: Option<&ExpectedRegistryIdentity>,
    roles: ApplyRoles<'_>,
    compiler_checksums: &[String],
    predecessor: Option<&VerifiedPredecessorPackage>,
) -> Result<MigrationLedgerEntry> {
    let mut ledger = MigrationLedgerEntry {
        posture: package.posture(),
        activation_id: uuid::Uuid::nil(),
        package_digest: package.package_digest().to_owned(),
        predecessor_package_digest: current.map(|identity| identity.package_digest.clone()),
        registry_revision: package.registry().revision().to_owned(),
        plan_kind: if current.is_some() {
            ActivationPlanKind::Successor
        } else {
            ActivationPlanKind::Initial
        },
        // Engine-feature installation carries no package-authored statement
        // checksum. The exact feature change and target catalog stay package
        // and fingerprint bound while the platform-owned catalog installer
        // runs under the same metadata-only ledger shape as ACL reconciliation.
        migration_kind: if current.is_some()
            && (matches!(
                successor_plan_content(package, predecessor),
                SuccessorPlanContent::MetadataOnly
                    | SuccessorPlanContent::LegacyDisplayOnly
                    | SuccessorPlanContent::V051ProposalStoreUpgrade
            ) || (installs_record_timer_store(package) && compiler_checksums.is_empty()))
        {
            MigrationKind::MetadataOnly
        } else {
            MigrationKind::CompiledAdditive
        },
        role_mode: RoleMode::from_roles(roles.migration, roles.runtime),
        runtime_role: roles.runtime.as_str().to_owned(),
        operator_reference_hash: None,
        statement_checksums: compiler_checksums.to_vec(),
        artifact_bindings: Vec::new(),
        backup_references: Vec::new(),
        steps: Vec::new(),
    };
    if let (Some(plan), Some(current)) = (package.reviewed_migration_plan(), current) {
        reviewed_ledger(package, current, plan, &mut ledger)?;
    }
    Ok(ledger)
}

/// Exact durable precondition under which a verified package may be applied.
pub enum ApplyPrecondition<'a> {
    InitialActivation,
    Successor {
        current: &'a ExpectedRegistryIdentity,
    },
    /// Activate the active package again under different roles: a change of
    /// role mode or of runtime role is its own activation, with no DDL, and
    /// the runtime role it retires keeps no privilege.
    RoleChange {
        current: &'a ExpectedRegistryIdentity,
    },
}

/// The configured least-privilege database roles used by one apply.
#[derive(Clone, Copy)]
pub struct ApplyRoles<'a> {
    migration: &'a SqlIdentifier,
    runtime: &'a SqlIdentifier,
}

impl<'a> ApplyRoles<'a> {
    #[must_use]
    pub fn new(migration: &'a SqlIdentifier, runtime: &'a SqlIdentifier) -> Self {
        Self { migration, runtime }
    }
}

/// Bounded lock and per-statement execution timeouts for one apply.
#[derive(Clone, Copy)]
pub struct ApplyTimeouts {
    lock: Duration,
    statement: Duration,
}

/// One local backup binding file supplied for the reviewed migration whose
/// descriptor names `binding_path`. The binding describes one database's
/// backup, so it is an apply input and never a package file. The path grants
/// authority only to read that binding and the backup file it names for this
/// apply; it cannot add SQL, a checkpoint, or a migration target.
#[derive(Clone, Copy)]
pub struct DestructiveBackupEvidence<'a> {
    binding_path: &'a str,
    local_path: &'a Path,
}

impl<'a> DestructiveBackupEvidence<'a> {
    #[must_use]
    pub fn new(binding_path: &'a str, local_path: &'a Path) -> Self {
        Self {
            binding_path,
            local_path,
        }
    }
}

#[cfg(feature = "postgres-test")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub enum ReviewedMigrationFaultPoint {
    AfterCommittedChunk(u64),
    /// Refuse the final activation after the compiled catalog committed.
    BeforeActivation,
}

impl ApplyTimeouts {
    pub fn new(lock: Duration, statement: Duration) -> Result<Self> {
        if lock < Duration::from_millis(1)
            || lock > MAX_LOCK_TIMEOUT
            || statement < Duration::from_millis(1)
            || statement > MAX_STATEMENT_TIMEOUT
        {
            return Err(MigrationError::ApplyFailed);
        }
        Ok(Self { lock, statement })
    }
}

/// What the database records for one registry: its active identity and
/// whether maintenance is ready, read under the exclusive apply lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordedRegistryState {
    pub posture: Posture,
    pub identity: ExpectedRegistryIdentity,
    pub ready: bool,
    /// Whether the ledger records the active activation as applied. It is
    /// false only while an initial activation is unfinished: its state row
    /// names its own target, which no applied activation made active.
    pub activation_applied: bool,
}

/// Reads the registry state the database records for one registry package
/// id, under the exclusive apply lock, and writes nothing. `None` means the
/// database has never been activated.
///
/// The database is the only record of which package is active and of its
/// place in the apply order; a caller binds a package and a deployment to
/// what this returns with [`bind_active_package`].
pub async fn read_recorded_registry_state(
    config: &ConnectionConfig,
    package_id: &str,
    migration_role: &SqlIdentifier,
    timeouts: ApplyTimeouts,
) -> Result<Option<RecordedRegistryState>> {
    let lock_key =
        RegistryLockKey::derive(package_id).map_err(|_| MigrationError::LockKeyRefused)?;
    let mut connection = VerifiedPackageApplyConnection::acquire_for_verified_package(
        config,
        lock_key,
        migration_role,
        timeouts.lock,
        timeouts.statement,
    )
    .await
    .map_err(refusal_before_maintenance)?;
    let shape = connection.registry_state_shape().await;
    if matches!(shape, Ok(crate::postgres::RegistryStateShape::Unrecognized)) {
        connection
            .release()
            .await
            .map_err(refusal_before_maintenance)?;
        return Err(MigrationError::UnrecognizedDatabase);
    }
    if matches!(shape, Ok(crate::postgres::RegistryStateShape::Ledger)) {
        let pre_1_0 = connection.pre_1_0_attachment_verification_present().await;
        if !matches!(pre_1_0, Ok(false)) {
            connection
                .release()
                .await
                .map_err(refusal_before_maintenance)?;
            return match pre_1_0 {
                Ok(_) => Err(MigrationError::Pre1_0Schema),
                Err(error) => Err(refusal_before_maintenance(error)),
            };
        }
    }
    let snapshot = match shape {
        Ok(_) => match connection.maintenance_snapshot().await {
            Ok(snapshot) => connection
                .active_activation_roles()
                .await
                .map(|roles| (snapshot, roles.is_some())),
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    connection
        .release()
        .await
        .map_err(refusal_before_maintenance)?;
    match snapshot {
        Ok((snapshot, activation_applied)) => Ok(Some(RecordedRegistryState {
            ready: snapshot.maintenance_status == "ready"
                && snapshot.maintenance_target_package_digest.is_none(),
            identity: snapshot.identity,
            posture: snapshot.posture,
            activation_applied,
        })),
        Err(crate::postgres::PostgresKernelError::RegistryUnavailable) => Ok(None),
        Err(error) => Err(refusal_before_maintenance(error)),
    }
}

/// The activation state the database records, as `bregctl status` reports
/// it. It names no value, SQL, credential, or operator reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationStatus {
    pub posture: Posture,
    pub identity: ExpectedRegistryIdentity,
    /// `ready`, `applying`, or `failed`.
    pub maintenance_status: String,
    /// The exact target an unfinished activation pinned.
    pub maintenance_target_package_digest: Option<String>,
    /// Every recorded activation, in apply order.
    pub ledger: Vec<ActivationLedgerEntry>,
    /// Whether the instance claim names the database this status read. A
    /// restored logical copy keeps the claim of its original and refuses to
    /// serve until `bregctl instance-claim adopt` moves the claim.
    pub instance_claim_matches: bool,
}

impl ActivationStatus {
    /// The ledger entry of the active activation.
    #[must_use]
    pub fn active_entry(&self) -> Option<&ActivationLedgerEntry> {
        self.ledger
            .iter()
            .find(|entry| entry.activation_id == self.identity.activation_id)
    }
}

/// One recorded activation. Timestamps are RFC 3339 in UTC.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationLedgerEntry {
    pub posture: Posture,
    pub activation_id: String,
    pub apply_order: i64,
    pub package_digest: String,
    pub predecessor_package_digest: Option<String>,
    pub registry_revision: String,
    /// `initial` or `successor`.
    pub plan_kind: String,
    /// `compiled-additive`, `metadata-only`, or `reviewed`.
    pub migration_kind: String,
    /// `applying`, `failed`, `applied`, or `reverted`.
    pub outcome: String,
    /// `single` or `split`.
    pub role_mode: String,
    pub started_at: String,
    pub completed_at: Option<String>,
    pub applied_at: Option<String>,
}

/// Reads the activation state the database records, as the migration role,
/// in one read-only transaction, and writes nothing. It takes no apply lock,
/// so it answers while an apply runs. `None` means the database has never
/// been activated; a database holding registry state this release does not
/// recognise is refused as [`MigrationError::UnrecognizedDatabase`]. The
/// instance claim is compared afterwards in a second read-only transaction,
/// so the activation state answers whatever the claim names.
pub async fn read_activation_status(
    config: &ConnectionConfig,
    migration_role: &SqlIdentifier,
    timeouts: ApplyTimeouts,
) -> Result<Option<ActivationStatus>> {
    let read = crate::postgres::read_activation_status(config, migration_role, timeouts.statement)
        .await
        .map_err(refusal_before_maintenance)?;
    let recorded = match read {
        crate::postgres::ActivationStatusRead::Uninitialized => return Ok(None),
        crate::postgres::ActivationStatusRead::Unrecognized => {
            return Err(MigrationError::UnrecognizedDatabase);
        }
        crate::postgres::ActivationStatusRead::Recorded(recorded) => recorded,
    };
    let instance_claim_matches = read_instance_claim_matches(config, timeouts.statement)
        .await
        .ok_or(MigrationError::DatabaseUnavailable)?;
    Ok(Some(ActivationStatus {
        identity: recorded.snapshot.identity,
        posture: recorded.snapshot.posture,
        maintenance_status: recorded.snapshot.maintenance_status,
        maintenance_target_package_digest: recorded.snapshot.maintenance_target_package_digest,
        ledger: recorded
            .ledger
            .into_iter()
            .map(|entry| ActivationLedgerEntry {
                posture: entry.posture,
                activation_id: entry.activation_id,
                apply_order: entry.apply_order,
                package_digest: entry.package_digest,
                predecessor_package_digest: entry.predecessor_package_digest,
                registry_revision: entry.registry_revision,
                plan_kind: entry.plan_kind,
                migration_kind: entry.migration_kind,
                outcome: entry.outcome,
                role_mode: entry.role_mode,
                started_at: entry.started_at,
                completed_at: entry.completed_at,
                applied_at: entry.applied_at,
            })
            .collect(),
        instance_claim_matches,
    }))
}

/// Compares the instance claim with the database the connection reaches, in
/// a read-only transaction. `None` means the comparison could not be read.
async fn read_instance_claim_matches(
    config: &ConnectionConfig,
    statement_timeout: Duration,
) -> Option<bool> {
    let pool = config.build_pool().ok()?;
    let mut client = pool.get().await.ok()?;
    let client: &mut tokio_postgres::Client = &mut client;
    let transaction = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .ok()?;
    transaction
        .batch_execute(&format!(
            "SET LOCAL statement_timeout = {}",
            statement_timeout.as_millis()
        ))
        .await
        .ok()?;
    let matches = match crate::instance_claim::check(&transaction).await {
        crate::instance_claim::ClaimCheck::Current => true,
        crate::instance_claim::ClaimCheck::Mismatch
        | crate::instance_claim::ClaimCheck::Unrecorded => false,
        crate::instance_claim::ClaimCheck::Unavailable => return None,
    };
    transaction.commit().await.ok()?;
    Some(matches)
}

/// Binds one package and the runtime deployment to the identity the database
/// records as active.
///
/// Threat: a lifecycle acting on the active registry could run against a
/// database the runtime identity does not name, or with a package the
/// database does not run. Enforcement: the recorded database id equals the
/// deployment's, and the recorded active digest equals the package digest.
pub fn bind_active_package(
    recorded: &ExpectedRegistryIdentity,
    package_digest: &str,
    deployment: ActivationDeployment<'_>,
) -> Result<()> {
    if recorded.database_id != deployment.database_id {
        return Err(MigrationError::DatabaseMismatch);
    }
    if recorded.package_digest != package_digest {
        return Err(MigrationError::ActivePackageMismatch);
    }
    Ok(())
}

/// Maps a failure to reach the migration database or to take the apply lock,
/// before maintenance begins, to the refusal it is: nothing was changed, so a
/// lost connection or an apply lock held past the lock timeout may simply be
/// retried. A held lock stays distinct from an unreachable database. A
/// refused migration role, configuration, or catalog keeps its own named
/// refusal. Every other failure keeps its exact-target reconciliation path.
fn refusal_before_maintenance(error: crate::postgres::PostgresKernelError) -> MigrationError {
    match error {
        crate::postgres::PostgresKernelError::Connection
        | crate::postgres::PostgresKernelError::Pool
        | crate::postgres::PostgresKernelError::PoolBuild
        | crate::postgres::PostgresKernelError::RegistryUnavailable => {
            MigrationError::DatabaseUnavailable
        }
        crate::postgres::PostgresKernelError::MigrationLockHeld => {
            MigrationError::MigrationLockHeld
        }
        crate::postgres::PostgresKernelError::SchemaFingerprintMismatch { declared, measured } => {
            MigrationError::SchemaFingerprintMismatch { declared, measured }
        }
        error => named_refusal(error).unwrap_or(MigrationError::ApplyFailed),
    }
}

/// The one recovery text for an index PostgreSQL holds but cannot use, for
/// every command that finds one.
#[must_use]
pub fn index_repair_message(index: &str, repair: &str) -> String {
    format!(
        "managed index `{index}` cannot be used: a build or reindex of it did not finish, or is still running. The records are intact. When pg_stat_progress_create_index shows no build of it, run `{repair}` as the migration role, then rerun this command"
    )
}

/// What installs the row policies this release computes for the active
/// package, where the installed ones differ.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RowPolicyRemedy {
    /// This release built the active package, so applying that package again
    /// installs them.
    ApplyActivePackage,
    /// Another release built the active package, so a successor package built
    /// with this release installs them.
    ActivateSuccessor,
    /// The rest of the managed catalog is not the active package's either, so
    /// a person finds out who changed the database first.
    FindTheChange,
}

impl RowPolicyRemedy {
    pub(crate) fn of(package: &VerifiedPackage, catalog_verified: bool) -> Self {
        match (catalog_verified, package.built_by_this_release()) {
            (false, _) => Self::FindTheChange,
            (true, true) => Self::ApplyActivePackage,
            (true, false) => Self::ActivateSuccessor,
        }
    }
}

/// The one text for installed row policies this release computes differently,
/// for every command that finds some.
#[must_use]
pub fn outdated_row_policies_message(policies: &[String], remedy: RowPolicyRemedy) -> String {
    let named = policies
        .iter()
        .map(|policy| format!("`{policy}`"))
        .collect::<Vec<_>>()
        .join(", ");
    match remedy {
        RowPolicyRemedy::ApplyActivePackage => format!(
            "The check wrote nothing. The installed row policies differ from the ones this release computes for the active package: {named}. This release built that package. Run `bregctl apply` with it again, which installs them"
        ),
        RowPolicyRemedy::ActivateSuccessor => format!(
            "The check wrote nothing. The previous release still serves this database: start it again. The installed row policies differ from the ones this release computes for the active package: {named}. To serve with this release, build a successor package with its `bregctl test` and `bregctl package`, and activate it with `bregctl apply`, which installs them"
        ),
        RowPolicyRemedy::FindTheChange => format!(
            "The check wrote nothing. The database catalog differs from the active package, and so do the installed row policies: {named}. Do not build a successor package. Find out who changed the database first, or restore a backup taken under the active package"
        ),
    }
}

/// The named refusal of a kernel invariant raised before maintenance began,
/// or inside a begin transaction that rolled back: nothing was changed, so
/// the refusal names its fixed reason instead of a failed migration.
fn named_refusal(error: crate::postgres::PostgresKernelError) -> Option<MigrationError> {
    match error {
        crate::postgres::PostgresKernelError::RoleInvariant(reason) => {
            Some(MigrationError::MigrationRoleRefused(reason))
        }
        crate::postgres::PostgresKernelError::Configuration(reason) => {
            Some(MigrationError::DatabaseConfigurationRefused(reason))
        }
        crate::postgres::PostgresKernelError::PolicyRole { role, fault } => {
            Some(MigrationError::PolicyRoleRefused { role, fault })
        }
        crate::postgres::PostgresKernelError::CatalogInvariant(reason) => {
            Some(MigrationError::CatalogRefused(reason))
        }
        crate::postgres::PostgresKernelError::IndexInvalid { index, repair } => {
            Some(MigrationError::IndexInvalid { index, repair })
        }
        crate::postgres::PostgresKernelError::PreparedIndexMismatch { index } => {
            Some(MigrationError::PreparedIndexMismatch { index })
        }
        crate::postgres::PostgresKernelError::DependentObjects { objects, total } => {
            Some(MigrationError::DependentObjects { objects, total })
        }
        crate::postgres::PostgresKernelError::PreparationInProgress => {
            Some(MigrationError::PreparationInProgress)
        }
        crate::postgres::PostgresKernelError::IndexPreparationFailed {
            index,
            failure,
            refuses_duplicates,
        } => Some(MigrationError::IndexPreparationFailed {
            index,
            failure,
            refuses_duplicates,
        }),
        crate::postgres::PostgresKernelError::MembershipDuplicateLiveRows { entity_id } => {
            Some(MigrationError::MembershipDuplicateLiveRows { entity_id })
        }
        crate::postgres::PostgresKernelError::MembershipInvalidValidityWindow { entity_id } => {
            Some(MigrationError::MembershipInvalidValidityWindow { entity_id })
        }
        crate::postgres::PostgresKernelError::HierarchyCycle { entity_id } => {
            Some(MigrationError::HierarchyCycle { entity_id })
        }
        crate::postgres::PostgresKernelError::HierarchyTooDeep { entity_id } => {
            Some(MigrationError::HierarchyTooDeep { entity_id })
        }
        _ => None,
    }
}

/// The refusal of a fresh initial activation's rehearsal, which rolled back
/// before maintenance began: a statement PostgreSQL refused and a field
/// pattern it rejected are named as package DDL refusals, and any other
/// failure is refused as [`refusal_before_maintenance`] refuses it.
fn initial_rehearsal_refusal(error: crate::postgres::PostgresKernelError) -> MigrationError {
    match error {
        crate::postgres::PostgresKernelError::Statement(failure) => {
            MigrationError::PackageDdlRefused(failure)
        }
        crate::postgres::PostgresKernelError::FieldPatternSyntax {
            entity_id,
            field_id,
        } => MigrationError::FieldPatternSyntaxRefused {
            entity_id,
            field_id,
        },
        error => refusal_before_maintenance(error),
    }
}

/// The refusal of a compiled prerequisite check: a missing or mismatched
/// administrator-owned prerequisite is named as such, and any other failure
/// is refused as [`refusal_before_maintenance`] refuses it.
fn prerequisite_refusal(error: crate::postgres::PostgresKernelError) -> MigrationError {
    match error {
        crate::postgres::PostgresKernelError::CatalogInvariant(reason)
        | crate::postgres::PostgresKernelError::RoleInvariant(reason) => {
            MigrationError::PrerequisiteMissing(reason)
        }
        error => refusal_before_maintenance(error),
    }
}

/// Closed library request for applying one already verified package. There is
/// no raw path, arbitrary SQL, down-migration, backfill, or destructive-plan
/// entry point in this lifecycle.
pub struct ApplyVerifiedPackageRequest<'a> {
    config: &'a ConnectionConfig,
    package: &'a VerifiedPackage,
    deployment: ActivationDeployment<'a>,
    precondition: ApplyPrecondition<'a>,
    roles: ApplyRoles<'a>,
    timeouts: ApplyTimeouts,
    backup_evidence: &'a [DestructiveBackupEvidence<'a>],
    predecessor_history_descriptor: Option<&'a HistorySchemaDescriptor>,
    predecessor_migration_baseline: Option<&'a CompiledRegistryMigrationBaseline>,
    verified_predecessor: Option<&'a VerifiedPredecessorPackage>,
    event_destination_compatibility_inventory: Option<&'a EventDestinationCompatibilityInventory>,
    event_destinations: Option<&'a crate::event_destination::ActivatedEventDestinationRegistry>,
    field_encryption: Option<AppliedFieldEncryptionKeySource<'a>>,
    fault_after_committed_chunks: Option<u64>,
    fault_before_activation: bool,
    audit: Option<RegistryAudit>,
    operator_reference: Option<&'a str>,
    on_index_preparation_event: Option<Arc<dyn Fn(IndexPreparationEvent) + Send + Sync>>,
    accepted_blocks: u64,
    only_unchanged: bool,
    expected_plan: Option<&'a ActivationPlan>,
    #[cfg(feature = "tooling")]
    unattended_program: Option<&'a str>,
}

/// The key source one apply resolves field-encryption data keys through. It
/// borrows the already-configured provider and secret resolver; it opens no
/// connection and carries no authority beyond the apply it is bound to.
pub struct AppliedFieldEncryptionKeySource<'a> {
    pub(crate) provider: &'a crate::field_encryption::FieldEncryptionProvider,
    pub(crate) secrets: &'a registry_platform_config::SecretResolver,
}

impl<'a> AppliedFieldEncryptionKeySource<'a> {
    #[must_use]
    pub fn new(
        provider: &'a crate::field_encryption::FieldEncryptionProvider,
        secrets: &'a registry_platform_config::SecretResolver,
    ) -> Self {
        Self { provider, secrets }
    }
}

impl<'a> ApplyVerifiedPackageRequest<'a> {
    #[must_use]
    pub fn new(
        config: &'a ConnectionConfig,
        package: &'a VerifiedPackage,
        deployment: ActivationDeployment<'a>,
        precondition: ApplyPrecondition<'a>,
        roles: ApplyRoles<'a>,
        timeouts: ApplyTimeouts,
        audit: RegistryAudit,
    ) -> Self {
        Self {
            config,
            package,
            deployment,
            precondition,
            roles,
            timeouts,
            backup_evidence: &[],
            predecessor_history_descriptor: None,
            predecessor_migration_baseline: None,
            verified_predecessor: None,
            event_destination_compatibility_inventory: None,
            event_destinations: None,
            field_encryption: None,
            fault_after_committed_chunks: None,
            fault_before_activation: false,
            audit: Some(audit),
            operator_reference: None,
            on_index_preparation_event: None,
            accepted_blocks: 0,
            only_unchanged: false,
            expected_plan: None,
            #[cfg(feature = "tooling")]
            unattended_program: None,
        }
    }

    /// Attach a callback receiving progress updates while concurrent indexes
    /// are prepared before activation takes its exclusive lock.
    #[must_use]
    pub fn with_index_preparation_observer(
        mut self,
        observer: Arc<dyn Fn(IndexPreparationEvent) + Send + Sync>,
    ) -> Self {
        self.on_index_preparation_event = Some(observer);
        self
    }

    /// A request [`plan_verified_package`] reads. It carries no audit: a plan
    /// writes nothing, so it records no activation.
    #[must_use]
    pub fn plan(
        config: &'a ConnectionConfig,
        package: &'a VerifiedPackage,
        deployment: ActivationDeployment<'a>,
        precondition: ApplyPrecondition<'a>,
        roles: ApplyRoles<'a>,
        timeouts: ApplyTimeouts,
    ) -> Self {
        Self {
            config,
            package,
            deployment,
            precondition,
            roles,
            timeouts,
            backup_evidence: &[],
            predecessor_history_descriptor: None,
            predecessor_migration_baseline: None,
            verified_predecessor: None,
            event_destination_compatibility_inventory: None,
            event_destinations: None,
            field_encryption: None,
            fault_after_committed_chunks: None,
            fault_before_activation: false,
            audit: None,
            operator_reference: None,
            on_index_preparation_event: None,
            accepted_blocks: 0,
            only_unchanged: false,
            expected_plan: None,
            #[cfg(feature = "tooling")]
            unattended_program: None,
        }
    }

    /// Bind the operator's reference for this activation. The ledger and the
    /// activation audit record only its keyed hash, never the text.
    #[must_use]
    pub fn with_operator_reference(mut self, operator_reference: &'a str) -> Self {
        self.operator_reference = Some(operator_reference);
        self
    }

    /// Accept only a database that is already at the target. An apply that
    /// would start or resume an activation is refused and writes nothing.
    #[must_use]
    pub fn only_unchanged(mut self) -> Self {
        self.only_unchanged = true;
        self
    }

    /// Accept only the state `plan` was made for, so that a decision made
    /// from the plan covers what this apply does. The state is compared under
    /// the apply lock, and an activation over any other is refused before it
    /// starts. A database already at the target is answered as unchanged.
    /// A successor that needed a trial installation gets another one, and only
    /// one that passes is accepted. Open work is not compared: the accepted
    /// count decides it. The remaining reasons for a person follow from the
    /// active package and the target alone, and the apply binds both itself.
    #[must_use]
    pub fn with_expected_plan(mut self, plan: &'a ActivationPlan) -> Self {
        self.expected_plan = Some(plan);
        self
    }

    /// Record in the activation audit that no person was present: which
    /// program decided it, by the digest of its file, and what the expected
    /// plan rests on.
    #[cfg(feature = "tooling")]
    #[must_use]
    pub fn with_unattended_program(mut self, program_digest: &'a str) -> Self {
        self.unattended_program = Some(program_digest);
        self
    }

    /// Accept that this activation blocks up to `count` items of open work,
    /// as [`crate::open_work_report::blocked_open_work`] counts them. Without
    /// it, an activation that would block any is refused before it changes
    /// anything.
    #[must_use]
    pub fn with_accepted_blocks(mut self, count: u64) -> Self {
        self.accepted_blocks = count;
        self
    }

    #[must_use]
    pub fn with_destructive_backup_evidence(
        mut self,
        evidence: &'a [DestructiveBackupEvidence<'a>],
    ) -> Self {
        self.backup_evidence = evidence;
        self
    }

    /// Bind successor history readiness to the already verified, read-only
    /// predecessor schema descriptor. This descriptor can be retained and used
    /// to decode historical snapshots, but it never grants runtime authority or
    /// permission to execute predecessor SQL.
    #[must_use]
    pub fn with_predecessor_history_descriptor(
        mut self,
        descriptor: &'a HistorySchemaDescriptor,
    ) -> Self {
        self.predecessor_history_descriptor = Some(descriptor);
        self
    }

    /// Bind successor history readiness to the verified predecessor baseline
    /// when the target manifest cannot carry one. The baseline only describes
    /// historical storage shape; it does not grant startup, runtime, or SQL
    /// execution authority, and it never decides which open Proposals an
    /// activation keeps: only the archive bound with
    /// [`Self::with_verified_predecessor`] does.
    #[must_use]
    pub fn with_predecessor_migration_baseline(
        mut self,
        baseline: &'a CompiledRegistryMigrationBaseline,
    ) -> Self {
        self.predecessor_migration_baseline = Some(baseline);
        self
    }

    /// The active package's model from the verified active archive. Never
    /// the candidate's own copy, which its author controls, and never the
    /// baseline bound with [`Self::with_predecessor_migration_baseline`],
    /// which nothing compares with the active archive.
    fn verified_predecessor_baseline(&self) -> Option<&'a CompiledRegistryMigrationBaseline> {
        self.verified_predecessor
            .map(VerifiedPredecessorPackage::migration_baseline)
    }

    /// The active package's model, when this request can vouch for it: the
    /// verified active archive, or this package itself when a role change
    /// activates it again.
    fn active_model_baseline(&self) -> Option<Cow<'a, CompiledRegistryMigrationBaseline>> {
        if matches!(self.precondition, ApplyPrecondition::RoleChange { .. }) {
            return Some(Cow::Owned(
                CompiledRegistryMigrationBaseline::from_compiled(
                    self.package.package_digest(),
                    self.package.registry(),
                ),
            ));
        }
        self.verified_predecessor_baseline().map(Cow::Borrowed)
    }

    /// Bind the sealed active archive for a successor which may need to
    /// migrate engine-owned storage. The locked activation verifies both
    /// the archived identity and the live predecessor catalog.
    #[must_use]
    pub fn with_verified_predecessor(
        mut self,
        predecessor: &'a VerifiedPredecessorPackage,
    ) -> Self {
        self.verified_predecessor = Some(predecessor);
        self
    }

    /// Bind successor activation to the target runtime's activated,
    /// non-secret logical destination inventory. Omitting this inventory is
    /// equivalent to an empty inventory and therefore fails closed when any
    /// retained non-terminal hook work exists.
    #[must_use]
    pub fn with_event_destination_compatibility_inventory(
        mut self,
        inventory: &'a EventDestinationCompatibilityInventory,
    ) -> Self {
        self.event_destination_compatibility_inventory = Some(inventory);
        self
    }

    /// Bind the target runtime's activated event destinations. Activation
    /// delivers the `blocked` event of each Proposal it newly blocks to the
    /// Action's `url` hooks through them; without them, an activation that
    /// would need one is refused before maintenance.
    #[must_use]
    pub fn with_event_destinations(
        mut self,
        destinations: &'a crate::event_destination::ActivatedEventDestinationRegistry,
    ) -> Self {
        self.event_destinations = Some(destinations);
        self
    }

    /// Where activation captures the lifecycle events of the Proposals it blocks.
    fn activation_events(&self) -> crate::proposal_events::ActivationEventCapture<'a> {
        let events =
            crate::proposal_events::ActivationEventCapture::new(self.deployment.instance_id());
        match self.event_destinations {
            Some(destinations) => events.with_destinations(destinations),
            None => events,
        }
    }

    /// Bind the field-encryption key source a reviewed field-encryption
    /// backfill resolves its data-encryption key through. The key source never
    /// grants SQL or package authority; a plan that needs it and does not get
    /// it fails closed.
    #[must_use]
    pub fn with_field_encryption_key_source(
        mut self,
        key_source: AppliedFieldEncryptionKeySource<'a>,
    ) -> Self {
        self.field_encryption = Some(key_source);
        self
    }

    #[cfg(feature = "postgres-test")]
    #[must_use]
    #[doc(hidden)]
    pub fn with_fault_for_test(mut self, fault: ReviewedMigrationFaultPoint) -> Self {
        match fault {
            ReviewedMigrationFaultPoint::AfterCommittedChunk(chunks) => {
                self.fault_after_committed_chunks = Some(chunks);
            }
            ReviewedMigrationFaultPoint::BeforeActivation => self.fault_before_activation = true,
        }
        self
    }
}

/// Apply the exact plan already rederived by the package verifier, verify the
/// resulting managed catalog and the package's schema fingerprint, and atomically
/// activate its identity with an immutable applied-ledger outcome.
///
/// Threat: a caller might try to run SQL outside the reviewed package, apply a
/// startup package, skip sequence/prior checks, clear failed maintenance with a
/// different target, or race record work. Enforcement is this package-only
/// coordinator plus the exact-role dedicated session lock and ledger. Failures
/// after the control plane begins leave applying or failed state, so records
/// remain unavailable and recovery is exact-target fix-forward only.
pub async fn apply_verified_package(
    request: ApplyVerifiedPackageRequest<'_>,
) -> Result<ExpectedRegistryIdentity> {
    match apply_verified_package_with_report(request).await? {
        ApplyOutcome::Activated(applied) => Ok(applied.identity),
        ApplyOutcome::Unchanged(unchanged) => Ok(unchanged.identity),
    }
}

/// As [`apply_verified_package`], with whether it recorded an activation and
/// what that did to the open submitted Proposals of the changed Actions.
pub async fn apply_verified_package_with_report(
    request: ApplyVerifiedPackageRequest<'_>,
) -> Result<ApplyOutcome> {
    match activate(request, ApplyMode::Activate).await? {
        Activated::Applied(applied) => Ok(ApplyOutcome::Activated(applied)),
        Activated::Unchanged(unchanged) => Ok(ApplyOutcome::Unchanged(unchanged)),
        Activated::Planned(_) | Activated::Checked => Err(MigrationError::ApplyFailed),
    }
}

/// Run every check [`apply_verified_package`] runs before it writes, under
/// the same apply lock and migration credential, and report the activation
/// the package would make. Nothing is written: the checks apply makes inside
/// its begin transaction run in one this plan rolls back, and no
/// audit entry is appended.
///
/// Threat: a plan that checks less than apply reports a package as ready
/// that apply then refuses, or a plan that writes changes the database it
/// only reports on. Enforcement: plan and apply are one coordinator that
/// branches only after the last check before the activation's first
/// durable write. The active package with the roles its activation serves
/// with is not a refusal here: it is an activation with nothing pending, and
/// a database this release does not serve is a finding of that plan.
pub async fn plan_verified_package(
    request: ApplyVerifiedPackageRequest<'_>,
) -> Result<ActivationPlan> {
    // The active package reaches the plan as a role-change activation, which
    // reports nothing pending with its catalog finding. Any other refusal,
    // `AlreadyActive` included, is returned rather than read as a plan with
    // nothing pending, which would skip that check.
    match activate(request, ApplyMode::Plan).await? {
        Activated::Planned(plan) => Ok(*plan),
        Activated::Applied(_) | Activated::Unchanged(_) | Activated::Checked => {
            Err(MigrationError::ApplyFailed)
        }
    }
}

/// The step before a successor package, which needs the exact grants of the
/// active one.
const LOST_GRANT_OF_ANOTHER_RELEASE: &str = "the runtime role lost a grant. If somebody changed the database by hand, undo that first: `bregctl doctor` names the objects. Then run `bregctl apply` with the release that built this package, which gives the grant back";

const PACKAGE_WITHOUT_CONTINUATIONS: &str = "the database already holds a table that BReg v0.63.0 introduced, and an earlier release built this package without it. Build this package with this release: run `bregctl test`, then `bregctl package`";

/// What the active package needs when it is planned or applied again with the
/// roles its activation serves with.
enum ActivePackageState {
    /// The database is at the target.
    AtTarget,
    /// The runtime role lost a grant, which an activation of the same package
    /// gives back over a catalog that is otherwise the package's. Startup
    /// refuses the database for the finding as well, which that activation
    /// does not change.
    GrantsMissing(Option<String>),
    /// Only row policies differ from the ones this release computes. It built
    /// the package, so an activation of the same package installs them.
    RowPoliciesOutdated,
    /// Startup refuses the database, and an activation of the same package
    /// does not change that.
    NotServable(String),
}

/// The installed row policies this release computes differently for the
/// package, as an operator finds them in the database.
async fn outdated_policy_names(
    connection: &VerifiedPackageApplyConnection,
    package: &VerifiedPackage,
    migration: &SqlIdentifier,
    runtime: &SqlIdentifier,
) -> Result<Vec<String>> {
    let outdated = crate::postgres::outdated_policies(
        connection.client_for_activation_inspection(),
        package.registry(),
        migration,
        runtime,
    )
    .await
    .map_err(refusal_before_maintenance)?;
    Ok(outdated
        .iter()
        .map(crate::postgres::RecordPolicy::qualified_name)
        .collect())
}

/// Compare the database with the active package, as startup does.
///
/// Threat: an apply answers that nothing changed over a database this release
/// would not serve from, and an update goes on over it. Enforcement: plan and
/// apply both decide here, under the apply lock, and anything but the target
/// is an activation or a finding with its next step.
async fn active_package_state(
    connection: &mut VerifiedPackageApplyConnection,
    current: &ExpectedRegistryIdentity,
    package: &VerifiedPackage,
    roles: ApplyRoles<'_>,
    outdated: Vec<String>,
) -> Result<ActivePackageState> {
    let maintenance = connection
        .maintenance_snapshot()
        .await
        .map_err(refusal_before_maintenance)?;
    // The caller read the active identity before this lock was taken.
    if maintenance.identity != *current {
        return Err(MigrationError::ActivePackageMismatch);
    }
    if maintenance.maintenance_status != "ready"
        || maintenance.maintenance_target_package_digest.is_some()
    {
        return Ok(ActivePackageState::NotServable(
            match maintenance.maintenance_target_package_digest {
                Some(target) if target != current.package_digest => format!(
                    "the database is in maintenance after an apply that did not finish. Run `bregctl migration reconcile` with the package {target}"
                ),
                _ => "the database is in maintenance, and no activation of this package is open. Run `bregctl status`"
                    .to_owned(),
            },
        ));
    }
    let remedy = RowPolicyRemedy::of(package, true);
    // An apply gives back a grant the split-role runtime role lost, as
    // reassigning an object's ownership back strips them. Such an activation
    // installs the outdated policies too, so it needs the same package.
    let grants_missing = RoleMode::from_roles(roles.migration, roles.runtime) == RoleMode::Split
        && connection
            .runtime_grants_missing(roles.runtime, &ExpectedManagedCatalog::of_package(package))
            .await
            .map_err(refusal_before_maintenance)?;
    if grants_missing && !outdated.is_empty() && remedy != RowPolicyRemedy::ApplyActivePackage {
        return Ok(ActivePackageState::NotServable(format!(
            "{LOST_GRANT_OF_ANOTHER_RELEASE}. Also, {}",
            outdated_row_policies_message(&outdated, remedy)
        )));
    }
    let mut findings = serving_findings(connection, roles.runtime, grants_missing)
        .await
        .map_err(refusal_before_maintenance)?;
    if let Some(changed) =
        changed_catalog_finding(connection, current, package, roles, grants_missing).await?
    {
        // An activation verifies the catalog before it commits, so one that
        // gives the grants back would stop in maintenance here.
        findings.insert(0, changed);
        if grants_missing && !package.built_by_this_release() {
            findings.insert(0, LOST_GRANT_OF_ANOTHER_RELEASE.to_owned());
        } else if grants_missing {
            findings.push(
                "the runtime role lost a grant. Apply gives it back once the catalog is the active package's"
                    .to_owned(),
            );
        }
        return Ok(ActivePackageState::NotServable(findings.join(". Also, ")));
    }
    let finding = (!findings.is_empty()).then(|| findings.join(". Also, "));
    Ok(match finding {
        finding if grants_missing => ActivePackageState::GrantsMissing(finding),
        Some(finding) => ActivePackageState::NotServable(finding),
        None if outdated.is_empty() => ActivePackageState::AtTarget,
        None if remedy == RowPolicyRemedy::ApplyActivePackage => {
            ActivePackageState::RowPoliciesOutdated
        }
        None => ActivePackageState::NotServable(outdated_row_policies_message(&outdated, remedy)),
    })
}

/// What startup refuses the database for that no activation of the active
/// package changes, each with its next step. An activation that follows
/// records a claim where the database has none.
async fn serving_findings(
    connection: &VerifiedPackageApplyConnection,
    runtime: &SqlIdentifier,
    activation_follows: bool,
) -> crate::postgres::Result<Vec<String>> {
    let client = connection.client_for_activation_inspection();
    let claim = match crate::instance_claim::check(client).await {
        crate::instance_claim::ClaimCheck::Current => None,
        crate::instance_claim::ClaimCheck::Unrecorded if activation_follows => None,
        crate::instance_claim::ClaimCheck::Mismatch
        | crate::instance_claim::ClaimCheck::Unrecorded => Some(
            "the instance claim does not name this database, as in a restored copy. If this database takes the place of its original, run `bregctl instance-claim adopt` with the release that built the active package",
        ),
        crate::instance_claim::ClaimCheck::Unavailable => {
            Some("the instance claim could not be read. Run `bregctl doctor`")
        }
    };
    let attribute = crate::postgres::runtime_role_attribute_finding(client, runtime).await?;
    Ok(claim
        .map(str::to_owned)
        .into_iter()
        .chain(attribute)
        .collect())
}

/// What a person looks at before a successor replaces the active package over
/// this database.
///
/// Threat: a successor activation starts over a database that is not the active
/// package's, and no person learns of it. It gives a lost grant back without
/// naming it, and stops in maintenance when the rest of the catalog differs.
/// Enforcement: the plan names the difference as a reason for a person, and an
/// apply that expects a plan compares it under its lock. An activation of the
/// active package gives every lost grant back too. What is compared depends on
/// the releases that built the two packages:
///
/// - This release built both: every grant and the rest of the catalog.
/// - This release built only the candidate: the begin refuses another catalog
///   itself, grants included.
/// - Another release built the candidate: the begin compares no catalog, and
///   here only the grants on `registry_internal` and its state tables are
///   compared, which every release gives alike. No other grant is, and nothing
///   else in the catalog. Such a candidate needs a person anyway.
///
/// Without a verified predecessor, whose catalog cannot be computed, the same
/// grants are compared as in the last case. What startup refuses beside the
/// catalog, the instance claim and the role attributes, is read in every case.
/// A stopped activation that is resumed is not compared: finishing it is what
/// gives a lost grant back, and it needs a person.
async fn predecessor_state_finding(
    connection: &mut VerifiedPackageApplyConnection,
    current: &ExpectedRegistryIdentity,
    request: &ApplyVerifiedPackageRequest<'_>,
) -> Result<Option<String>> {
    let roles = request.roles;
    let mut findings = serving_findings(connection, roles.runtime, true)
        .await
        .map_err(refusal_before_maintenance)?;
    let split = RoleMode::from_roles(roles.migration, roles.runtime) == RoleMode::Split;
    if let Some(archive) = request.verified_predecessor.filter(|archive| {
        request.package.built_by_this_release()
            && !archive.crosses_compiler_release(request.package)
    }) {
        let (catalog, _) =
            ExpectedManagedCatalog::for_predecessor(request.package.registry(), archive);
        let changed = if split
            && connection
                .runtime_grants_missing(roles.runtime, &catalog)
                .await
                .map_err(refusal_before_maintenance)?
        {
            Some(
                "the runtime role lost a grant. Find out who took it away. Then run `bregctl apply` with the active package, which gives it back, before you apply this one. The rest of the catalog was not compared. Run `bregctl plan` again when the grant is back, it then compares the rest"
                    .to_owned(),
            )
        } else {
            use crate::postgres::PostgresKernelError::{IndexInvalid, PreparedIndexMismatch};
            match connection
                .managed_catalog_finding(current, &catalog, roles.migration, roles.runtime)
                .await
            {
                Ok(finding) => finding
                    .map(|finding| format!("{finding}. {}", changed_catalog_step(finding, false))),
                // An apply rebuilds some of these before its activation, so
                // the plan goes on.
                Err(IndexInvalid { index, repair }) => Some(index_repair_message(&index, &repair)),
                Err(error @ PreparedIndexMismatch { .. }) => Some(error.to_string()),
                Err(error) => return Err(refusal_before_maintenance(error)),
            }
        };
        findings.splice(0..0, changed);
    } else if split
        && crate::postgres::engine_state_grants_missing(
            connection.client_for_activation_inspection(),
            roles.runtime,
        )
        .await
        .map_err(refusal_before_maintenance)?
    {
        findings.insert(
            0,
            "the runtime role lost a grant on the schema registry_internal or on one of its state tables. Find out who took it away. Then run `bregctl apply` with the active package, which gives it back, before you apply this one. If this release refuses the active package, use the release that built it. No other grant and nothing else in the catalog was compared. Run `bregctl doctor` when the grant is back, it names other differences"
                .to_owned(),
        );
    }
    Ok((!findings.is_empty()).then(|| findings.join(". Also, ")))
}

/// The next step where the catalog is not the one of the active package. Where
/// only the schema fingerprint differs, no object can be named, and an
/// adoption tells a restore from another change. It refuses a database whose
/// runtime role lost a grant.
fn changed_catalog_step(finding: &str, grants_missing: bool) -> &'static str {
    match (
        finding == crate::postgres::SCHEMA_FINGERPRINT_FINDING,
        grants_missing,
    ) {
        (false, _) => {
            "Run `bregctl doctor` to name the objects, and find out who changed the database"
        }
        (true, false) => {
            "A restore from pg_dump can cause this, and so can a person. Run `bregctl instance-claim adopt` with the release that built the active package: it writes again the definitions whose text a restore changes, and names them. If it refuses, find out who changed the database, or restore a backup taken under the active package"
        }
        (true, true) => {
            "If the dump was restored with `--no-acl`, restore it again without that option, and then run `bregctl instance-claim adopt` with the release that built the active package. Otherwise find out who changed the database, or restore a backup taken under the active package"
        }
    }
}

/// What differs from the active package's catalog, compared as an activation
/// would leave it when a runtime grant is missing.
async fn changed_catalog_finding(
    connection: &mut VerifiedPackageApplyConnection,
    current: &ExpectedRegistryIdentity,
    package: &VerifiedPackage,
    roles: ApplyRoles<'_>,
    grants_missing: bool,
) -> Result<Option<String>> {
    let catalog = ExpectedManagedCatalog::of_package(package);
    let finding = if grants_missing {
        let mut rehearsal = connection
            .activation_guard_transaction()
            .await
            .map_err(refusal_before_maintenance)?;
        let finding = crate::postgres::catalog_finding_with_grants(
            &mut rehearsal,
            package.registry(),
            current,
            &catalog,
            roles.migration,
            roles.runtime,
        )
        .await
        .map_err(refusal_before_maintenance)?;
        rehearsal
            .rollback()
            .await
            .map_err(|_| MigrationError::DatabaseUnavailable)?;
        finding
    } else {
        connection
            .managed_catalog_finding(current, &catalog, roles.migration, roles.runtime)
            .await
            .map_err(refusal_before_maintenance)?
    };
    Ok(finding.map(|finding| {
        let step = if package.built_by_this_release()
            || finding == crate::postgres::SCHEMA_FINGERPRINT_FINDING
        {
            changed_catalog_step(finding, grants_missing)
        } else {
            "Build a successor package with this release and apply it. If that is refused, run `bregctl doctor` to name the objects"
        };
        format!("{finding}. {step}")
    }))
}

fn already_active_plan(
    current: &ExpectedRegistryIdentity,
    role_mode: RoleMode,
    postgres_major: u16,
    active_catalog_finding: Option<String>,
) -> ActivationPlan {
    ActivationPlan {
        activation: PlannedActivation::AlreadyActive,
        active_activation_id: Some(current.activation_id.clone()),
        role_mode: role_mode.as_str(),
        postgres_major,
        resumes_activation_id: None,
        required_backups: Vec::new(),
        timer_previews: Vec::new(),
        statistical_release_impacts: Vec::new(),
        notice: ActivationNotice::default(),
        open_proposals: Vec::new(),
        open_import_runs: OpenImportRunImpact::default(),
        open_hook_answers: Vec::new(),
        field_rule_impacts: Vec::new(),
        constraint_impacts: Vec::new(),
        prepared_indexes: Vec::new(),
        hierarchy_fills: Vec::new(),
        active_catalog_finding,
        repaired_row_policies: Vec::new(),
        only_row_policies: false,
        #[cfg(feature = "tooling")]
        trial: SuccessorTrial::NotTried,
        #[cfg(feature = "tooling")]
        trial_time: None,
        checks: PlannedActivation::AlreadyActive.checks(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApplyMode {
    Activate,
    Plan,
    /// Runs the checks activation makes before maintenance, and stops there.
    /// Apply runs them before it builds an index, so a package it would refuse
    /// anyway leaves none behind.
    Check,
}

enum Activated {
    Applied(AppliedActivation),
    Unchanged(UnchangedActivation),
    Planned(Box<ActivationPlan>),
    Checked,
}

/// How an apply that was not refused ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyOutcome {
    /// The apply recorded an activation, or finished an open one.
    Activated(AppliedActivation),
    /// The database was at the target, and no activation was recorded.
    Unchanged(UnchangedActivation),
}

/// The active activation of a database an apply found at its target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnchangedActivation {
    pub identity: ExpectedRegistryIdentity,
    /// When the active activation was applied, from the ledger, as RFC 3339
    /// in UTC.
    pub activated_at: String,
}

/// One applied activation, as [`apply_verified_package_with_report`] reports
/// it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppliedActivation {
    pub identity: ExpectedRegistryIdentity,
    /// The open submitted Proposals of each changed Proposal Action, counted
    /// by the activation guard before the activation's first write.
    pub open_proposals: Vec<OpenProposalImpact>,
    /// The open import runs, counted at the same point.
    pub open_import_runs: OpenImportRunImpact,
    /// What the activation blocked, where the counts above are what it could.
    pub blocked_open_work: BlockedOpenWork,
    /// The outdated row policies an activation of the active package
    /// installed.
    pub repaired_row_policies: Vec<String>,
    /// Whether those row policies were all that differed.
    pub only_row_policies: bool,
    /// What startup still refuses the database for, after an activation of the
    /// active package.
    pub finding: Option<String>,
}

/// The activation a package would make, as [`plan_verified_package`]
/// reports it. It names no value, SQL, or credential.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationPlan {
    pub activation: PlannedActivation,
    /// The activation the database serves, or `None` before the first one.
    pub active_activation_id: Option<String>,
    /// `single` or `split`, as the configured roles make it.
    pub role_mode: &'static str,
    /// The major version of the PostgreSQL server.
    pub postgres_major: u16,
    /// The activation an interrupted apply of the same package recorded,
    /// which the next apply resumes instead of starting another.
    pub resumes_activation_id: Option<String>,
    /// The reviewed migrations' backup binding paths, in plan order, that
    /// apply requires `--backup` for and the plan did not verify.
    pub required_backups: Vec<String>,
    /// Bounded current-marker observations for timer definitions changed by
    /// this successor. These are cached predecessor facts, not a projection
    /// of historical Records or a promise that successor work is runnable.
    pub timer_previews: Vec<TimerActivationPreview>,
    /// Retained release series whose definition digest changes on activation.
    pub statistical_release_impacts: Vec<StatisticalReleaseImpact>,
    /// What this successor changes for open work without stopping it.
    pub notice: ActivationNotice,
    /// The open submitted Proposals of each changed Proposal Action, counted
    /// with the predicate activation applies.
    pub open_proposals: Vec<OpenProposalImpact>,
    /// The open import runs, counted with the check activation applies.
    pub open_import_runs: OpenImportRunImpact,
    /// The events whose answer this activation refuses.
    pub open_hook_answers: Vec<OpenHookAnswers>,
    /// Existing-row violation counts for new or changed conditional field rules
    /// (`requiredWhen` / `allowedWhen`, #3523 D12).
    pub field_rule_impacts: Vec<FieldRuleImpact>,
    /// Existing-row violation counts for new or changed constraints and field
    /// patterns.
    pub constraint_impacts: Vec<ConstraintImpact>,
    /// Added or tracked indexes classified for concurrent preparation or
    /// in-activation execution.
    pub prepared_indexes: Vec<PlannedIndexPreparation>,
    /// Existing Record types whose hierarchy closure table will be filled on
    /// activation.
    pub hierarchy_fills: Vec<PlannedHierarchyFill>,
    /// With nothing pending, the managed-catalog invariant the live database
    /// breaks for this release's engine, which startup would refuse: for
    /// example an engine-owned index this release adds and the database
    /// lacks, or a row policy that only a successor package installs. An
    /// activation that gives back a lost runtime grant names here what it
    /// does not change. The plan of a successor names here what differs from
    /// the active package's database before the activation: a lost runtime
    /// grant, another catalog, a foreign instance claim or a role attribute
    /// that startup refuses. Other activations install and verify the exact
    /// target catalog.
    pub active_catalog_finding: Option<String>,
    /// The outdated row policies apply would install by activating the active
    /// package again.
    pub repaired_row_policies: Vec<String>,
    /// Whether those row policies are all that differs.
    pub only_row_policies: bool,
    /// What a trial installation of a successor showed that nothing else
    /// sends to a person.
    #[cfg(feature = "tooling")]
    pub trial: SuccessorTrial,
    /// How long that trial held the locks of the registry.
    #[cfg(feature = "tooling")]
    pub trial_time: Option<Duration>,
    /// The database checks that passed, in the order they ran.
    pub checks: &'static [&'static str],
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedHierarchyFill {
    #[serde(rename = "recordType")]
    pub entity_id: String,
    pub closure_rows: u64,
}

/// A retained statistical release series whose definition digest changes on
/// activation. Its releases stay readable by naming their digest.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatisticalReleaseImpact {
    pub dataset_id: String,
    pub old_definition_digest: String,
    pub candidate_definition_digest: String,
}

async fn read_statistical_release_impacts(
    client: &tokio_postgres::Client,
    predecessor: &CompiledRegistryMigrationBaseline,
    candidate: &crate::CompiledRegistry,
) -> Result<Vec<StatisticalReleaseImpact>> {
    let mut impacts = Vec::new();
    for (id, before) in &predecessor.statistical_datasets {
        let Some(after) = candidate.statistical_datasets().get(id) else {
            continue;
        };
        if before.definition_digest == after.definition_digest || before.releases.is_none() {
            continue;
        }
        let retained: bool = client
            .query_one(
                "SELECT EXISTS (
                     SELECT 1
                       FROM registry_internal.registry_statistical_release_versions AS version
                       JOIN registry_internal.registry_statistical_release_contents AS content
                           USING (dataset_id, period_code, release_version)
                       LEFT JOIN registry_internal.registry_statistical_release_withdrawals AS withdrawal
                           USING (dataset_id, period_code, release_version)
                      WHERE version.dataset_id = $1 AND version.definition_digest = $2
                        AND withdrawal.dataset_id IS NULL
                 )",
                &[id, &before.definition_digest],
            )
            .await
            .map_err(|error| named_refusal(error.into()).unwrap_or(MigrationError::ApplyFailed))?
            .get(0);
        if retained {
            impacts.push(StatisticalReleaseImpact {
                dataset_id: id.clone(),
                old_definition_digest: before.definition_digest.clone(),
                candidate_definition_digest: after.definition_digest.clone(),
            });
        }
    }
    Ok(impacts)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlannedActivation {
    Initial,
    Successor,
    RoleChange,
    /// The package is active with the roles its activation serves with.
    AlreadyActive,
}

impl PlannedActivation {
    /// Whether apply would record an activation.
    #[must_use]
    pub fn is_pending(self) -> bool {
        self != Self::AlreadyActive
    }

    // Each list names the checks the coordinator runs for this activation,
    // in order; reaching the plan's report means every one passed.
    fn checks(self) -> &'static [&'static str] {
        match self {
            Self::Initial => &[
                "migration-role",
                "runtime-write-authority",
                "prerequisites",
                "uninitialized-database",
            ],
            Self::Successor => &[
                "successor-binding",
                "migration-role",
                "runtime-write-authority",
                "prerequisites",
                "proposals",
                "history-coverage",
                "hook-bindings",
                "import-runs",
                "active-state",
            ],
            Self::RoleChange => &[
                "active-binding",
                "migration-role",
                "runtime-write-authority",
                "prerequisites",
                "active-roles",
                "history-coverage",
                "hook-bindings",
                "import-runs",
                "active-state",
            ],
            Self::AlreadyActive => &[
                "active-binding",
                "migration-role",
                "runtime-write-authority",
                "prerequisites",
                "active-roles",
            ],
        }
    }
}

async fn activate(request: ApplyVerifiedPackageRequest<'_>, mode: ApplyMode) -> Result<Activated> {
    let role_change = matches!(request.precondition, ApplyPrecondition::RoleChange { .. });
    let prep_conn = if mode == ApplyMode::Activate
        && matches!(request.precondition, ApplyPrecondition::Successor { .. })
        && !role_change
    {
        let manifest = request.package.manifest();
        if let ApplyPrecondition::Successor { current } = request.precondition {
            verify_successor_package_binding(
                request.package,
                request.deployment.database_id(),
                current,
            )?;
        }
        let prep = crate::postgres::prepared_indexes::PreparationConnection::acquire(
            request.config,
            &manifest.package_id,
            request.roles.migration,
            request.timeouts.lock,
        )
        .await
        .map_err(refusal_before_maintenance)?;
        if let Err(refused) = prepare_indexes(&request, &prep).await {
            let _ = prep.release().await;
            return Err(refused);
        }
        Some(prep)
    } else {
        None
    };
    let result = activate_inner(&request, mode).await;
    if let Some(prep) = prep_conn {
        let _ = prep.release().await;
    }
    result
}

/// Build the successor's added indexes while the registry serves, once every
/// check that needs none of them has passed.
async fn prepare_indexes(
    request: &ApplyVerifiedPackageRequest<'_>,
    prep: &crate::postgres::prepared_indexes::PreparationConnection,
) -> Result<()> {
    use crate::postgres::prepared_indexes::{
        classify_successor_indexes, prepare_successor_indexes,
    };
    let registry = request.package.registry();
    let plan = classify_successor_indexes(
        prep.client(),
        registry,
        &request.package.manifest().migration_plan.statements,
        &rewritten_physical_tables(request),
    )
    .await
    .map_err(refusal_before_maintenance)?;
    if plan.changes_indexes() {
        activate_inner(request, ApplyMode::Check).await?;
    }
    prepare_successor_indexes(
        request.config,
        prep,
        registry,
        request.package.package_digest(),
        &plan,
        request.timeouts.lock,
        request.on_index_preparation_event.clone(),
    )
    .await
    .map_err(refusal_before_maintenance)
}

/// The trial that the activation `plan` describes needs before it applies with
/// no person present.
#[cfg(feature = "tooling")]
fn needed_trial(
    plan: &ActivationPlan,
    request: &ApplyVerifiedPackageRequest<'_>,
) -> Option<NeededTrial> {
    NeededTrial::of(plan, request.package, request.verified_predecessor?)
}

/// Answers whether the database takes the successor as the packages promise,
/// and how long the trial took. The two reads come first, because a trial
/// holds locks and cannot change what they find. The connection only accepts a
/// release after it.
#[cfg(feature = "tooling")]
async fn try_successor(
    connection: &mut VerifiedPackageApplyConnection,
    request: &ApplyVerifiedPackageRequest<'_>,
    needed: &NeededTrial,
    current: &ExpectedRegistryIdentity,
    target: &ExpectedRegistryIdentity,
    transition: MaintenanceTransition<'_>,
    catalog_check: Option<SuccessorCatalogCheck<'_>>,
) -> Result<(SuccessorTrial, Option<Duration>)> {
    let client = connection.client_for_activation_inspection();
    let outdated = crate::postgres::outdated_text_sorting(client)
        .await
        .map_err(refusal_before_maintenance)?;
    let recorded = active_registry_revision(client)
        .await
        .map_err(refusal_before_maintenance)?;
    let found: Vec<_> = text_sorting_reason(&outdated)
        .into_iter()
        .chain(needed.revision_reason(request.package, &recorded))
        .collect();
    if !found.is_empty() {
        return Ok((SuccessorTrial::Failed(found), None));
    }
    let started = std::time::Instant::now();
    let outcome = connection
        .try_successor_installation(
            request.package.registry(),
            request.active_model_baseline().as_deref(),
            current,
            target,
            transition,
            request.event_destination_compatibility_inventory,
            catalog_check,
            &needed.engine_tables,
        )
        .await
        .map_err(refusal_before_maintenance)?;
    Ok((outcome.into(), Some(started.elapsed())))
}

/// What the audit request says when no person is present, or `None` when one
/// is.
#[cfg(feature = "tooling")]
fn unattended_audit(
    request: &ApplyVerifiedPackageRequest<'_>,
    trial: RecordedTrial,
) -> Option<Value> {
    Some(unattended_record(
        request.expected_plan?,
        request.package,
        request.verified_predecessor,
        request.unattended_program?,
        trial,
    ))
}

/// The register revision the ledger holds for the active package.
#[cfg(feature = "tooling")]
async fn active_registry_revision(
    client: &tokio_postgres::Client,
) -> crate::postgres::Result<String> {
    Ok(client
        .query_one(
            "SELECT migration.registry_revision
               FROM registry_internal.registry_state AS state
               JOIN registry_internal.registry_migrations AS migration
                 ON migration.activation_id = state.active_activation_id
              WHERE state.singleton AND migration.outcome = 'applied'",
            &[],
        )
        .await?
        .get(0))
}

async fn activate_inner(
    request: &ApplyVerifiedPackageRequest<'_>,
    mode: ApplyMode,
) -> Result<Activated> {
    let manifest = request.package.manifest();
    let installs_record_timer_store = installs_record_timer_store(request.package);
    let role_change = matches!(request.precondition, ApplyPrecondition::RoleChange { .. });
    let current = match request.precondition {
        ApplyPrecondition::InitialActivation => None,
        ApplyPrecondition::Successor { current } => {
            verify_successor_package_binding(
                request.package,
                request.deployment.database_id(),
                current,
            )?;
            Some(current)
        }
        ApplyPrecondition::RoleChange { current } => {
            verify_role_change_binding(request.package, request.deployment.database_id(), current)?;
            Some(current)
        }
    };
    // An uninitialized database accepts any package of a chain: it installs
    // the package's full compiled catalog, so neither the package's successor
    // plan nor its reviewed migrations apply to it.
    // A role change runs no DDL: the active package's catalog is already in
    // place, and only the runtime ACL changes.
    let compiler_statements: &[DdlStatement] = match current {
        Some(_) if role_change => &[],
        Some(_) => &manifest.migration_plan.statements,
        None => &request.package.registry().ddl().statements,
    };
    let reviewed_plan = current
        .filter(|_| !role_change)
        .and(request.package.reviewed_migration_plan());
    let declares_encrypted_fields = request
        .package
        .registry()
        .entities()
        .values()
        .any(|entity| {
            entity
                .fields
                .values()
                .any(|field| field.encryption.is_some())
        });
    if declares_encrypted_fields && request.field_encryption.is_none() {
        return Err(MigrationError::PackageBinding);
    }
    if current.is_some()
        && !role_change
        && manifest.migration_plan.reviewed_descriptors.is_empty() != reviewed_plan.is_none()
    {
        return Err(MigrationError::PackageBinding);
    }
    let rescoped_descriptor;
    let successor_history = if let Some(plan_current) = current.filter(|_| !role_change) {
        if request.verified_predecessor.is_some_and(|archive| {
            archive.package_id() != plan_current.package_id
                || archive.package_digest() != plan_current.package_digest
                || archive.schema_fingerprint() != plan_current.schema_fingerprint
        }) {
            return Err(MigrationError::PackageBinding);
        }
        let predecessor_baseline = bind_predecessor_baseline(
            manifest.migration_plan.prior_baseline.as_ref(),
            request
                .verified_predecessor
                .map(VerifiedPredecessorPackage::migration_baseline)
                .or(request.predecessor_migration_baseline),
        )?;
        if predecessor_baseline
            .is_some_and(|baseline| baseline.package_digest != plan_current.package_digest)
            || request
                .predecessor_history_descriptor
                .is_some_and(|descriptor| {
                    descriptor.package_revision != plan_current.package_digest
                })
        {
            return Err(MigrationError::PackageBinding);
        }
        // A package names its predecessor's history descriptor by package
        // digest; the database retains it under the activation that made the
        // predecessor active.
        rescoped_descriptor =
            request
                .predecessor_history_descriptor
                .map(|descriptor| HistorySchemaDescriptor {
                    package_revision: plan_current.activation_id.clone(),
                    ..descriptor.clone()
                });
        Some((predecessor_baseline, rescoped_descriptor.as_ref()))
    } else {
        None
    };
    let successor_plan = (current.is_some() && !role_change)
        .then(|| successor_plan_content(request.package, request.verified_predecessor));
    if successor_plan == Some(SuccessorPlanContent::Empty) {
        return Err(MigrationError::EmptyPlan);
    }
    let upgrades_proposal_store =
        successor_plan == Some(SuccessorPlanContent::V051ProposalStoreUpgrade);

    let compiler_checksums = compiler_statement_checksums(compiler_statements);
    let mut ledger = match current {
        Some(current) if role_change => {
            role_change_ledger_entry(request.package, current, request.roles)
        }
        _ => package_ledger_entry(
            request.package,
            current,
            request.roles,
            &compiler_checksums,
            request.verified_predecessor,
        )?,
    };
    ledger
        .validate_plan()
        .map_err(|_| MigrationError::PackageBinding)?;
    let statements = compiler_statements
        .iter()
        .zip(&compiler_checksums)
        .enumerate()
        .map(|(ordinal, (statement, checksum))| {
            Ok(PackageDdlStatement {
                sql: &statement.sql,
                checksum,
                kind: statement.kind,
                pattern_field: crate::postgres::compiled_pattern_field(
                    request.package.registry(),
                    &statement.id,
                ),
                membership_source: crate::postgres::compiled_membership_source(
                    request.package.registry(),
                    &statement.id,
                ),
                ordinal: i32::try_from(ordinal).map_err(|_| MigrationError::PackageBinding)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    // Threat: a path-only backup check could be swapped between validation
    // and the maintenance transition. The library opens with NOFOLLOW, checks
    // the binding's metadata and bytes, and retains every descriptor
    // through activation. It never interprets backup contents or grants them
    // package or migration authority.
    // A plan verifies backup evidence only when it is given some; without
    // it, the plan reports the bindings apply will require.
    let required_backups = reviewed_plan
        .map(required_backup_binding_paths)
        .unwrap_or_default()
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let (_retained_backup_evidence, backup_references) = if mode == ApplyMode::Plan
        && request.backup_evidence.is_empty()
    {
        (Vec::new(), Vec::new())
    } else {
        verify_destructive_backup_evidence(reviewed_plan, current, request.backup_evidence).await?
    };
    ledger.backup_references = backup_references;

    if let Some(reference) = request.operator_reference {
        if !operator_reference_is_well_formed(reference)
            || !request
                .audit
                .as_ref()
                .is_some_and(|audit| crate::audit::profile_is_keyed(audit.profile()))
        {
            return Err(MigrationError::OperatorReference);
        }
    }

    let lock_key = RegistryLockKey::derive(&manifest.package_id)
        .map_err(|_| MigrationError::LockKeyRefused)?;
    let mut connection = VerifiedPackageApplyConnection::acquire_for_verified_package(
        request.config,
        lock_key,
        request.roles.migration,
        request.timeouts.lock,
        request.timeouts.statement,
    )
    .await
    .map_err(refusal_before_maintenance)?;
    // Registry state this release does not recognise, and the attachment
    // verification shape a pre-1.0 release installed, are refused before any
    // check reads them as the ledger's.
    match connection.registry_state_shape().await {
        Ok(crate::postgres::RegistryStateShape::Unrecognized) => {
            let _ = connection.release().await;
            return Err(MigrationError::UnrecognizedDatabase);
        }
        Ok(crate::postgres::RegistryStateShape::Ledger) => {
            match connection.active_activation_posture().await {
                Ok(Some(recorded)) if recorded != ledger.posture => {
                    let _ = connection.release().await;
                    return Err(MigrationError::PostureMismatch {
                        recorded,
                        declared: ledger.posture,
                    });
                }
                Ok(_) => {}
                Err(error) => {
                    let _ = connection.release().await;
                    return Err(refusal_before_maintenance(error));
                }
            }
            match connection.pre_1_0_attachment_verification_present().await {
                Ok(false) => {}
                Ok(true) => {
                    let _ = connection.release().await;
                    return Err(MigrationError::Pre1_0Schema);
                }
                Err(error) => {
                    let _ = connection.release().await;
                    return Err(refusal_before_maintenance(error));
                }
            }
            // Hold the registry lock before checking any retained work, even
            // when plan would otherwise return an unchanged activation.
            match crate::review_store::review_initiator_upgrade_required(
                connection.client_for_activation_inspection(),
                request.package.registry().registry_id(),
            )
            .await
            {
                Ok(false) => {}
                Ok(true) => {
                    let _ = connection.release().await;
                    return Err(MigrationError::ReviewInitiatorUpgrade);
                }
                Err(_) => {
                    let _ = connection.release().await;
                    return Err(MigrationError::DatabaseUnavailable);
                }
            }
        }
        Ok(crate::postgres::RegistryStateShape::Absent) => {}
        Err(error) => {
            let _ = connection.release().await;
            return Err(refusal_before_maintenance(error));
        }
    }
    if let Err(error) = refuse_runtime_write_authority(&mut connection, request.roles).await {
        let _ = connection.release().await;
        return Err(error);
    }
    // Prerequisites are administrator-owned. Refuse a missing extension or
    // spatial role before the existing registry enters maintenance.
    if let Err(error) = connection
        .verify_compiled_prerequisites(request.package.registry(), request.roles.runtime)
        .await
    {
        let _ = connection.release().await;
        return Err(prerequisite_refusal(error));
    }
    let postgres_major = match crate::postgres::postgres_major(
        connection.client_for_activation_inspection(),
    )
    .await
    {
        Ok(postgres_major) => postgres_major,
        Err(error) => {
            let _ = connection.release().await;
            return Err(refusal_before_maintenance(error));
        }
    };
    // A retry of the same target resumes the activation its first attempt
    // recorded, with the roles that attempt started with; any other apply is
    // a fresh activation.
    let mut resumes_activation_id = None;
    ledger.activation_id = match connection
        .in_flight_activation(request.package.package_digest())
        .await
    {
        Ok(Some(activation)) => {
            if activation.posture != ledger.posture {
                let _ = connection.release().await;
                return Err(MigrationError::PostureMismatch {
                    recorded: activation.posture,
                    declared: ledger.posture,
                });
            }
            if activation.role_mode != ledger.role_mode.as_str()
                || activation.runtime_role != ledger.runtime_role
            {
                let _ = connection.release().await;
                return Err(MigrationError::ResumeRolesDiffer {
                    role_mode: activation.role_mode,
                    runtime_role: activation.runtime_role,
                });
            }
            resumes_activation_id = Some(activation.activation_id.hyphenated().to_string());
            activation.activation_id
        }
        Ok(None) => uuid::Uuid::new_v4(),
        Err(error) => {
            let _ = connection.release().await;
            return Err(refusal_before_maintenance(error));
        }
    };
    // The ledger keeps the operator's reference only as a keyed hash scoped
    // to this activation, so the text never reaches the database.
    if let Some(reference) = request.operator_reference {
        match request
            .audit
            .as_ref()
            .ok_or(MigrationError::OperatorReference)
            .and_then(|audit| operator_reference_hash(audit, ledger.activation_id, reference))
        {
            Ok(hash) => ledger.operator_reference_hash = Some(hash),
            Err(error) => {
                let _ = connection.release().await;
                return Err(error);
            }
        }
    }
    // A re-apply of the active package is an activation only when it changes
    // the roles the active activation serves with, gives back a lost grant or
    // installs row policies this release computes differently.
    let mut repaired_row_policies = Vec::new();
    let mut only_row_policies = false;
    let mut remaining_finding = None;
    let retired_runtime_role = if role_change {
        match connection.active_activation_roles().await {
            Ok(Some((role_mode, runtime_role))) => {
                // Compared for the runtime role they were installed for, so
                // other roles alone make no policy outdated.
                let installed_for = SqlIdentifier::parse(&runtime_role);
                repaired_row_policies = match outdated_policy_names(
                    &connection,
                    request.package,
                    request.roles.migration,
                    installed_for.as_ref().unwrap_or(request.roles.runtime),
                )
                .await
                {
                    Ok(policies) => policies,
                    Err(error) => {
                        let _ = connection.release().await;
                        return Err(error);
                    }
                };
                // An open activation of this package is finished first,
                // whatever it left behind.
                if role_mode == ledger.role_mode.as_str()
                    && runtime_role == ledger.runtime_role
                    && resumes_activation_id.is_none()
                {
                    let current = current.ok_or(MigrationError::PackageBinding)?;
                    let state = active_package_state(
                        &mut connection,
                        current,
                        request.package,
                        request.roles,
                        repaired_row_policies.clone(),
                    )
                    .await;
                    let finding = match state {
                        Ok(ActivePackageState::GrantsMissing(finding)) => {
                            remaining_finding = finding;
                            None
                        }
                        Ok(ActivePackageState::RowPoliciesOutdated) => {
                            only_row_policies = true;
                            None
                        }
                        Ok(ActivePackageState::AtTarget) => Some(None),
                        Ok(ActivePackageState::NotServable(finding)) => Some(Some(finding)),
                        Err(error) => {
                            let _ = connection.release().await;
                            return Err(error);
                        }
                    };
                    if let Some(finding) = finding {
                        if mode == ApplyMode::Plan {
                            let _ = connection.release().await;
                            let plan = already_active_plan(
                                current,
                                ledger.role_mode,
                                postgres_major,
                                finding,
                            );
                            return Ok(Activated::Planned(Box::new(plan)));
                        }
                        let answered = match finding {
                            None => record_unchanged(&connection, request, current, &ledger).await,
                            Some(finding) => Err(MigrationError::ActivePackageNotServable(finding)),
                        };
                        let _ = connection.release().await;
                        return answered.map(Activated::Unchanged);
                    }
                }
                installed_for
                    .ok()
                    .filter(|retired| retired != request.roles.runtime)
            }
            // The database records an active package with no applied
            // activation: its state is not one this release reads as the
            // ledger's.
            Ok(None) => {
                let _ = connection.release().await;
                return Err(MigrationError::UnrecognizedDatabase);
            }
            Err(error) => {
                let _ = connection.release().await;
                return Err(refusal_before_maintenance(error));
            }
        }
    } else if let Some(current) = current {
        // Only a role change retires the runtime role the active activation
        // records, so a successor serves with the roles that activation
        // records.
        match connection.active_activation_roles().await {
            Ok(Some((role_mode, runtime_role)))
                if role_mode == ledger.role_mode.as_str()
                    && runtime_role == ledger.runtime_role =>
            {
                // A database left part way through this activation is not the
                // predecessor's, and the resumed activation is named itself.
                if (mode == ApplyMode::Plan || request.expected_plan.is_some())
                    && resumes_activation_id.is_none()
                {
                    let found = predecessor_state_finding(&mut connection, current, request).await;
                    remaining_finding = match found {
                        Ok(finding) => finding,
                        Err(error) => {
                            let _ = connection.release().await;
                            return Err(error);
                        }
                    };
                }
                None
            }
            Ok(Some((role_mode, runtime_role))) => {
                let _ = connection.release().await;
                return Err(MigrationError::SuccessorRolesDiffer {
                    role_mode,
                    runtime_role,
                });
            }
            // The database records an active package with no applied
            // activation: its state is not one this release reads as the
            // ledger's.
            Ok(None) => {
                let _ = connection.release().await;
                return Err(MigrationError::UnrecognizedDatabase);
            }
            Err(error) => {
                let _ = connection.release().await;
                return Err(refusal_before_maintenance(error));
            }
        }
    } else {
        None
    };
    let activation = match current {
        None => PlannedActivation::Initial,
        Some(_) if role_change => PlannedActivation::RoleChange,
        Some(_) => PlannedActivation::Successor,
    };
    // Every begin compares this activation with the locked state row.
    let active_activation_id = current.map(|current| current.activation_id.clone());
    let statistical_release_impacts = match successor_history.and_then(|(baseline, _)| baseline) {
        Some(predecessor) if mode == ApplyMode::Plan || request.expected_plan.is_some() => {
            let impacts = read_statistical_release_impacts(
                connection.client_for_activation_inspection(),
                predecessor,
                request.package.registry(),
            )
            .await;
            match impacts {
                Ok(impacts) => impacts,
                Err(error) => {
                    let _ = connection.release().await;
                    return Err(error);
                }
            }
        }
        _ => Vec::new(),
    };
    // This session holds the registry lock, so no event joins this count while
    // it is open.
    let open_hook_answers = match current {
        Some(current) if mode == ApplyMode::Plan || request.expected_plan.is_some() => {
            let read = read_open_hook_answers(
                connection.client_for_activation_inspection(),
                &current.activation_id,
                request.active_model_baseline().as_deref(),
            )
            .await;
            match read {
                Ok(answers) => answers,
                Err(error) => {
                    let _ = connection.release().await;
                    return Err(named_refusal(error.into()).unwrap_or(MigrationError::ApplyFailed));
                }
            }
        }
        _ => Vec::new(),
    };
    if let Some(expected) = request.expected_plan {
        if activation != expected.activation
            || active_activation_id != expected.active_activation_id
            || resumes_activation_id != expected.resumes_activation_id
            || only_row_policies != expected.only_row_policies
            || repaired_row_policies != expected.repaired_row_policies
            || remaining_finding != expected.active_catalog_finding
            || statistical_release_impacts != expected.statistical_release_impacts
            || unfinished_hook_answers(&open_hook_answers)
                != unfinished_hook_answers(&expected.open_hook_answers)
        {
            let _ = connection.release().await;
            return Err(MigrationError::PlanOutdated);
        }
    }
    if request.only_unchanged {
        let _ = connection.release().await;
        return Err(MigrationError::NotAtTarget);
    }
    let target = target_package_identity(
        request.package,
        request.deployment.database_id(),
        ledger.activation_id,
    );
    let expected_catalog = ExpectedManagedCatalog::of_package(request.package);
    let transition = || MaintenanceTransition {
        ledger: &ledger,
        expected_catalog: &expected_catalog,
        migration_role: request.roles.migration,
        runtime_role: request.roles.runtime,
    };
    let predecessor_catalog = request
        .verified_predecessor
        .filter(|archive| {
            !role_change
                && (archive.crosses_compiler_release(request.package)
                    || successor_plan == Some(SuccessorPlanContent::LegacyDisplayOnly))
        })
        .map(|archive| {
            ExpectedManagedCatalog::for_predecessor(request.package.registry(), archive)
        });
    let successor_catalog_check = || {
        if upgrades_proposal_store {
            Some(SuccessorCatalogCheck::V051ProposalStore(transition()))
        } else {
            predecessor_catalog
                .as_ref()
                .map(
                    |(catalog, current_installation)| SuccessorCatalogCheck::RetainedRelease {
                        catalog,
                        current_installation: current_installation.as_ref(),
                        migration_role: request.roles.migration,
                        runtime_role: request.roles.runtime,
                    },
                )
        }
    };
    // Threat: a successor whose schema fingerprint leaves out a table the
    // database holds stops in maintenance, because no activation drops it.
    // Enforcement: plan and apply refuse the package before maintenance.
    if activation == PlannedActivation::Successor {
        let refusal = match connection.holds_table_left_out_of(&expected_catalog).await {
            Ok(false) => None,
            Ok(true) => Some(MigrationError::CatalogRefused(
                PACKAGE_WITHOUT_CONTINUATIONS,
            )),
            Err(error) => Some(refusal_before_maintenance(error)),
        };
        if let Some(refusal) = refusal {
            let _ = connection.release().await;
            return Err(refusal);
        }
    }
    // A fresh initial activation rehearses its begin, DDL, and grants in a
    // transaction that rolls back and measures the catalog they install, so
    // a package that declares another schema fingerprint, as one built by
    // another release, is refused before maintenance begins. A rehearsal
    // that fails is refused here too, with its named reason: plan and apply
    // alike report a statement PostgreSQL refuses before anything changed.
    // A resumed or successor activation is not rehearsed, since its DDL
    // meets tables that already exist.
    if current.is_none() && resumes_activation_id.is_none() {
        let measured = connection
            .rehearse_initial_schema_fingerprint(
                request.package.registry(),
                &target,
                &ledger,
                &statements,
                request.roles.runtime,
                request.timeouts.statement,
            )
            .await;
        let refusal = match measured {
            Ok(measured) if measured == target.schema_fingerprint => None,
            Ok(measured) => Some(MigrationError::SchemaFingerprintMismatch {
                declared: target.schema_fingerprint.clone(),
                measured,
            }),
            Err(error) => Some(initial_rehearsal_refusal(error)),
        };
        if let Some(refusal) = refusal {
            let _ = connection.release().await;
            return Err(refusal);
        }
    }
    if mode == ApplyMode::Plan {
        let rehearsed = rehearse_begin(
            &mut connection,
            request,
            current,
            &target,
            &ledger,
            successor_catalog_check(),
            retired_runtime_role.as_ref(),
        )
        .await;
        let open_proposals = rehearsed?;
        let open_import_runs = open_import_runs(&connection, request, current).await?;
        let timer_previews = if let Some(predecessor) = request
            .package
            .manifest()
            .migration_plan
            .prior_baseline
            .as_ref()
        {
            let reviewed_fields = reviewed_plan
                .map(ValidatedReviewedMigrationPlan::reviewed_field_ids)
                .unwrap_or_default();
            let definitions = timer_activation_preview_definitions(
                predecessor,
                request.package.registry(),
                &request.package.manifest().migration_plan.changes,
                &reviewed_fields,
            )
            .map_err(|_| MigrationError::PackageBinding)?;
            read_timer_activation_previews(
                connection.client_for_activation_inspection(),
                definitions,
            )
            .await
            .map_err(|error| named_refusal(error).unwrap_or(MigrationError::ApplyFailed))?
        } else {
            Vec::new()
        };
        let notice = if current.is_some() && !role_change {
            ActivationNotice::read(request.verified_predecessor, request.package.registry())
        } else {
            ActivationNotice::default()
        };
        let inspected_predecessor = successor_history
            .and_then(|(baseline, _)| baseline)
            .filter(|_| !role_change)
            .filter(|_| counts_stored_records(request.package, resumes_activation_id.is_some()));
        let (field_rule_impacts, constraint_impacts) = if let Some(predecessor) =
            inspected_predecessor
        {
            (
                inspect_field_rule_impacts(&mut connection, request, predecessor).await?,
                inspect_constraint_impacts(&mut connection, request, predecessor, false).await?,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let prepared_indexes = if current.is_some() && !role_change {
            let rewritten = rewritten_physical_tables(request);
            crate::postgres::prepared_indexes::classify_successor_indexes(
                connection.client_for_activation_inspection(),
                request.package.registry(),
                &manifest.migration_plan.statements,
                &rewritten,
            )
            .await
            .map(|plan| plan.planned())
            .map_err(refusal_before_maintenance)?
        } else {
            Vec::new()
        };
        let hierarchy_fills = plan_hierarchy_fills(&mut connection, request).await?;
        #[cfg_attr(not(feature = "tooling"), allow(unused_mut))]
        let mut plan = ActivationPlan {
            activation,
            active_activation_id,
            role_mode: ledger.role_mode.as_str(),
            postgres_major,
            resumes_activation_id,
            required_backups,
            timer_previews,
            statistical_release_impacts,
            notice,
            open_proposals,
            open_import_runs,
            open_hook_answers,
            field_rule_impacts,
            constraint_impacts,
            prepared_indexes,
            hierarchy_fills,
            active_catalog_finding: remaining_finding,
            repaired_row_policies,
            only_row_policies,
            #[cfg(feature = "tooling")]
            trial: SuccessorTrial::NotTried,
            #[cfg(feature = "tooling")]
            trial_time: None,
            checks: activation.checks(),
        };
        // The trial is the last use of the connection, because PostgreSQL ends
        // the session of one that takes too long.
        #[cfg(feature = "tooling")]
        if let (Some(current), Some(needed)) = (current, needed_trial(&plan, request)) {
            (plan.trial, plan.trial_time) = try_successor(
                &mut connection,
                request,
                &needed,
                current,
                &target,
                transition(),
                successor_catalog_check(),
            )
            .await?;
        }
        let released = connection.release().await;
        released.map_err(|_| MigrationError::ApplyFailed)?;
        return Ok(Activated::Planned(Box::new(plan)));
    }
    let Some(audit) = request.audit.as_ref() else {
        let _ = connection.release().await;
        return Err(MigrationError::ActivationAuditUnavailable);
    };
    #[cfg(feature = "tooling")]
    let needed = request
        .expected_plan
        .and_then(|expected| needed_trial(expected, request));
    #[cfg(feature = "tooling")]
    let unattended = |tried| {
        unattended_audit(
            request,
            match (&needed, tried) {
                (None, _) => RecordedTrial::NotNeeded,
                (Some(_), true) => RecordedTrial::Passed,
                (Some(_), false) => RecordedTrial::NotRun,
            },
        )
    };
    #[cfg(not(feature = "tooling"))]
    let unattended = |_| None;
    if let (ApplyMode::Check, Some(current)) = (mode, current) {
        let checked = async {
            refuse_outside_dependents(&connection, request, retired_runtime_role.as_ref()).await?;
            let open_proposals = refuse_open_work_and_stored_records(
                &mut connection,
                request,
                current,
                successor_history.and_then(|(baseline, _)| baseline),
                resumes_activation_id.is_some(),
            )
            .await?;
            let open_import_runs = open_import_runs(&connection, request, Some(current)).await?;
            if let Some(refused) =
                OpenWorkBlocked::check(request.accepted_blocks, &open_proposals, &open_import_runs)
            {
                return Err(MigrationError::OpenWorkBlocked(refused));
            }
            connection
                .rehearse_successor_package(
                    request.package.registry(),
                    request.active_model_baseline().as_deref(),
                    current,
                    &target,
                    &ledger,
                    request.event_destination_compatibility_inventory,
                    successor_catalog_check(),
                )
                .await
                .map_err(activation_begin_refusal)
        }
        .await;
        // Only a refusal ends the apply here, so only a refusal is recorded.
        // A passed check is followed by the activation, which records itself.
        let Err(refused) = checked else {
            connection
                .release()
                .await
                .map_err(|_| MigrationError::ApplyFailed)?;
            return Ok(Activated::Checked);
        };
        return match ActivationAttempt::begin(
            audit,
            request.deployment,
            Some(current),
            &target,
            &ledger,
            ActivationTerms {
                accepted_blocks: request.accepted_blocks,
                repaired_row_policies: &repaired_row_policies,
                unattended: unattended(false),
            },
        )
        .await
        {
            Ok(attempt) => refuse_begin(connection, attempt, &target, refused).await,
            Err(error) => {
                let _ = connection.release().await;
                Err(error)
            }
        };
    }
    // The trial of the plan ended with its transaction, so the expected plan
    // is tried again in the session that activates. This session holds the
    // registry lock from here to the commit of the activation.
    #[cfg(feature = "tooling")]
    if let (Some(current), Some(needed)) = (current, needed.as_ref()) {
        let tried = try_successor(
            &mut connection,
            request,
            needed,
            current,
            &target,
            transition(),
            successor_catalog_check(),
        )
        .await;
        let refusal = match tried {
            Ok((SuccessorTrial::Passed, _)) => None,
            Ok((SuccessorTrial::Failed(_), _)) => Some(MigrationError::PlanOutdated),
            Ok((SuccessorTrial::NotFinished(reason), _)) => {
                Some(MigrationError::TrialNotFinished(reason.message))
            }
            Ok((SuccessorTrial::NotTried, _)) => Some(MigrationError::ApplyFailed),
            Err(error) => Some(error),
        };
        if let Some(refusal) = refusal {
            let _ = connection.release().await;
            return Err(refusal);
        }
    }
    let attempt = match ActivationAttempt::begin(
        audit,
        request.deployment,
        current,
        &target,
        &ledger,
        ActivationTerms {
            accepted_blocks: request.accepted_blocks,
            repaired_row_policies: &repaired_row_policies,
            unattended: unattended(true),
        },
    )
    .await
    {
        Ok(attempt) => attempt,
        Err(error) => {
            let _ = connection.release().await;
            return Err(error);
        }
    };
    if current.is_some() {
        if let Err(refused) =
            refuse_outside_dependents(&connection, request, retired_runtime_role.as_ref()).await
        {
            return refuse_and_release(connection, attempt, &target, refused).await;
        }
    }
    let mut open_proposals = Vec::new();
    let open_import_runs = match open_import_runs(&connection, request, current).await {
        Ok(runs) => runs,
        Err(refused) => return refuse_and_release(connection, attempt, &target, refused).await,
    };
    // Activating the same package again, as a role change does, changes no
    // Action, so no guard runs on it and only its blocks are counted. A carried
    // submission whose target was edited stays carried, and Apply refuses it:
    // it writes at the target revision Submit froze.
    if let Some(current) = current.filter(|_| role_change) {
        match role_change_proposal_impacts(
            connection.client_for_activation_inspection(),
            request,
            current,
        )
        .await
        {
            Ok(impacts) => open_proposals = impacts,
            Err(error) => {
                let refused = guard_refusal(error);
                return refuse_and_release(connection, attempt, &target, refused).await;
            }
        }
    }
    if let Some(current) = current.filter(|_| !role_change) {
        match refuse_open_work_and_stored_records(
            &mut connection,
            request,
            current,
            successor_history.and_then(|(baseline, _)| baseline),
            resumes_activation_id.is_some(),
        )
        .await
        {
            Ok(impacts) => open_proposals = impacts,
            Err(refused) => {
                return refuse_and_release(connection, attempt, &target, refused).await;
            }
        }
    }
    // This apply holds the registry lock, so no item joins these counts
    // between the check and the commit that blocks what they name.
    if let Some(refused) =
        OpenWorkBlocked::check(request.accepted_blocks, &open_proposals, &open_import_runs)
    {
        let refused = MigrationError::OpenWorkBlocked(refused);
        return refuse_and_release(connection, attempt, &target, refused).await;
    }
    let began = if let Some(current) = current {
        connection
            .begin_successor_package(
                request.package.registry(),
                request.active_model_baseline().as_deref(),
                current,
                &target,
                &ledger,
                request.event_destination_compatibility_inventory,
                successor_catalog_check(),
                &expected_catalog,
            )
            .await
    } else {
        connection
            .begin_initial_package(&target, &ledger, request.roles.runtime)
            .await
    };
    if let Err(error) = began {
        // The coverage check runs inside the begin transaction before its
        // first write, so a coverage refusal leaves maintenance state as it was.
        // A begin that refuses rolls its transaction back, so a refused role,
        // configuration, or catalog is named rather than reported as a
        // failed migration.
        return refuse_begin(
            connection,
            attempt,
            &target,
            activation_begin_refusal(error),
        )
        .await;
    }

    if declares_encrypted_fields && reviewed_plan.is_none() {
        let key_source = request
            .field_encryption
            .as_ref()
            .ok_or(MigrationError::PackageBinding)?;
        if connection
            .activate_field_encryption_key_state(
                &ReviewedFieldEncryptionContext {
                    provider: key_source.provider,
                    secrets: key_source.secrets,
                },
                request.package.registry(),
                &target.activation_id,
            )
            .await
            .is_err()
        {
            return fail_and_release(connection, attempt, &target, &ledger).await;
        }
    }

    if let Some((_, predecessor_descriptor)) = successor_history.filter(|_| reviewed_plan.is_none())
    {
        if connection
            .ensure_successor_history_ready(
                current.ok_or(MigrationError::PackageBinding)?,
                predecessor_descriptor,
            )
            .await
            .is_err()
        {
            return fail_and_release(connection, attempt, &target, &ledger).await;
        }
    }

    if role_change {
        // The runtime grants, the retirement of the role the activation
        // stops serving with, and the activation commit together, so a
        // refused activation leaves the serving runtime role its grants.
        let settled = match connection
            .activate_role_change(
                request.package.registry(),
                request.verified_predecessor,
                request.activation_events(),
                current,
                &target,
                MaintenanceTransition {
                    ledger: &ledger,
                    expected_catalog: &expected_catalog,
                    migration_role: request.roles.migration,
                    runtime_role: request.roles.runtime,
                },
                retired_runtime_role.as_ref(),
            )
            .await
        {
            Ok(settled) => settled,
            Err(error) => {
                return fail_with_error_and_release(connection, attempt, &target, &ledger, error)
                    .await;
            }
        };
        // Read after the commit, because the activation records a claim the
        // database never had. It verified the catalog itself.
        let finding = match serving_findings(&connection, request.roles.runtime, false).await {
            Ok(findings) => (!findings.is_empty()).then(|| findings.join(". Also, ")),
            Err(_) => Some(
                "the activation finished, but the runtime role could not be checked after it. Run `bregctl doctor`"
                    .to_owned(),
            ),
        };
        return finish_activation(connection, audit, attempt, settled, target)
            .await
            .map(|(identity, blocked_open_work)| {
                Activated::Applied(AppliedActivation {
                    identity,
                    open_proposals,
                    open_import_runs,
                    blocked_open_work,
                    repaired_row_policies,
                    only_row_policies,
                    finding,
                })
            });
    }

    let registry = request.package.registry();
    if let Some(plan) = reviewed_plan {
        let prior_tables = successor_history
            .and_then(|(baseline, _)| baseline)
            .ok_or(MigrationError::PackageBinding)?
            .entities
            .values()
            .map(|entity| entity.physical_table.clone())
            .collect::<Vec<_>>();
        let candidate_tables = registry
            .entities()
            .values()
            .map(|entity| entity.physical_table.clone())
            .collect::<Vec<_>>();
        let execution = connection
            .execute_reviewed_package_plan(ReviewedPackageExecutionRequest {
                registry,
                current: current.ok_or(MigrationError::PackageBinding)?,
                target_package_revision: &target.activation_id,
                plan,
                predecessor_baseline: successor_history.and_then(|(baseline, _)| baseline),
                predecessor_history_descriptor: successor_history
                    .and_then(|(_, descriptor)| descriptor),
                declares_encrypted_fields,
                field_encryption: request.field_encryption.as_ref().map(|key_source| {
                    ReviewedFieldEncryptionContext {
                        provider: key_source.provider,
                        secrets: key_source.secrets,
                    }
                }),
                runtime_role: request.roles.runtime,
                compiler_statements: &statements,
                ledger: &ledger,
                prior_tables: &prior_tables,
                candidate_tables: &candidate_tables,
                compiler_lock_timeout: request.timeouts.lock,
                compiler_statement_timeout: request.timeouts.statement,
                fault_after_committed_chunks: request.fault_after_committed_chunks,
            })
            .await;
        match execution {
            Ok(ReviewedExecutionOutcome::Complete) => {}
            Ok(ReviewedExecutionOutcome::Interrupted) => {
                return refuse_and_release(
                    connection,
                    attempt,
                    &target,
                    MigrationError::ApplyFailed,
                )
                .await;
            }
            Err(error) => {
                return fail_with_error_and_release(connection, attempt, &target, &ledger, error)
                    .await;
            }
        }
    }

    // Reviewed checkpoints have already handled their compiler DDL. Other
    // retries may also hold the installed DDL, including initial activations
    // and successors that installed timer storage. Fresh initial and first
    // timer-store activations with compiler statements use their DDL path.
    let can_run_compiler_ddl = reviewed_plan.is_none() && !statements.is_empty();
    let probe_exact_catalog = !can_run_compiler_ddl
        || resumes_activation_id.is_some()
        || (current.is_some() && !installs_record_timer_store);
    let needs_compiler_ddl = if upgrades_proposal_store {
        // Successor begin committed the exact catalog with its ledger entry.
        false
    } else if probe_exact_catalog {
        match connection
            .reconcile_exact_target_catalog(
                registry,
                &target,
                transition(),
                request.timeouts.statement,
            )
            .await
        {
            Ok(()) => false,
            // Catalog and ACL checks can encounter missing compiler objects.
            Err(PostgresKernelError::CatalogInvariant(_) | PostgresKernelError::Connection)
                if can_run_compiler_ddl =>
            {
                true
            }
            // Successor DDL can change the fingerprint of existing objects.
            Err(PostgresKernelError::SchemaFingerprintMismatch { .. })
                if can_run_compiler_ddl && current.is_some() =>
            {
                true
            }
            Err(error) => {
                return fail_with_error_and_release(connection, attempt, &target, &ledger, error)
                    .await;
            }
        }
    } else {
        true
    };
    if needs_compiler_ddl {
        let ddl_result = if current.is_some() {
            connection
                .execute_successor_package_ddl(
                    registry,
                    &statements,
                    &target,
                    transition(),
                    request.timeouts.statement,
                )
                .await
        } else {
            connection
                .execute_initial_package_ddl(
                    registry,
                    &statements,
                    &target,
                    transition(),
                    request.timeouts.statement,
                )
                .await
        };
        if let Err(error) = ddl_result {
            return fail_with_error_and_release(connection, attempt, &target, &ledger, error).await;
        }
    }
    let activation_result = if request.fault_before_activation {
        Err(crate::postgres::PostgresKernelError::RegistryUnavailable)
    } else {
        connection
            .activate_verified_package(
                registry,
                request.verified_predecessor,
                &crate::proposal_retention::open_work_statements(
                    request.package.reviewed_migration_plan(),
                    registry,
                ),
                &rewritten_record_types(request.package),
                request.activation_events(),
                current,
                successor_history.and_then(|(_, descriptor)| descriptor),
                &target,
                transition(),
            )
            .await
    };
    let settled = match activation_result {
        Ok(settled) => settled,
        Err(error) => {
            return fail_with_error_and_release(connection, attempt, &target, &ledger, error).await;
        }
    };
    finish_activation(connection, audit, attempt, settled, target)
        .await
        .map(|(identity, blocked_open_work)| {
            Activated::Applied(AppliedActivation {
                identity,
                open_proposals,
                open_import_runs,
                blocked_open_work,
                repaired_row_policies: Vec::new(),
                only_row_policies: false,
                finding: None,
            })
        })
}

fn runs_reviewed_steps(package: &VerifiedPackage) -> bool {
    package
        .reviewed_migration_plan()
        .is_some_and(ValidatedReviewedMigrationPlan::runs_steps)
}

/// Whether the stored Records can be counted against the rules of the package.
/// An interrupted activation may have run steps that filled a field, which a
/// count still reads as empty.
fn counts_stored_records(package: &VerifiedPackage, resumes: bool) -> bool {
    !(resumes && runs_reviewed_steps(package))
}

/// Whether PostgreSQL judges the stored Records by this package statement
/// before a reviewed step can correct them. A changed constraint has no
/// statement, because a step changes it.
fn runs_before_reviewed_steps(package: &VerifiedPackage, statement_id: &str) -> bool {
    !runs_reviewed_steps(package)
        || package
            .manifest()
            .migration_plan
            .statements
            .iter()
            .any(|statement| {
                statement.id == statement_id
                    && !crate::postgres::compiler_statement_runs_after_reviewed_steps(
                        &PackageDdlStatement {
                            sql: &statement.sql,
                            checksum: "",
                            kind: statement.kind,
                            pattern_field: None,
                            membership_source: None,
                            ordinal: 0,
                        },
                    )
            })
}

/// Refuse an activation PostgreSQL would stop at a drop, because an object
/// outside the managed schemas depends on what it drops.
async fn refuse_outside_dependents(
    connection: &VerifiedPackageApplyConnection,
    request: &ApplyVerifiedPackageRequest<'_>,
    retired_runtime_role: Option<&SqlIdentifier>,
) -> Result<()> {
    let mut dropped = DroppedObjects::default();
    if matches!(request.precondition, ApplyPrecondition::RoleChange { .. }) {
        // A role change runs no package statement. It gives the candidate
        // views of bbox queries to another owner by building them again.
        if retired_runtime_role.is_some() {
            for view in &request.package.registry().ddl().views {
                if view.owner == DdlObjectOwner::SpatialBbox {
                    dropped.add_relation(&view.schema, &view.name);
                }
            }
        }
    } else {
        let statements = &request.package.manifest().migration_plan.statements;
        let reviewed = request.package.reviewed_migration_plan();
        let sql = statements.iter().map(|statement| &statement.sql).chain(
            reviewed
                .into_iter()
                .flat_map(ValidatedReviewedMigrationPlan::migrations)
                .flat_map(|migration| &migration.steps)
                // The engine runs an encryption backfill, which carries no SQL.
                .filter(|step| {
                    !matches!(
                        step.descriptor,
                        ReviewedMigrationStepDescriptor::FieldEncryptionBackfill { .. }
                    )
                })
                .map(|step| &step.sql),
        );
        for sql in sql {
            dropped
                .add_statement(sql)
                .map_err(refusal_before_maintenance)?;
        }
        let rebuilds_read_views = statements.iter().any(|statement| {
            statement.kind == DdlStatementKind::View
                && !crate::postgres::is_spatial_candidate_view_sql(&statement.sql)
        });
        if reviewed.is_some() && rebuilds_read_views {
            dropped.add_every_read_view();
        }
        // The engine drops the store of a retired last indexed projection.
        if !crate::postgres::external_projection::enabled(request.package.registry()) {
            for sql in crate::postgres::external_projection::uninstall_statements() {
                dropped
                    .add_statement(&sql)
                    .map_err(refusal_before_maintenance)?;
            }
        }
    }
    dropped
        .refuse_outside_dependents(connection.client_for_activation_inspection())
        .await
        .map_err(refusal_before_maintenance)
}

/// Refuse the open Proposals and existing records activation cannot carry, and
/// count what it does to the Proposals it lets through.
async fn refuse_open_work_and_stored_records(
    connection: &mut VerifiedPackageApplyConnection,
    request: &ApplyVerifiedPackageRequest<'_>,
    current: &ExpectedRegistryIdentity,
    predecessor: Option<&CompiledRegistryMigrationBaseline>,
    resumes: bool,
) -> Result<Vec<OpenProposalImpact>> {
    let open_proposals = guard_open_proposals_reading_targets(connection, request, current)
        .await
        .map_err(guard_refusal)?;
    if let Some(predecessor) =
        predecessor.filter(|_| counts_stored_records(request.package, resumes))
    {
        let violations: Vec<FieldRuleImpact> =
            inspect_field_rule_impacts(connection, request, predecessor)
                .await?
                .into_iter()
                .filter(|impact| impact.violating_rows.is_some_and(|count| count > 0))
                .collect();
        if !violations.is_empty() {
            return Err(MigrationError::FieldRuleViolations(violations));
        }
        let violations: Vec<ConstraintImpact> =
            inspect_constraint_impacts(connection, request, predecessor, true)
                .await?
                .into_iter()
                .filter(|impact| impact.violating_rows.is_some_and(|count| count > 0))
                .collect();
        if !violations.is_empty() {
            return Err(MigrationError::ConstraintViolations(violations));
        }
        // A reviewed step may be what changes the hierarchy. `plan` judges it for
        // every package.
        if !runs_reviewed_steps(request.package) {
            plan_hierarchy_fills(connection, request).await?;
        }
    }
    Ok(open_proposals)
}

/// The hierarchy closure tables activation fills from existing records, with
/// their size. Refuses records that form a cycle or a tree that is too deep.
async fn plan_hierarchy_fills(
    connection: &mut VerifiedPackageApplyConnection,
    request: &ApplyVerifiedPackageRequest<'_>,
) -> Result<Vec<PlannedHierarchyFill>> {
    let registry = request.package.registry();
    let Some(predecessor) = request
        .package
        .manifest()
        .migration_plan
        .prior_baseline
        .as_ref()
    else {
        return Ok(Vec::new());
    };
    let entities_to_fill = crate::postgres::hierarchy_fill_entities(predecessor, registry);
    if entities_to_fill.is_empty() {
        return Ok(Vec::new());
    }
    let transaction = connection
        .activation_guard_transaction()
        .await
        .map_err(refusal_before_maintenance)?;
    let checks =
        crate::postgres::check_existing_hierarchies_in(&transaction, registry, &entities_to_fill)
            .await;
    let _ = transaction.rollback().await;
    Ok(checks
        .map_err(refusal_before_maintenance)?
        .into_iter()
        .map(|(entity_id, closure_rows)| PlannedHierarchyFill {
            entity_id,
            closure_rows,
        })
        .collect())
}

/// Record and answer a refusal of the activation's begin transaction, or of
/// its rehearsal. Both rolled back.
async fn refuse_begin<T>(
    connection: VerifiedPackageApplyConnection,
    attempt: ActivationAttempt,
    target: &ExpectedRegistryIdentity,
    refused: MigrationError,
) -> Result<T> {
    if matches!(
        &refused,
        MigrationError::RetainedLocalHooks(_)
            | MigrationError::RetainedHookBindings(_)
            | MigrationError::ConflictingImportRuns
    ) {
        // This guard is read-only and rolled its transaction back. No
        // maintenance target or ledger entry was written.
        let answered = attempt.respond("refused").await;
        let _ = connection.release().await;
        answered.map_err(|_| MigrationError::ActivationRefusalAuditIncomplete)?;
        return Err(refused);
    }
    refuse_and_release(connection, attempt, target, refused).await
}

/// What the activation does to the open import runs. A first activation has
/// none.
async fn open_import_runs(
    connection: &VerifiedPackageApplyConnection,
    request: &ApplyVerifiedPackageRequest<'_>,
    current: Option<&ExpectedRegistryIdentity>,
) -> Result<OpenImportRunImpact> {
    if current.is_none() {
        return Ok(OpenImportRunImpact::default());
    }
    crate::ingestion_store::open_run_impact(
        connection.client_for_activation_inspection(),
        request.package.registry(),
        request.package.package_digest(),
    )
    .await
    .map_err(|_| MigrationError::ApplyFailed)
}

/// Run the checks apply's successor or initial begin makes, in the order
/// apply makes them, in transactions that roll back, and answer what the
/// activation would do to open submitted Proposals.
async fn rehearse_begin(
    connection: &mut VerifiedPackageApplyConnection,
    request: &ApplyVerifiedPackageRequest<'_>,
    current: Option<&ExpectedRegistryIdentity>,
    target: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
    catalog_check: Option<SuccessorCatalogCheck<'_>>,
    retired_runtime_role: Option<&SqlIdentifier>,
) -> Result<Vec<OpenProposalImpact>> {
    let role_change = matches!(request.precondition, ApplyPrecondition::RoleChange { .. });
    let Some(current) = current else {
        return connection
            .rehearse_initial_package(target, ledger, request.roles.runtime)
            .await
            .map(|()| Vec::new())
            .map_err(|error| named_refusal(error).unwrap_or(MigrationError::ApplyFailed));
    };
    refuse_outside_dependents(connection, request, retired_runtime_role).await?;
    // The guard reads current Proposal state before successor maintenance.
    let open_proposals = if role_change {
        role_change_proposal_impacts(
            connection.client_for_activation_inspection(),
            request,
            current,
        )
        .await
        .map_err(guard_refusal)?
    } else {
        guard_open_proposals(
            connection.client_for_activation_inspection(),
            request,
            current,
            RecordReads::LeftOut,
        )
        .await
        .map_err(guard_refusal)?
    };
    connection
        .rehearse_successor_package(
            request.package.registry(),
            request.active_model_baseline().as_deref(),
            current,
            target,
            ledger,
            request.event_destination_compatibility_inventory,
            catalog_check,
        )
        .await
        .map_err(activation_begin_refusal)?;
    Ok(open_proposals)
}

/// Run [`guard_open_proposals`] with the target records activation reads, in
/// a transaction that is rolled back. Reading them locks the record tables,
/// which costs no caller anything here: apply already holds the registry lock.
async fn guard_open_proposals_reading_targets(
    connection: &mut VerifiedPackageApplyConnection,
    request: &ApplyVerifiedPackageRequest<'_>,
    current: &ExpectedRegistryIdentity,
) -> crate::proposal_retention::Result<Vec<OpenProposalImpact>> {
    use crate::proposal_retention::ProposalRetentionError;
    let transaction = connection
        .activation_guard_transaction()
        .await
        .map_err(|_| ProposalRetentionError::Unavailable)?;
    let guarded = guard_open_proposals(&transaction, request, current, RecordReads::Included).await;
    transaction
        .rollback()
        .await
        .map_err(|_| ProposalRetentionError::Unavailable)?;
    guarded
}

/// The Record types the reviewed migration rewrites, none without one.
pub(crate) fn rewritten_record_types(package: &VerifiedPackage) -> BTreeSet<String> {
    package
        .reviewed_migration_plan()
        .map(ValidatedReviewedMigrationPlan::rewritten_record_types)
        .unwrap_or_default()
}

/// The record tables the reviewed migration rewrites, by qualified name.
fn rewritten_physical_tables(request: &ApplyVerifiedPackageRequest<'_>) -> BTreeSet<String> {
    let registry = request.package.registry();
    let Some(plan) = request.package.reviewed_migration_plan() else {
        return BTreeSet::new();
    };
    let mut entities = plan.rewritten_record_types();
    for migration in plan.migrations() {
        for step in &migration.steps {
            if let crate::migration_plan::ReviewedMigrationStepDescriptor::FieldEncryptionBackfill {
                entity_id,
                ..
            } = &step.descriptor
            {
                entities.insert(entity_id.clone());
            }
        }
    }
    entities
        .into_iter()
        .filter_map(|entity_id| {
            registry
                .entities()
                .get(&entity_id)
                .map(|entity| format!("registry_data.{}", entity.physical_table))
        })
        .collect()
}

/// Run the Proposal activation guard, then count what the activation does to
/// the open submitted Proposals it lets through.
async fn guard_open_proposals(
    client: &impl tokio_postgres::GenericClient,
    request: &ApplyVerifiedPackageRequest<'_>,
    current: &ExpectedRegistryIdentity,
    reads: RecordReads,
) -> crate::proposal_retention::Result<Vec<OpenProposalImpact>> {
    use crate::proposal_retention::{
        guard_open_work, lift_target_row_security, open_work_statements,
    };
    let candidate = request.package.registry();
    let predecessor = request.verified_predecessor.map(Into::into);
    let plan = request.package.reviewed_migration_plan();
    let statements = open_work_statements(plan, candidate);
    let rewritten = rewritten_record_types(request.package);
    if reads == RecordReads::Included {
        lift_target_row_security(client, candidate, predecessor, &statements).await?;
    }
    guard_open_work(
        client,
        candidate,
        predecessor,
        request.event_destinations,
        &statements,
        reads,
        &rewritten,
    )
    .await?;
    open_proposal_impacts_reading(
        client,
        candidate,
        predecessor,
        current,
        &statements,
        reads,
        &rewritten,
    )
    .await
}

/// Count what activating the same package again, as a role change does, does
/// to open submitted Proposals. It changes no Action and reads no target
/// Record, and it blocks only submissions this release cannot evaluate.
async fn role_change_proposal_impacts(
    client: &impl tokio_postgres::GenericClient,
    request: &ApplyVerifiedPackageRequest<'_>,
    current: &ExpectedRegistryIdentity,
) -> crate::proposal_retention::Result<Vec<OpenProposalImpact>> {
    open_proposal_impacts_reading(
        client,
        request.package.registry(),
        request.active_model_baseline().as_deref().map(Into::into),
        current,
        &crate::proposal_retention::OpenWorkStatements::new(),
        RecordReads::LeftOut,
        &std::collections::BTreeSet::new(),
    )
    .await
}

/// Collect every Record field rule (`requiredWhen` / `allowedWhen`) that is
/// newly added or changed between `predecessor` and `candidate` (#3523 D12).
pub fn new_or_changed_field_rules(
    candidate: &crate::CompiledRegistry,
    predecessor: &CompiledRegistryMigrationBaseline,
) -> Result<Vec<FieldRulePlanEntry>> {
    let mut entries = Vec::new();
    for (entity_id, entity) in candidate.entities() {
        let prev_entity = predecessor.entities.get(entity_id);
        let api_names: BTreeMap<&str, &str> = entity
            .stored_fields
            .iter()
            .map(|sf| (sf.logical.id.as_str(), sf.logical.api_name.as_str()))
            .collect();
        let field_name = |id: &str| api_names.get(id).copied().unwrap_or(id).to_owned();
        for (field_id, field) in &entity.fields {
            let prev_field = prev_entity.and_then(|pe| pe.fields.get(field_id));
            let api_name = field_name(field_id);
            for (kind, required_when, prev_rule, cand_rule) in [
                (
                    "required-when",
                    true,
                    prev_field.and_then(|f| f.required_when.as_ref()),
                    field.required_when.as_ref(),
                ),
                (
                    "allowed-when",
                    false,
                    prev_field.and_then(|f| f.allowed_when.as_ref()),
                    field.allowed_when.as_ref(),
                ),
            ] {
                let Some(expr) = cand_rule else {
                    continue;
                };
                if prev_rule == Some(expr) {
                    continue;
                }
                let check_sql =
                    crate::generated_ddl::field_rule_check_sql(entity, field, required_when, expr)
                        .map_err(|_| MigrationError::PackageBinding)?;
                let violation_filter = crate::predicate::sql::render_field_rule_violation_filter(
                    expr,
                    &api_name,
                    required_when,
                    &field_name,
                );
                let rule_id = crate::predicate::field_rule_id(field_id, kind);
                let constraint_name =
                    crate::predicate::field_rule_constraint_name(entity_id, field_id, kind);
                entries.push(FieldRulePlanEntry {
                    entity_id: entity_id.clone(),
                    table: entity.physical_table.clone(),
                    field_id: field_id.clone(),
                    api_name: api_name.clone(),
                    kind: kind.to_owned(),
                    rule_id,
                    constraint_name,
                    check_sql,
                    violation_filter,
                });
            }
        }
    }
    Ok(entries)
}

/// The columns one field rule reads from the predecessor table, as a `SELECT`
/// list under the candidate's names. A field the package adds has no column
/// yet and arrives empty in every stored Record, so it reads as NULL. `None`
/// when a reviewed step decides what the rule will read: it converts one of the
/// columns, or fills a new one with `steps_first`.
fn field_rule_projection(
    previous: &crate::model::CompiledEntity,
    candidate: &crate::model::CompiledEntity,
    read: &std::collections::BTreeSet<String>,
    steps_first: bool,
) -> Option<String> {
    read.iter()
        .map(|id| {
            let field = &candidate.fields[id];
            let column = crate::generated_ddl::quote_identifier(&field.physical_name);
            let Some(prior) = previous.fields.get(id) else {
                let cast = crate::predicate::sql::postgres_cast(&field.field_type);
                return (!steps_first).then(|| format!("NULL::{cast} AS {column}"));
            };
            let same_column = prior.physical_name == field.physical_name
                && (prior.field_type == field.field_type
                    || field.field_type.admits_every_value_of(&prior.field_type))
                && prior.encryption.is_some() == field.encryption.is_some();
            same_column.then_some(column)
        })
        .collect::<Option<Vec<_>>>()
        .map(|columns| columns.join(", "))
}

/// Inspect existing rows for every new or changed conditional field rule inside
/// a rolled-back transaction with row-level security lifted on the inspected
/// predecessor tables.
async fn inspect_field_rule_impacts(
    connection: &mut VerifiedPackageApplyConnection,
    request: &ApplyVerifiedPackageRequest<'_>,
    predecessor: &CompiledRegistryMigrationBaseline,
) -> Result<Vec<FieldRuleImpact>> {
    let candidate = request.package.registry();
    let mut entries = new_or_changed_field_rules(candidate, predecessor)?;
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    // What each rule reads from the predecessor table, or `None` when its rows
    // cannot be counted. PostgreSQL adds the rule before any reviewed step.
    let mut projections = Vec::with_capacity(entries.len());
    for entry in &mut entries {
        let cand_entity = &candidate.entities()[&entry.entity_id];
        let cand_field = &cand_entity.fields[&entry.field_id];
        let rule_expr = if entry.kind == "required-when" {
            cand_field.required_when.as_ref()
        } else {
            cand_field.allowed_when.as_ref()
        };
        let mut read = rule_expr
            .map(registry_platform_predicate::PredicateExpr::subjects)
            .unwrap_or_default();
        read.insert(entry.field_id.clone());
        let prev_entity = predecessor.entities.get(&entry.entity_id);
        // Staff look for the Records through the active package, which refuses
        // a `$filter` naming a field it does not declare.
        if !prev_entity
            .is_some_and(|previous| read.iter().all(|id| previous.fields.contains_key(id)))
        {
            entry.violation_filter = None;
        }
        let projection = prev_entity
            .and_then(|previous| field_rule_projection(previous, cand_entity, &read, false));
        projections.push(projection);
    }

    let queries = entries
        .iter()
        .zip(projections)
        .map(|(entry, projection)| {
            let projection = projection?;
            let table = &predecessor.entities[&entry.entity_id].physical_table;
            Some(StoredRowCount {
                sql: crate::generated_ddl::row_violation_count_sql(
                    &entry.check_sql,
                    &stored_rows_sql(table, &projection),
                ),
                table: table.clone(),
            })
        })
        .collect::<Vec<_>>();
    let counts = count_stored_rows(connection, &[], &queries).await?;
    Ok(entries
        .into_iter()
        .zip(counts)
        .map(|(entry, violating_rows)| FieldRuleImpact {
            record_type: entry.entity_id,
            field: entry.field_id,
            api_name: entry.api_name,
            kind: entry.kind,
            rule_id: entry.rule_id,
            constraint_name: entry.constraint_name,
            violating_rows,
            violation_filter: entry.violation_filter,
        })
        .collect())
}

/// Inspect existing rows for every new or changed constraint and field pattern
/// of a Record type the predecessor has, or with `refusals_only` for those that
/// refuse an apply. A new Record type holds no rows.
async fn inspect_constraint_impacts(
    connection: &mut VerifiedPackageApplyConnection,
    request: &ApplyVerifiedPackageRequest<'_>,
    predecessor: &CompiledRegistryMigrationBaseline,
    refusals_only: bool,
) -> Result<Vec<ConstraintImpact>> {
    use crate::generated_ddl::{
        constraint_fields, constraint_violation_count_sql, field_pattern_check_sql,
        field_pattern_constraint_name, row_violation_count_sql,
    };

    let candidate = request.package.registry();
    let mut impacts = Vec::new();
    let mut queries = Vec::new();
    let mut patterns = Vec::new();
    for (entity_id, entity) in candidate.entities() {
        let previous = predecessor.entities.get(entity_id);
        patterns.extend(entity.fields.iter().filter_map(|(field_id, field)| {
            let pattern = field.pattern.as_deref()?;
            let prior = previous.and_then(|previous| previous.fields.get(field_id));
            (prior.and_then(|prior| prior.pattern.as_deref()) != Some(pattern)).then_some((
                entity_id.as_str(),
                field_id.as_str(),
                pattern,
            ))
        }));
        let Some(previous) = previous else {
            continue;
        };
        let stored = |read: &std::collections::BTreeSet<String>, refuses_apply: bool| {
            field_rule_projection(previous, entity, read, !refuses_apply)
                .map(|projection| stored_rows_sql(&previous.physical_table, &projection))
        };
        for (constraint_id, constraint) in &entity.constraints {
            if previous.constraints.get(constraint_id) == Some(constraint) {
                continue;
            }
            let refuses_apply = runs_before_reviewed_steps(
                request.package,
                &format!("entity.{entity_id}.constraint.{constraint_id}"),
            );
            if refusals_only && !refuses_apply {
                continue;
            }
            queries.push(
                stored(&constraint_fields(entity, constraint), refuses_apply).map(|stored| {
                    StoredRowCount {
                        sql: constraint_violation_count_sql(entity, constraint, &stored),
                        table: previous.physical_table.clone(),
                    }
                }),
            );
            impacts.push(ConstraintImpact {
                record_type: entity_id.clone(),
                constraint: constraint_id.clone(),
                kind: constraint.kind().to_owned(),
                constraint_name: candidate.physical_names().entities[entity_id].constraints
                    [constraint_id]
                    .clone(),
                violating_rows: None,
                refuses_apply,
            });
        }
        for (field_id, field) in &entity.fields {
            let Some(pattern) = field.pattern.as_deref() else {
                continue;
            };
            let prior = previous.fields.get(field_id);
            if prior.and_then(|prior| prior.pattern.as_deref()) == Some(pattern) {
                continue;
            }
            let refuses_apply = runs_before_reviewed_steps(
                request.package,
                &format!("entity.{entity_id}.field.{field_id}.pattern"),
            );
            if refusals_only && !refuses_apply {
                continue;
            }
            let read = std::collections::BTreeSet::from([field_id.clone()]);
            queries.push(stored(&read, refuses_apply).map(|stored| StoredRowCount {
                sql: row_violation_count_sql(&field_pattern_check_sql(field, pattern), &stored),
                table: previous.physical_table.clone(),
            }));
            impacts.push(ConstraintImpact {
                record_type: entity_id.clone(),
                constraint: crate::predicate::field_rule_id(field_id, "pattern"),
                kind: "pattern".to_owned(),
                constraint_name: field_pattern_constraint_name(entity_id, field_id),
                violating_rows: None,
                refuses_apply,
            });
        }
    }
    let counts = count_stored_rows(connection, &patterns, &queries).await?;
    for (impact, count) in impacts.iter_mut().zip(counts) {
        impact.violating_rows = count;
    }
    Ok(impacts)
}

/// One count over the stored rows of a predecessor table.
struct StoredRowCount {
    sql: String,
    table: String,
}

/// The stored rows of a predecessor table, with the engine columns a
/// constraint reads.
fn stored_rows_sql(table: &str, projection: &str) -> String {
    format!(
        "SELECT record_id, record_lifecycle, {projection} FROM registry_data.{}",
        crate::generated_ddl::quote_identifier(table)
    )
}

/// Run the counts inside rolled-back transactions with row-level security
/// lifted on the counted predecessor table. `None` stays uncounted. Each
/// pattern, given with its Record type and field, is first tried on an empty
/// text, because no stored row may reach it.
async fn count_stored_rows(
    connection: &mut VerifiedPackageApplyConnection,
    patterns: &[(&str, &str, &str)],
    queries: &[Option<StoredRowCount>],
) -> Result<Vec<Option<u64>>> {
    if !patterns.is_empty() {
        let transaction = connection
            .activation_guard_transaction()
            .await
            .map_err(refusal_before_maintenance)?;
        for (entity, field, pattern) in patterns {
            transaction
                .query_one("SELECT '' ~ $1::text", &[pattern])
                .await
                .map_err(|error| {
                    match crate::postgres::map_pattern_database_error(error, Some((entity, field)))
                    {
                        crate::postgres::PostgresKernelError::FieldPatternSyntax {
                            entity_id,
                            field_id,
                        } => MigrationError::FieldPatternSyntaxRefused {
                            entity_id,
                            field_id,
                        },
                        error => count_refusal(error),
                    }
                })?;
        }
        transaction
            .rollback()
            .await
            .map_err(|error| refusal_before_maintenance(error.into()))?;
    }
    let mut counts = vec![None; queries.len()];
    // One transaction for each table: a session that reads several tables
    // then never waits for one table while the count waits for another.
    let tables: std::collections::BTreeSet<&String> =
        queries.iter().flatten().map(|query| &query.table).collect();
    for table in tables {
        let transaction = connection
            .activation_guard_transaction()
            .await
            .map_err(refusal_before_maintenance)?;
        // Lift FORCE ROW LEVEL SECURITY on the counted table, so that it
        // cannot hide a record. The change needs this lock, and taking it
        // first keeps the reason when another session holds the table.
        transaction
            .batch_execute(&format!(
                "LOCK TABLE registry_data.{} IN ACCESS EXCLUSIVE MODE",
                crate::generated_ddl::quote_identifier(table)
            ))
            .await
            .map_err(count_statement_refusal)?;
        crate::postgres::set_force_row_security(&transaction, std::slice::from_ref(table), false)
            .await
            .map_err(count_refusal)?;
        for (query, count) in queries.iter().zip(&mut counts) {
            let Some(query) = query.as_ref().filter(|query| query.table == *table) else {
                continue;
            };
            let rows: i64 = transaction
                .query_one(&query.sql, &[])
                .await
                .map_err(count_statement_refusal)?
                .get(0);
            *count = Some(u64::try_from(rows).unwrap_or(0));
        }
        transaction
            .rollback()
            .await
            .map_err(|error| refusal_before_maintenance(error.into()))?;
    }
    Ok(counts)
}

fn count_statement_refusal(error: tokio_postgres::Error) -> MigrationError {
    count_refusal(crate::postgres::PostgresKernelError::from_statement_error(
        &error,
    ))
}

/// The refusal of a failed count, which rolled back before maintenance began.
fn count_refusal(error: crate::postgres::PostgresKernelError) -> MigrationError {
    match error {
        crate::postgres::PostgresKernelError::Statement(failure) => {
            MigrationError::StoredRecordCountStopped(failure)
        }
        error => refusal_before_maintenance(error),
    }
}

/// The named refusal of the Proposal activation guard.
fn guard_refusal(error: crate::proposal_retention::ProposalRetentionError) -> MigrationError {
    use crate::proposal_retention::ProposalRetentionError;
    match error {
        ProposalRetentionError::ActiveProposalRecoveryUnavailable(stranded) => {
            MigrationError::ActiveProposalRecoveryUnavailable(stranded)
        }
        ProposalRetentionError::BlockedEventDestinationUnavailable(actions) => {
            MigrationError::BlockedProposalEventDestinationUnavailable(actions)
        }
        _ => MigrationError::ApplyFailed,
    }
}

fn activation_begin_refusal(error: crate::postgres::PostgresKernelError) -> MigrationError {
    use crate::postgres::PostgresKernelError;

    match error {
        PostgresKernelError::HistoryCoverageIncomplete => MigrationError::HistoryCoverage,
        PostgresKernelError::RetainedLocalHooks(retained) => {
            MigrationError::RetainedLocalHooks(retained)
        }
        PostgresKernelError::RetainedHookBindings(retained) => {
            MigrationError::RetainedHookBindings(retained)
        }
        PostgresKernelError::ConflictingImportRuns => MigrationError::ConflictingImportRuns,
        PostgresKernelError::SchemaFingerprintMismatch { declared, measured } => {
            MigrationError::SchemaFingerprintMismatch { declared, measured }
        }
        error => named_refusal(error).unwrap_or(MigrationError::ApplyFailed),
    }
}

/// The keyed hash the ledger records for an operator reference, scoped to one
/// activation so the same reference never links two activations.
fn operator_reference_hash(
    audit: &RegistryAudit,
    activation_id: uuid::Uuid,
    reference: &str,
) -> Result<String> {
    audit
        .profile()
        .key_hasher()
        .audit_reference_hash(
            "breg-activation-operator-reference-v1",
            &activation_id.to_string(),
            reference,
        )
        .map_err(|_| MigrationError::OperatorReference)
}

/// Refuse a split-role runtime role that could write the activation ledger
/// or the registry state, before the registry enters maintenance, by the one
/// fix that removes the finding.
async fn refuse_runtime_write_authority(
    connection: &mut VerifiedPackageApplyConnection,
    roles: ApplyRoles<'_>,
) -> Result<()> {
    if RoleMode::from_roles(roles.migration, roles.runtime) == RoleMode::Single {
        return Ok(());
    }
    match connection
        .runtime_write_authority(roles.migration, roles.runtime)
        .await
    {
        Ok(None) => Ok(()),
        Ok(Some(finding)) => Err(MigrationError::RuntimeWriteAuthority(finding)),
        Err(error) => Err(refusal_before_maintenance(error)),
    }
}

/// Answer the activation's audit request with its applied outcome and the
/// open work it blocked, append the entries of the import work it ended, then
/// release the lock. The activation stands either way; a refused entry is reported so
/// the operator knows the audit trail is missing records, and the lock is
/// still released.
async fn finish_activation(
    connection: VerifiedPackageApplyConnection,
    audit: &RegistryAudit,
    mut attempt: ActivationAttempt,
    settled: crate::postgres::SettledOpenWork,
    target: ExpectedRegistryIdentity,
) -> Result<(ExpectedRegistryIdentity, BlockedOpenWork)> {
    attempt.record["blockedOpenWork"] = json!(settled.blocked);
    let answered = attempt.respond("applied").await;
    let appended = audit.append_all(settled.import_entries).await;
    connection
        .release()
        .await
        .map_err(|_| MigrationError::ApplyFailed)?;
    if answered.is_err() || appended.is_err() {
        return Err(MigrationError::ActivationAuditIncomplete);
    }
    Ok((target, settled.blocked))
}

/// Answer an apply that found the database at the target. It records no
/// activation. Its audit request and response have a correlation of their
/// own and name the active activation, so they complete no earlier entry.
async fn record_unchanged(
    connection: &VerifiedPackageApplyConnection,
    request: &ApplyVerifiedPackageRequest<'_>,
    current: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
) -> Result<UnchangedActivation> {
    let activated_at = connection
        .client_for_activation_inspection()
        .query_one(
            "SELECT to_char(applied_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM registry_internal.registry_migrations
             WHERE activation_id = $1::text::uuid",
            &[&current.activation_id],
        )
        .await
        .and_then(|row| row.try_get(0))
        .map_err(|_| MigrationError::DatabaseUnavailable)?;
    let audit = request
        .audit
        .as_ref()
        .ok_or(MigrationError::ActivationAuditUnavailable)?;
    let record = json!({
        "operationId": ACTIVATION_AUDIT_OPERATION_ID,
        "activeActivationId": current.activation_id,
        "packageDigest": current.package_digest,
        "registryRevision": ledger.registry_revision,
        "databaseId": request.deployment.database_id(),
        "environment": request.deployment.environment(),
        "posture": ledger.posture.as_str(),
        "instanceId": request.deployment.instance_id(),
        "roleMode": ledger.role_mode.as_str(),
        "operatorReference": ledger.operator_reference_hash,
    });
    ActivationAttempt::open(audit, ledger.activation_id.to_string(), record)
        .await?
        .respond("unchanged")
        .await
        .map_err(|_| MigrationError::UnchangedAuditIncomplete)?;
    Ok(UnchangedActivation {
        identity: current.clone(),
        activated_at,
    })
}

/// One activation's audit request, accepted before the activation changes
/// any state and answered once the durable state shows how it ended.
///
/// Threat: an activation the audit trail does not account for. The audit
/// journal is a file, so no entry can share the activation's transaction.
/// Enforcement: the request entry is accepted before the first activation
/// write, and a refused request refuses the activation; the response follows
/// the commit (`applied`), a verified refusal before maintenance (`refused`),
/// or durable state that shows the target did not become active or that
/// maintenance failed (`failed`). An attempt whose end
/// the durable state cannot show is answered `unfinished` when its handle is
/// dropped.
struct ActivationAttempt {
    request: AuditRequest,
    record: Value,
}

/// What an activation starts with, beside its identities.
struct ActivationTerms<'a> {
    /// How much open work it may block.
    accepted_blocks: u64,
    /// The row policies it is for, by name.
    repaired_row_policies: &'a [String],
    /// What the answer rests on when no person was present.
    unattended: Option<Value>,
}

/// The largest integer the canonical audit entry carries exactly. An operator
/// may accept any `u64`, and a larger one would refuse the entry.
const MAX_AUDIT_INTEGER: u64 = (1 << 53) - 1;

impl ActivationAttempt {
    /// Records identities, the plan shape, the role mode, the keyed operator
    /// reference, and the terms of the activation; no package, catalog, or
    /// record value. Request and response share the activation id as their
    /// correlation.
    async fn begin(
        audit: &RegistryAudit,
        deployment: ActivationDeployment<'_>,
        prior: Option<&ExpectedRegistryIdentity>,
        target: &ExpectedRegistryIdentity,
        ledger: &MigrationLedgerEntry,
        terms: ActivationTerms<'_>,
    ) -> Result<Self> {
        let mut record = json!({
            "operationId": ACTIVATION_AUDIT_OPERATION_ID,
            "activationId": target.activation_id,
            "priorActivationId": prior.map(|prior| &prior.activation_id),
            "packageDigest": target.package_digest,
            "predecessorPackageDigest": ledger.predecessor_package_digest,
            "registryRevision": ledger.registry_revision,
            "planKind": ledger.plan_kind.as_str(),
            "databaseId": deployment.database_id(),
            "environment": deployment.environment(),
            "posture": ledger.posture.as_str(),
            "instanceId": deployment.instance_id(),
            "roleMode": ledger.role_mode.as_str(),
            "operatorReference": ledger.operator_reference_hash,
            "acceptedBlocks": terms.accepted_blocks.min(MAX_AUDIT_INTEGER),
        });
        if !terms.repaired_row_policies.is_empty() {
            record["repairedRowPolicies"] = json!(terms.repaired_row_policies);
        }
        if let Some(unattended) = terms.unattended {
            record["unattended"] = unattended;
        }
        Self::open(audit, target.activation_id.clone(), record).await
    }

    async fn open(audit: &RegistryAudit, correlation: String, record: Value) -> Result<Self> {
        let request = audit
            .begin(
                AuditEntry::request(
                    ACTIVATION_AUDIT_SCHEMA,
                    correlation,
                    outcome_record(&record, "attempt", "started"),
                ),
                outcome_record(&record, "terminal", "unfinished"),
            )
            .await
            .map_err(|_| MigrationError::ActivationAuditUnavailable)?;
        Ok(Self { request, record })
    }

    async fn respond(mut self, outcome: &'static str) -> Result<()> {
        let record = outcome_record(&self.record, "terminal", outcome);
        self.request
            .respond(record)
            .await
            .map_err(|_| MigrationError::ActivationAuditIncomplete)
    }

    /// The activation already failed, so a refused entry is only logged;
    /// the dropped handle then writes its `unfinished` outcome instead.
    async fn respond_failed(self) {
        if self.respond("failed").await.is_err() {
            tracing::error!("the failed activation's response audit entry was not recorded");
        }
    }
}

fn outcome_record(record: &Value, phase: &'static str, outcome: &'static str) -> Value {
    let mut record = record.clone();
    record["phase"] = phase.into();
    record["outcome"] = outcome.into();
    record
}

/// Answer the audit request of an activation that returned an error:
/// `failed` when the durable state shows maintenance failed, or the target
/// is not active and no longer applying, or no registry state exists;
/// otherwise the dropped handle answers `unfinished`. A failed initial
/// activation leaves the state row naming its own target, so the failed
/// status alone decides it. An error does not prove the transaction rolled
/// back, so the durable state decides.
async fn answer_unlanded(
    connection: &mut VerifiedPackageApplyConnection,
    attempt: ActivationAttempt,
    target: &ExpectedRegistryIdentity,
) {
    let failed = match connection.maintenance_snapshot().await {
        Ok(snapshot) => {
            snapshot.maintenance_status == "failed"
                || (snapshot.identity.activation_id != target.activation_id
                    && snapshot.maintenance_status != "applying")
        }
        Err(crate::postgres::PostgresKernelError::RegistryUnavailable) => true,
        Err(_) => false,
    };
    if failed {
        attempt.respond_failed().await;
    }
}

/// Refuse an activation after its audit request was accepted but before it
/// pinned a failed target: answer the request as the durable state shows,
/// then release the lock.
async fn refuse_and_release<T>(
    mut connection: VerifiedPackageApplyConnection,
    attempt: ActivationAttempt,
    target: &ExpectedRegistryIdentity,
    refused: MigrationError,
) -> Result<T> {
    answer_unlanded(&mut connection, attempt, target).await;
    let _ = connection.release().await;
    Err(refused)
}

async fn fail_and_release<T>(
    mut connection: VerifiedPackageApplyConnection,
    attempt: ActivationAttempt,
    target: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
) -> Result<T> {
    let marked_failed = connection
        .mark_verified_package_failed(target, ledger)
        .await
        .is_ok();
    answer_unlanded(&mut connection, attempt, target).await;
    let released = connection.release().await.is_ok();
    let _ = (marked_failed, released);
    Err(MigrationError::ApplyFailed)
}

async fn fail_with_error_and_release<T>(
    connection: VerifiedPackageApplyConnection,
    attempt: ActivationAttempt,
    target: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
    error: crate::postgres::PostgresKernelError,
) -> Result<T> {
    let _: Result<()> = fail_and_release(connection, attempt, target, ledger).await;
    Err(match error {
        crate::postgres::PostgresKernelError::SchemaFingerprintMismatch { declared, measured } => {
            MigrationError::SchemaFingerprintMismatchAfterMaintenance { declared, measured }
        }
        crate::postgres::PostgresKernelError::FieldPatternSyntax {
            entity_id,
            field_id,
        } => MigrationError::FieldPatternSyntax {
            entity_id,
            field_id,
        },
        crate::postgres::PostgresKernelError::FieldPatternExistingRows {
            entity_id,
            field_id,
        } => MigrationError::FieldPatternExistingRows {
            entity_id,
            field_id,
        },
        crate::postgres::PostgresKernelError::MembershipDuplicateLiveRows { entity_id } => {
            MigrationError::MembershipDuplicateLiveRows { entity_id }
        }
        crate::postgres::PostgresKernelError::MembershipInvalidValidityWindow { entity_id } => {
            MigrationError::MembershipInvalidValidityWindow { entity_id }
        }
        crate::postgres::PostgresKernelError::HierarchyCycle { entity_id } => {
            MigrationError::HierarchyCycle { entity_id }
        }
        crate::postgres::PostgresKernelError::HierarchyTooDeep { entity_id } => {
            MigrationError::HierarchyTooDeep { entity_id }
        }
        crate::postgres::PostgresKernelError::FieldEncryptionBlindCollision {
            entity_id,
            record_ids,
        } => MigrationError::FieldEncryptionLookupCollision {
            entity_id,
            record_ids,
        },
        crate::postgres::PostgresKernelError::FieldEncryptionRetainedProposalSnapshots {
            entity_id,
            field_id,
        } => MigrationError::FieldEncryptionRetainedProposalSnapshots {
            entity_id,
            field_id,
        },
        crate::postgres::PostgresKernelError::BlindIndexReindexRowLimit {
            entity_id,
            step_id,
            row_count,
            maximum_total_rows,
        } => MigrationError::BlindIndexReindexRowLimit {
            entity_id,
            step_id,
            row_count,
            maximum_total_rows,
        },
        crate::postgres::PostgresKernelError::Statement(failure) => {
            MigrationError::StatementFailed(failure)
        }
        crate::postgres::PostgresKernelError::IndexInvalid { index, repair } => {
            MigrationError::IndexInvalid { index, repair }
        }
        crate::postgres::PostgresKernelError::PreparedIndexMismatch { index } => {
            MigrationError::PreparedIndexMismatch { index }
        }
        crate::postgres::PostgresKernelError::PreparationInProgress => {
            MigrationError::PreparationInProgress
        }
        crate::postgres::PostgresKernelError::IndexPreparationFailed {
            index,
            failure,
            refuses_duplicates,
        } => MigrationError::IndexPreparationFailed {
            index,
            failure,
            refuses_duplicates,
        },
        _ => MigrationError::ApplyFailed,
    })
}

/// Binds a reviewed plan's checksums, artifacts, and steps into `ledger`.
fn reviewed_ledger(
    package: &VerifiedPackage,
    current: &ExpectedRegistryIdentity,
    plan: &ValidatedReviewedMigrationPlan,
    ledger: &mut MigrationLedgerEntry,
) -> Result<()> {
    let manifest = package.manifest();
    if plan.migrations().is_empty()
        || manifest.migration_plan.prior_schema_fingerprint.as_deref()
            != Some(current.schema_fingerprint.as_str())
    {
        return Err(MigrationError::PackageBinding);
    }

    let mut statement_checksums = Vec::new();
    for migration in plan.migrations() {
        if migration.rehearsal_receipt.prior_package_digest != current.package_digest
            || migration.rehearsal_receipt.prior_schema_fingerprint != current.schema_fingerprint
            || migration.rehearsal_receipt.final_schema_fingerprint != manifest.schema_fingerprint
        {
            return Err(MigrationError::PackageBinding);
        }
        statement_checksums.extend(
            migration
                .pre_assertions
                .iter()
                .map(|assertion| assertion.sha256.clone()),
        );
    }
    statement_checksums.extend(
        manifest
            .migration_plan
            .statements
            .iter()
            .map(|statement| statement_checksum(&statement.sql)),
    );
    for migration in plan.migrations() {
        statement_checksums.extend(migration.steps.iter().map(|step| step.sha256.clone()));
    }
    for migration in plan.migrations() {
        statement_checksums.extend(
            migration
                .post_assertions
                .iter()
                .map(|assertion| assertion.sha256.clone()),
        );
    }

    let artifact_bindings = manifest
        .files
        .iter()
        .filter(|file| {
            matches!(
                file.role,
                PackageFileRole::ReviewedMigrationDescriptor
                    | PackageFileRole::ReviewedMigrationStepSql
                    | PackageFileRole::ReviewedMigrationAssertionSql
                    | PackageFileRole::MigrationRehearsalReceipt
                    | PackageFileRole::MigrationRehearsalFixture
            )
        })
        .map(|file| MigrationArtifactBinding {
            path: file.path.clone(),
            checksum: file.sha256.clone(),
        })
        .collect::<Vec<_>>();

    let mut steps = Vec::new();
    for (step_index, statement) in manifest.migration_plan.statements.iter().enumerate() {
        steps.push(MigrationLedgerStep {
            migration_ordinal: 0,
            step_ordinal: i32::try_from(step_index).map_err(|_| MigrationError::PackageBinding)?,
            step_id: format!("compiler-{step_index:04}"),
            kind: MigrationLedgerStepKind::CompilerDdl,
            checksum: statement_checksum(&statement.sql),
        });
    }
    for (migration_index, migration) in plan.migrations().iter().enumerate() {
        let migration_ordinal =
            i32::try_from(migration_index + 1).map_err(|_| MigrationError::PackageBinding)?;
        for (step_index, step) in migration.steps.iter().enumerate() {
            let (step_id, kind) = match &step.descriptor {
                ReviewedMigrationStepDescriptor::TransactionalSql { id, .. } => {
                    (id.clone(), MigrationLedgerStepKind::TransactionalSql)
                }
                ReviewedMigrationStepDescriptor::ChunkedBackfill { id, .. } => {
                    (id.clone(), MigrationLedgerStepKind::ChunkedBackfill)
                }
                ReviewedMigrationStepDescriptor::FieldEncryptionBackfill { id, .. } => {
                    (id.clone(), MigrationLedgerStepKind::FieldEncryptionBackfill)
                }
            };
            steps.push(MigrationLedgerStep {
                migration_ordinal,
                step_ordinal: i32::try_from(step_index)
                    .map_err(|_| MigrationError::PackageBinding)?,
                step_id,
                kind,
                checksum: step.sha256.clone(),
            });
        }
    }

    ledger.migration_kind = MigrationKind::Reviewed;
    ledger.statement_checksums = statement_checksums;
    ledger.artifact_bindings = artifact_bindings;
    ledger.steps = steps;
    ledger
        .validate_plan()
        .map_err(|_| MigrationError::PackageBinding)
}

fn bind_predecessor_baseline<'a>(
    target_baseline: Option<&'a CompiledRegistryMigrationBaseline>,
    verified_baseline: Option<&'a CompiledRegistryMigrationBaseline>,
) -> Result<Option<&'a CompiledRegistryMigrationBaseline>> {
    match (target_baseline, verified_baseline) {
        (Some(target), Some(verified)) => {
            if !predecessor_baselines_match(target, verified) {
                return Err(MigrationError::PackageBinding);
            }
            Ok(Some(verified))
        }
        (Some(target), None) => Ok(Some(target)),
        (None, Some(verified)) => Ok(Some(verified)),
        (None, None) => Ok(None),
    }
}

fn predecessor_baselines_match(
    target: &CompiledRegistryMigrationBaseline,
    verified: &CompiledRegistryMigrationBaseline,
) -> bool {
    target.package_digest == verified.package_digest
        && target.registry_id == verified.registry_id
        && target.registry_version == verified.registry_version
        && target.entities == verified.entities
        && target.physical_names == verified.physical_names
        && target.routes == verified.routes
        && target.access == verified.access
        && target.queries == verified.queries
        && target.actions == verified.actions
}

/// Whether an operator reference matches the shared `OperatorReference`
/// grammar (1 to 64 ASCII letters, digits, and `. _ : / # -`, starting with
/// a letter or a digit), the shape an activation or migration reconciliation
/// records a keyed hash of.
#[must_use]
pub fn operator_reference_is_well_formed(reference: &str) -> bool {
    OperatorReference::parse(reference).is_ok()
}

/// The binding paths an apply of this plan requires backup evidence for, in
/// plan order, so a caller that refuses evidence can name the exact set an
/// operator has to supply.
#[must_use]
pub fn required_backup_binding_paths(plan: &ValidatedReviewedMigrationPlan) -> Vec<&str> {
    plan.migrations()
        .iter()
        .filter_map(|migration| migration.descriptor.backup_binding_path.as_deref())
        .collect()
}

/// Pairs every required binding path with the supplied evidence that names
/// it, so the order evidence arrives in carries no meaning. The supplied
/// binding paths must be exactly the required set, each named once, and the
/// pairs keep the plan order of the requirement.
fn pair_backup_evidence<'a>(
    required: &[&'a str],
    evidence: &[DestructiveBackupEvidence<'a>],
) -> Result<Vec<&'a Path>> {
    if required.len() != evidence.len() {
        return Err(MigrationError::BackupEvidence);
    }
    let mut supplied = BTreeMap::new();
    for entry in evidence {
        if supplied
            .insert(entry.binding_path, entry.local_path)
            .is_some()
        {
            return Err(MigrationError::BackupEvidence);
        }
    }
    required
        .iter()
        .map(|binding_path| {
            supplied
                .remove(binding_path)
                .ok_or(MigrationError::BackupEvidence)
        })
        .collect()
}

/// Reads one bounded, closed backup binding document.
fn read_backup_binding(path: &Path) -> Result<ExternalBackupBinding> {
    if !path.is_absolute() {
        return Err(MigrationError::BackupEvidence);
    }
    let file = File::open(path).map_err(|_| MigrationError::BackupEvidence)?;
    let mut bytes = Vec::new();
    file.take(MAX_BACKUP_BINDING_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| MigrationError::BackupEvidence)?;
    if u64::try_from(bytes.len()).map_err(|_| MigrationError::BackupEvidence)?
        > MAX_BACKUP_BINDING_BYTES
    {
        return Err(MigrationError::BackupEvidence);
    }
    read_backup_binding_document(&path.display().to_string(), &bytes)
        .map_err(|report| MigrationError::BackupBindingDocument(Box::new(report)))
}

/// Checks one backup binding against the identity the database records as
/// active: the same database, the active package digest and schema
/// fingerprint, a bounded freshness window that has not elapsed, and an
/// absolute backup file.
fn check_backup_binding(
    binding: &ExternalBackupBinding,
    current: &ExpectedRegistryIdentity,
    now: OffsetDateTime,
) -> Result<()> {
    let created = OffsetDateTime::parse(&binding.created_at, &Rfc3339)
        .map_err(|_| MigrationError::BackupEvidence)?;
    let max_age =
        i64::try_from(binding.max_age_seconds).map_err(|_| MigrationError::BackupEvidence)?;
    if binding.database_id != current.database_id
        || binding.prior_package_digest != current.package_digest
        || binding.prior_schema_fingerprint != current.schema_fingerprint
        || !Path::new(&binding.backup_file).is_absolute()
        || binding.byte_length == 0
        || binding.max_age_seconds == 0
        || binding.max_age_seconds > MAX_BACKUP_AGE_SECONDS
        || created > now
        || (now - created).whole_seconds() > max_age
    {
        return Err(MigrationError::BackupEvidence);
    }
    Ok(())
}

async fn verify_destructive_backup_evidence(
    plan: Option<&ValidatedReviewedMigrationPlan>,
    current: Option<&ExpectedRegistryIdentity>,
    evidence: &[DestructiveBackupEvidence<'_>],
) -> Result<(Vec<File>, Vec<BackupReference>)> {
    let Some(plan) = plan else {
        return if evidence.is_empty() {
            Ok((Vec::new(), Vec::new()))
        } else {
            Err(MigrationError::BackupEvidence)
        };
    };
    let current = current.ok_or(MigrationError::PackageBinding)?;
    let required = required_backup_binding_paths(plan);
    let paired = pair_backup_evidence(&required, evidence)?;

    let mut retained = Vec::with_capacity(paired.len());
    let mut references = Vec::with_capacity(paired.len());
    for (binding_path, local_path) in required.into_iter().zip(paired) {
        let binding = read_backup_binding(local_path)?;
        check_backup_binding(&binding, current, OffsetDateTime::now_utc())?;
        references.push(BackupReference {
            binding_path: binding_path.to_owned(),
            backup_file: binding.backup_file.clone(),
            sha256: binding.sha256.clone(),
            byte_length: binding.byte_length,
            created_at: binding.created_at.clone(),
        });
        let path = PathBuf::from(&binding.backup_file);
        retained.push(
            tokio::task::spawn_blocking(move || open_bound_backup(path, &binding))
                .await
                .map_err(|_| MigrationError::BackupEvidence)??,
        );
    }
    Ok((retained, references))
}

#[cfg(unix)]
fn open_bound_backup(path: PathBuf, binding: &ExternalBackupBinding) -> Result<File> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use rustix::fs::{Mode, OFlags};

    let before = std::fs::symlink_metadata(&path).map_err(|_| MigrationError::BackupEvidence)?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(MigrationError::BackupEvidence);
    }
    let descriptor = rustix::fs::open(
        &path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| MigrationError::BackupEvidence)?;
    let file = File::from(descriptor);
    let opened = file
        .metadata()
        .map_err(|_| MigrationError::BackupEvidence)?;
    let after = std::fs::symlink_metadata(&path).map_err(|_| MigrationError::BackupEvidence)?;
    if !opened.is_file()
        || after.file_type().is_symlink()
        || !same_backup_file(&before, &opened)
        || !same_backup_file(&opened, &after)
        || opened.uid() != rustix::process::geteuid().as_raw()
        || opened.permissions().mode() & 0o7777 != 0o600
        || opened.nlink() != 1
        || opened.len() != binding.byte_length
    {
        return Err(MigrationError::BackupEvidence);
    }
    verify_backup_digest(file, binding)
}

#[cfg(unix)]
fn same_backup_file(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.len() == right.len()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
}

#[cfg(not(unix))]
fn open_bound_backup(_path: PathBuf, _binding: &ExternalBackupBinding) -> Result<File> {
    // The reviewed destructive path requires owner and link-count proofs that
    // this runtime currently obtains only from Unix descriptor metadata.
    Err(MigrationError::BackupEvidence)
}

fn verify_backup_digest(mut file: File, binding: &ExternalBackupBinding) -> Result<File> {
    let mut reader = (&mut file).take(binding.byte_length.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut read = 0_u64;
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|_| MigrationError::BackupEvidence)?;
        if count == 0 {
            break;
        }
        read = read
            .checked_add(u64::try_from(count).map_err(|_| MigrationError::BackupEvidence)?)
            .ok_or(MigrationError::BackupEvidence)?;
        hasher.update(&buffer[..count]);
    }
    let mut checksum = String::from("sha256:");
    for byte in hasher.finalize() {
        use std::fmt::Write as _;
        write!(&mut checksum, "{byte:02x}").expect("writing to a String cannot fail");
    }
    if read != binding.byte_length || checksum != binding.sha256 {
        return Err(MigrationError::BackupEvidence);
    }
    Ok(file)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use crate::model::{
        CompiledAccessInventory, CompiledActionInventory, CompiledQueryInventory,
        CompiledRouteInventory,
    };
    use crate::package::CompiledRegistryMigrationBaseline;
    use crate::physical_names::PhysicalNameInventory;

    use super::*;

    #[test]
    fn a_changed_catalog_is_adopted_with_the_release_that_built_the_active_package() {
        let finding = crate::postgres::SCHEMA_FINGERPRINT_FINDING;
        for grants_missing in [false, true] {
            let step = changed_catalog_step(finding, grants_missing);
            assert!(
                step.contains(
                    "un `bregctl instance-claim adopt` with the release that built the active package"
                ),
                "{step}"
            );
        }
    }

    fn person_registry(extra_fields: &str) -> crate::CompiledRegistry {
        let project = crate::contract::parse_project_json(
            format!(
                r#"{{
                  "apiVersion":"id.registrystack.org/formats/breg/project/v1",
                  "kind":"BRegProject",
                  "project":{{"id":"field-rule-counts","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://field-rules.example.test","timezone":"UTC"}},
                  "datasets":{{"people":{{}}}},
                  "recordTypes":{{"person":{{
                    "primaryDataset":"people","route":"people","mutationMode":"mutable","classification":"internal",
                    "fields":[{{"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"internal"}}{extra_fields}]
                  }}}},
                  "accessProfiles":{{"registrar":{{
                    "default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],
                    "permissions":{{"records":[{{
                      "recordType":"person","operations":["get"],"readableFields":["jurisdiction"],
                      "rowBoundaries":[{{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}}]
                    }}]}}
                  }}}}
                }}"#
            )
            .as_bytes(),
        )
        .expect("project parses");
        crate::compiler::compile_project(&project, &[], crate::compiler::CompileProfile::Authoring)
            .expect("project compiles")
    }

    #[test]
    fn only_a_package_without_reviewed_migrations_reads_its_new_fields_as_empty() {
        let previous = person_registry("");
        let candidate =
            person_registry(r#",{"id":"closed-on","type":"date","classification":"internal"}"#);
        let (previous, candidate) = (
            &previous.entities()["person"],
            &candidate.entities()["person"],
        );
        let column =
            |id: &str| crate::generated_ddl::quote_identifier(&candidate.fields[id].physical_name);
        let stored = std::collections::BTreeSet::from(["jurisdiction".to_owned()]);
        let added =
            std::collections::BTreeSet::from(["closed-on".to_owned(), "jurisdiction".to_owned()]);

        assert_eq!(
            field_rule_projection(previous, candidate, &added, false),
            Some(format!(
                "NULL::date AS {}, {}",
                column("closed-on"),
                column("jurisdiction")
            ))
        );
        assert_eq!(
            field_rule_projection(previous, candidate, &added, true),
            None,
            "a reviewed migration may fill the field it adds"
        );
        assert_eq!(
            field_rule_projection(previous, candidate, &stored, true),
            Some(column("jurisdiction"))
        );
    }

    #[test]
    fn activation_posture_mismatch_uses_the_platform_code() {
        assert_eq!(
            POSTURE_MISMATCH_CODE,
            "platform.activation.posture-mismatch"
        );
    }

    #[test]
    fn premaintenance_pool_failures_and_initial_invariants_keep_distinct_recovery() {
        use crate::postgres::PostgresKernelError;
        for error in [PostgresKernelError::Pool, PostgresKernelError::PoolBuild] {
            assert_eq!(
                refusal_before_maintenance(error),
                MigrationError::DatabaseUnavailable
            );
        }
        assert_eq!(
            initial_rehearsal_refusal(PostgresKernelError::CatalogInvariant(
                "initial activation requires empty registry tables",
            )),
            MigrationError::CatalogRefused("initial activation requires empty registry tables"),
        );
    }

    fn baseline(package_digest: &str, registry_id: &str) -> CompiledRegistryMigrationBaseline {
        CompiledRegistryMigrationBaseline {
            package_digest: package_digest.to_owned(),
            engine_features: crate::package::current_engine_features(),
            registry_id: registry_id.to_owned(),
            registry_version: "1".to_owned(),
            registry_revision: "ignored-descriptor-revision".to_owned(),
            entities: BTreeMap::new(),
            statistical_datasets: BTreeMap::new(),
            external_views: Default::default(),
            physical_names: PhysicalNameInventory {
                entities: BTreeMap::new(),
            },
            routes: CompiledRouteInventory { routes: Vec::new() },
            access: CompiledAccessInventory {
                entries: Vec::new(),
                mandate_checks: Vec::new(),
            },
            queries: CompiledQueryInventory {
                operations: Vec::new(),
            },
            actions: CompiledActionInventory::default(),
            recipients: Default::default(),
            generated_ddl_sha256: None,
            outdated_revisions: false,
        }
    }

    #[test]
    fn verified_predecessor_baseline_overrides_only_matching_target_baseline() {
        let target = baseline("package-a", "registry-a");
        let mut verified = baseline("package-a", "registry-a");
        verified.registry_revision = "verified-effective-model-digest".to_owned();
        assert!(std::ptr::eq(
            bind_predecessor_baseline(Some(&target), Some(&verified))
                .expect("matching baselines bind")
                .expect("baseline is retained"),
            &verified
        ));

        let forged = baseline("package-a", "registry-b");
        assert_eq!(
            bind_predecessor_baseline(Some(&forged), Some(&verified)),
            Err(MigrationError::PackageBinding)
        );
    }

    fn active_identity() -> ExpectedRegistryIdentity {
        ExpectedRegistryIdentity {
            package_id: "registry-a".to_owned(),
            database_id: "database-a".to_owned(),
            package_digest: format!("sha256:{}", "a".repeat(64)),
            activation_id: "3f1c2b4a-5d6e-4f70-8a9b-0c1d2e3f4a5b".to_owned(),
            schema_fingerprint: format!("sha256:{}", "f".repeat(64)),
        }
    }

    fn backup_binding(database_id: &str) -> ExternalBackupBinding {
        let active = active_identity();
        ExternalBackupBinding {
            database_id: database_id.to_owned(),
            prior_package_digest: active.package_digest,
            prior_schema_fingerprint: active.schema_fingerprint,
            backup_file: "/backups/registry.dump".to_owned(),
            sha256: "sha256:11".to_owned(),
            byte_length: 1,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            max_age_seconds: 3600,
        }
    }

    fn shortly_after_backup() -> OffsetDateTime {
        OffsetDateTime::parse("2026-01-01T00:10:00Z", &Rfc3339).expect("fixed instant parses")
    }

    #[test]
    fn a_backup_binding_of_the_active_database_and_package_is_accepted() {
        assert_eq!(
            check_backup_binding(
                &backup_binding("database-a"),
                &active_identity(),
                shortly_after_backup()
            ),
            Ok(())
        );
    }

    #[test]
    fn a_backup_binding_of_another_database_is_refused() {
        assert_eq!(
            check_backup_binding(
                &backup_binding("database-b"),
                &active_identity(),
                shortly_after_backup()
            ),
            Err(MigrationError::BackupEvidence)
        );
    }

    #[test]
    fn a_backup_binding_of_another_active_package_is_refused() {
        let mut binding = backup_binding("database-a");
        binding.prior_package_digest = format!("sha256:{}", "b".repeat(64));
        assert_eq!(
            check_backup_binding(&binding, &active_identity(), shortly_after_backup()),
            Err(MigrationError::BackupEvidence)
        );
    }

    #[test]
    fn a_stale_or_future_backup_binding_is_refused() {
        let binding = backup_binding("database-a");
        let stale = OffsetDateTime::parse("2026-01-01T02:00:00Z", &Rfc3339).expect("parses");
        let future = OffsetDateTime::parse("2025-12-31T23:00:00Z", &Rfc3339).expect("parses");
        assert_eq!(
            check_backup_binding(&binding, &active_identity(), stale),
            Err(MigrationError::BackupEvidence)
        );
        assert_eq!(
            check_backup_binding(&binding, &active_identity(), future),
            Err(MigrationError::BackupEvidence)
        );
    }

    #[test]
    fn a_backup_binding_naming_a_relative_backup_file_is_refused() {
        let mut binding = backup_binding("database-a");
        binding.backup_file = "registry.dump".to_owned();
        assert_eq!(
            check_backup_binding(&binding, &active_identity(), shortly_after_backup()),
            Err(MigrationError::BackupEvidence)
        );
    }

    #[test]
    fn a_written_backup_binding_reads_back_through_the_shared_reader() {
        let mut binding = backup_binding("database-a");
        binding.sha256 = format!("sha256:{}", "1".repeat(64));
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("backup.json");
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&binding).expect("binding serializes"),
        )
        .expect("binding writes");
        assert_eq!(read_backup_binding(&path), Ok(binding));
    }

    #[test]
    fn a_backup_binding_in_its_previous_spelling_is_refused_with_positioned_diagnostics() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("backup.json");
        let active = active_identity();
        let previous = json!({
            "apiVersion": crate::migration_plan::BACKUP_BINDING_API_VERSION,
            "kind": crate::migration_plan::BACKUP_BINDING_KIND,
            "databaseId": "database-a",
            "priorPackageDigest": active.package_digest,
            "priorSchemaFingerprint": active.schema_fingerprint,
            "backupFile": "/backups/registry.dump",
            "sha256": format!("sha256:{}", "1".repeat(64)),
            "byteLength": 1,
            "createdAt": "2026-01-01T00:00:00Z",
            "maxAgeSeconds": 3600,
        });
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&previous).expect("document serializes"),
        )
        .expect("binding writes");
        let Err(MigrationError::BackupBindingDocument(report)) = read_backup_binding(&path) else {
            panic!("the previous spelling is refused as a document");
        };
        let removed = report
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.code == "config.removed-key")
            .map(|diagnostic| {
                assert!(
                    diagnostic
                        .source
                        .as_ref()
                        .is_some_and(|source| source.line.is_some()),
                    "{diagnostic:?}"
                );
                diagnostic.path.as_str()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            removed,
            ["/byteLength", "/databaseId", "/maxAgeSeconds", "/sha256"]
        );
        assert!(!format!("{report:?}").contains("database-a"));
    }

    #[test]
    fn backup_evidence_pairs_with_the_binding_path_it_names_in_any_order() {
        let required = [
            "migrations/first/backup.json",
            "migrations/second/backup.json",
        ];
        let first_binding = Path::new("/backups/first.json");
        let second_binding = Path::new("/backups/second.json");
        let reversed = [
            DestructiveBackupEvidence::new("migrations/second/backup.json", second_binding),
            DestructiveBackupEvidence::new("migrations/first/backup.json", first_binding),
        ];
        assert_eq!(
            pair_backup_evidence(&required, &reversed),
            Ok(vec![first_binding, second_binding])
        );
    }

    #[test]
    fn backup_evidence_naming_an_unrequired_binding_path_is_refused() {
        let required = ["migrations/first/backup.json"];
        let misnamed = [DestructiveBackupEvidence::new(
            "migrations/typo/backup.json",
            Path::new("/backups/first.json"),
        )];
        assert_eq!(
            pair_backup_evidence(&required, &misnamed),
            Err(MigrationError::BackupEvidence)
        );
        let duplicated = [
            DestructiveBackupEvidence::new(
                "migrations/first/backup.json",
                Path::new("/backups/first.json"),
            ),
            DestructiveBackupEvidence::new(
                "migrations/first/backup.json",
                Path::new("/backups/second.json"),
            ),
        ];
        assert_eq!(
            pair_backup_evidence(&required, &duplicated),
            Err(MigrationError::BackupEvidence)
        );
        assert!(pair_backup_evidence(&required, &[]).is_err());
    }

    pub(crate) struct MaintenanceFixture {
        pub(crate) first: ExpectedRegistryIdentity,
        pub(crate) second: ExpectedRegistryIdentity,
        pub(crate) migration_role: SqlIdentifier,
        pub(crate) lock_key: RegistryLockKey,
        pub(crate) timeouts: crate::history_maintenance::HistoryMaintenanceTimeouts,
        pub(crate) registry: crate::model::CompiledRegistry,
        profile: registry_platform_audit::AuditProfile,
        pub(crate) keyed_audit: RegistryAudit,
        pub(crate) unkeyed_audit: RegistryAudit,
    }

    impl MaintenanceFixture {
        pub(crate) fn new(prefix: &str, key_byte: u8) -> Self {
            let identity = |activation_id: uuid::Uuid| ExpectedRegistryIdentity {
                package_id: format!("{prefix}-test-registry"),
                database_id: format!("{prefix}-test-db"),
                package_digest: format!("sha256:{}", "a".repeat(64)),
                activation_id: activation_id.to_string(),
                schema_fingerprint: format!("sha256:{}", "b".repeat(64)),
            };
            let first = identity(uuid::Uuid::from_u128(1));
            let second = identity(uuid::Uuid::from_u128(2));
            let migration_role = SqlIdentifier::parse("breg_migration").expect("migration role");
            let lock_key = RegistryLockKey::derive(&first.package_id).expect("lock key");
            let timeouts = crate::history_maintenance::HistoryMaintenanceTimeouts::new(
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .expect("timeouts");
            let registry = crate::external_refresh_config::tests::example_registry();
            let profile = registry_platform_audit::AuditProfile::production_from_secret_bytes(
                vec![key_byte; 32].into(),
            )
            .expect("keyed audit profile");
            let (keyed_audit, _) = crate::audit::test_support::capturing(profile.clone());
            let (unkeyed_audit, _) = crate::audit::test_support::capturing(
                registry_platform_audit::AuditProfile::unkeyed_dev_only(),
            );
            Self {
                first,
                second,
                migration_role,
                lock_key,
                timeouts,
                registry,
                profile,
                keyed_audit,
                unkeyed_audit,
            }
        }

        pub(crate) fn expected_hash(&self, domain: &str, value: &str) -> String {
            self.profile
                .key_hasher()
                .audit_reference_hash(domain, &self.first.activation_id, value)
                .expect("expected reference hash derives")
        }
    }

    pub(crate) fn max_valid_operator_reference() -> String {
        use registry_platform_audit::operator_reason::MAXIMUM_OPERATOR_REFERENCE_CHARS;

        let value = format!(
            "A.b_c:d/e#f-{}",
            "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS - 12)
        );
        assert_eq!(value.len(), MAXIMUM_OPERATOR_REFERENCE_CHARS);
        value
    }

    pub(crate) fn invalid_operator_references(canary: &str) -> Vec<String> {
        use registry_platform_audit::operator_reason::MAXIMUM_OPERATOR_REFERENCE_CHARS;

        let over_max = format!(
            "A{canary}{}",
            "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS - canary.len())
        );
        assert_eq!(over_max.len(), MAXIMUM_OPERATOR_REFERENCE_CHARS + 1);
        vec![
            String::new(),
            over_max,
            "r".repeat(512),
            format!("change {canary}"),
            format!(" {canary}"),
            format!("-{canary}"),
            format!("{canary}-é"),
            format!("{canary}\n1"),
            format!("{canary}\r1"),
            format!("{canary}\t1"),
            format!("{canary}\u{0}1"),
        ]
    }

    #[test]
    fn operator_reference_is_well_formed_enforces_shared_grammar() {
        use registry_platform_audit::{
            operator_reason::MAXIMUM_OPERATOR_REFERENCE_CHARS, OperatorReference,
        };

        let max_valid = max_valid_operator_reference();
        for valid in [
            "a",
            "Z",
            "7",
            "A.b_c:d/e#f-g",
            "OPS-1042",
            "INC_2026.12#3",
            max_valid.as_str(),
        ] {
            assert!(
                OperatorReference::parse(valid).is_ok() && operator_reference_is_well_formed(valid),
                "{valid:?}"
            );
        }

        let too_long = format!("A{}", "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS));
        let old_max = "r".repeat(512);
        assert_eq!(too_long.len(), MAXIMUM_OPERATOR_REFERENCE_CHARS + 1);
        for invalid in [
            "",
            too_long.as_str(),
            old_max.as_str(),
            "change 42",
            " OPS-1042",
            "OPS-1042 ",
            ".OPS-1",
            "_OPS-1",
            ":OPS-1",
            "/OPS-1",
            "#OPS-1",
            "-OPS-1",
            "OPS@1",
            "OPS,1",
            "OPS;1",
            "OPS+1",
            "OPS-é",
            "Ö1",
            "OPS-1\u{200b}",
            "OPS\t1",
            "OPS-1\n",
            "OPS-1\r",
            "OPS\u{0}1",
        ] {
            assert!(
                OperatorReference::parse(invalid).is_err()
                    && !operator_reference_is_well_formed(invalid),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn operator_reference_hash_preserves_keyed_activation_scoped_hash() {
        use registry_platform_audit::AuditProfile;

        let profile = AuditProfile::production_from_secret_bytes(vec![7; 32].into())
            .expect("the activation audit key is valid");
        let (audit, _capture) = crate::audit::test_support::capturing(profile.clone());
        let first = uuid::Uuid::from_u128(1);
        let second = uuid::Uuid::from_u128(2);
        let value = "Ops.2026_12:inc/1#42-A";

        let hashed = operator_reference_hash(&audit, first, value).expect("the reference hashes");
        let expected = profile
            .key_hasher()
            .audit_reference_hash(
                "breg-activation-operator-reference-v1",
                &first.to_string(),
                value,
            )
            .expect("the expected hash derives");
        assert_eq!(hashed, expected);
        assert!(hashed.starts_with("hmac-sha256:") && !hashed.contains(value));
        assert_ne!(
            hashed,
            operator_reference_hash(&audit, second, value).expect("second activation hashes")
        );
        assert_ne!(
            hashed,
            operator_reference_hash(&audit, first, &value.to_ascii_lowercase())
                .expect("case-different reference hashes")
        );
    }
}
