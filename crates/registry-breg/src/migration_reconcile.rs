// SPDX-License-Identifier: Apache-2.0

//! Reconciliation of a Registry left pinned by a failed package activation.
//!
//! A failed apply leaves `maintenance_target_package_digest` pinned, which refuses
//! every other successor until that exact target completes. Fixing forward is
//! the ordinary answer, and this path exists for the two cases where it is not
//! available: an apply whose durable steps all succeeded but whose activation
//! did not commit, and a target that never reached a durable step and must be
//! abandoned so a different successor can be applied.
//!
//! Assessment is the default and changes nothing. It holds the same exclusive
//! migration lock an apply holds, so it cannot observe a half-applied package,
//! and it compares the live managed catalog with the exact verification an
//! activation performs. Execution performs only the one transition the
//! assessment named, through the same interlock an apply uses. Its request
//! entry is accepted by the audit journal before the transition runs, and its
//! response entry once the transition's own transaction commits.
//!
//! This is not a repair tool. It never writes DDL, never edits catalog
//! objects, never rewrites a ledger row, and never decides that a mismatched
//! catalog is close enough. When the live catalog matches neither package, or
//! a reviewed migration committed steps it cannot finish, the operator is told
//! to restore the pre-activation backup.

use std::time::Duration;

use registry_platform_audit::{AuditEntry, AuditProfile, AuditRequest};
use serde_json::{json, Value};

use crate::audit::RegistryAudit;
use crate::history_maintenance::profile_is_keyed;

use crate::migration::{
    compiler_statement_checksums, operator_reference_is_well_formed, package_ledger_entry,
    target_package_identity, verify_successor_package_binding, ApplyRoles, MigrationError,
};
use crate::package::VerifiedPackage;
#[cfg(feature = "tooling")]
use crate::package::VerifiedPredecessorPackage;
use crate::postgres::catalog::MANAGED_OWNERSHIP_FINDING;
use crate::postgres::{
    ConnectionConfig, ExpectedManagedCatalog, ExpectedRegistryIdentity, MaintenanceSnapshot,
    MaintenanceTransition, MigrationKind, MigrationLedgerEntry, PostgresKernelError,
    RegistryLockKey, ReviewedMigrationProgress, SqlIdentifier, VerifiedPackageApplyConnection,
};

const MAX_LOCK_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_STATEMENT_TIMEOUT: Duration = Duration::from_secs(60 * 60);
const AUDIT_OPERATION_ID: &str = "migration-reconcile-maintenance";
/// The audit schema of the reconciliation entry.
pub const MIGRATION_RECONCILE_AUDIT_SCHEMA: &str = "breg-migration-reconcile-audit/v3";

/// Why a pinned target can be neither completed nor abandoned. Every reason is
/// a fixed sentence: no database or package value crosses this boundary.
pub const UNRESOLVABLE_IDENTITY_DIFFERS: &str =
    "the durable Registry identity differs from the presented active package";
pub const UNRESOLVABLE_TARGET_DIFFERS: &str =
    "the pinned maintenance target differs from the presented package";
pub const UNRESOLVABLE_LEDGER_DIFFERS: &str =
    "the open activation ledger differs from the verified migration plan";
pub const UNRESOLVABLE_STEPS_COMMITTED: &str =
    "a reviewed migration committed steps that only the same target can finish";
pub const UNRESOLVABLE_TARGET_FIELD_KEY_BOUND: &str =
    "the first field-encryption key is bound to the stopped activation";
pub const UNRESOLVABLE_HISTORY_UNAVAILABLE: &str =
    "the retained history descriptors cannot support completion of the pinned target";
pub const UNRESOLVABLE_CATALOG_UNMATCHED: &str =
    "the managed catalog matches neither the pinned target nor the active package";

/// Bounded lock and per-statement execution timeouts for one reconciliation.
#[derive(Clone, Copy)]
pub struct ReconcileTimeouts {
    lock: Duration,
    statement: Duration,
}

impl ReconcileTimeouts {
    pub fn new(lock: Duration, statement: Duration) -> Result<Self, ReconcileError> {
        if lock.is_zero()
            || lock > MAX_LOCK_TIMEOUT
            || statement.is_zero()
            || statement > MAX_STATEMENT_TIMEOUT
        {
            return Err(ReconcileError::InvalidInput);
        }
        Ok(Self { lock, statement })
    }
}

/// One reconciliation of the pinned maintenance target against the two
/// packages that could explain the live managed catalog.
pub struct ReconcileRequest<'a> {
    pub config: &'a ConnectionConfig,
    /// The verified successor package the failed apply pinned.
    pub target_package: &'a VerifiedPackage,
    /// The durable identity the Registry was active on before that apply.
    pub current: &'a ExpectedRegistryIdentity,
    /// Evidence used to prove an exact match to the active catalog.
    pub current_catalog: ReconcileActiveCatalog<'a>,
    pub migration_role: &'a SqlIdentifier,
    pub runtime_role: &'a SqlIdentifier,
    pub timeouts: ReconcileTimeouts,
    /// Whether to perform the transition the assessment names, and the audit
    /// that transition is recorded through.
    pub audit: ReconcileAudit<'a>,
    pub operator_reference: &'a str,
    /// Where a completed activation captures the `blocked` events of the
    /// Proposals it blocks.
    pub events: crate::proposal_events::ActivationEventCapture<'a>,
}

/// The active catalog evidence available to reconciliation.
#[derive(Clone, Copy)]
pub enum ReconcileActiveCatalog<'a> {
    /// A caller with an exact current compiler inventory.
    Compiled(&'a ExpectedManagedCatalog),
    /// The archived model and sealed fingerprint of the active package.
    #[cfg(feature = "tooling")]
    VerifiedPredecessor(&'a VerifiedPredecessorPackage),
}

/// The active package archive the caller verified, the only source from which
/// activation may treat a Proposal Action or a prepared call as unchanged.
fn verified_predecessor(
    catalog: ReconcileActiveCatalog<'_>,
) -> Option<&crate::package::VerifiedPredecessorPackage> {
    match catalog {
        ReconcileActiveCatalog::Compiled(_) => None,
        #[cfg(feature = "tooling")]
        ReconcileActiveCatalog::VerifiedPredecessor(predecessor) => Some(predecessor),
    }
}

/// Expected inventory for a disposable database emulating a v0.51 install.
#[cfg(all(feature = "postgres-test", feature = "tooling"))]
#[doc(hidden)]
pub fn v051_predecessor_catalog_for_test(
    registry: &crate::CompiledRegistry,
) -> ExpectedManagedCatalog {
    ExpectedManagedCatalog::compiled(registry).v051_predecessor()
}

/// What a reconciliation holds of the audit journal, which also decides
/// whether it acts.
#[derive(Clone, Copy)]
pub enum ReconcileAudit<'a> {
    /// Assessment alone writes nothing, so it holds only the keyed profile
    /// the operator reference is validated under, and no audit writer.
    Assess(&'a AuditProfile),
    /// Perform the single safe transition the assessment names, recording it
    /// through this audit.
    Execute(&'a RegistryAudit),
}

impl<'a> ReconcileAudit<'a> {
    fn profile(self) -> &'a AuditProfile {
        match self {
            Self::Assess(profile) => profile,
            Self::Execute(audit) => audit.profile(),
        }
    }

    fn executes(self) -> bool {
        matches!(self, Self::Execute(_))
    }
}

/// The one state a pinned Registry is in, as the durable record and the exact
/// activation verification prove it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconcileOutcome {
    /// Nothing is pinned. The Registry is serving its active package.
    Ready,
    /// Another session holds the migration lock, so no assessment is possible.
    InProgress,
    /// Every durable step of the pinned target succeeded and the live catalog
    /// is exactly the target's. Only the activation transition is missing.
    Completable,
    /// The pinned target reached no durable step and the live catalog is
    /// exactly the active package's. The target can be abandoned.
    Revertible,
    /// Neither transition is provably safe. Consult the refusal reason before
    /// resuming the pinned attempt or restoring its pre-activation backup.
    Unresolvable,
}

impl ReconcileOutcome {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::InProgress => "in_progress",
            Self::Completable => "completable",
            Self::Revertible => "revertible",
            Self::Unresolvable => "unresolvable",
        }
    }
}

/// The outcome and findings describe the assessment. After a committed
/// transition, maintenance and the active package reflect the resulting state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconcileReport {
    pub outcome: ReconcileOutcome,
    /// The durable maintenance status, absent when the lock was already held.
    pub maintenance_status: Option<String>,
    pub maintenance_target_package_digest: Option<String>,
    pub active_package_digest: Option<String>,
    pub target_package_digest: String,
    /// The managed-catalog invariant that differs from the pinned target's
    /// expected catalog, absent when the catalog is exactly the target's.
    pub target_catalog_finding: Option<&'static str>,
    /// The same comparison against the active package's expected catalog.
    pub active_catalog_finding: Option<&'static str>,
    pub unresolvable_reason: Option<&'static str>,
    pub plan_kind: &'static str,
    pub migration_step_count: usize,
    pub reviewed_plan_closed: Option<bool>,
    pub durable_step_progress: Option<bool>,
    pub executed: bool,
}

/// Value-free reconciliation failures. Neither SQL nor database or package
/// values cross this boundary.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ReconcileError {
    #[error("migration reconciliation input is invalid")]
    InvalidInput,
    #[error("migration reconciliation requires the configured migration authority")]
    MigrationAuthority,
    #[error("the presented package is not a verified successor of the active package")]
    PackageBinding,
    /// The assessed outcome names no safe transition. The outcome travels with
    /// the refusal so a caller can report what it found without acting.
    #[error("migration reconciliation refuses to execute an unresolved outcome")]
    NotExecutable(ReconcileOutcome),
    /// Reconciliation assessed the pinned target but cannot safely execute a
    /// transition. The fixed findings contain no database or package values.
    #[error("migration reconciliation cannot execute because {reason}")]
    Unresolvable {
        reason: &'static str,
        target_catalog_finding: Option<&'static str>,
        active_catalog_finding: Option<&'static str>,
    },
    #[error("{}", crate::migration::posture_mismatch_message(*.recorded))]
    PostureMismatch {
        recorded: registry_platform_config::Posture,
        declared: registry_platform_config::Posture,
    },
    /// An index in a managed schema cannot be used, so no catalog can be
    /// compared until `repair`, a SQL statement, has run.
    #[error("managed index `{index}` cannot be used; run `{repair}`")]
    IndexInvalid { index: String, repair: String },
    #[error("migration reconciliation storage is unavailable")]
    Unavailable,
}

impl From<PostgresKernelError> for ReconcileError {
    fn from(error: PostgresKernelError) -> Self {
        match error {
            PostgresKernelError::RoleInvariant(_) | PostgresKernelError::PolicyRole { .. } => {
                Self::MigrationAuthority
            }
            PostgresKernelError::MigrationLockHeld | PostgresKernelError::PreparationInProgress => {
                Self::NotExecutable(ReconcileOutcome::InProgress)
            }
            PostgresKernelError::Configuration(_)
            | PostgresKernelError::DatabaseTransport(_)
            | PostgresKernelError::FieldPatternSyntax { .. }
            | PostgresKernelError::FieldPatternExistingRows { .. }
            | PostgresKernelError::MembershipDuplicateLiveRows { .. }
            | PostgresKernelError::MembershipInvalidValidityWindow { .. }
            | PostgresKernelError::HierarchyCycle { .. }
            | PostgresKernelError::HierarchyTooDeep { .. }
            | PostgresKernelError::FieldEncryptionBlindCollision { .. }
            | PostgresKernelError::FieldEncryptionRetainedProposalSnapshots { .. }
            | PostgresKernelError::BlindIndexReindexRowLimit { .. } => Self::InvalidInput,
            PostgresKernelError::Connection
            | PostgresKernelError::Statement(_)
            | PostgresKernelError::Pool
            | PostgresKernelError::PoolBuild
            | PostgresKernelError::CatalogInvariant(_)
            | PostgresKernelError::SchemaFingerprintMismatch { .. }
            | PostgresKernelError::RegistryUnavailable
            | PostgresKernelError::HistoryCoverageIncomplete
            | PostgresKernelError::RetainedLocalHooks(_)
            | PostgresKernelError::RetainedHookBindings(_)
            | PostgresKernelError::ConflictingImportRuns
            | PostgresKernelError::DependentObjects { .. }
            | PostgresKernelError::IndexPreparationFailed { .. } => Self::Unavailable,
            PostgresKernelError::IndexInvalid { index, repair } => {
                Self::IndexInvalid { index, repair }
            }
            PostgresKernelError::PreparedIndexMismatch { index } => Self::IndexInvalid {
                repair: crate::postgres::drop_index_statement(&index),
                index,
            },
        }
    }
}

impl From<MigrationError> for ReconcileError {
    fn from(error: MigrationError) -> Self {
        match error {
            MigrationError::PackageBinding
            | MigrationError::EmptyPlan
            | MigrationError::SchemaFingerprintMismatch { .. }
            | MigrationError::FieldPatternSyntaxRefused { .. } => Self::PackageBinding,
            MigrationError::PostureMismatch { recorded, declared } => {
                Self::PostureMismatch { recorded, declared }
            }
            MigrationError::MigrationLockHeld | MigrationError::PreparationInProgress => {
                Self::NotExecutable(ReconcileOutcome::InProgress)
            }
            MigrationError::ApplyFailed
            | MigrationError::SchemaFingerprintMismatchAfterMaintenance { .. }
            | MigrationError::StatementFailed(_)
            | MigrationError::PackageDdlRefused(_)
            | MigrationError::StoredRecordCountStopped(_)
            | MigrationError::ActivePackageMismatch
            | MigrationError::AlreadyActive
            | MigrationError::ActivePackageNotServable(_)
            | MigrationError::NotAtTarget
            | MigrationError::PlanOutdated
            | MigrationError::TrialNotFinished(_)
            | MigrationError::DatabaseMismatch
            | MigrationError::HistoryCoverage
            | MigrationError::RetainedLocalHooks(_)
            | MigrationError::RetainedHookBindings(_)
            | MigrationError::OpenWorkBlocked(_)
            | MigrationError::ReviewInitiatorUpgrade
            | MigrationError::ConflictingImportRuns
            | MigrationError::DatabaseUnavailable
            | MigrationError::FieldPatternSyntax { .. }
            | MigrationError::FieldRuleViolations(_)
            | MigrationError::ConstraintViolations(_)
            | MigrationError::FieldPatternExistingRows { .. }
            | MigrationError::MembershipDuplicateLiveRows { .. }
            | MigrationError::MembershipInvalidValidityWindow { .. }
            | MigrationError::HierarchyCycle { .. }
            | MigrationError::HierarchyTooDeep { .. }
            | MigrationError::FieldEncryptionLookupCollision { .. }
            | MigrationError::FieldEncryptionRetainedProposalSnapshots { .. }
            | MigrationError::BlindIndexReindexRowLimit { .. }
            | MigrationError::ActiveProposalRecoveryUnavailable(_)
            | MigrationError::BlockedProposalEventDestinationUnavailable(_)
            | MigrationError::BackupEvidence
            | MigrationError::BackupBindingDocument(_)
            | MigrationError::ActivationAuditIncomplete
            | MigrationError::UnchangedAuditIncomplete
            | MigrationError::ActivationRefusalAuditIncomplete
            | MigrationError::ActivationAuditUnavailable
            | MigrationError::UnrecognizedDatabase
            | MigrationError::Pre1_0Schema
            | MigrationError::PrerequisiteMissing(_)
            | MigrationError::PolicyRoleRefused { .. }
            | MigrationError::CatalogRefused(_)
            | MigrationError::DependentObjects { .. }
            | MigrationError::IndexPreparationFailed { .. } => Self::Unavailable,
            MigrationError::IndexInvalid { index, repair } => Self::IndexInvalid { index, repair },
            MigrationError::PreparedIndexMismatch { index } => Self::IndexInvalid {
                repair: crate::postgres::drop_index_statement(&index),
                index,
            },
            MigrationError::OperatorReference
            | MigrationError::LockKeyRefused
            | MigrationError::DatabaseConfigurationRefused(_) => Self::InvalidInput,
            MigrationError::MigrationRoleRefused(_)
            | MigrationError::RuntimeWriteAuthority(_)
            | MigrationError::ResumeRolesDiffer { .. }
            | MigrationError::SuccessorRolesDiffer { .. } => Self::MigrationAuthority,
        }
    }
}

/// Assess the pinned maintenance target, and perform the one safe transition
/// the assessment names when the request asks for it.
///
/// A report's [`ReconcileReport::executed`] field confirms a completed
/// transition. An early identity, target, or ledger binding refusal can
/// return an unresolvable report carrying the diagnostic reason.
pub async fn reconcile_failed_migration(
    request: ReconcileRequest<'_>,
) -> Result<ReconcileReport, ReconcileError> {
    validate_request(&request)?;
    // The failed apply targeted the database the Registry records, so the
    // recovery binds the target to that same database.
    let database_id = request.current.database_id.as_str();
    verify_successor_package_binding(request.target_package, database_id, request.current)?;
    let checksums =
        compiler_statement_checksums(&request.target_package.manifest().migration_plan.statements);
    let predecessor = match request.current_catalog {
        ReconcileActiveCatalog::Compiled(_) => None,
        #[cfg(feature = "tooling")]
        ReconcileActiveCatalog::VerifiedPredecessor(predecessor) => Some(predecessor),
    };
    let ledger = package_ledger_entry(
        request.target_package,
        Some(request.current),
        ApplyRoles::new(request.migration_role, request.runtime_role),
        &checksums,
        predecessor,
    )?;

    let lock_key = RegistryLockKey::derive(&request.target_package.manifest().package_id)?;
    // A live apply holds this lock for its whole run. Refusing to wait past
    // the configured lock timeout is what distinguishes an apply in progress
    // from a Registry that is genuinely stuck.
    let mut connection = match VerifiedPackageApplyConnection::acquire_for_verified_package(
        request.config,
        lock_key,
        request.migration_role,
        request.timeouts.lock,
        request.timeouts.statement,
    )
    .await
    {
        Ok(connection) => connection,
        // Execution performs only a transition an assessment under the lock
        // named, so a held lock refuses it.
        Err(PostgresKernelError::MigrationLockHeld) if request.audit.executes() => {
            return Err(ReconcileError::NotExecutable(ReconcileOutcome::InProgress));
        }
        Err(PostgresKernelError::MigrationLockHeld) => {
            return Ok(ReconcileReport {
                outcome: ReconcileOutcome::InProgress,
                maintenance_status: None,
                maintenance_target_package_digest: None,
                active_package_digest: None,
                target_package_digest: ledger.package_digest.clone(),
                target_catalog_finding: None,
                active_catalog_finding: None,
                unresolvable_reason: None,
                plan_kind: ledger.migration_kind.as_str(),
                migration_step_count: ledger.steps.len(),
                reviewed_plan_closed: None,
                durable_step_progress: None,
                executed: false,
            });
        }
        Err(error) => return Err(error.into()),
    };

    let result = reconcile_under_lock(&mut connection, &request, database_id, ledger).await;
    let released = connection.release().await;
    let report = result?;
    released?;
    Ok(report)
}

async fn reconcile_under_lock(
    connection: &mut VerifiedPackageApplyConnection,
    request: &ReconcileRequest<'_>,
    database_id: &str,
    mut ledger: MigrationLedgerEntry,
) -> Result<ReconcileReport, ReconcileError> {
    let snapshot = connection.maintenance_snapshot().await?;
    let mut report = ReconcileReport {
        outcome: ReconcileOutcome::Unresolvable,
        maintenance_status: Some(snapshot.maintenance_status.clone()),
        maintenance_target_package_digest: snapshot.maintenance_target_package_digest.clone(),
        active_package_digest: Some(snapshot.identity.package_digest.clone()),
        target_package_digest: ledger.package_digest.clone(),
        target_catalog_finding: None,
        active_catalog_finding: None,
        unresolvable_reason: None,
        plan_kind: ledger.migration_kind.as_str(),
        migration_step_count: ledger.steps.len(),
        reviewed_plan_closed: None,
        durable_step_progress: None,
        executed: false,
    };

    if snapshot.maintenance_target_package_digest.is_none() {
        report.outcome = ReconcileOutcome::Ready;
        return Ok(report);
    }
    if snapshot.identity != *request.current {
        report.unresolvable_reason = Some(UNRESOLVABLE_IDENTITY_DIFFERS);
        return Ok(report);
    }
    #[cfg(feature = "tooling")]
    if let ReconcileActiveCatalog::VerifiedPredecessor(predecessor) = request.current_catalog {
        if predecessor.package_id() != snapshot.identity.package_id
            || predecessor.package_digest() != snapshot.identity.package_digest
            || predecessor.schema_fingerprint() != snapshot.identity.schema_fingerprint
        {
            report.unresolvable_reason = Some(UNRESOLVABLE_IDENTITY_DIFFERS);
            return Ok(report);
        }
    }
    if snapshot.maintenance_target_package_digest.as_deref() != Some(ledger.package_digest.as_str())
    {
        report.unresolvable_reason = Some(UNRESOLVABLE_TARGET_DIFFERS);
        return Ok(report);
    }
    // The pinned target is the activation the failed apply recorded; one the
    // ledger does not hold open is not the target that apply pinned.
    let Some(activation) = connection
        .in_flight_activation(&ledger.package_digest)
        .await?
    else {
        report.unresolvable_reason = Some(UNRESOLVABLE_TARGET_DIFFERS);
        return Ok(report);
    };
    if activation.posture != ledger.posture {
        return Err(MigrationError::PostureMismatch {
            recorded: activation.posture,
            declared: ledger.posture,
        }
        .into());
    }
    let activation_id = activation.activation_id;
    ledger.activation_id = activation_id;
    let ledger = &ledger;
    match connection.verify_open_activation(ledger).await {
        Ok(()) => {}
        Err(PostgresKernelError::RegistryUnavailable) => {
            report.unresolvable_reason = Some(UNRESOLVABLE_LEDGER_DIFFERS);
            return Ok(report);
        }
        Err(error) => return Err(error.into()),
    }
    let target = &target_package_identity(request.target_package, database_id, activation_id);

    let target_catalog = ExpectedManagedCatalog::of_package(request.target_package);
    let (catalogs, verify_v051, predecessor_history_descriptor) = match request.current_catalog {
        ReconcileActiveCatalog::Compiled(catalog) => ((catalog.clone(), None), false, None),
        #[cfg(feature = "tooling")]
        ReconcileActiveCatalog::VerifiedPredecessor(predecessor) => {
            let active_catalog = ExpectedManagedCatalog::for_predecessor(
                request.target_package.registry(),
                predecessor,
            );
            let mut history_descriptor = predecessor.history_schema_descriptor();
            history_descriptor
                .package_revision
                .clone_from(&request.current.activation_id);
            (active_catalog, true, Some(history_descriptor))
        }
    };
    report.target_catalog_finding = connection
        .managed_catalog_finding(
            target,
            &target_catalog,
            request.migration_role,
            request.runtime_role,
        )
        .await?;
    let (catalog, current_installation) = catalogs;
    let (mut active_catalog, finding) = connection
        .active_catalog_finding(
            request.current,
            &catalog,
            current_installation.as_ref(),
            request.migration_role,
            request.runtime_role,
        )
        .await?;
    report.active_catalog_finding = finding;
    // The closed inventories differ at ownership first. Any other finding
    // already proved the current ownership inventory, so the v0.51 variant
    // cannot match it.
    let v051;
    let v051_current;
    if verify_v051 && report.active_catalog_finding == Some(MANAGED_OWNERSHIP_FINDING) {
        v051 = catalog.v051_predecessor();
        v051_current = current_installation
            .as_ref()
            .map(|current| current.clone().v051_predecessor());
        let (matched_catalog, finding) = connection
            .active_catalog_finding(
                request.current,
                &v051,
                v051_current.as_ref(),
                request.migration_role,
                request.runtime_role,
            )
            .await?;
        active_catalog = matched_catalog;
        report.active_catalog_finding = finding;
    }

    let progress = if ledger.migration_kind == MigrationKind::Reviewed {
        let progress = connection.reviewed_migration_progress(ledger).await?;
        report.reviewed_plan_closed = Some(progress.closed);
        report.durable_step_progress = Some(progress.durable_step_progress);
        Some(progress)
    } else {
        None
    };
    report.outcome = classify(&report, progress, &snapshot);
    if report.outcome == ReconcileOutcome::Completable {
        match connection
            .verify_reconciliation_history(
                request.current,
                predecessor_history_descriptor.as_ref(),
                request.target_package.registry(),
                &target.activation_id,
            )
            .await
        {
            Ok(()) => {}
            Err(PostgresKernelError::RegistryUnavailable) => {
                report.outcome = ReconcileOutcome::Unresolvable;
                report.unresolvable_reason = Some(UNRESOLVABLE_HISTORY_UNAVAILABLE);
            }
            Err(error) => return Err(error.into()),
        }
    }
    if report.outcome == ReconcileOutcome::Revertible
        && connection.has_target_field_encryption_key(ledger).await?
    {
        report.outcome = ReconcileOutcome::Unresolvable;
        report.unresolvable_reason = Some(UNRESOLVABLE_TARGET_FIELD_KEY_BOUND);
    }
    if report.outcome == ReconcileOutcome::Unresolvable && report.unresolvable_reason.is_none() {
        report.unresolvable_reason = Some(unresolvable_reason(progress));
    }

    let ReconcileAudit::Execute(audit) = request.audit else {
        return Ok(report);
    };
    match report.outcome {
        ReconcileOutcome::Completable => {
            let mut record = audit_record(request, target, ledger, "completed", &report)?;
            let mut attempt = begin_request(audit, request, target, ledger, "completed").await?;
            let transition = connection
                .activate_verified_package(
                    request.target_package.registry(),
                    verified_predecessor(request.current_catalog),
                    &crate::proposal_retention::open_work_statements(
                        request.target_package.reviewed_migration_plan(),
                        request.target_package.registry(),
                    ),
                    &crate::migration::rewritten_record_types(request.target_package),
                    request.events,
                    Some(request.current),
                    predecessor_history_descriptor.as_ref(),
                    target,
                    MaintenanceTransition {
                        ledger,
                        expected_catalog: &target_catalog,
                        migration_role: request.migration_role,
                        runtime_role: request.runtime_role,
                    },
                )
                .await;
            let import_work = match transition {
                Ok(settled) => {
                    record["blockedOpenWork"] = json!(settled.blocked);
                    settled.import_entries
                }
                Err(error) => {
                    let landed =
                        transition_landed(connection, |snapshot| snapshot.identity == *target)
                            .await;
                    if landed != Some(true) {
                        respond_unlanded(
                            &mut attempt,
                            request,
                            target,
                            ledger,
                            "completed",
                            landed,
                        )
                        .await;
                        return Err(error.into());
                    }
                    // The completion committed but its answer was lost, and
                    // with it what it blocked and the records of the import
                    // work it ended. Their rows still say so.
                    tracing::error!(
                        "the completed activation may have blocked open Proposals and import runs and superseded open import authorities, and the record of it was lost; `bregctl proposal-retention list`, `bregctl data runs list` and `bregctl import-authority list` show them"
                    );
                    Vec::new()
                }
            };
            append_after_commit(audit, audit_entry(target, record)).await?;
            audit
                .append_all(import_work)
                .await
                .map_err(|_| ReconcileError::Unavailable)?;
            report.active_package_digest = Some(target.package_digest.clone());
        }
        ReconcileOutcome::Revertible => {
            let record = audit_record(request, target, ledger, "reverted", &report)?;
            let mut attempt = begin_request(audit, request, target, ledger, "reverted").await?;
            let transition = connection
                .revert_failed_package(
                    request.current,
                    &target.package_digest,
                    MaintenanceTransition {
                        ledger,
                        expected_catalog: active_catalog,
                        migration_role: request.migration_role,
                        runtime_role: request.runtime_role,
                    },
                )
                .await;
            if let Err(error) = transition {
                let landed =
                    transition_landed(connection, |snapshot| snapshot.identity == *request.current)
                        .await;
                if landed != Some(true) {
                    respond_unlanded(&mut attempt, request, target, ledger, "reverted", landed)
                        .await;
                    return Err(error.into());
                }
            }
            append_after_commit(audit, audit_entry(target, record)).await?;
        }
        ReconcileOutcome::Unresolvable => {
            return Err(ReconcileError::Unresolvable {
                reason: report
                    .unresolvable_reason
                    .unwrap_or_else(|| unresolvable_reason(progress)),
                target_catalog_finding: report.target_catalog_finding,
                active_catalog_finding: report.active_catalog_finding,
            });
        }
        outcome @ (ReconcileOutcome::Ready | ReconcileOutcome::InProgress) => {
            return Err(ReconcileError::NotExecutable(outcome));
        }
    }
    report.maintenance_status = Some("ready".to_owned());
    report.maintenance_target_package_digest = None;
    report.executed = true;
    Ok(report)
}

/// Completion is preferred over abandonment: when the live catalog already is
/// the target's, finishing the activation is the transition that leaves the
/// database and its durable record agreeing. Abandonment is offered only when
/// the catalog is still exactly the active package's and no reviewed step
/// committed rows, a checkpoint, or its own completion.
fn classify(
    report: &ReconcileReport,
    progress: Option<ReviewedMigrationProgress>,
    snapshot: &MaintenanceSnapshot,
) -> ReconcileOutcome {
    if snapshot.maintenance_status != "applying" && snapshot.maintenance_status != "failed" {
        return ReconcileOutcome::Unresolvable;
    }
    if report.target_catalog_finding.is_none() && progress.is_none_or(|progress| progress.closed) {
        return ReconcileOutcome::Completable;
    }
    if report.active_catalog_finding.is_none()
        && progress.is_none_or(|progress| !progress.durable_step_progress)
    {
        return ReconcileOutcome::Revertible;
    }
    ReconcileOutcome::Unresolvable
}

fn unresolvable_reason(progress: Option<ReviewedMigrationProgress>) -> &'static str {
    // Once every step closed, only the catalog stands between the target and
    // completion: an operator who removes the unmanaged difference can then
    // complete it, so the reason must name the catalog, not the steps.
    if progress.is_some_and(|progress| progress.durable_step_progress && !progress.closed) {
        UNRESOLVABLE_STEPS_COMMITTED
    } else {
        UNRESOLVABLE_CATALOG_UNMATCHED
    }
}

/// Append the reconciliation's request entry before its transition runs and
/// return the handle that owes its response. A refused entry reports the
/// reconciliation unavailable and leaves the pinned target exactly as the
/// assessment found it. A reconciliation that ends without a response
/// writes the `unfinished` outcome when the handle is dropped.
async fn begin_request(
    audit: &RegistryAudit,
    request: &ReconcileRequest<'_>,
    target: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
    action: &'static str,
) -> Result<AuditRequest, ReconcileError> {
    audit
        .begin(
            request_entry(request, target, ledger, action)?,
            outcome_record(request, target, ledger, action, "unfinished")?,
        )
        .await
        .map_err(|_| ReconcileError::Unavailable)
}

/// Whether a transition that returned an error nonetheless landed: the
/// maintenance target is cleared and the active identity is the one
/// `landed` expects. An error does not prove the transaction rolled back, so
/// the durable state decides; `None` when it cannot be read.
async fn transition_landed(
    connection: &mut VerifiedPackageApplyConnection,
    landed: impl FnOnce(&MaintenanceSnapshot) -> bool,
) -> Option<bool> {
    let snapshot = connection.maintenance_snapshot().await.ok()?;
    Some(snapshot.maintenance_target_package_digest.is_none() && landed(&snapshot))
}

/// Answer the request entry of a transition that did not land: `failed`
/// when the durable state shows it did not, `unfinished` when that state
/// could not be read. The reconciliation already failed, so a refused entry
/// is only logged; the held request then writes its `unfinished` outcome
/// instead.
async fn respond_unlanded(
    attempt: &mut AuditRequest,
    request: &ReconcileRequest<'_>,
    target: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
    action: &'static str,
    landed: Option<bool>,
) {
    let outcome = if landed == Some(false) {
        "failed"
    } else {
        "unfinished"
    };
    let recorded = match outcome_record(request, target, ledger, action, outcome) {
        Ok(record) => attempt.respond(record).await.is_ok(),
        Err(_) => false,
    };
    if !recorded {
        tracing::error!("the failed reconciliation's response audit entry was not recorded");
    }
}

/// The `response` of a transition that did not commit: the request's
/// identities and plan shape with the outcome, and no count or finding.
fn outcome_record(
    request: &ReconcileRequest<'_>,
    target: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
    action: &'static str,
    outcome: &'static str,
) -> Result<Value, ReconcileError> {
    Ok(json!({
        "phase": "terminal",
        "outcome": outcome,
        "operationId": AUDIT_OPERATION_ID,
        "action": action,
        "packageDigest": request.current.package_digest,
        "targetPackageDigest": target.package_digest,
        "activationId": target.activation_id,
        "planKind": ledger.migration_kind.as_str(),
        "operatorReference": operator_reference(request)?,
    }))
}

/// Append the reconciliation's response entry after its transition committed.
/// A refused entry reports the reconciliation unavailable even though the
/// transition is durable; a rerun then finds the Registry ready.
async fn append_after_commit(
    audit: &RegistryAudit,
    entry: AuditEntry,
) -> Result<(), ReconcileError> {
    audit
        .append(entry)
        .await
        .map_err(|_| ReconcileError::Unavailable)
}

/// Records the transition about to run: identities, the plan shape, and the
/// keyed operator reference, and nothing the response entry does not also
/// record. It shares the response entry's correlation.
fn request_entry(
    request: &ReconcileRequest<'_>,
    target: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
    action: &'static str,
) -> Result<AuditEntry, ReconcileError> {
    Ok(AuditEntry::request(
        MIGRATION_RECONCILE_AUDIT_SCHEMA,
        target.activation_id.clone(),
        json!({
            "phase": "attempt",
            "outcome": "started",
            "operationId": AUDIT_OPERATION_ID,
            "action": action,
            "packageDigest": request.current.package_digest,
            "targetPackageDigest": target.package_digest,
            "activationId": target.activation_id,
            "planKind": ledger.migration_kind.as_str(),
            "operatorReference": operator_reference(request)?,
        }),
    ))
}

/// Records identities, the plan shape, and counts. The operator's reference is
/// a keyed hash, and no catalog, package, or record value is written. The
/// entry is correlated by the target activation it resolves.
fn audit_record(
    request: &ReconcileRequest<'_>,
    target: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
    action: &'static str,
    report: &ReconcileReport,
) -> Result<Value, ReconcileError> {
    let operator_reference = operator_reference(request)?;
    Ok(json!({
            "phase": "terminal",
            "outcome": "committed",
            "operationId": AUDIT_OPERATION_ID,
            "action": action,
            "packageDigest": request.current.package_digest,
            "targetPackageDigest": target.package_digest,
            "activationId": target.activation_id,
            "planKind": ledger.migration_kind.as_str(),
            "operatorReference": operator_reference,
            "migrationStepCount": ledger.steps.len(),
            "reviewedPlanClosed": report.reviewed_plan_closed,
            "durableStepProgress": report.durable_step_progress,
            "targetCatalogVerified": report.target_catalog_finding.is_none(),
            "activeCatalogVerified": report.active_catalog_finding.is_none(),
    }))
}

fn audit_entry(target: &ExpectedRegistryIdentity, record: Value) -> AuditEntry {
    AuditEntry::response(
        MIGRATION_RECONCILE_AUDIT_SCHEMA,
        target.activation_id.clone(),
        record,
    )
}

fn operator_reference(request: &ReconcileRequest<'_>) -> Result<String, ReconcileError> {
    request
        .audit
        .profile()
        .key_hasher()
        .audit_reference_hash(
            "breg-migration-reconcile-operator-v1",
            &request.current.activation_id,
            request.operator_reference,
        )
        .map_err(|_| ReconcileError::InvalidInput)
}

fn validate_request(request: &ReconcileRequest<'_>) -> Result<(), ReconcileError> {
    request.current.validate()?;
    if !operator_reference_is_well_formed(request.operator_reference)
        || !profile_is_keyed(request.audit.profile())
    {
        return Err(ReconcileError::InvalidInput);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(status: &str, target: Option<&str>) -> MaintenanceSnapshot {
        MaintenanceSnapshot {
            posture: registry_platform_config::Posture::Production,
            identity: ExpectedRegistryIdentity {
                package_id: "registry".to_owned(),
                database_id: "primary".to_owned(),
                package_digest: "rev-1".to_owned(),
                activation_id: "5c8e2f0a-1b3d-4e6f-8a0b-2c4d6e8f0a1b".to_owned(),
                schema_fingerprint: "fingerprint-1".to_owned(),
            },
            maintenance_status: status.to_owned(),
            maintenance_target_package_digest: target.map(str::to_owned),
        }
    }

    fn report(
        target_catalog_finding: Option<&'static str>,
        active_catalog_finding: Option<&'static str>,
    ) -> ReconcileReport {
        ReconcileReport {
            outcome: ReconcileOutcome::Unresolvable,
            maintenance_status: Some("failed".to_owned()),
            maintenance_target_package_digest: Some("rev-2".to_owned()),
            active_package_digest: Some("rev-1".to_owned()),
            target_package_digest: "rev-2".to_owned(),
            target_catalog_finding,
            active_catalog_finding,
            unresolvable_reason: None,
            plan_kind: "compiled-additive",
            migration_step_count: 0,
            reviewed_plan_closed: None,
            durable_step_progress: None,
            executed: false,
        }
    }

    #[test]
    fn a_catalog_that_is_already_the_target_is_completable() {
        assert_eq!(
            classify(
                &report(None, Some("differs")),
                None,
                &snapshot("failed", Some("rev-2")),
            ),
            ReconcileOutcome::Completable
        );
    }

    #[test]
    fn a_catalog_that_is_still_the_active_package_is_revertible() {
        assert_eq!(
            classify(
                &report(Some("differs"), None),
                None,
                &snapshot("failed", Some("rev-2")),
            ),
            ReconcileOutcome::Revertible
        );
    }

    #[test]
    fn a_catalog_matching_neither_package_is_unresolvable() {
        assert_eq!(
            classify(
                &report(Some("differs"), Some("differs")),
                None,
                &snapshot("failed", Some("rev-2")),
            ),
            ReconcileOutcome::Unresolvable
        );
        assert_eq!(unresolvable_reason(None), UNRESOLVABLE_CATALOG_UNMATCHED);
    }

    #[test]
    fn a_reviewed_plan_that_committed_steps_can_only_be_completed() {
        let committed = ReviewedMigrationProgress {
            closed: false,
            durable_step_progress: true,
        };
        assert_eq!(
            classify(
                &report(Some("differs"), None),
                Some(committed),
                &snapshot("failed", Some("rev-2")),
            ),
            ReconcileOutcome::Unresolvable
        );
        assert_eq!(
            unresolvable_reason(Some(committed)),
            UNRESOLVABLE_STEPS_COMMITTED
        );
    }

    #[test]
    fn a_reviewed_plan_closed_with_committed_steps_names_the_catalog() {
        // Every step closed and committed rows, but the live catalog still
        // differs from the target, for example by an object an administrator
        // left behind. The steps are finished; the catalog is what the
        // operator must correct before the target can complete.
        let closed_with_committed_steps = ReviewedMigrationProgress {
            closed: true,
            durable_step_progress: true,
        };
        let unmatched_target = report(Some("differs"), Some("differs"));
        assert_eq!(
            classify(
                &unmatched_target,
                Some(closed_with_committed_steps),
                &snapshot("failed", Some("rev-2")),
            ),
            ReconcileOutcome::Unresolvable
        );
        assert_eq!(
            unresolvable_reason(Some(closed_with_committed_steps)),
            UNRESOLVABLE_CATALOG_UNMATCHED
        );
    }

    #[test]
    fn a_reviewed_plan_is_completable_only_once_every_step_closed() {
        let open = ReviewedMigrationProgress {
            closed: false,
            durable_step_progress: false,
        };
        assert_eq!(
            classify(
                &report(None, None),
                Some(open),
                &snapshot("failed", Some("rev-2"))
            ),
            ReconcileOutcome::Revertible
        );
        let closed = ReviewedMigrationProgress {
            closed: true,
            durable_step_progress: true,
        };
        assert_eq!(
            classify(
                &report(None, None),
                Some(closed),
                &snapshot("failed", Some("rev-2")),
            ),
            ReconcileOutcome::Completable
        );
    }

    #[test]
    fn a_ready_registry_is_never_classified_as_actionable() {
        assert_eq!(
            classify(&report(None, None), None, &snapshot("ready", None)),
            ReconcileOutcome::Unresolvable
        );
    }

    #[test]
    fn timeouts_stay_inside_their_bounds() {
        assert!(ReconcileTimeouts::new(Duration::ZERO, Duration::from_secs(1)).is_err());
        assert!(ReconcileTimeouts::new(Duration::from_secs(1), Duration::ZERO).is_err());
        assert!(ReconcileTimeouts::new(
            MAX_LOCK_TIMEOUT + Duration::from_secs(1),
            MAX_STATEMENT_TIMEOUT
        )
        .is_err());
        assert!(ReconcileTimeouts::new(
            MAX_LOCK_TIMEOUT,
            MAX_STATEMENT_TIMEOUT + Duration::from_secs(1)
        )
        .is_err());
        assert!(ReconcileTimeouts::new(MAX_LOCK_TIMEOUT, MAX_STATEMENT_TIMEOUT).is_ok());
    }
}
