// SPDX-License-Identifier: Apache-2.0

//! BReg-owned historical erasure maintenance for retained record history.
//!
//! This is intentionally one bounded maintenance path, not a retention-policy
//! framework. It erases retained journal bytes for one record through a caller
//! supplied revision, scrubs shared correction context for every affected
//! commit, preserves minimal commit stubs, and shrinks global history coverage
//! so old snapshot bookmarks cannot reconstruct erased bytes.
//!
//! Operators remain responsible for saved exports, downstream consumers that
//! already received event payloads, and database backup lifecycle. This path
//! records that responsibility in the maintenance audit entry; it does not
//! claim automatic deletion outside this database.

use std::fmt;

use registry_platform_audit::{AuditEntry, AuditProfile};
use serde_json::{json, Value};
use tokio_postgres::Client;
use uuid::Uuid;

use crate::audit::RegistryAudit;
use crate::history_commit::{lock_history_head, HistoryCommitError};
use crate::history_maintenance::{
    append_maintenance_entries, begin_maintenance_request, lock_registry, profile_is_keyed,
    set_local_timeouts, verify_ready_identity, HistoryMaintenanceError,
};
use crate::idempotency::{tombstone_erased_cached_responses, IdempotencyError};
use crate::migration::operator_reference_is_well_formed;
use crate::postgres::{
    verify_migration_role, ConnectionConfig, ExpectedRegistryIdentity, PostgresKernelError,
    RegistryLockKey, SqlIdentifier,
};

pub use crate::history_maintenance::HistoryMaintenanceTimeouts as HistoryErasureTimeouts;

const MAX_ENTITY_ID_BYTES: usize = 256;
const MAX_REASON_BYTES: usize = 1024;
pub(crate) const MAX_ERASURE_REVISIONS: i64 = 10_000;
const AUDIT_OPERATION_ID: &str = "history-erasure-maintenance";
/// The audit schema of the per-record history erasure entry.
pub const HISTORY_ERASURE_AUDIT_SCHEMA: &str = "breg-history-erasure-audit/v4";

#[derive(Clone, Eq, PartialEq)]
pub struct RecordHistoryErasureTarget<'a> {
    entity_id: &'a str,
    record_id: Uuid,
    erase_through_revision: i64,
    erase_files: Vec<String>,
}

impl fmt::Debug for RecordHistoryErasureTarget<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordHistoryErasureTarget")
            .field("entity_id", &self.entity_id)
            .field("record_id", &"<redacted>")
            .field("erase_through_revision", &self.erase_through_revision)
            .finish()
    }
}

impl<'a> RecordHistoryErasureTarget<'a> {
    #[must_use]
    pub fn new(entity_id: &'a str, record_id: Uuid, erase_through_revision: i64) -> Self {
        Self {
            entity_id,
            record_id,
            erase_through_revision,
            erase_files: Vec::new(),
        }
    }

    /// Select current file slots for explicit erasure. The caller supplies
    /// the verified active package's registry, whose identity the maintenance
    /// transaction checks before it writes anything.
    ///
    /// # Errors
    /// Returns [`HistoryErasureError::InvalidInput`] for an undeclared or
    /// repeated slot. An empty selection preserves every current file.
    pub fn with_erase_files(
        mut self,
        registry: &crate::CompiledRegistry,
        slots: &[String],
    ) -> Result<Self, HistoryErasureError> {
        if registry
            .entities()
            .get(self.entity_id)
            .is_some_and(|entity| entity.hierarchy.is_some())
        {
            return Err(HistoryErasureError::HierarchyNodeRefused);
        }
        if !slots.is_empty() {
            let entity = registry
                .entities()
                .get(self.entity_id)
                .ok_or(HistoryErasureError::InvalidInput)?;
            let unique: std::collections::BTreeSet<_> = slots.iter().collect();
            if unique.len() != slots.len()
                || slots
                    .iter()
                    .any(|slot| !entity.attachments.contains_key(slot))
            {
                return Err(HistoryErasureError::InvalidInput);
            }
        }
        self.erase_files = slots.to_vec();
        Ok(self)
    }
}

pub struct HistoryErasureRequest<'a, A = RegistryAudit> {
    pub expected: &'a ExpectedRegistryIdentity,
    pub migration_role: &'a SqlIdentifier,
    pub lock_key: RegistryLockKey,
    pub timeouts: HistoryErasureTimeouts,
    pub audit: &'a A,
    pub operator_reference: &'a str,
    pub reason: &'a str,
    pub target: RecordHistoryErasureTarget<'a>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryErasureOutcome {
    pub coverage_ready: bool,
    pub unavailable_after_position: Option<i64>,
    pub affected_commit_count: u64,
    pub erased_revision_count: u64,
    pub erased_commit_member_count: u64,
    pub scrubbed_change_context_count: u64,
    pub scrubbed_outbox_payload_count: u64,
    pub scrubbed_cached_response_count: u64,
    pub scrubbed_ingestion_receipt_count: u64,
    pub scrubbed_proposal_target_count: u64,
    pub scrubbed_proposal_submission_count: u64,
    pub removed_descriptor_count: u64,
    pub erased_file_reference_count: u64,
    pub kept_file_reference_count: u64,
    pub removed_proposal_link_count: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HistoryErasureError {
    #[error("history erasure is refused on a hierarchy node")]
    HierarchyNodeRefused,
    #[error("history erasure input is invalid")]
    InvalidInput,
    #[error("history erasure requires the configured migration authority")]
    MigrationAuthority,
    #[error("history erasure found no retained target history")]
    TargetUnavailable,
    #[error("history erasure cannot run while history coverage is not ready")]
    HistoryNotReady,
    #[error("history erasure found a cached response no JSON reader accepts")]
    CachedResponseUnreadable,
    #[error("another session held the exclusive migration lock past the lock timeout")]
    MigrationLockHeld,
    #[error("history erasure storage is unavailable")]
    Unavailable,
}

impl From<HistoryCommitError> for HistoryErasureError {
    fn from(error: HistoryCommitError) -> Self {
        match error {
            HistoryCommitError::InvalidInput => Self::InvalidInput,
            HistoryCommitError::NotReady => Self::HistoryNotReady,
            HistoryCommitError::UnknownReference
            | HistoryCommitError::WrongLineage
            | HistoryCommitError::FutureReference
            | HistoryCommitError::Unavailable => Self::Unavailable,
        }
    }
}

impl From<PostgresKernelError> for HistoryErasureError {
    fn from(error: PostgresKernelError) -> Self {
        Self::from(HistoryMaintenanceError::from(error))
    }
}

impl From<HistoryMaintenanceError> for HistoryErasureError {
    fn from(error: HistoryMaintenanceError) -> Self {
        match error {
            HistoryMaintenanceError::InvalidInput => Self::InvalidInput,
            HistoryMaintenanceError::MigrationAuthority => Self::MigrationAuthority,
            HistoryMaintenanceError::MigrationLockHeld => Self::MigrationLockHeld,
            HistoryMaintenanceError::Unavailable => Self::Unavailable,
        }
    }
}

impl From<IdempotencyError> for HistoryErasureError {
    fn from(error: IdempotencyError) -> Self {
        match error {
            IdempotencyError::InvalidInput => Self::InvalidInput,
            IdempotencyError::CachedResponseUnreadable => Self::CachedResponseUnreadable,
            IdempotencyError::Conflict
            | IdempotencyError::Expired
            | IdempotencyError::Timeout
            | IdempotencyError::Unavailable => Self::Unavailable,
        }
    }
}

/// Open the configured migration connection, verify the configured role, and
/// run the bounded erasure transaction under the Registry maintenance lock.
pub async fn erase_record_history_with_connection(
    connection: &ConnectionConfig,
    request: HistoryErasureRequest<'_>,
) -> Result<HistoryErasureOutcome, HistoryErasureError> {
    let pool = connection.build_pool()?;
    let mut client = pool
        .get()
        .await
        .map_err(|_| HistoryErasureError::Unavailable)?;
    erase_record_history(&mut client, request).await
}

/// Open the configured migration connection, verify the configured role, and
/// preview the bounded erasure transaction under the Registry maintenance
/// lock. The preview runs the exact standalone erasure SQL inside one
/// transaction that is explicitly rolled back before returning, and writes
/// no audit entry.
pub async fn preview_record_history_with_connection(
    connection: &ConnectionConfig,
    request: HistoryErasureRequest<'_, AuditProfile>,
) -> Result<HistoryErasureOutcome, HistoryErasureError> {
    let pool = connection.build_pool()?;
    let mut client = pool
        .get()
        .await
        .map_err(|_| HistoryErasureError::Unavailable)?;
    preview_record_history(&mut client, request).await
}

/// Run one targeted historical erasure through an already opened migration
/// connection. The transaction uses the exclusive Registry advisory lock, then
/// the commit-head row, preserving the runtime lock order. The erasure's
/// `request` entry is accepted before the transaction opens, and its
/// `response` entry is appended after the transaction commits.
pub async fn erase_record_history(
    client: &mut Client,
    request: HistoryErasureRequest<'_>,
) -> Result<HistoryErasureOutcome, HistoryErasureError> {
    erase_record_history_scoped(client, request, None).await
}

/// Preview one targeted historical erasure through an already opened migration
/// connection. The preview validates the same request, keyed audit profile,
/// migration role, and ready registry identity, takes the same lock order, and
/// runs the exact standalone erasure SQL in one transaction before explicitly
/// rolling it back. It opens no audit writer and writes no audit entry.
pub async fn preview_record_history(
    client: &mut Client,
    request: HistoryErasureRequest<'_, AuditProfile>,
) -> Result<HistoryErasureOutcome, HistoryErasureError> {
    validate_request(&request, request.audit)?;
    verify_migration_role(client, request.migration_role).await?;

    let transaction = client
        .transaction()
        .await
        .map_err(|_| HistoryErasureError::Unavailable)?;
    let result = execute_erasure_in_transaction(&transaction, &request, false).await;
    transaction
        .rollback()
        .await
        .map_err(|_| HistoryErasureError::Unavailable)?;
    result
}

/// Run the ordinary bounded erasure while correlating its audit entry and its
/// durable lifecycle progress to a parent maintenance lifecycle. The public generic erasure API remains
/// unscoped; only product-owned compound maintenance uses this marker.
pub(crate) async fn erase_record_history_for_lifecycle(
    client: &mut Client,
    request: HistoryErasureRequest<'_>,
    lifecycle_reference: &str,
) -> Result<HistoryErasureOutcome, HistoryErasureError> {
    if lifecycle_reference.is_empty() {
        return Err(HistoryErasureError::InvalidInput);
    }
    erase_record_history_scoped(client, request, Some(lifecycle_reference)).await
}

async fn erase_record_history_scoped(
    client: &mut Client,
    request: HistoryErasureRequest<'_>,
    lifecycle_reference: Option<&str>,
) -> Result<HistoryErasureOutcome, HistoryErasureError> {
    validate_request(&request, request.audit.profile())?;
    verify_migration_role(client, request.migration_role).await?;
    // A standalone erasure's request entry is accepted before its
    // transaction opens, so an audit outage erases nothing. A lifecycle
    // erasure runs under the request entry its parent lifecycle appended.
    let _attempt = match lifecycle_reference {
        None => Some(
            begin_maintenance_request(request.audit, history_erasure_request_entry(&request)?)
                .await?,
        ),
        Some(_) => None,
    };

    let transaction = client
        .transaction()
        .await
        .map_err(|_| HistoryErasureError::Unavailable)?;
    let outcome =
        execute_erasure_in_transaction(&transaction, &request, lifecycle_reference.is_some())
            .await?;
    let entry = history_erasure_entry(&request, &outcome, lifecycle_reference)?;
    if let Some(lifecycle_reference) = lifecycle_reference {
        record_lifecycle_erasure_progress(&transaction, &request, lifecycle_reference, &outcome)
            .await?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| HistoryErasureError::Unavailable)?;
    append_maintenance_entries(request.audit, vec![entry]).await?;
    Ok(outcome)
}

async fn execute_erasure_in_transaction<A>(
    transaction: &tokio_postgres::Transaction<'_>,
    request: &HistoryErasureRequest<'_, A>,
    lifecycle_scoped: bool,
) -> Result<HistoryErasureOutcome, HistoryErasureError> {
    set_local_timeouts(transaction, request.timeouts).await?;
    lock_registry(transaction, request.lock_key).await?;
    verify_ready_identity(transaction, request.expected, request.lock_key.posture()).await?;

    let closure_table = format!(
        "registry_derived.{}",
        crate::hierarchy::closure_table_name(request.target.entity_id)
    );
    let is_hierarchy_node: bool = transaction
        .query_one(
            "SELECT pg_catalog.to_regclass($1) IS NOT NULL",
            &[&closure_table],
        )
        .await
        .map_err(|_| HistoryErasureError::Unavailable)?
        .get(0);
    if is_hierarchy_node {
        return Err(HistoryErasureError::HierarchyNodeRefused);
    }

    let head = lock_history_head(transaction).await?;
    let summary = target_revision_summary(transaction, &request.target).await?;
    let affected_positions = affected_commit_positions(transaction, &request.target).await?;
    let coverage_update = if summary.revision_count == 0 {
        if lifecycle_scoped || request.target.erase_files.is_empty() || !head.coverage_ready {
            return Err(HistoryErasureError::TargetUnavailable);
        }
        // A named current file can outlive all of its history. Erasing it
        // does not move the snapshot boundary. The write below must actually
        // erase a live selected slot before this transaction may commit.
        CoverageUpdate {
            coverage_ready: head.coverage_ready,
            unavailable_after_position: head.unavailable_after_position,
        }
    } else {
        coverage_update_for_erasure(
            head.coverage_ready,
            head.coverage_baseline_position,
            head.unavailable_after_position,
            summary.has_unindexed_revisions,
            affected_positions.first().copied(),
            lifecycle_scoped,
        )?
    };

    let scrubbed_cached_response_count = tombstone_erased_cached_responses(
        transaction,
        request.target.entity_id,
        request.target.record_id,
        request.target.erase_through_revision,
        &affected_positions,
    )
    .await?;
    let scrubbed_ingestion_receipt_count = crate::ingestion_store::scrub_receipts_for_records(
        transaction,
        request.target.entity_id,
        request.target.record_id,
        request.target.erase_through_revision,
    )
    .await
    .map_err(|_| HistoryErasureError::Unavailable)?;
    let scrubbed_outbox_payload_count = scrub_outbox_payloads(transaction, &request.target).await?;
    // Proposals and target snapshots are workflow records, not
    // retained record history. Generic record-history erasure deliberately
    // preserves them; field-encryption erase-and-rebaseline has its own
    // narrowly scoped scrub for plaintext copies created before the flip.
    let scrubbed_proposal_target_count = 0;
    let scrubbed_proposal_submission_count = 0;
    let scrubbed_change_context_count =
        scrub_change_contexts(transaction, &affected_positions).await?;
    let erased_commit_member_count = delete_commit_members(transaction, &request.target).await?;
    // Files are current Record state. Ordinary history erasure clears the
    // attribution carried by erased revisions and erases only named slots.
    // Field-encryption erase-and-rebaseline keeps files and their attribution.
    let files = crate::attachment_store::erase_record_attachments(
        transaction,
        request.target.entity_id,
        request.target.record_id,
        (!lifecycle_scoped).then_some(request.target.erase_through_revision),
        &request.target.erase_files,
    )
    .await
    .map_err(|_| HistoryErasureError::Unavailable)?;
    if summary.revision_count == 0 && files.erased == 0 {
        return Err(HistoryErasureError::TargetUnavailable);
    }
    // An applied Proposal keeps its receipt, and its link to a revision this
    // erasure removes goes with that revision.
    let removed_proposal_link_count =
        delete_proposal_result_links(transaction, &request.target).await?;
    let erased_revision_count = delete_revisions(transaction, &request.target).await?;
    let removed_descriptor_count =
        delete_unreferenced_history_descriptors(transaction, request.expected).await?;
    update_coverage(transaction, coverage_update).await?;

    let outcome = HistoryErasureOutcome {
        coverage_ready: coverage_update.coverage_ready,
        unavailable_after_position: coverage_update.unavailable_after_position,
        affected_commit_count: u64::try_from(affected_positions.len())
            .map_err(|_| HistoryErasureError::Unavailable)?,
        erased_revision_count,
        erased_commit_member_count,
        scrubbed_change_context_count,
        scrubbed_outbox_payload_count,
        scrubbed_cached_response_count,
        scrubbed_ingestion_receipt_count,
        scrubbed_proposal_target_count,
        scrubbed_proposal_submission_count,
        removed_descriptor_count,
        erased_file_reference_count: files.erased,
        kept_file_reference_count: files.kept,
        removed_proposal_link_count,
    };
    if !lifecycle_scoped {
        record_standalone_erasure_coverage(transaction, &outcome).await?;
    }
    Ok(outcome)
}

async fn affected_commit_positions(
    transaction: &tokio_postgres::Transaction<'_>,
    target: &RecordHistoryErasureTarget<'_>,
) -> Result<Vec<i64>, HistoryErasureError> {
    let rows = transaction
        .query(
            "SELECT DISTINCT commit_position
               FROM registry_internal.registry_revision_commit_members
              WHERE entity_id = $1
                AND record_id = $2
                AND record_revision <= $3
              ORDER BY commit_position",
            &[
                &target.entity_id,
                &target.record_id,
                &target.erase_through_revision,
            ],
        )
        .await
        .map_err(|_| HistoryErasureError::Unavailable)?;
    Ok(rows.into_iter().map(|row| row.get(0)).collect())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TargetRevisionSummary {
    revision_count: i64,
    has_unindexed_revisions: bool,
}

async fn target_revision_summary(
    transaction: &tokio_postgres::Transaction<'_>,
    target: &RecordHistoryErasureTarget<'_>,
) -> Result<TargetRevisionSummary, HistoryErasureError> {
    let row = transaction
        .query_one(
            "SELECT count(*)::bigint,
                    COALESCE(bool_or(member.commit_position IS NULL), false)
               FROM registry_internal.registry_revisions AS revision
               LEFT JOIN registry_internal.registry_revision_commit_members AS member
                 ON member.entity_id = revision.entity_id
                AND member.record_id = revision.record_id
                AND member.record_revision = revision.record_revision
              WHERE revision.entity_id = $1
                AND revision.record_id = $2
                AND revision.record_revision <= $3",
            &[
                &target.entity_id,
                &target.record_id,
                &target.erase_through_revision,
            ],
        )
        .await
        .map_err(|_| HistoryErasureError::Unavailable)?;
    let summary = TargetRevisionSummary {
        revision_count: row.get(0),
        has_unindexed_revisions: row.get(1),
    };
    if summary.revision_count > MAX_ERASURE_REVISIONS {
        return Err(HistoryErasureError::InvalidInput);
    }
    Ok(summary)
}

async fn scrub_outbox_payloads(
    transaction: &tokio_postgres::Transaction<'_>,
    target: &RecordHistoryErasureTarget<'_>,
) -> Result<u64, HistoryErasureError> {
    transaction
        .execute(
            "UPDATE registry_internal.registry_outbox AS outbox
                SET payload = NULL
              WHERE outbox.payload IS NOT NULL
                AND EXISTS (
                    SELECT 1
                      FROM registry_internal.registry_revisions AS revision
                     WHERE revision.entity_id = $1
                       AND revision.record_id = $2
                       AND revision.record_revision <= $3
                       AND outbox.entity_id = revision.entity_id
                       AND outbox.record_reference = revision.record_reference
                       AND outbox.record_revision = revision.record_revision
                )",
            &[
                &target.entity_id,
                &target.record_id,
                &target.erase_through_revision,
            ],
        )
        .await
        .map_err(|_| HistoryErasureError::Unavailable)
}

async fn scrub_change_contexts(
    transaction: &tokio_postgres::Transaction<'_>,
    affected_positions: &[i64],
) -> Result<u64, HistoryErasureError> {
    transaction
        .execute(
            "UPDATE registry_internal.registry_revision_commits
                SET change_context = NULL, change_context_digest = NULL
              WHERE commit_position = ANY($1::bigint[])
                AND change_context IS NOT NULL",
            &[&affected_positions],
        )
        .await
        .map_err(|_| HistoryErasureError::Unavailable)
}

async fn delete_commit_members(
    transaction: &tokio_postgres::Transaction<'_>,
    target: &RecordHistoryErasureTarget<'_>,
) -> Result<u64, HistoryErasureError> {
    transaction
        .execute(
            "DELETE FROM registry_internal.registry_revision_commit_members
              WHERE entity_id = $1
                AND record_id = $2
                AND record_revision <= $3",
            &[
                &target.entity_id,
                &target.record_id,
                &target.erase_through_revision,
            ],
        )
        .await
        .map_err(|_| HistoryErasureError::Unavailable)
}

async fn delete_proposal_result_links(
    transaction: &tokio_postgres::Transaction<'_>,
    target: &RecordHistoryErasureTarget<'_>,
) -> Result<u64, HistoryErasureError> {
    transaction
        .execute(
            "DELETE FROM registry_internal.registry_proposal_results
              WHERE target_entity_id = $1
                AND target_record_id = $2
                AND target_revision <= $3",
            &[
                &target.entity_id,
                &target.record_id,
                &target.erase_through_revision,
            ],
        )
        .await
        .map_err(|_| HistoryErasureError::Unavailable)
}

async fn delete_revisions(
    transaction: &tokio_postgres::Transaction<'_>,
    target: &RecordHistoryErasureTarget<'_>,
) -> Result<u64, HistoryErasureError> {
    transaction
        .execute(
            "DELETE FROM registry_internal.registry_revisions
              WHERE entity_id = $1
                AND record_id = $2
                AND record_revision <= $3",
            &[
                &target.entity_id,
                &target.record_id,
                &target.erase_through_revision,
            ],
        )
        .await
        .map_err(|_| HistoryErasureError::Unavailable)
}

async fn delete_unreferenced_history_descriptors(
    transaction: &tokio_postgres::Transaction<'_>,
    expected: &ExpectedRegistryIdentity,
) -> Result<u64, HistoryErasureError> {
    transaction
        .execute(
            "DELETE FROM registry_internal.registry_history_schemas AS descriptor
              WHERE descriptor.package_revision <> $1
                AND NOT EXISTS (
                    SELECT 1
                      FROM registry_internal.registry_revisions AS revision
                     WHERE revision.package_revision = descriptor.package_revision
                )",
            &[&expected.activation_id],
        )
        .await
        .map_err(|_| HistoryErasureError::Unavailable)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CoverageUpdate {
    coverage_ready: bool,
    unavailable_after_position: Option<i64>,
}

fn coverage_update_for_erasure(
    current_ready: bool,
    coverage_baseline_position: i64,
    current_unavailable_after_position: Option<i64>,
    has_unindexed_revisions: bool,
    earliest_affected_position: Option<i64>,
    lifecycle_scoped: bool,
) -> Result<CoverageUpdate, HistoryErasureError> {
    // A lifecycle erasure is never a recorded standalone erasure, so it must
    // not leave coverage ready for the successor interlock to admit.
    if !current_ready || has_unindexed_revisions || lifecycle_scoped {
        return Ok(CoverageUpdate {
            coverage_ready: false,
            unavailable_after_position: current_unavailable_after_position,
        });
    }
    let earliest = earliest_affected_position.ok_or(HistoryErasureError::TargetUnavailable)?;
    if earliest <= coverage_baseline_position {
        return Ok(CoverageUpdate {
            coverage_ready: false,
            unavailable_after_position: current_unavailable_after_position,
        });
    }
    let requested = earliest
        .checked_sub(1)
        .ok_or(HistoryErasureError::InvalidInput)?;
    Ok(CoverageUpdate {
        coverage_ready: true,
        unavailable_after_position: Some(
            current_unavailable_after_position.map_or(requested, |current| current.min(requested)),
        ),
    })
}

async fn update_coverage(
    transaction: &tokio_postgres::Transaction<'_>,
    update: CoverageUpdate,
) -> Result<(), HistoryErasureError> {
    let changed = transaction
        .execute(
            "UPDATE registry_internal.registry_commit_head
                SET coverage_ready = $1,
                    unavailable_after_position = $2,
                    updated_at = transaction_timestamp()
              WHERE singleton
                AND (
                    unavailable_after_position IS NULL
                    OR $2::bigint IS NULL
                    OR unavailable_after_position >= $2
                )",
            &[&update.coverage_ready, &update.unavailable_after_position],
        )
        .await
        .map_err(|_| HistoryErasureError::Unavailable)?;
    if changed != 1 {
        return Err(HistoryErasureError::Unavailable);
    }
    Ok(())
}

/// Record the coverage a standalone erasure left ready, in the same commit as
/// the erasure. A successor apply admits a ready head with an unavailable
/// position only when this row names that position; a lifecycle erasure
/// records no row, so it still freezes successors until a rebaseline.
async fn record_standalone_erasure_coverage(
    transaction: &tokio_postgres::Transaction<'_>,
    outcome: &HistoryErasureOutcome,
) -> Result<(), HistoryErasureError> {
    let (true, Some(unavailable_after_position)) =
        (outcome.coverage_ready, outcome.unavailable_after_position)
    else {
        return Ok(());
    };
    transaction
        .execute(
            "INSERT INTO registry_internal.registry_history_erasure_coverage
                    (unavailable_after_position)
             VALUES ($1)
             ON CONFLICT (unavailable_after_position) DO NOTHING",
            &[&unavailable_after_position],
        )
        .await
        .map_err(|_| HistoryErasureError::Unavailable)?;
    Ok(())
}

/// Record one lifecycle-correlated erasure's counts, in the same commit as the
/// erasure, so the closing lifecycle step aggregates durable state rather
/// than audit output.
async fn record_lifecycle_erasure_progress(
    transaction: &tokio_postgres::Transaction<'_>,
    request: &HistoryErasureRequest<'_>,
    lifecycle_reference: &str,
    outcome: &HistoryErasureOutcome,
) -> Result<(), HistoryErasureError> {
    let target_record_reference = lifecycle_target_record_reference(request)?;
    let count = |value: u64| i64::try_from(value).map_err(|_| HistoryErasureError::Unavailable);
    transaction
        .execute(
            "INSERT INTO registry_internal.registry_field_encryption_lifecycle_progress
                    (lifecycle_reference, progress_kind, target_record_reference,
                     erased_revision_count, erased_commit_member_count,
                     scrubbed_change_context_count, scrubbed_outbox_payload_count,
                     scrubbed_cached_response_count, removed_descriptor_count)
             VALUES ($1, 'record-erasure', $2, $3, $4, $5, $6, $7, $8)",
            &[
                &lifecycle_reference,
                &target_record_reference,
                &count(outcome.erased_revision_count)?,
                &count(outcome.erased_commit_member_count)?,
                &count(outcome.scrubbed_change_context_count)?,
                &count(outcome.scrubbed_outbox_payload_count)?,
                &count(outcome.scrubbed_cached_response_count)?,
                &count(outcome.removed_descriptor_count)?,
            ],
        )
        .await
        .map_err(|_| HistoryErasureError::Unavailable)?;
    Ok(())
}

fn lifecycle_target_record_reference(
    request: &HistoryErasureRequest<'_>,
) -> Result<String, HistoryErasureError> {
    request
        .audit
        .profile()
        .key_hasher()
        .audit_reference_hash(
            "breg-history-erasure-target-record-v1",
            &request.expected.activation_id,
            &format!("{}:{}", request.target.entity_id, request.target.record_id),
        )
        .map_err(|_| HistoryErasureError::InvalidInput)
}

/// The keyed operator, target, and reason references one erasure's entries
/// carry instead of the values they name.
struct ErasureReferences {
    operator: String,
    target: String,
    reason: String,
}

fn erasure_references(
    request: &HistoryErasureRequest<'_>,
) -> Result<ErasureReferences, HistoryErasureError> {
    if !profile_is_keyed(request.audit.profile()) {
        return Err(HistoryErasureError::InvalidInput);
    }
    let key_hasher = request.audit.profile().key_hasher();
    let operator = key_hasher
        .audit_reference_hash(
            "breg-history-erasure-operator-v1",
            &request.expected.activation_id,
            request.operator_reference,
        )
        .map_err(|_| HistoryErasureError::InvalidInput)?;
    let target = key_hasher
        .audit_reference_hash(
            "breg-history-erasure-target-v1",
            &request.expected.activation_id,
            &format!(
                "{}:{}:{}",
                request.target.entity_id,
                request.target.record_id,
                request.target.erase_through_revision
            ),
        )
        .map_err(|_| HistoryErasureError::InvalidInput)?;
    let reason = key_hasher
        .audit_reference_hash(
            "breg-history-erasure-reason-v1",
            &request.expected.activation_id,
            request.reason,
        )
        .map_err(|_| HistoryErasureError::InvalidInput)?;
    Ok(ErasureReferences {
        operator,
        target,
        reason,
    })
}

/// Build a standalone erasure's `request` entry, correlated by its keyed
/// target reference as its `response` entry is. It says what to erase again
/// after a restore: the Record type, the Record as other entries of this
/// activation reference it, the last revision and the file slots, all without
/// a value.
fn history_erasure_request_entry(
    request: &HistoryErasureRequest<'_>,
) -> Result<AuditEntry, HistoryErasureError> {
    let references = erasure_references(request)?;
    let record = request
        .audit
        .profile()
        .key_hasher()
        .audit_reference_hash(
            "breg-record-v1",
            &request.expected.activation_id,
            &request.target.record_id.to_string(),
        )
        .map_err(|_| HistoryErasureError::InvalidInput)?;
    Ok(AuditEntry::request(
        HISTORY_ERASURE_AUDIT_SCHEMA,
        references.target.clone(),
        json!({
            "phase": "attempt",
            "outcome": "started",
            "operationId": AUDIT_OPERATION_ID,
            "activationId": request.expected.activation_id,
            "operatorReference": references.operator,
            "targetReference": references.target,
            "reasonReference": references.reason,
            "recordType": request.target.entity_id,
            "recordReference": record,
            "eraseThroughRevision": request.target.erase_through_revision,
            "eraseFiles": request.target.erase_files,
            "eraseFileCount": request.target.erase_files.len(),
        }),
    ))
}

/// Build the erasure's `response` entry, correlated by the parent lifecycle
/// reference or, for a standalone erasure, by its keyed target reference.
fn history_erasure_entry(
    request: &HistoryErasureRequest<'_>,
    outcome: &HistoryErasureOutcome,
    lifecycle_reference: Option<&str>,
) -> Result<AuditEntry, HistoryErasureError> {
    let ErasureReferences {
        operator: operator_reference,
        target: target_reference,
        reason: reason_reference,
    } = erasure_references(request)?;
    let mut record = json!({
        "phase": "terminal",
        "outcome": "committed",
        "operationId": AUDIT_OPERATION_ID,
        "activationId": request.expected.activation_id,
        "operatorReference": operator_reference,
        "targetReference": target_reference,
        "reasonReference": reason_reference,
        "coverageReady": outcome.coverage_ready,
        "unavailableAfterPosition": outcome.unavailable_after_position,
        "affectedCommitCount": outcome.affected_commit_count,
        "erasedRevisionCount": outcome.erased_revision_count,
        "erasedCommitMemberCount": outcome.erased_commit_member_count,
        "scrubbedChangeContextCount": outcome.scrubbed_change_context_count,
        "scrubbedOutboxPayloadCount": outcome.scrubbed_outbox_payload_count,
        "scrubbedCachedResponseCount": outcome.scrubbed_cached_response_count,
        "scrubbedIngestionReceiptCount": outcome.scrubbed_ingestion_receipt_count,
        "scrubbedProposalTargetCount": outcome.scrubbed_proposal_target_count,
        "scrubbedProposalSubmissionCount": outcome.scrubbed_proposal_submission_count,
        "removedDescriptorCount": outcome.removed_descriptor_count,
        "erasedFileReferenceCount": outcome.erased_file_reference_count,
        "keptFileReferenceCount": outcome.kept_file_reference_count,
        "removedProposalLinkCount": outcome.removed_proposal_link_count,
        "operatorResponsibility": "saved_exports_event_consumers_and_backups",
        "stubPolicy": "commit_position_and_minimized_origin_retained_context_removed",
    });
    let correlation = lifecycle_reference
        .map_or_else(|| target_reference.clone(), std::borrow::ToOwned::to_owned);
    if let Some(lifecycle_reference) = lifecycle_reference {
        let object = record
            .as_object_mut()
            .ok_or(HistoryErasureError::Unavailable)?;
        let target_record_reference = lifecycle_target_record_reference(request)?;
        object.insert(
            "lifecycleReference".to_owned(),
            Value::String(lifecycle_reference.to_owned()),
        );
        object.insert(
            "targetRecordReference".to_owned(),
            Value::String(target_record_reference),
        );
    }
    Ok(AuditEntry::response(
        HISTORY_ERASURE_AUDIT_SCHEMA,
        correlation,
        record,
    ))
}

fn validate_request<A>(
    request: &HistoryErasureRequest<'_, A>,
    audit_profile: &AuditProfile,
) -> Result<(), HistoryErasureError> {
    request.expected.validate()?;
    if request.target.entity_id.is_empty()
        || request.target.entity_id.len() > MAX_ENTITY_ID_BYTES
        || request.target.entity_id.chars().any(char::is_control)
        || request.target.erase_through_revision <= 0
        || !operator_reference_is_well_formed(request.operator_reference)
        || request.reason.is_empty()
        || request.reason.len() > MAX_REASON_BYTES
        || request.reason.chars().any(char::is_control)
        || !profile_is_keyed(audit_profile)
    {
        return Err(HistoryErasureError::InvalidInput);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const STANDALONE: bool = false;
    const LIFECYCLE: bool = true;

    #[test]
    fn standalone_erasure_after_the_baseline_narrows_ready_coverage() {
        assert_eq!(
            coverage_update_for_erasure(true, 0, None, false, Some(2), STANDALONE)
                .expect("coverage update"),
            CoverageUpdate {
                coverage_ready: true,
                unavailable_after_position: Some(1),
            }
        );
        assert_eq!(
            coverage_update_for_erasure(true, 0, Some(1), false, Some(5), STANDALONE)
                .expect("coverage update"),
            CoverageUpdate {
                coverage_ready: true,
                unavailable_after_position: Some(1),
            },
            "an earlier boundary is never widened"
        );
    }

    #[test]
    fn erasure_at_or_before_the_baseline_leaves_coverage_not_ready() {
        assert_eq!(
            coverage_update_for_erasure(true, 3, None, false, Some(3), STANDALONE)
                .expect("coverage update"),
            CoverageUpdate {
                coverage_ready: false,
                unavailable_after_position: None,
            }
        );
    }

    #[test]
    fn not_ready_coverage_or_unindexed_revisions_stay_not_ready() {
        for (ready, unindexed) in [(false, false), (true, true)] {
            assert_eq!(
                coverage_update_for_erasure(ready, 0, Some(4), unindexed, Some(6), STANDALONE)
                    .expect("coverage update"),
                CoverageUpdate {
                    coverage_ready: false,
                    unavailable_after_position: Some(4),
                }
            );
        }
    }

    #[test]
    fn lifecycle_erasure_never_leaves_coverage_ready() {
        assert_eq!(
            coverage_update_for_erasure(true, 0, Some(4), false, Some(2), LIFECYCLE)
                .expect("coverage update"),
            CoverageUpdate {
                coverage_ready: false,
                unavailable_after_position: Some(4),
            }
        );
    }

    #[test]
    fn preview_request_validation_requires_keyed_audit_profile() {
        let expected = ExpectedRegistryIdentity {
            package_id: "registry-example".to_owned(),
            database_id: "db-example".to_owned(),
            package_digest: "sha256:example".to_owned(),
            activation_id: "3b0c7a52-5d1e-4f6a-8b9c-0d1e2f3a4b03".to_owned(),
            schema_fingerprint: "fingerprint-example".to_owned(),
        };
        let migration_role = SqlIdentifier::parse("breg_migration").expect("valid migration role");
        let lock_key = RegistryLockKey::derive(&expected.package_id).expect("lock key derives");
        let timeouts = HistoryErasureTimeouts::new(
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(5),
        )
        .expect("timeouts are valid");
        let record_id =
            Uuid::parse_str("018feaa0-68f9-4a45-b9e3-58436df07af7").expect("valid record id");

        let unkeyed = AuditProfile::unkeyed_dev_only();
        let unkeyed_request = HistoryErasureRequest {
            expected: &expected,
            migration_role: &migration_role,
            lock_key,
            timeouts,
            audit: &unkeyed,
            operator_reference: "operator-1",
            reason: "approved retention request",
            target: RecordHistoryErasureTarget::new("entity", record_id, 1),
        };
        assert_eq!(
            validate_request(&unkeyed_request, unkeyed_request.audit),
            Err(HistoryErasureError::InvalidInput)
        );

        let mut key = vec![0; 32];
        getrandom::fill(&mut key).expect("the test host supplies randomness");
        let keyed =
            AuditProfile::production_from_secret_bytes(key.into()).expect("keyed audit profile");
        let keyed_request = HistoryErasureRequest {
            audit: &keyed,
            ..unkeyed_request
        };
        assert_eq!(
            validate_request(&keyed_request, keyed_request.audit),
            Ok(())
        );
    }

    fn request<'a>(
        fixture: &'a crate::migration::tests::MaintenanceFixture,
        operator_reference: &'a str,
        reason: &'a str,
    ) -> HistoryErasureRequest<'a> {
        HistoryErasureRequest {
            expected: &fixture.first,
            migration_role: &fixture.migration_role,
            lock_key: fixture.lock_key,
            timeouts: fixture.timeouts,
            audit: &fixture.keyed_audit,
            operator_reference,
            reason,
            target: RecordHistoryErasureTarget::new("membership", Uuid::from_u128(2), 1),
        }
    }

    #[test]
    fn validate_request_enforces_shared_operator_reference_grammar() {
        use registry_platform_audit::operator_reason::MAXIMUM_OPERATOR_REFERENCE_CHARS;

        use crate::migration::tests::{
            invalid_operator_references, max_valid_operator_reference, MaintenanceFixture,
        };

        const CANARY: &str = "erasure-lib-canary-3c1a";
        const FREE_TEXT_REASON: &str = "approved retention request; ticket #42 with free text and more than 64 bytes of context";
        assert!(FREE_TEXT_REASON.len() > MAXIMUM_OPERATOR_REFERENCE_CHARS);

        let fixture = MaintenanceFixture::new("erasure", 0x71);
        let max_valid = max_valid_operator_reference();
        let valid = request(&fixture, &max_valid, FREE_TEXT_REASON);
        assert_eq!(validate_request(&valid, valid.audit.profile()), Ok(()));
        let unkeyed = HistoryErasureRequest {
            audit: &fixture.unkeyed_audit,
            ..request(&fixture, &max_valid, FREE_TEXT_REASON)
        };
        assert_eq!(
            validate_request(&unkeyed, unkeyed.audit.profile()),
            Err(HistoryErasureError::InvalidInput)
        );

        for invalid in invalid_operator_references(CANARY) {
            let refused = request(&fixture, &invalid, FREE_TEXT_REASON);
            let error = validate_request(&refused, refused.audit.profile())
                .expect_err("invalid operator reference is refused");
            assert_eq!(error, HistoryErasureError::InvalidInput, "{invalid:?}");
            let rendered = format!("{error:?} {error}");
            assert!(!rendered.contains(CANARY), "{rendered}");
        }
    }

    #[test]
    fn erasure_references_preserves_keyed_activation_scoped_operator_hash() {
        use crate::migration::tests::MaintenanceFixture;

        const VALUE: &str = "Ops.2026_12:inc/1#42-A";
        const REASON: &str = "approved retention request; ticket #42";

        let fixture = MaintenanceFixture::new("erasure", 0x71);
        let req = request(&fixture, VALUE, REASON);
        let references = erasure_references(&req).expect("erasure references hash");
        assert_eq!(
            references.operator,
            fixture.expected_hash("breg-history-erasure-operator-v1", VALUE)
        );
        assert!(references.operator.starts_with("hmac-sha256:"));
        assert!(!references.operator.contains(VALUE));
        assert_ne!(
            references.operator,
            erasure_references(&HistoryErasureRequest {
                expected: &fixture.second,
                ..request(&fixture, VALUE, REASON)
            })
            .expect("second activation hashes")
            .operator
        );
        assert_ne!(
            references.operator,
            erasure_references(&request(&fixture, &VALUE.to_ascii_lowercase(), REASON))
                .expect("case-different reference hashes")
                .operator
        );

        let entry = history_erasure_request_entry(&req).expect("request entry builds");
        assert_eq!(entry.record()["operatorReference"], references.operator);
        assert_eq!(entry.record()["reasonReference"], references.reason);
        let rendered = entry.record().to_string();
        assert!(!rendered.contains(VALUE) && !rendered.contains(REASON));
    }
}
