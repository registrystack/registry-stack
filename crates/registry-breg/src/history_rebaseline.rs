// SPDX-License-Identifier: Apache-2.0

//! BReg-owned coverage rebaseline for retained record history.
//!
//! A historical erasure shrinks global snapshot coverage: it marks every
//! position at or after the earliest erased commit unavailable, or clears
//! coverage entirely when it reached the baseline. Nothing in the write path
//! widens coverage again, so `:snapshot` reads of current state stay refused
//! until an operator re-establishes a covered starting position.
//!
//! This is that bounded maintenance path. It resurrects nothing: it proves the
//! retained journal head of every live row still reproduces that row, then
//! installs one baseline commit at the head and moves the coverage baseline to
//! it. References before the new baseline stay refused, because the bytes they
//! named are gone.

use registry_platform_audit::AuditEntry;
use serde_json::json;
use tokio_postgres::Client;
use uuid::Uuid;

use crate::audit::RegistryAudit;
use crate::history_commit::{
    allocate_coverage_baseline_commit, lock_history_head, HistoryCommitError,
};
use crate::history_maintenance::{
    append_maintenance_entries, begin_maintenance_request, lock_registry, profile_is_keyed,
    set_local_timeouts, verify_ready_identity, HistoryMaintenanceError,
};
use crate::history_migration::{
    verify_every_live_row_matches_its_journal_head, HistoryMigrationError,
};
use crate::migration::operator_reference_is_well_formed;
use crate::model::CompiledRegistry;
use crate::postgres::{
    set_force_row_security, verify_migration_role, ConnectionConfig, ExpectedRegistryIdentity,
    PostgresKernelError, RegistryLockKey, SqlIdentifier,
};

pub use crate::history_maintenance::HistoryMaintenanceTimeouts as HistoryRebaselineTimeouts;

const AUDIT_OPERATION_ID: &str = "history-rebaseline-maintenance";
const BASELINE_SYSTEM_ORIGIN: &str = "breg-coverage-rebaseline-v1";
/// The audit schema of the coverage rebaseline entry.
pub const HISTORY_REBASELINE_AUDIT_SCHEMA: &str = "breg-history-rebaseline-audit/v3";

pub struct HistoryRebaselineRequest<'a> {
    pub expected: &'a ExpectedRegistryIdentity,
    pub migration_role: &'a SqlIdentifier,
    pub lock_key: RegistryLockKey,
    pub timeouts: HistoryRebaselineTimeouts,
    pub audit: &'a RegistryAudit,
    pub operator_reference: &'a str,
    pub registry: &'a CompiledRegistry,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryRebaselineOutcome {
    pub baseline_position: i64,
    pub verified_entity_count: u64,
    pub verified_record_count: u64,
    pub previous_coverage_baseline_position: i64,
    pub previous_unavailable_after_position: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HistoryRebaselineError {
    #[error("history rebaseline input is invalid")]
    InvalidInput,
    #[error("history rebaseline requires the configured migration authority")]
    MigrationAuthority,
    #[error("history coverage is already complete")]
    CoverageComplete,
    #[error("history rebaseline cannot run before a history baseline exists")]
    HistoryNotReady,
    #[error("history rebaseline requires every retained journal head to be indexed by a commit")]
    UnindexedRevisions,
    #[error("history rebaseline requires the retained journal head to reproduce every live row")]
    LiveHistoryMismatch,
    #[error("another session held the exclusive migration lock past the lock timeout")]
    MigrationLockHeld,
    #[error("history rebaseline storage is unavailable")]
    Unavailable,
}

impl From<HistoryCommitError> for HistoryRebaselineError {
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

impl From<PostgresKernelError> for HistoryRebaselineError {
    fn from(error: PostgresKernelError) -> Self {
        Self::from(HistoryMaintenanceError::from(error))
    }
}

impl From<HistoryMaintenanceError> for HistoryRebaselineError {
    fn from(error: HistoryMaintenanceError) -> Self {
        match error {
            HistoryMaintenanceError::InvalidInput => Self::InvalidInput,
            HistoryMaintenanceError::MigrationAuthority => Self::MigrationAuthority,
            HistoryMaintenanceError::MigrationLockHeld => Self::MigrationLockHeld,
            HistoryMaintenanceError::Unavailable => Self::Unavailable,
        }
    }
}

impl From<HistoryMigrationError> for HistoryRebaselineError {
    fn from(error: HistoryMigrationError) -> Self {
        match error {
            HistoryMigrationError::UnexpectedRowShape => Self::LiveHistoryMismatch,
            HistoryMigrationError::UnsupportedObject => Self::InvalidInput,
            _ => Self::Unavailable,
        }
    }
}

/// Open the configured migration connection, verify the configured role, and
/// run the bounded rebaseline transaction under the Registry maintenance lock.
pub async fn rebaseline_history_coverage_with_connection(
    connection: &ConnectionConfig,
    request: HistoryRebaselineRequest<'_>,
) -> Result<HistoryRebaselineOutcome, HistoryRebaselineError> {
    let pool = connection.build_pool()?;
    let mut client = pool
        .get()
        .await
        .map_err(|_| HistoryRebaselineError::Unavailable)?;
    rebaseline_history_coverage(&mut client, request).await
}

/// Re-establish snapshot coverage from the current state through an already
/// opened migration connection. The transaction takes the exclusive Registry
/// advisory lock, then the commit-head row, preserving the runtime lock order
/// the erasure path uses. The rebaseline's `request` entry is accepted before
/// the transaction opens, and its `response` entry, under the same
/// correlation, is appended after the transaction commits.
pub async fn rebaseline_history_coverage(
    client: &mut Client,
    request: HistoryRebaselineRequest<'_>,
) -> Result<HistoryRebaselineOutcome, HistoryRebaselineError> {
    validate_request(&request)?;
    verify_migration_role(client, request.migration_role).await?;
    // The baseline position is known only once the transaction allocates it,
    // so one invocation correlates its two entries by a fresh identifier.
    let correlation = Uuid::new_v4().to_string();
    let _attempt = begin_maintenance_request(
        request.audit,
        history_rebaseline_request_entry(&request, correlation.clone())?,
    )
    .await?;

    let transaction = client
        .transaction()
        .await
        .map_err(|_| HistoryRebaselineError::Unavailable)?;
    set_local_timeouts(&transaction, request.timeouts).await?;
    lock_registry(&transaction, request.lock_key).await?;
    verify_ready_identity(&transaction, request.expected, request.lock_key.posture()).await?;

    let outcome = rebaseline_history_coverage_in_transaction(&transaction, &request).await?;
    let entry = history_rebaseline_entry(&request, &outcome, correlation)?;
    transaction
        .commit()
        .await
        .map_err(|_| HistoryRebaselineError::Unavailable)?;
    append_maintenance_entries(request.audit, vec![entry]).await?;
    Ok(outcome)
}

/// Re-establish coverage inside a caller-owned maintenance transaction. The
/// caller must already hold the Registry advisory lock and have verified the
/// ready identity. Keeping commit ownership outside this helper lets a
/// compound maintenance lifecycle record its own terminal state in the same
/// commit; the caller builds the rebaseline entry with
/// [`history_rebaseline_entry`] and appends it after that commit.
pub(crate) async fn rebaseline_history_coverage_in_transaction(
    transaction: &tokio_postgres::Transaction<'_>,
    request: &HistoryRebaselineRequest<'_>,
) -> Result<HistoryRebaselineOutcome, HistoryRebaselineError> {
    validate_request(request)?;

    let head = lock_history_head(transaction).await?;
    if head.coverage_ready && head.unavailable_after_position.is_none() {
        return Err(HistoryRebaselineError::CoverageComplete);
    }
    if has_unindexed_journal_heads(transaction).await? {
        return Err(HistoryRebaselineError::UnindexedRevisions);
    }

    // Prove the retained journal head of every live row still reproduces that
    // row, so the new baseline vouches only for state the journal already
    // holds. A live registry's journal legitimately spans several package
    // revisions, so no single revision is required of the heads. The check
    // reads the live rows page by page, so it bounds memory, not the number of
    // live rows.
    //
    // Entity tables force row-level security on their owner, so the check reads
    // nothing until the migration authority lifts that force for this
    // transaction, exactly as an existing-data migration baseline does. Every
    // other role keeps its policies, and the force is restored before the
    // transaction commits. Lifting it is an ALTER TABLE, so every entity table
    // is held in ACCESS EXCLUSIVE mode from here until the transaction ends:
    // reads wait as well as writes for the whole verification. The migration
    // role holds no BYPASSRLS authority, which is what would let it read
    // without that lock, and it keeps none.
    let tables = entity_tables(request.registry);
    set_force_row_security(transaction, &tables, false).await?;
    let verified =
        verify_every_live_row_matches_its_journal_head(transaction, request.registry.entities())
            .await;
    set_force_row_security(transaction, &tables, true).await?;
    let verified_record_count = verified?;

    // Every retained journal head is already indexed, which the refusal above
    // proved, so the baseline commit carries no member of its own. It is the
    // covered position reconstruction starts from; the members earlier commits
    // hold reproduce the live rows verified here.
    let committed = allocate_coverage_baseline_commit(
        transaction,
        &head,
        &request.expected.activation_id,
        BASELINE_SYSTEM_ORIGIN,
    )
    .await?;
    let changed = transaction
        .execute(
            "UPDATE registry_internal.registry_commit_head
                SET coverage_baseline_position = $1,
                    coverage_ready = true,
                    unavailable_after_position = NULL,
                    updated_at = transaction_timestamp()
              WHERE singleton",
            &[&committed.position],
        )
        .await
        .map_err(|_| HistoryRebaselineError::Unavailable)?;
    if changed != 1 {
        return Err(HistoryRebaselineError::Unavailable);
    }

    let outcome = HistoryRebaselineOutcome {
        baseline_position: committed.position,
        verified_entity_count: u64::try_from(request.registry.entities().len())
            .map_err(|_| HistoryRebaselineError::Unavailable)?,
        verified_record_count,
        previous_coverage_baseline_position: head.coverage_baseline_position,
        previous_unavailable_after_position: head.unavailable_after_position,
    };
    Ok(outcome)
}

fn entity_tables(registry: &CompiledRegistry) -> Vec<String> {
    registry
        .entities()
        .values()
        .map(|entity| entity.physical_table.clone())
        .collect()
}

/// Report whether any retained journal head carries no commit member.
///
/// Reconstruction from the new baseline reads the newest member at or before
/// the position it starts from, so it reaches a record only through the commit
/// that indexes that record's journal head. Earlier revisions an existing-data
/// migration left outside the commit index are unreachable from every covered
/// position and cannot make the new baseline vouch for anything.
async fn has_unindexed_journal_heads(
    transaction: &tokio_postgres::Transaction<'_>,
) -> Result<bool, HistoryRebaselineError> {
    let row = transaction
        .query_one(
            "SELECT EXISTS (
                 SELECT 1
                   FROM (
                       SELECT DISTINCT ON (entity_id, record_id)
                              entity_id, record_id, record_revision
                         FROM registry_internal.registry_revisions
                        ORDER BY entity_id, record_id, record_revision DESC
                   ) AS head
                   LEFT JOIN registry_internal.registry_revision_commit_members AS member
                     ON member.entity_id = head.entity_id
                    AND member.record_id = head.record_id
                    AND member.record_revision = head.record_revision
                  WHERE member.commit_position IS NULL
             )",
            &[],
        )
        .await
        .map_err(|_| HistoryRebaselineError::Unavailable)?;
    Ok(row.get::<_, bool>(0))
}

/// Build the rebaseline's `response` entry under `correlation`: the new
/// baseline position for a standalone rebaseline, or the lifecycle reference
/// of the compound lifecycle that closed with it.
fn rebaseline_operator_reference(
    request: &HistoryRebaselineRequest<'_>,
) -> Result<String, HistoryRebaselineError> {
    if !profile_is_keyed(request.audit.profile()) {
        return Err(HistoryRebaselineError::InvalidInput);
    }
    request
        .audit
        .profile()
        .key_hasher()
        .audit_reference_hash(
            "breg-history-rebaseline-operator-v1",
            &request.expected.activation_id,
            request.operator_reference,
        )
        .map_err(|_| HistoryRebaselineError::InvalidInput)
}

/// Build a standalone rebaseline's `request` entry. It names only the
/// operation, package revision, and keyed operator reference its `response`
/// entry already records.
fn history_rebaseline_request_entry(
    request: &HistoryRebaselineRequest<'_>,
    correlation: String,
) -> Result<AuditEntry, HistoryRebaselineError> {
    let operator_reference = rebaseline_operator_reference(request)?;
    Ok(AuditEntry::request(
        HISTORY_REBASELINE_AUDIT_SCHEMA,
        correlation,
        json!({
            "phase": "attempt",
            "outcome": "started",
            "operationId": AUDIT_OPERATION_ID,
            "activationId": request.expected.activation_id,
            "operatorReference": operator_reference,
        }),
    ))
}

pub(crate) fn history_rebaseline_entry(
    request: &HistoryRebaselineRequest<'_>,
    outcome: &HistoryRebaselineOutcome,
    correlation: String,
) -> Result<AuditEntry, HistoryRebaselineError> {
    let operator_reference = rebaseline_operator_reference(request)?;
    Ok(AuditEntry::response(
        HISTORY_REBASELINE_AUDIT_SCHEMA,
        correlation,
        json!({
            "phase": "terminal",
            "outcome": "committed",
            "operationId": AUDIT_OPERATION_ID,
            "activationId": request.expected.activation_id,
            "operatorReference": operator_reference,
            "baselinePosition": outcome.baseline_position,
            "verifiedEntityCount": outcome.verified_entity_count,
            "verifiedRecordCount": outcome.verified_record_count,
            "previousCoverageBaselinePosition": outcome.previous_coverage_baseline_position,
            "previousUnavailableAfterPosition": outcome.previous_unavailable_after_position,
            "coveragePolicy": "references_before_the_new_baseline_remain_unavailable",
            "sourcePolicy": "live_rows_verified_against_retained_journal_heads",
        }),
    ))
}

fn validate_request(request: &HistoryRebaselineRequest<'_>) -> Result<(), HistoryRebaselineError> {
    request.expected.validate()?;
    if !operator_reference_is_well_formed(request.operator_reference)
        || request.registry.entities().is_empty()
    {
        return Err(HistoryRebaselineError::InvalidInput);
    }
    if !profile_is_keyed(request.audit.profile()) {
        return Err(HistoryRebaselineError::InvalidInput);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::migration::tests::{
        invalid_operator_references, max_valid_operator_reference, MaintenanceFixture,
    };

    use super::*;

    fn request<'a>(
        fixture: &'a MaintenanceFixture,
        operator_reference: &'a str,
    ) -> HistoryRebaselineRequest<'a> {
        HistoryRebaselineRequest {
            expected: &fixture.first,
            migration_role: &fixture.migration_role,
            lock_key: fixture.lock_key,
            timeouts: fixture.timeouts,
            audit: &fixture.keyed_audit,
            operator_reference,
            registry: &fixture.registry,
        }
    }

    #[test]
    fn validate_request_enforces_shared_operator_reference_grammar() {
        const CANARY: &str = "rebaseline-lib-canary-5d2e";

        let fixture = MaintenanceFixture::new("rebaseline", 0x81);
        let max_valid = max_valid_operator_reference();
        assert_eq!(validate_request(&request(&fixture, &max_valid)), Ok(()));
        assert_eq!(
            validate_request(&HistoryRebaselineRequest {
                audit: &fixture.unkeyed_audit,
                ..request(&fixture, &max_valid)
            }),
            Err(HistoryRebaselineError::InvalidInput)
        );

        for invalid in invalid_operator_references(CANARY) {
            let error = validate_request(&request(&fixture, &invalid))
                .expect_err("invalid operator reference is refused");
            assert_eq!(error, HistoryRebaselineError::InvalidInput, "{invalid:?}");
            let rendered = format!("{error:?} {error}");
            assert!(!rendered.contains(CANARY), "{rendered}");
        }
    }

    #[test]
    fn rebaseline_operator_reference_preserves_keyed_activation_scoped_hash() {
        const VALUE: &str = "Ops.2026_12:inc/2#42-A";

        let fixture = MaintenanceFixture::new("rebaseline", 0x81);
        let req = request(&fixture, VALUE);
        let hashed = rebaseline_operator_reference(&req).expect("operator reference hashes");
        assert_eq!(
            hashed,
            fixture.expected_hash("breg-history-rebaseline-operator-v1", VALUE)
        );
        assert!(hashed.starts_with("hmac-sha256:") && !hashed.contains(VALUE));
        assert_ne!(
            hashed,
            rebaseline_operator_reference(&HistoryRebaselineRequest {
                expected: &fixture.second,
                ..request(&fixture, VALUE)
            })
            .expect("second activation hashes")
        );
        assert_ne!(
            hashed,
            rebaseline_operator_reference(&request(&fixture, &VALUE.to_ascii_lowercase()))
                .expect("case-different reference hashes")
        );

        let entry = history_rebaseline_request_entry(&req, "corr-1".to_owned())
            .expect("request entry builds");
        assert_eq!(entry.record()["operatorReference"], hashed);
        assert!(!entry.record().to_string().contains(VALUE));
    }
}
