//! Pending reinstatements: a source change that would lift a suspension,
//! held until an operator approves it.
//!
//! The transition table refuses a hook or reconciliation that moves a
//! SUSPENDED entry to VALID. The hook or reconciliation path then raises a
//! pending reinstatement here, and an operator's approval applies the
//! SUSPENDED to VALID transition through the same step every other change
//! takes. A row names the entry, the requirement, the source change's
//! provenance and when it was raised; it holds no selector value.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::apply::{begin, finish, ChangeOutcome, ChangeRecorder, StatusChange, StatusChangeEvent};
use super::error::StatusError;
use super::inheritance::predates_source_read;
use super::ledger::{StatusEntry, StatusLedger, StatusListId};
use super::pools::ReservedPool;
use super::provenance::{
    Provenance, ReasonCategory, SourceRevision, TransitionOutcome, TransitionRequest,
};
use super::transition::{EntryStatus, TransitionCause};

fn failed(error: &tokio_postgres::Error) -> StatusError {
    StatusError::database(error)
}

/// What raising a pending reinstatement did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingOutcome {
    /// A pending reinstatement is now open for the entry.
    Raised { pending_id: Uuid },
    /// The entry already has an open pending reinstatement; it is kept.
    AlreadyPending { pending_id: Uuid },
    /// The entry is not SUSPENDED, so there is nothing to reinstate.
    NotSuspended(EntryStatus),
    /// The input is older than the entry's last applied source revision.
    StaleRevision,
    /// The input is older than the source state the entry's evaluation read.
    StaleSource,
}

/// What approving a pending reinstatement did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalOutcome {
    /// The entry has no open pending reinstatement; nothing changed.
    NotPending,
    /// The approval was applied as an operator transition, with its outcome.
    /// An applied reinstatement closes the pending row.
    Decided {
        pending_id: Uuid,
        outcome: TransitionOutcome,
    },
}

/// One open pending reinstatement, as an operator lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingReinstatement {
    pub pending_id: Uuid,
    pub entry: StatusEntry,
    pub requirement_id: String,
    pub cause: TransitionCause,
    pub reason: ReasonCategory,
    pub source_revision: Option<SourceRevision>,
    pub raised_at: DateTime<Utc>,
}

impl StatusLedger {
    /// Raise a pending reinstatement for a hook or reconciliation request
    /// the transition table refused with
    /// [`super::Refusal::RaisePendingReinstatement`]: `request` is that
    /// request, moving a SUSPENDED entry to VALID under a mapped cause.
    ///
    /// The request is checked as a transition is: its mapping version must
    /// be current, and a stale revision or source time raises nothing. An
    /// entry that is no longer SUSPENDED raises nothing. `recorder` is
    /// called before a raised row commits.
    pub async fn raise_pending_reinstatement(
        &self,
        pool: &ReservedPool,
        request: &TransitionRequest,
        recorder: &dyn ChangeRecorder,
    ) -> Result<PendingOutcome, StatusError> {
        request.validate()?;
        if request.to != EntryStatus::Valid {
            return Err(StatusError::InvalidInput(
                "a pending reinstatement moves an entry to VALID",
            ));
        }
        let (mapping_version, event_id, revision, package_revision, event_source, run_id, digest) =
            match &request.provenance {
                Provenance::Hook {
                    mapping_version,
                    event_id,
                    revision,
                    package_revision,
                    source,
                } => (
                    *mapping_version,
                    Some(event_id.as_str()),
                    Some(*revision),
                    Some(package_revision.as_str()),
                    Some(source.as_str()),
                    None,
                    None,
                ),
                Provenance::Reconciliation {
                    mapping_version,
                    run_id,
                    extract_digest,
                    revision,
                } => (
                    *mapping_version,
                    None,
                    *revision,
                    None,
                    None,
                    Some(*run_id),
                    Some(extract_digest.as_slice()),
                ),
                Provenance::Operator { .. } => {
                    return Err(StatusError::InvalidInput(
                        "an operator reinstates directly; only a hook or reconciliation raises a \
                         pending reinstatement",
                    ));
                }
            };
        let list_id = request.entry.list_id().as_str();
        let idx = request.entry.idx_column()?;
        let mut client = pool.client().await?;
        let transaction = begin(&mut client).await?;
        self.require_current_mapping(&transaction, mapping_version)
            .await?;
        let row = transaction
            .query_opt(&self.statements.lock_entry, &[&list_id, &idx])
            .await
            .map_err(|error| failed(&error))?
            .ok_or(StatusError::UnknownEntry)?;
        let current = super::apply::entry_status_column(row.get(0))?;
        let last_applied: Option<i64> = row.get(1);
        let source_read_hour: DateTime<Utc> = row.get(2);
        let requirement_id: String = row.get(3);
        let outcome = if revision
            .zip(last_applied)
            .is_some_and(|(revision, last_applied)| revision.get() < last_applied)
        {
            PendingOutcome::StaleRevision
        } else if request.source_time.is_some_and(|source_time| {
            predates_source_read(source_time.instant(), source_read_hour, self.clock_skew)
        }) {
            PendingOutcome::StaleSource
        } else if current != EntryStatus::Suspended {
            PendingOutcome::NotSuspended(current)
        } else if let Some(open) = transaction
            .query_opt(
                &self.statements.open_pending_reinstatement,
                &[&list_id, &idx],
            )
            .await
            .map_err(|error| failed(&error))?
        {
            PendingOutcome::AlreadyPending {
                pending_id: open.get(0),
            }
        } else {
            let pending_id = Uuid::new_v4();
            transaction
                .execute(
                    &self.statements.insert_pending_reinstatement,
                    &[
                        &pending_id,
                        &list_id,
                        &idx,
                        &requirement_id,
                        &request.provenance.cause().as_str(),
                        &mapping_version.column(),
                        &request.reason.as_str(),
                        &event_id,
                        &revision.map(SourceRevision::get),
                        &package_revision,
                        &event_source,
                        &run_id,
                        &digest,
                    ],
                )
                .await
                .map_err(|error| failed(&error))?;
            recorder
                .record(&StatusChange {
                    event: StatusChangeEvent::PendingReinstatement,
                    entry: &request.entry,
                    requirement_id: &requirement_id,
                    cause: request.provenance.cause(),
                    current,
                    requested: EntryStatus::Valid,
                    reason: &request.reason,
                    source_revision: revision,
                    mapping_version: Some(mapping_version),
                    outcome: ChangeOutcome::RefusedReinstatement,
                })
                .await
                .map_err(|_| StatusError::RecordRefused)?;
            transaction.commit().await.map_err(|error| failed(&error))?;
            return Ok(PendingOutcome::Raised { pending_id });
        };
        transaction
            .rollback()
            .await
            .map_err(|error| failed(&error))?;
        Ok(outcome)
    }

    /// Every open pending reinstatement, oldest first.
    pub async fn pending_reinstatements(
        &self,
        pool: &ReservedPool,
    ) -> Result<Vec<PendingReinstatement>, StatusError> {
        let client = pool.client().await?;
        client
            .query(&self.statements.open_pending_reinstatements, &[])
            .await
            .map_err(|error| failed(&error))?
            .iter()
            .map(|row| {
                let idx = u32::try_from(row.get::<_, i32>(2))
                    .map_err(|_| StatusError::InvalidInput("stored index is negative"))?;
                let cause = match row.get::<_, &str>(4) {
                    "hook" => TransitionCause::Hook,
                    "reconciliation" => TransitionCause::Reconciliation,
                    _ => {
                        return Err(StatusError::InvalidInput(
                            "stored pending cause is not a mapped cause",
                        ))
                    }
                };
                Ok(PendingReinstatement {
                    pending_id: row.get(0),
                    entry: StatusEntry::new(StatusListId::parse(row.get(1))?, idx),
                    requirement_id: row.get(3),
                    cause,
                    reason: ReasonCategory::new(row.get(5))?,
                    source_revision: row
                        .get::<_, Option<i64>>(6)
                        .map(SourceRevision::new)
                        .transpose()?,
                    raised_at: row.get(7),
                })
            })
            .collect()
    }

    /// Approve the open pending reinstatement of `entry`: apply the operator
    /// transition from SUSPENDED to VALID that `provenance` names, and close
    /// the pending row, in one database transaction. `recorder` is called
    /// before it commits.
    pub async fn approve_pending_reinstatement(
        &self,
        pool: &ReservedPool,
        entry: &StatusEntry,
        reason: &ReasonCategory,
        provenance: &Provenance,
        recorder: &dyn ChangeRecorder,
    ) -> Result<ApprovalOutcome, StatusError> {
        if provenance.cause() != TransitionCause::Operator {
            return Err(StatusError::InvalidInput(
                "only an operator approves a pending reinstatement",
            ));
        }
        let request = TransitionRequest {
            entry: entry.clone(),
            to: EntryStatus::Valid,
            reason: reason.clone(),
            provenance: provenance.clone(),
            source_time: None,
        };
        request.validate()?;
        let mut client = pool.client().await?;
        let transaction = begin(&mut client).await?;
        let Some(open) = transaction
            .query_opt(
                &self.statements.open_pending_reinstatement,
                &[&entry.list_id().as_str(), &entry.idx_column()?],
            )
            .await
            .map_err(|error| failed(&error))?
        else {
            transaction
                .rollback()
                .await
                .map_err(|error| failed(&error))?;
            return Ok(ApprovalOutcome::NotPending);
        };
        let pending_id: Uuid = open.get(0);
        let decided = self.decide_transition(&transaction, &request).await?;
        let change = decided.change(StatusChangeEvent::ReinstatementApproval, &request);
        let outcome = finish(transaction, decided.outcome, |_| recorder.record(&change)).await?;
        Ok(ApprovalOutcome::Decided {
            pending_id,
            outcome,
        })
    }
}
