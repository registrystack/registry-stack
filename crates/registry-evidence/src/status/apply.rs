//! Applying transitions to allocated entries, and the mapping version
//! registry that decides which process may apply mapped ones.
//!
//! Every transition goes through [`super::transition`] inside one database
//! transaction that locks the entry, changes its status only from the status
//! the table was applied to, and writes the transitions row. Mapped causes
//! (hooks and reconciliation) apply only under the highest registered mapping
//! version.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use deadpool_postgres::Transaction as DatabaseTransaction;
use tokio_postgres::IsolationLevel;
use uuid::Uuid;

use super::error::StatusError;
use super::inheritance::predates_source_read;
use super::ledger::{StatusEntry, StatusLedger};
use super::pools::ReservedPool;
use super::provenance::{
    MappingVersion, Provenance, ReasonCategory, SourceRevision, TransitionOutcome,
    TransitionRequest,
};
use super::transition::{transition, EntryStatus, Refusal, Transition, TransitionCause};

/// What a recorded status change is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusChangeEvent {
    /// A requested status change.
    Transition,
    /// A source change that would lift a suspension, held for an operator.
    PendingReinstatement,
    /// An operator's approval of a pending reinstatement.
    ReinstatementApproval,
}

/// How a recorded status change ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeOutcome {
    /// The entry moved.
    Applied,
    /// The entry already held the requested status.
    Unchanged,
    /// The input was older than what the entry already reflects.
    Stale,
    /// The entry is INVALID, which is terminal.
    RefusedTerminal,
    /// A hook or reconciliation tried to lift a suspension; a pending
    /// reinstatement is raised instead.
    RefusedReinstatement,
}

impl ChangeOutcome {
    /// The outcome of a transition as the audit names it.
    #[must_use]
    pub const fn of(outcome: &TransitionOutcome) -> Self {
        match outcome {
            TransitionOutcome::Applied { .. } => Self::Applied,
            TransitionOutcome::Unchanged(_) => Self::Unchanged,
            TransitionOutcome::StaleRevision | TransitionOutcome::StaleSource => Self::Stale,
            TransitionOutcome::Refused(Refusal::Terminal) => Self::RefusedTerminal,
            TransitionOutcome::Refused(Refusal::RaisePendingReinstatement) => {
                Self::RefusedReinstatement
            }
        }
    }
}

/// One status change as its recorder sees it, after the ledger decided it
/// and before its database transaction commits or rolls back. It names the
/// entry and keyed provenance only, never a selector value.
#[derive(Debug)]
pub struct StatusChange<'a> {
    pub event: StatusChangeEvent,
    pub entry: &'a StatusEntry,
    /// The requirement the entry was issued for, as the allocation stores it.
    pub requirement_id: &'a str,
    pub cause: TransitionCause,
    /// The entry's status when the change was decided.
    pub current: EntryStatus,
    pub requested: EntryStatus,
    pub reason: &'a ReasonCategory,
    pub source_revision: Option<SourceRevision>,
    pub mapping_version: Option<MappingVersion>,
    pub outcome: ChangeOutcome,
}

/// Records a status change before it takes effect. The ledger calls it
/// inside the change's database transaction; an error rolls the change
/// back, so a change whose record cannot be written does not happen.
#[async_trait]
pub trait ChangeRecorder: Send + Sync {
    async fn record(&self, change: &StatusChange<'_>) -> Result<(), StatusError>;
}

/// A recorder that records nothing, for callers that audit elsewhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct Unrecorded;

#[async_trait]
impl ChangeRecorder for Unrecorded {
    async fn record(&self, _change: &StatusChange<'_>) -> Result<(), StatusError> {
        Ok(())
    }
}

/// What the shared transition step decided inside its transaction.
pub(crate) struct Decided {
    pub(crate) outcome: TransitionOutcome,
    pub(crate) current: EntryStatus,
    pub(crate) requirement_id: String,
}

impl Decided {
    pub(crate) fn change<'a>(
        &'a self,
        event: StatusChangeEvent,
        request: &'a TransitionRequest,
    ) -> StatusChange<'a> {
        StatusChange {
            event,
            entry: &request.entry,
            requirement_id: &self.requirement_id,
            cause: request.provenance.cause(),
            current: self.current,
            requested: request.to,
            reason: &request.reason,
            source_revision: request.provenance.revision(),
            mapping_version: request.provenance.mapping_version(),
            outcome: ChangeOutcome::of(&self.outcome),
        }
    }
}

/// What registering a mapping version at startup found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingRegistration {
    /// The registered version is the highest; this process may apply mapped
    /// transitions.
    Current,
    /// A higher version is registered. This process applies no hook or
    /// reconciliation transition until it restarts on the current bundle; a
    /// bundle rollback must therefore bump the version.
    Superseded { highest: MappingVersion },
}

fn failed(error: &tokio_postgres::Error) -> StatusError {
    StatusError::database(error)
}

pub(crate) fn entry_status_column(code: i16) -> Result<EntryStatus, StatusError> {
    u8::try_from(code)
        .ok()
        .and_then(EntryStatus::from_code)
        .ok_or(StatusError::InvalidInput(
            "stored status code is not a status",
        ))
}

pub(crate) fn status_column(status: EntryStatus) -> i16 {
    i16::from(status.code())
}

impl StatusLedger {
    /// Record the mapping version this process runs. The ledger keeps the
    /// highest version any process has registered.
    pub async fn register_mapping_version(
        &self,
        pool: &ReservedPool,
        version: MappingVersion,
    ) -> Result<MappingRegistration, StatusError> {
        let mut client = pool.client().await?;
        let transaction = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(|error| failed(&error))?;
        let row = transaction
            .query_one(
                &self.statements.register_mapping_version,
                &[&version.column()],
            )
            .await
            .map_err(|error| failed(&error))?;
        transaction.commit().await.map_err(|error| failed(&error))?;
        let highest = MappingVersion::from_column(row.get(0))?;
        if highest == version {
            Ok(MappingRegistration::Current)
        } else {
            Ok(MappingRegistration::Superseded { highest })
        }
    }

    /// The highest registered mapping version, if any process registered one.
    pub async fn highest_mapping_version(
        &self,
        pool: &ReservedPool,
    ) -> Result<Option<MappingVersion>, StatusError> {
        let client = pool.client().await?;
        client
            .query_opt(&self.statements.highest_mapping_version, &[])
            .await
            .map_err(|error| failed(&error))?
            .map(|row| MappingVersion::from_column(row.get(0)))
            .transpose()
    }

    /// The current status of one entry.
    pub async fn entry_status(
        &self,
        pool: &ReservedPool,
        entry: &StatusEntry,
    ) -> Result<EntryStatus, StatusError> {
        let client = pool.client().await?;
        let row = client
            .query_opt(
                &self.statements.entry_status,
                &[&entry.list_id().as_str(), &entry.idx_column()?],
            )
            .await
            .map_err(|error| failed(&error))?
            .ok_or(StatusError::UnknownEntry)?;
        entry_status_column(row.get(0))
    }

    /// Apply one transition request under the fixed transition table.
    ///
    /// A hook or reconciliation request whose mapping version is not the
    /// highest registered one is refused with
    /// [`StatusError::MappingVersionNotCurrent`] and changes nothing. A
    /// request reflecting a source revision older than the entry's last
    /// applied one is [`TransitionOutcome::StaleRevision`]. A request whose
    /// source time is earlier than the entry's source read less the
    /// clock-skew allowance is [`TransitionOutcome::StaleSource`].
    pub async fn apply_transition(
        &self,
        pool: &ReservedPool,
        request: &TransitionRequest,
    ) -> Result<TransitionOutcome, StatusError> {
        self.apply_transition_recorded(pool, request, |_| async { Ok(()) })
            .await
    }

    /// [`Self::apply_transition`], with `record` run once the outcome is
    /// known and before the transaction commits or rolls back. When `record`
    /// fails the transaction rolls back, nothing changes, and this returns
    /// [`StatusError::RecordRefused`]. Hook intake writes its audit entry
    /// here, so a change is never applied without its record.
    pub async fn apply_transition_recorded<F, R>(
        &self,
        pool: &ReservedPool,
        request: &TransitionRequest,
        record: F,
    ) -> Result<TransitionOutcome, StatusError>
    where
        F: FnOnce(TransitionOutcome) -> R,
        R: std::future::Future<Output = Result<(), StatusError>>,
    {
        request.validate()?;
        let mut client = pool.client().await?;
        let transaction = begin(&mut client).await?;
        let decided = self.decide_transition(&transaction, request).await?;
        finish(transaction, decided.outcome, record).await
    }

    /// [`Self::apply_transition`], with `recorder` given the whole decided
    /// change (its entry's requirement and status when locked included)
    /// before the transaction commits. The operator layer records here.
    /// When the recorder fails nothing changes, and this returns
    /// [`StatusError::RecordRefused`].
    pub async fn apply_change(
        &self,
        pool: &ReservedPool,
        request: &TransitionRequest,
        recorder: &dyn ChangeRecorder,
    ) -> Result<TransitionOutcome, StatusError> {
        request.validate()?;
        let mut client = pool.client().await?;
        let transaction = begin(&mut client).await?;
        let decided = self.decide_transition(&transaction, request).await?;
        let change = decided.change(StatusChangeEvent::Transition, request);
        finish(transaction, decided.outcome, |_| recorder.record(&change)).await
    }

    /// The one step every status change goes through, inside the caller's
    /// transaction: check the mapping version, lock the entry, apply the
    /// transition table, write the change and its transitions row, and close
    /// the entry's open pending reinstatement when the change settles it.
    /// The caller records the decision and commits or rolls back with
    /// [`finish`].
    pub(crate) async fn decide_transition(
        &self,
        transaction: &DatabaseTransaction<'_>,
        request: &TransitionRequest,
    ) -> Result<Decided, StatusError> {
        let idx = request.entry.idx_column()?;
        if let Some(presented) = request.provenance.mapping_version() {
            self.require_current_mapping(transaction, presented).await?;
        }
        let list_id = request.entry.list_id().as_str();
        let row = transaction
            .query_opt(&self.statements.lock_entry, &[&list_id, &idx])
            .await
            .map_err(|error| failed(&error))?
            .ok_or(StatusError::UnknownEntry)?;
        let from = entry_status_column(row.get(0))?;
        let last_applied: Option<i64> = row.get(1);
        let requirement_id: String = row.get(3);
        let decided = |outcome| Decided {
            outcome,
            current: from,
            requirement_id: requirement_id.clone(),
        };
        let revision = request.provenance.revision();
        if let (Some(revision), Some(last_applied)) = (revision, last_applied) {
            if revision.get() < last_applied {
                return Ok(decided(TransitionOutcome::StaleRevision));
            }
        }
        // The entry's evaluation read a source state at least as new as this
        // input, so the input says nothing about the entry.
        let source_read_hour: DateTime<Utc> = row.get(2);
        if request.source_time.is_some_and(|source_time| {
            predates_source_read(source_time.instant(), source_read_hour, self.clock_skew)
        }) {
            return Ok(decided(TransitionOutcome::StaleSource));
        }
        // The mapping version stored with an entry is the one its last
        // applied source revision was mapped under.
        let revision_column = revision.map(|revision| revision.get());
        let revision_mapping = revision
            .and(request.provenance.mapping_version())
            .map(MappingVersion::column);
        let cause = request.provenance.cause();
        match transition(from, request.to, cause) {
            Err(refusal) => Ok(decided(TransitionOutcome::Refused(refusal))),
            Ok(Transition::Unchanged(status)) => {
                if let (Some(revision), Some(mapping)) = (revision_column, revision_mapping) {
                    transaction
                        .execute(
                            &self.statements.record_entry_revision,
                            &[&list_id, &idx, &revision, &mapping],
                        )
                        .await
                        .map_err(|error| failed(&error))?;
                }
                if status == EntryStatus::Suspended {
                    self.close_pending(
                        transaction,
                        &request.entry,
                        Closing::Suspended,
                        None,
                        revision_column,
                    )
                    .await?;
                }
                Ok(decided(TransitionOutcome::Unchanged(status)))
            }
            Ok(Transition::Change { from, to }) => {
                let changed = transaction
                    .execute(
                        &self.statements.change_entry_status,
                        &[
                            &list_id,
                            &idx,
                            &status_column(to),
                            &status_column(from),
                            &revision_column,
                            &revision_mapping,
                        ],
                    )
                    .await
                    .map_err(|error| failed(&error))?;
                if changed != 1 {
                    return Err(StatusError::ConcurrentChange);
                }
                let transition_id = Uuid::new_v4();
                self.insert_transition(transaction, transition_id, request, from, to)
                    .await?;
                let closing = match to {
                    EntryStatus::Valid => Closing::Reinstated,
                    EntryStatus::Invalid => Closing::Revoked,
                    EntryStatus::Suspended => Closing::Suspended,
                };
                let newer_than = (closing == Closing::Suspended)
                    .then_some(revision_column)
                    .flatten();
                self.close_pending(
                    transaction,
                    &request.entry,
                    closing,
                    Some(transition_id),
                    newer_than,
                )
                .await?;
                Ok(decided(TransitionOutcome::Applied {
                    transition_id,
                    from,
                    to,
                }))
            }
        }
    }

    /// Close the entry's open pending reinstatement. A suspension closes it
    /// only when it reflects a newer source revision than the pending row,
    /// or carries no revision, as an operator's does.
    async fn close_pending(
        &self,
        transaction: &DatabaseTransaction<'_>,
        entry: &StatusEntry,
        closing: Closing,
        transition_id: Option<Uuid>,
        newer_than: Option<i64>,
    ) -> Result<(), StatusError> {
        transaction
            .execute(
                &self.statements.close_pending_reinstatement,
                &[
                    &entry.list_id().as_str(),
                    &entry.idx_column()?,
                    &closing.as_str(),
                    &transition_id,
                    &newer_than,
                ],
            )
            .await
            .map_err(|error| failed(&error))?;
        Ok(())
    }

    /// Refuse a mapped cause unless `presented` is the highest registered
    /// version. The share lock holds the registry row until the caller's
    /// transaction ends.
    pub(crate) async fn require_current_mapping(
        &self,
        transaction: &DatabaseTransaction<'_>,
        presented: MappingVersion,
    ) -> Result<(), StatusError> {
        let highest = transaction
            .query_opt(&self.statements.share_highest_mapping_version, &[])
            .await
            .map_err(|error| failed(&error))?
            .map(|row| row.get::<_, i32>(0));
        if highest == Some(presented.column()) {
            Ok(())
        } else {
            Err(StatusError::MappingVersionNotCurrent {
                presented: presented.get(),
            })
        }
    }

    async fn insert_transition(
        &self,
        transaction: &DatabaseTransaction<'_>,
        transition_id: Uuid,
        request: &TransitionRequest,
        from: EntryStatus,
        to: EntryStatus,
    ) -> Result<(), StatusError> {
        let mut event_id = None;
        let mut package_revision = None;
        let mut event_source = None;
        let mut principals = None;
        let mut case_reference = None;
        let mut run_id = None;
        let mut extract_digest = None;
        match &request.provenance {
            Provenance::Hook {
                event_id: id,
                package_revision: package,
                source,
                ..
            } => {
                event_id = Some(id.as_str());
                package_revision = Some(package.as_str());
                event_source = Some(source.as_str());
            }
            Provenance::Operator {
                principals: names,
                case_reference: reference,
            } => {
                principals = Some(names.iter().map(|name| name.as_str()).collect::<Vec<_>>());
                case_reference = Some(reference.as_str());
            }
            Provenance::Reconciliation {
                run_id: id,
                extract_digest: digest,
                ..
            } => {
                run_id = Some(*id);
                extract_digest = Some(digest.as_slice());
            }
        }
        let mapping_version = request
            .provenance
            .mapping_version()
            .map(MappingVersion::column);
        let source_revision = request.provenance.revision().map(|revision| revision.get());
        transaction
            .execute(
                &self.statements.insert_transition,
                &[
                    &transition_id,
                    &request.entry.list_id().as_str(),
                    &request.entry.idx_column()?,
                    &status_column(from),
                    &status_column(to),
                    &request.provenance.cause().as_str(),
                    &mapping_version,
                    &request.reason.as_str(),
                    &event_id,
                    &source_revision,
                    &package_revision,
                    &event_source,
                    &principals,
                    &case_reference,
                    &run_id,
                    &extract_digest,
                ],
            )
            .await
            .map_err(|error| failed(&error))?;
        Ok(())
    }
}

/// Open the read-committed transaction every status change runs in.
pub(crate) async fn begin(
    client: &mut deadpool_postgres::Object,
) -> Result<DatabaseTransaction<'_>, StatusError> {
    client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .await
        .map_err(|error| failed(&error))
}

/// Why an open pending reinstatement closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closing {
    Reinstated,
    Revoked,
    Suspended,
}

impl Closing {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Reinstated => "reinstated",
            Self::Revoked => "revoked",
            Self::Suspended => "suspended",
        }
    }
}

/// Write the outcome's record, then commit a transition's database
/// transaction and report its outcome. A request that changed nothing
/// commits nothing it wrote, and a refused record rolls everything back.
pub(crate) async fn finish<F, R>(
    transaction: DatabaseTransaction<'_>,
    outcome: TransitionOutcome,
    record: F,
) -> Result<TransitionOutcome, StatusError>
where
    F: FnOnce(TransitionOutcome) -> R,
    R: std::future::Future<Output = Result<(), StatusError>>,
{
    if record(outcome).await.is_err() {
        transaction
            .rollback()
            .await
            .map_err(|error| failed(&error))?;
        return Err(StatusError::RecordRefused);
    }
    match outcome {
        TransitionOutcome::StaleRevision
        | TransitionOutcome::StaleSource
        | TransitionOutcome::Refused(_) => transaction
            .rollback()
            .await
            .map_err(|error| failed(&error))?,
        TransitionOutcome::Applied { .. } | TransitionOutcome::Unchanged(_) => {
            transaction.commit().await.map_err(|error| failed(&error))?
        }
    }
    Ok(outcome)
}
