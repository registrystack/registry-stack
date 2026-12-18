// SPDX-License-Identifier: Apache-2.0

//! The commit of a change and the audit entries that answer it, kept together
//! through a caller canceled once `COMMIT` was sent.
//!
//! A change commits server-side whether or not its caller is still waiting
//! for the acknowledgment. A caller canceled while `COMMIT` is in flight, as
//! when its deadline passes during a deferred trigger, would otherwise drop
//! its attempt unanswered and the journal would read `unfinished` for a change
//! that took effect. [`MutationTransaction::commit_and_answer`] holds the
//! attempt and its terminal entries while `COMMIT` is in flight. Dropped
//! there, a task of its own reads the transaction's outcome back and answers
//! the attempt with its committed terminal entry, or lets it answer
//! `unfinished` when the change rolled back or its outcome stays unknown.

use std::time::Duration;

use registry_platform_audit::{AuditEntry, AuditRequest};

use super::{MutationError, MutationTransaction};
use crate::audit::RegistryAudit;
use crate::idempotency::ResolvedIdempotencyBinding;
use crate::postgres::GuardedTransaction;

/// How long a commit whose caller was canceled is read back before its
/// outcome is treated as unknown, and how often.
const SETTLE_TIMEOUT: Duration = Duration::from_secs(30);
const SETTLE_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The row whose presence, beside a committed transaction status, proves a
/// change took effect: the spent idempotency row the transaction inserted.
/// Every path that commits a change through
/// [`MutationTransaction::commit_and_answer`] inserts exactly one, after
/// finding none under the key's advisory lock, so a committed status with
/// this row present is this transaction's change. The status alone is not
/// proof after a failover to a standby that never received the `COMMIT`.
pub(super) struct CommitWitness {
    key_reference: String,
    binding_reference: String,
}

impl CommitWitness {
    /// The stored result `binding` names, which the transaction inserted.
    pub(super) fn stored_result(binding: &ResolvedIdempotencyBinding) -> Self {
        Self {
            key_reference: binding.key_reference.clone(),
            binding_reference: binding.binding_reference.clone(),
        }
    }
}

/// What reading back a commit whose caller was canceled found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadBack {
    /// The transaction committed and its witness row is present.
    Committed,
    /// The transaction rolled back.
    RolledBack,
    /// Still in progress, committed without its witness visible, or not
    /// readable yet.
    Unresolved,
}

/// The attempt and the entries that answer it once the change commits.
struct Answer {
    audit: RegistryAudit,
    attempt: Option<AuditRequest>,
    entries: Vec<AuditEntry>,
}

impl Answer {
    /// Append `entries` in order in one task that outlives a canceled
    /// caller. The attempt stays open until the first entry, its terminal
    /// entry, is accepted, so it is answered by that entry and never by
    /// `unfinished`. A refused entry stops the rest, and the attempt then
    /// answers `unfinished` when it drops.
    async fn publish(self) -> Result<(), MutationError> {
        let Self {
            audit,
            attempt,
            entries,
        } = self;
        tokio::spawn(async move {
            for entry in entries {
                audit
                    .append(entry)
                    .await
                    .map_err(|_| MutationError::CommitUnresolved)?;
            }
            drop(attempt);
            Ok::<(), MutationError>(())
        })
        .await
        .map_err(|_| MutationError::CommitUnresolved)?
    }
}

/// Holds the answer while `COMMIT` is in flight. Dropped armed, as when the
/// caller's future is canceled, it settles the answer in a task of its own.
struct SettleOnCancel {
    armed: Option<Armed>,
}

/// What a canceled commit needs to settle its answer.
struct Armed {
    answer: Answer,
    transaction_id: String,
    read_back: Option<deadpool_postgres::Pool>,
    witness: CommitWitness,
}

impl SettleOnCancel {
    fn disarm(mut self) -> Answer {
        self.armed
            .take()
            .expect("an armed settlement holds its answer")
            .answer
    }
}

impl Drop for SettleOnCancel {
    fn drop(&mut self) {
        let Some(armed) = self.armed.take() else {
            return;
        };
        let Some(pool) = armed.read_back else {
            tracing::error!(
                "a BReg commit whose caller was canceled has no pool to read its outcome back through; its attempt is answered unfinished"
            );
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(settle_canceled_commit(
                    armed.answer,
                    pool,
                    armed.transaction_id,
                    armed.witness,
                ));
            }
            Err(_) => tracing::error!(
                "a BReg commit whose caller was canceled cannot be settled outside a runtime; its attempt is answered unfinished"
            ),
        }
    }
}

impl MutationTransaction {
    /// Commit `transaction` and append `entries`, the first of which is the
    /// terminal entry that answers `attempt`. A failed `COMMIT` returns
    /// [`MutationError::CommitUnresolved`] and leaves `attempt` with the
    /// caller, so it answers `unfinished` as before. Once the commit is
    /// acknowledged the attempt moves into the task that appends `entries`.
    ///
    /// A caller canceled once `COMMIT` was sent does not take the answer with
    /// it: a task of its own reads the transaction's status back through
    /// `read_back` until it resolves or [`SETTLE_TIMEOUT`] passes. A
    /// committed status with `witness` present appends `entries`, and any
    /// other outcome drops the attempt, which answers `unfinished`.
    pub(super) async fn commit_and_answer(
        &self,
        transaction: GuardedTransaction<'_>,
        attempt: &mut Option<AuditRequest>,
        read_back: Option<deadpool_postgres::Pool>,
        witness: CommitWitness,
        entries: Vec<AuditEntry>,
    ) -> Result<(), MutationError> {
        let transaction_id: String = transaction
            .transaction()
            .query_one("SELECT pg_current_xact_id()::text", &[])
            .await
            .map_err(|_| MutationError::Unavailable)?
            .get(0);
        // From here the change may commit even if the caller stops waiting,
        // so a canceled caller hands the answer to a task that settles it.
        let settling = SettleOnCancel {
            armed: Some(Armed {
                answer: Answer {
                    audit: self.audit.clone(),
                    attempt: attempt.take(),
                    entries,
                },
                transaction_id,
                read_back,
                witness,
            }),
        };
        let committed = transaction.commit().await;
        let mut answer = settling.disarm();
        if committed.is_err() {
            *attempt = answer.attempt.take();
            return Err(MutationError::CommitUnresolved);
        }
        answer.publish().await
    }
}

/// Settle an answer whose caller stopped waiting after its `COMMIT` was
/// sent. The transaction's outcome is read back until it resolves or
/// [`SETTLE_TIMEOUT`] passes.
async fn settle_canceled_commit(
    answer: Answer,
    pool: deadpool_postgres::Pool,
    transaction_id: String,
    witness: CommitWitness,
) {
    let deadline = tokio::time::Instant::now() + SETTLE_TIMEOUT;
    let outcome = settle_until(deadline, || read_back(&pool, &transaction_id, &witness)).await;
    match outcome {
        ReadBack::Committed => {
            if answer.publish().await.is_err() {
                tracing::error!(
                    "the terminal audit entry of a BReg commit whose caller was canceled was refused; its attempt is answered unfinished"
                );
            }
        }
        // The change did not take effect, so the dropped attempt's
        // `unfinished` answer is the whole record of it.
        ReadBack::RolledBack => {}
        ReadBack::Unresolved => tracing::error!(
            "a BReg commit whose caller was canceled could not be read back; its attempt is answered unfinished"
        ),
    }
}

/// Read back until the outcome resolves or `deadline` passes. The deadline
/// also bounds each read: one that never returns, as when PostgreSQL stops
/// answering or the witness query waits on a lock, ends unresolved instead
/// of holding its pooled connection past the settlement.
async fn settle_until<Read: std::future::Future<Output = ReadBack>>(
    deadline: tokio::time::Instant,
    mut read: impl FnMut() -> Read,
) -> ReadBack {
    loop {
        let outcome = tokio::time::timeout_at(deadline, read())
            .await
            .unwrap_or(ReadBack::Unresolved);
        if outcome != ReadBack::Unresolved || tokio::time::Instant::now() >= deadline {
            return outcome;
        }
        tokio::time::sleep(SETTLE_POLL_INTERVAL).await;
    }
}

/// Read whether the transaction `transaction_id` committed with `witness`
/// present, on a connection outside any transaction. It writes nothing.
async fn read_back(
    pool: &deadpool_postgres::Pool,
    transaction_id: &str,
    witness: &CommitWitness,
) -> ReadBack {
    let Ok(client) = pool.get().await else {
        return ReadBack::Unresolved;
    };
    let status = client
        .query_one("SELECT pg_xact_status($1::text::xid8)", &[&transaction_id])
        .await
        .map(|row| row.get::<_, Option<String>>(0));
    match status.as_ref().map(|status| status.as_deref()) {
        Ok(Some("committed")) => {}
        Ok(Some("aborted")) => return ReadBack::RolledBack,
        // In progress, too old to report, or unreadable.
        _ => return ReadBack::Unresolved,
    }
    // This statement's snapshot is taken after the committed status was
    // read. For a brief moment a new snapshot can still miss a change whose
    // status already reads committed, so a missing row is read again until
    // the settlement times out.
    let present = client
        .query_opt(
            "SELECT 1 FROM registry_internal.registry_idempotency
              WHERE key_reference = $1 AND binding_reference = $2",
            &[&witness.key_reference, &witness.binding_reference],
        )
        .await;
    match present {
        Ok(Some(_)) => ReadBack::Committed,
        // A status that reports committed without the row it wrote, or an
        // unreadable row, proves nothing yet.
        Ok(None) | Err(_) => ReadBack::Unresolved,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{settle_until, ReadBack};

    #[tokio::test]
    async fn a_read_back_that_never_returns_ends_unresolved_at_the_deadline() {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            settle_until(deadline, std::future::pending),
        )
        .await
        .expect("the settlement ends at its deadline");
        assert_eq!(outcome, ReadBack::Unresolved);
    }

    #[tokio::test]
    async fn a_resolved_read_back_ends_the_settlement() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut reads = 0;
        let outcome = settle_until(deadline, || {
            reads += 1;
            std::future::ready(if reads < 3 {
                ReadBack::Unresolved
            } else {
                ReadBack::Committed
            })
        })
        .await;
        assert_eq!((outcome, reads), (ReadBack::Committed, 3));
    }
}
