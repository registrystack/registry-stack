// SPDX-License-Identifier: Apache-2.0

//! Parking what a restored database may hold as unsent although it left.
//!
//! A restore rewinds the dispatch state to the backup, so a message that was
//! sent between the backup and the restore is queued again. The database
//! cannot tell such a message from one that never left. `notificationsctl
//! messages park-restored` moves each of them to `unknown`, the state a
//! person settles after a look at the provider's log, before a worker can
//! send it again. It runs before the first start after a restore.
//!
//! Every queued or sending message accepted before the cutoff is parked:
//!
//! - one that waits for a later retry, because the backup holds the retry
//!   time as it was then, and that time may have come before the restore;
//! - one past its expiry, because it may have been sent in time, and
//!   `expired` would claim that it never was. A person who finds that it did
//!   not leave settles it `not-sent`, and the worker then expires it.
//!
//! One kind stays queued: a message whose `notBefore` is still to come and
//! that was never attempted or queued again. No worker takes a message
//! before that time, so it cannot have left. The report counts these as
//! `scheduled`, because a cancellation made after the backup is lost with
//! it, and only a person can repeat it.
//!
//! A message accepted at or after the cutoff is left alone, because the
//! restored runtime accepted it and records its own sends. That says nothing
//! about a submission that a caller repeated after the restore: an earlier
//! message under the same key may have left before it. The report counts these
//! messages as `accepted_later`. Before the first start there can be none, so
//! any other count shows that the cutoff is too early.
//!
//! A parked message has no lease. A worker that still holds one from before
//! can no longer finish the attempt: the dispatch core fences each finish by
//! the lease token and rolls back whole when it no longer matches, so
//! neither the parked state nor a later settlement is overwritten.

use std::time::SystemTime;

use serde::Serialize;
use serde_json::json;
use thiserror::Error;
use tokio_postgres::Transaction;

use crate::audit::NotificationsAudit;
use crate::dispatch::Actor;
use crate::messages::format_instant;
use crate::store::{PostgresStore, StoreError};

/// The audit event of an applied run.
pub const MESSAGES_PARKED_EVENT: &str = "notifications.messages.parked";

/// The failure code of the attempt each parked message records.
pub const RESTORE_PARKED: &str = "restore-parked";

/// How long a run waits for a row another transaction holds.
const LOCK_TIMEOUT: &str = "5s";

/// How long any one statement of a run may take. A run that takes longer is
/// rolled back whole and parks nothing.
const STATEMENT_TIMEOUT: &str = "60s";

/// What one run found, and whether it parked it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParkReport {
    /// Only messages accepted before this instant were considered.
    pub accepted_before: String,
    /// Whether this run parked what it counted.
    pub applied: bool,
    /// Queued messages that may have been sent since the backup.
    pub queued: i64,
    /// Messages the backup holds in the middle of an attempt.
    pub sending: i64,
    /// Messages left queued because their `notBefore` is still to come.
    pub scheduled: i64,
    /// Queued and sending messages left as they are because they were
    /// accepted at or after the cutoff.
    pub accepted_later: i64,
}

#[derive(Debug, Error)]
pub enum ParkError {
    #[error("the acceptance cutoff is later than the database clock")]
    FutureCutoff,
    #[error("the restored Notifications messages could not be parked; nothing was changed: {0}")]
    Store(#[from] StoreError),
    #[error("the Notifications audit destination refused the request record; nothing was changed")]
    AuditUnavailable,
    /// The run committed, and its outcome record could not be written.
    #[error(
        "the restored Notifications messages were parked, and the audit outcome could not be recorded"
    )]
    AuditUnconfirmed,
    /// The commit could not be confirmed, so the messages may or may not be
    /// parked.
    #[error("the restored Notifications messages may have been parked; the commit could not be confirmed: {0}")]
    OutcomeUnknown(#[source] tokio_postgres::Error),
}

impl From<tokio_postgres::Error> for ParkError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Store(StoreError::Query(error))
    }
}

/// The unfinished jobs of the messages accepted before `$1`, and whether
/// each is still `scheduled`, with `lock` appended.
fn candidates(lock: &str) -> String {
    format!(
        "SELECT job.message_id, job.state, job.attempt_started_at, \
                (job.state = 'pending' AND job.generation = 1 AND job.attempt = 0 \
                 AND coalesce(message.not_before > transaction_timestamp(), false)) AS scheduled \
           FROM messaging_dispatch_jobs AS job \
           JOIN messaging_messages AS message USING (message_id) \
          WHERE job.state IN ('pending', 'leased') \
            AND message.accepted_at < $1::timestamptz{lock}"
    )
}

/// How many messages a run parks and leaves.
struct Counts {
    queued: i64,
    sending: i64,
    scheduled: i64,
    accepted_later: i64,
}

impl Counts {
    fn report(&self, accepted_before: SystemTime, applied: bool) -> ParkReport {
        ParkReport {
            accepted_before: format_instant(accepted_before),
            applied,
            queued: self.queued,
            sending: self.sending,
            scheduled: self.scheduled,
            accepted_later: self.accepted_later,
        }
    }
}

async fn count(
    transaction: &Transaction<'_>,
    accepted_before: SystemTime,
    lock: &str,
) -> Result<Counts, ParkError> {
    let row = transaction
        .query_one(
            &format!(
                "WITH found AS MATERIALIZED ({}) \
                 SELECT count(*) FILTER (WHERE state = 'pending' AND NOT scheduled), \
                        count(*) FILTER (WHERE state = 'leased'), \
                        count(*) FILTER (WHERE scheduled), \
                        (SELECT count(*) \
                           FROM messaging_dispatch_jobs AS job \
                           JOIN messaging_messages AS message USING (message_id) \
                          WHERE job.state IN ('pending', 'leased') \
                            AND message.accepted_at >= $1::timestamptz) \
                   FROM found",
                candidates(lock)
            ),
            &[&accepted_before],
        )
        .await?;
    Ok(Counts {
        queued: row.try_get(0)?,
        sending: row.try_get(1)?,
        scheduled: row.try_get(2)?,
        accepted_later: row.try_get(3)?,
    })
}

/// Move the candidates that are not scheduled to `unknown`, and record on
/// each an interrupted attempt with the code [`RESTORE_PARKED`]. A leased
/// message closes the attempt it had begun. A queued one gets an attempt of
/// its own, because `unknown` stands for an attempt whose outcome nobody
/// knows.
async fn park(
    transaction: &Transaction<'_>,
    accepted_before: SystemTime,
) -> Result<(i64, i64), ParkError> {
    let row = transaction
        .query_one(
            &format!(
                "WITH found AS MATERIALIZED ({}), \
                 parked AS ( \
                     UPDATE messaging_dispatch_jobs AS job \
                        SET state = 'unknown', \
                            attempt = CASE WHEN found.state = 'pending' \
                                           THEN job.attempt + 1 ELSE job.attempt END, \
                            next_attempt_at = NULL, attempt_started_at = NULL, \
                            lease_expires_at = NULL, lease_token = NULL, \
                            updated_at = transaction_timestamp() \
                       FROM found \
                      WHERE job.message_id = found.message_id AND NOT found.scheduled \
                  RETURNING job.message_id, job.generation, job.attempt, found.state AS was, \
                            coalesce(found.attempt_started_at, transaction_timestamp()) \
                                AS started_at), \
                 recorded AS ( \
                     INSERT INTO messaging_attempts \
                         (message_id, generation, attempt, started_at, outcome, finished_at, \
                          failure_code) \
                     SELECT message_id, generation, attempt, started_at, 'interrupted', \
                            transaction_timestamp(), $2 \
                       FROM parked \
                     ON CONFLICT (message_id, generation, attempt) DO UPDATE \
                        SET outcome = excluded.outcome, finished_at = excluded.finished_at, \
                            failure_code = excluded.failure_code) \
                 SELECT count(*) FILTER (WHERE was = 'pending'), \
                        count(*) FILTER (WHERE was = 'leased') \
                   FROM parked",
                candidates(" FOR UPDATE OF job")
            ),
            &[&accepted_before, &RESTORE_PARKED],
        )
        .await?;
    Ok((row.try_get(0)?, row.try_get(1)?))
}

/// Bound the statements of the run, and refuse a cutoff later than the
/// database's clock.
async fn check_cutoff(
    transaction: &Transaction<'_>,
    accepted_before: SystemTime,
) -> Result<(), ParkError> {
    transaction
        .query_one(
            "SELECT set_config('lock_timeout', $1, true), \
                    set_config('statement_timeout', $2, true)",
            &[&LOCK_TIMEOUT, &STATEMENT_TIMEOUT],
        )
        .await?;
    let future: bool = transaction
        .query_one(
            "SELECT $1::timestamptz > transaction_timestamp()",
            &[&accepted_before],
        )
        .await?
        .try_get(0)?;
    if future {
        return Err(ParkError::FutureCutoff);
    }
    Ok(())
}

/// Report what [`park_restored`] would do, and write nothing.
///
/// # Errors
///
/// [`ParkError::FutureCutoff`] when the cutoff is later than the database
/// clock, and [`ParkError::Store`] when a statement fails.
pub async fn preview_restored(
    store: &PostgresStore,
    accepted_before: SystemTime,
) -> Result<ParkReport, ParkError> {
    let mut client = store.client().await?;
    let transaction = client.build_transaction().read_only(true).start().await?;
    check_cutoff(&transaction, accepted_before).await?;
    let counts = count(&transaction, accepted_before, "").await?;
    Ok(counts.report(accepted_before, false))
}

/// Park every message accepted before `accepted_before` that may have been
/// sent since the backup, in one transaction. The audit request is written
/// before the change and the outcome after its commit, or `refused` when the
/// change failed and was rolled back. They carry counts only: the parked
/// messages are the ones whose attempt carries
/// [`RESTORE_PARKED`].
///
/// # Errors
///
/// As [`preview_restored`]; [`ParkError::AuditUnavailable`] when the audit
/// request is refused, in which case nothing changed;
/// [`ParkError::OutcomeUnknown`] when the commit could not be confirmed; and
/// [`ParkError::AuditUnconfirmed`] when it committed and its audit outcome
/// could not be written.
pub async fn park_restored(
    store: &PostgresStore,
    audit: &NotificationsAudit,
    accepted_before: SystemTime,
) -> Result<ParkReport, ParkError> {
    let mut client = store.client().await?;
    let transaction = client.transaction().await?;
    check_cutoff(&transaction, accepted_before).await?;
    let found = count(&transaction, accepted_before, " FOR UPDATE OF job").await?;
    let mut request = audit
        .begin(json!({
            "event": "notifications.messages.park.requested",
            "acceptedBefore": format_instant(accepted_before),
            "queued": found.queued,
            "sending": found.sending,
            "scheduled": found.scheduled,
            "acceptedLater": found.accepted_later,
            "actor": Actor::OperatorTool.to_json(),
        }))
        .await
        .map_err(|_| ParkError::AuditUnavailable)?;
    let (queued, sending) = match park(&transaction, accepted_before).await {
        Ok(parked) => parked,
        Err(error) => {
            // Nothing was committed, and dropping the transaction rolls it back.
            drop(transaction);
            let refused = json!({
                "event": "notifications.messages.park.requested",
                "acceptedBefore": format_instant(accepted_before),
                "outcome": "refused",
                "actor": Actor::OperatorTool.to_json(),
            });
            if let Err(audit_error) = request.respond(refused).await {
                tracing::warn!(
                    error = %audit_error,
                    "the Notifications audit destination could not record a refused run"
                );
            }
            return Err(error);
        }
    };
    transaction
        .commit()
        .await
        .map_err(ParkError::OutcomeUnknown)?;
    let report = Counts {
        queued,
        sending,
        scheduled: found.scheduled,
        accepted_later: found.accepted_later,
    }
    .report(accepted_before, true);
    request
        .respond(json!({
            "event": MESSAGES_PARKED_EVENT,
            "acceptedBefore": report.accepted_before,
            "queued": report.queued,
            "sending": report.sending,
            "scheduled": report.scheduled,
            "acceptedLater": report.accepted_later,
            "actor": Actor::OperatorTool.to_json(),
        }))
        .await
        .map_err(|_| ParkError::AuditUnconfirmed)?;
    Ok(report)
}
