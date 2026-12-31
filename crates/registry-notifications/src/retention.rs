// SPDX-License-Identifier: Apache-2.0

//! Retention: what the deployment's `retention` periods erase, and when.
//!
//! Every period counts from a fixed instant the store already holds:
//!
//! - a message's payload, its recipient contact and rendered parts, is
//!   erased `payloadRetentionDays` after its dispatch job reached a terminal state
//!   (`delivered`, `dead-lettered`, `expired`, or `cancelled`), and the
//!   content-free message record stays;
//! - the message record is deleted `recordRetentionDays` after that terminal state,
//!   and its payload, job, attempts, and delivery receipts go with it; its
//!   idempotency record stays, holding only the digest of the caller and
//!   the key and its times, so the key stays spent;
//! - a submission receipt, the stored answer an idempotent replay returns,
//!   is erased when its `receiptRetentionDays` end, together with the raw
//!   issuer, subject, and key beside it, and its key stays spent under
//!   their digest.
//!
//! An applied run also deletes the rows that count the messages to one address
//! for `maximumMessagesPerRecipientPerDay` once they are a day old. They name
//! no message and no address, so a run neither reports nor journals them.
//!
//! A message still pending, leased, or in an unknown outcome is never
//! erased, whatever its age: its payload may yet be sent, requeued, or
//! settled. A terminal job is locked while its payload is erased, so an
//! operator requeue either happens first, and the message is skipped, or
//! after, and the requeued message fails as `payload-erased` without a send.
//!
//! An applied run erases in bounded batches, oldest message first. Each
//! batch is its own transaction under one advisory lock, so two runs never
//! interleave within a batch, and each batch writes its audit request
//! before erasure and its outcome after commit. The run ends at the first
//! batch shorter than the bound; a run that fails part way keeps the
//! batches it committed, and the next run continues from there. A preview
//! is one transaction that counts everything due. The runtime runs it on an interval with its own credential;
//! `notificationsctl retention erase-expired` runs it with the migration
//! credential, as a preview unless applied. A runtime started without sending
//! does not run it. A cutoff later than the
//! database's clock is refused: retention erases what has expired, never
//! what will.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde::Serialize;
use serde_json::{json, Value};
use thiserror::Error;
use tokio::sync::watch;
use tokio_postgres::Transaction;

use crate::audit::NotificationsAudit;
use crate::config::RetentionConfig;
use crate::dispatch::Actor;
use crate::messages::{format_instant, DAILY_WINDOW};
use crate::metrics::{Metrics, RetentionRun};
use crate::store::{PostgresStore, StoreError};

/// The event a retention run journals.
pub const RETENTION_ERASED_EVENT: &str = "notifications.retention.erased";

/// How often the runtime's sweep runs.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Serializes retention runs on one transaction lock. The key spells the
/// ASCII bytes of "msgretnt".
const RETENTION_LOCK_KEY: i64 = 0x6d73_6772_6574_6e74;

/// How long a run waits for a row another transaction holds.
const LOCK_TIMEOUT: &str = "5s";

/// How long any one statement of a run may take. A batch that takes longer
/// is rolled back whole and erases nothing.
const STATEMENT_TIMEOUT: &str = "60s";

/// The most messages, payloads, or submission receipts of each kind one
/// batch of an applied run erases.
pub const RETENTION_BATCH: u32 = 1_000;

/// The job states a message ends in. Only these are ever erased.
const TERMINAL: &str = "('delivered', 'dead-lettered', 'expired', 'cancelled')";

/// Who ran a retention pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetentionActor {
    /// The runtime's own periodic sweep.
    Runtime,
    /// An operator through `notificationsctl retention erase-expired`.
    OperatorTool,
}

impl RetentionActor {
    fn to_json(self) -> Value {
        match self {
            Self::Runtime => json!({"kind": "runtime"}),
            Self::OperatorTool => Actor::OperatorTool.to_json(),
        }
    }
}

/// What one run found expired, and whether it erased it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionReport {
    /// The cutoff every period was counted back from.
    pub before: String,
    /// Whether this run erased what it counted.
    pub applied: bool,
    /// Payloads past their period.
    pub payloads: u64,
    /// Message records past their period.
    pub records: u64,
    /// Submission receipts past their period.
    pub submission_receipts: u64,
}

impl RetentionReport {
    fn erased_anything(&self) -> bool {
        self.payloads > 0 || self.records > 0 || self.submission_receipts > 0
    }
}

#[derive(Debug, Error)]
pub enum RetentionError {
    #[error("the retention cutoff is later than the database clock; retention erases only what has already expired")]
    FutureCutoff,
    #[error("the Notifications retention run failed: {0}")]
    Store(#[from] StoreError),
    #[error("the Notifications retention run could not write its audit record")]
    Audit,
    /// A batch committed, and the audit record of its outcome could not be
    /// written.
    #[error(
        "the Notifications retention batch was erased, and its audit outcome could not be recorded"
    )]
    AuditUnconfirmed,
    /// The commit of a batch could not be confirmed, so the batch may or
    /// may not have been erased.
    #[error("the Notifications retention batch may have been erased; its commit could not be confirmed: {0}")]
    OutcomeUnknown(#[source] tokio_postgres::Error),
}

impl From<tokio_postgres::Error> for RetentionError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Store(StoreError::Query(error))
    }
}

/// Count what expired by `before` under `retention`, and with `apply` erase
/// it in batches of [`RETENTION_BATCH`], each under the retention lock.
/// With no `before`, the cutoff is the database's clock at the start of the
/// run, so a runtime whose clock runs ahead of the database's never has its
/// sweep refused.
///
/// An applied run by the operator tool is always journaled; one by the
/// runtime only when it erased something, so the hourly sweep does not
/// grow the journal with empty passes. A preview writes nothing.
///
/// # Errors
///
/// As [`erase_expired_in_batches`].
pub async fn erase_expired(
    store: &PostgresStore,
    audit: Option<&NotificationsAudit>,
    retention: RetentionConfig,
    before: Option<SystemTime>,
    apply: bool,
    actor: RetentionActor,
) -> Result<RetentionReport, RetentionError> {
    erase_expired_in_batches(
        store,
        audit,
        retention,
        before,
        apply,
        actor,
        RETENTION_BATCH,
        None,
    )
    .await
}

/// [`erase_expired`] with at most `batch` rows of each kind erased per
/// transaction. Every batch resolves the same cutoff, writes its own
/// audit request and outcome, and the run ends at the first batch that
/// erased fewer than `batch` of every kind, or, once `stop` turns true,
/// after the batch in progress commits; the next run erases what is left.
/// The report sums the batches.
///
/// # Errors
///
/// [`RetentionError::FutureCutoff`] when `before` is later than the
/// database clock; [`RetentionError::Audit`] when a batch's audit request
/// is refused, and [`RetentionError::Store`] when a statement fails, in
/// which case that batch erased nothing; [`RetentionError::OutcomeUnknown`]
/// when a batch's commit could not be confirmed; and
/// [`RetentionError::AuditUnconfirmed`] when a batch committed and its
/// audit outcome could not be written. Batches committed before the
/// failure stay erased and journaled.
#[allow(clippy::too_many_arguments)]
pub async fn erase_expired_in_batches(
    store: &PostgresStore,
    audit: Option<&NotificationsAudit>,
    retention: RetentionConfig,
    before: Option<SystemTime>,
    apply: bool,
    actor: RetentionActor,
    batch: u32,
    stop: Option<&watch::Receiver<bool>>,
) -> Result<RetentionReport, RetentionError> {
    let limit = if apply {
        i64::from(batch.max(1))
    } else {
        i64::MAX
    };
    let full = |batch: &Batch| {
        [batch.payloads, batch.records, batch.submission_receipts]
            .into_iter()
            .any(|erased| i64::try_from(erased).is_ok_and(|erased| erased >= limit))
    };
    let mut batch = erase_batch(store, audit, retention, before, apply, actor, true, limit).await?;
    let mut total = RetentionReport {
        before: batch.before.clone(),
        applied: apply,
        payloads: batch.payloads,
        records: batch.records,
        submission_receipts: batch.submission_receipts,
    };
    let stopped = || stop.is_some_and(|stop| *stop.borrow());
    while apply && full(&batch) && !stopped() {
        batch = erase_batch(
            store,
            audit,
            retention,
            Some(batch.cutoff),
            apply,
            actor,
            false,
            limit,
        )
        .await?;
        total.payloads += batch.payloads;
        total.records += batch.records;
        total.submission_receipts += batch.submission_receipts;
    }
    while apply && !stopped() && delete_passed_counts(store, batch.cutoff, limit).await? {}
    Ok(total)
}

/// Delete at most `limit` rows that count a message to one address and that
/// have left the window of that limit. Whether more can be left.
async fn delete_passed_counts(
    store: &PostgresStore,
    before: SystemTime,
    limit: i64,
) -> Result<bool, RetentionError> {
    let deleted = store
        .client()
        .await?
        .execute(
            "DELETE FROM messaging_recipient_counts WHERE ctid = ANY(ARRAY( \
                 SELECT ctid FROM messaging_recipient_counts \
                  WHERE accepted_at <= $1 ORDER BY accepted_at LIMIT $2 \
                    FOR UPDATE SKIP LOCKED))",
            &[&(before - DAILY_WINDOW), &limit],
        )
        .await?;
    Ok(i64::try_from(deleted).is_ok_and(|deleted| deleted >= limit))
}

/// One batch: what it counted or erased, and the cutoff it resolved.
struct Batch {
    before: String,
    cutoff: SystemTime,
    payloads: u64,
    records: u64,
    submission_receipts: u64,
}

/// Count, and with `apply` erase, at most `limit` rows of each kind in one
/// transaction under the retention lock. An operator run journals its
/// first batch even when it finds nothing; every other batch is journaled
/// only when it finds something.
#[allow(clippy::too_many_arguments)]
async fn erase_batch(
    store: &PostgresStore,
    audit: Option<&NotificationsAudit>,
    retention: RetentionConfig,
    before: Option<SystemTime>,
    apply: bool,
    actor: RetentionActor,
    first: bool,
    limit: i64,
) -> Result<Batch, RetentionError> {
    let mut client = store.client().await?;
    let transaction = client.transaction().await?;
    transaction
        .query_one(
            "SELECT set_config('lock_timeout', $1, true), \
                    set_config('statement_timeout', $2, true)",
            &[&LOCK_TIMEOUT, &STATEMENT_TIMEOUT],
        )
        .await?;
    transaction
        .execute("SELECT pg_advisory_xact_lock($1)", &[&RETENTION_LOCK_KEY])
        .await?;
    let row = transaction
        .query_one(
            "SELECT coalesce($1::timestamptz, transaction_timestamp()), \
                    coalesce($1::timestamptz > transaction_timestamp(), false)",
            &[&before],
        )
        .await?;
    if row.get::<_, bool>(1) {
        return Err(RetentionError::FutureCutoff);
    }
    let before: SystemTime = row.get(0);
    let payload_days = i32::from(retention.payload_retention_days);
    let record_days = i32::from(retention.record_retention_days);
    let candidates = (
        count(
            &transaction,
            &payloads_due(""),
            before,
            Some(payload_days),
            limit,
        )
        .await?,
        count(
            &transaction,
            &submission_receipts_due(""),
            before,
            None,
            limit,
        )
        .await?,
        count(
            &transaction,
            &records_due(""),
            before,
            Some(record_days),
            limit,
        )
        .await?,
    );
    let should_audit = apply
        && ((first && actor == RetentionActor::OperatorTool)
            || candidates.0 != 0
            || candidates.1 != 0
            || candidates.2 != 0);
    let mut audit_request = if should_audit {
        Some(
            audit
                .ok_or(RetentionError::Audit)?
                .begin(json!({
                    "event": "notifications.retention.requested",
                    "before": format_instant(before),
                    "retention": retention.report(),
                    "actor": actor.to_json(),
                }))
                .await
                .map_err(|_| RetentionError::Audit)?,
        )
    } else {
        None
    };
    let (payloads, submission_receipts, records) = if apply {
        (
            erase_payloads(&transaction, before, payload_days, limit).await?,
            expire_submission_receipts(&transaction, before, limit).await?,
            delete_records(&transaction, before, record_days, limit).await?,
        )
    } else {
        (candidates.0, candidates.1, candidates.2)
    };
    let batch = Batch {
        before: format_instant(before),
        cutoff: before,
        payloads,
        records,
        submission_receipts,
    };
    transaction
        .commit()
        .await
        .map_err(RetentionError::OutcomeUnknown)?;
    if let Some(request) = audit_request.as_mut() {
        request
            .respond(json!({
                "event": RETENTION_ERASED_EVENT,
                "before": batch.before,
                "payloads": batch.payloads,
                "records": batch.records,
                "submissionReceipts": batch.submission_receipts,
                "retention": retention.report(),
                "actor": actor.to_json(),
            }))
            .await
            .map_err(|_| RetentionError::AuditUnconfirmed)?;
    }
    Ok(batch)
}

/// The oldest terminal jobs, at most `$3`, whose payload is past its period
/// and not yet erased, with `lock` appended to the query.
///
/// The candidates are read from the payloads not yet erased, through their
/// partial index, before any job is looked at. An erased payload keeps its
/// row until its record is deleted, so walking the terminal jobs oldest
/// first instead would pass every payload already erased on every batch.
/// `MATERIALIZED` keeps the planner from turning the read back into that
/// walk, which a `LIMIT` over the terminal-job index invites.
fn payloads_due(lock: &str) -> String {
    format!(
        "WITH unerased AS MATERIALIZED ( \
              SELECT message_id FROM messaging_message_payloads WHERE erased_at IS NULL) \
         SELECT job.message_id \
           FROM unerased \
           JOIN messaging_dispatch_jobs AS job USING (message_id) \
          WHERE job.state IN {TERMINAL} \
            AND job.updated_at <= $1::timestamptz - make_interval(days => $2) \
          ORDER BY job.updated_at, job.message_id \
          LIMIT $3{lock}"
    )
}

/// The oldest terminal jobs, at most `$3`, whose record is past its period,
/// with `lock` appended.
fn records_due(lock: &str) -> String {
    format!(
        "SELECT job.message_id \
           FROM messaging_dispatch_jobs AS job \
          WHERE job.state IN {TERMINAL} \
            AND job.updated_at <= $1::timestamptz - make_interval(days => $2) \
          ORDER BY job.updated_at, job.message_id \
          LIMIT $3{lock}"
    )
}

/// The earliest expired submission receipts, at most `$2`, with `lock`
/// appended.
fn submission_receipts_due(lock: &str) -> String {
    format!(
        "SELECT key_reference \
           FROM messaging_idempotency \
          WHERE erased_at IS NULL AND expires_at <= $1::timestamptz \
          ORDER BY expires_at, key_reference \
          LIMIT $2{lock}"
    )
}

async fn count(
    transaction: &Transaction<'_>,
    due: &str,
    before: SystemTime,
    days: Option<i32>,
    limit: i64,
) -> Result<u64, RetentionError> {
    let query = format!("SELECT count(*) FROM ({due}) AS due");
    let row = match days {
        Some(days) => {
            transaction
                .query_one(&query, &[&before, &days, &limit])
                .await?
        }
        None => transaction.query_one(&query, &[&before, &limit]).await?,
    };
    Ok(u64::try_from(row.get::<_, i64>(0)).unwrap_or(0))
}

/// Null the recipient and the parts of every payload past its period. The
/// jobs are locked first: a job an operator requeued since the read no
/// longer matches and is skipped.
async fn erase_payloads(
    transaction: &Transaction<'_>,
    before: SystemTime,
    days: i32,
    limit: i64,
) -> Result<u64, RetentionError> {
    let due = payloads_due(" FOR UPDATE OF job");
    Ok(transaction
        .execute(
            &format!(
                "WITH due AS ({due}) \
                 UPDATE messaging_message_payloads AS payload \
                    SET recipient = NULL, subject = NULL, text_body = NULL, html_body = NULL, \
                        erased_at = transaction_timestamp() \
                   FROM due \
                  WHERE payload.message_id = due.message_id"
            ),
            &[&before, &days, &limit],
        )
        .await?)
}

/// Erase every submission receipt past its period, with the raw issuer,
/// subject, and key beside it. The row stays under their digest with its
/// message and request hash, so its key stays spent for that caller: an
/// exact replay answers `idempotency.expired` and another request under the
/// key `idempotency.key-reused`.
async fn expire_submission_receipts(
    transaction: &Transaction<'_>,
    before: SystemTime,
    limit: i64,
) -> Result<u64, RetentionError> {
    let due = submission_receipts_due(" FOR UPDATE");
    Ok(transaction
        .execute(
            &format!(
                "UPDATE messaging_idempotency \
                    SET status_code = NULL, receipt = NULL, \
                        submitter_issuer = NULL, submitter_subject = NULL, \
                        idempotency_key = NULL, \
                        erased_at = transaction_timestamp() \
                  WHERE key_reference IN ({due})"
            ),
            &[&before, &limit],
        )
        .await?)
}

/// Delete every message record past its period. The payload, the job, the
/// attempts, and the receipts cascade. The idempotency record is kept with
/// its message, request hash, any receipt, and the raw issuer, subject, and
/// key nulled, so a retry under its key, which can no longer be told exact
/// or changed, is refused as expired rather than accepted as a new message.
async fn delete_records(
    transaction: &Transaction<'_>,
    before: SystemTime,
    days: i32,
    limit: i64,
) -> Result<u64, RetentionError> {
    let due = records_due(" FOR UPDATE OF job");
    Ok(transaction
        .execute(
            &format!(
                "WITH due AS ({due}), \
                      keys AS (UPDATE messaging_idempotency AS key \
                                  SET message_id = NULL, request_hash = NULL, \
                                      status_code = NULL, receipt = NULL, \
                                      submitter_issuer = NULL, submitter_subject = NULL, \
                                      idempotency_key = NULL, \
                                      erased_at = coalesce(key.erased_at, \
                                                           transaction_timestamp()) \
                                 FROM due WHERE key.message_id = due.message_id) \
                 DELETE FROM messaging_messages AS message \
                  USING due \
                  WHERE message.message_id = due.message_id"
            ),
            &[&before, &days, &limit],
        )
        .await?)
}

/// The runtime's retention sweep: one applied run at the database's
/// current time on every interval, the first at startup.
pub struct RetentionSweep {
    store: PostgresStore,
    audit: Arc<NotificationsAudit>,
    retention: RetentionConfig,
    metrics: Arc<Metrics>,
}

impl std::fmt::Debug for RetentionSweep {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RetentionSweep")
            .field("retention", &self.retention)
            .finish_non_exhaustive()
    }
}

impl RetentionSweep {
    #[must_use]
    pub fn new(
        store: PostgresStore,
        audit: Arc<NotificationsAudit>,
        retention: RetentionConfig,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            store,
            audit,
            retention,
            metrics,
        }
    }

    /// One applied run at the database's current time, counted by its
    /// outcome.
    ///
    /// # Errors
    ///
    /// As [`erase_expired`].
    pub async fn pass(&self) -> Result<RetentionReport, RetentionError> {
        self.pass_until(None).await
    }

    /// [`RetentionSweep::pass`], ending after the batch in progress once
    /// `stop` turns true.
    async fn pass_until(
        &self,
        stop: Option<&watch::Receiver<bool>>,
    ) -> Result<RetentionReport, RetentionError> {
        let result = erase_expired_in_batches(
            &self.store,
            Some(&self.audit),
            self.retention,
            None,
            true,
            RetentionActor::Runtime,
            RETENTION_BATCH,
            stop,
        )
        .await;
        self.metrics.record_retention_run(match &result {
            Ok(report) if report.erased_anything() => RetentionRun::Erased,
            Ok(_) => RetentionRun::Idle,
            Err(_) => RetentionRun::Failed,
        });
        result
    }

    /// Run a pass every `interval` until `shutdown` turns true. A pass in
    /// progress when it does ends after the batch it is erasing commits,
    /// and the next start erases what is left. A failed pass is logged
    /// once until a pass succeeds again, and the next interval retries it;
    /// nothing it would have erased is lost.
    pub async fn run(self, interval: Duration, mut shutdown: watch::Receiver<bool>) {
        let mut failing = false;
        loop {
            match self.pass_until(Some(&shutdown)).await {
                Ok(report) => {
                    if std::mem::take(&mut failing) {
                        tracing::info!("Notifications retention recovered");
                    }
                    if report.erased_anything() {
                        tracing::info!(
                            payloads = report.payloads,
                            records = report.records,
                            submission_receipts = report.submission_receipts,
                            "Notifications retention erased expired data"
                        );
                    }
                }
                Err(error) => {
                    if !failing {
                        tracing::warn!(error = %error, "Notifications retention pass did not complete");
                        failing = true;
                    }
                }
            }
            if *shutdown.borrow() {
                return;
            }
            tokio::select! {
                () = tokio::time::sleep(interval) => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use registry_platform_dispatch::postgres::JobState;

    use super::TERMINAL;

    /// The job table stores the dispatch core's words. A terminal state
    /// spelled any other way matches no row, and a message that ended in it
    /// would be kept forever without a refusal to show for it.
    #[test]
    fn the_terminal_states_are_the_words_the_dispatch_core_stores() {
        let terminal = [
            JobState::Delivered,
            JobState::DeadLettered,
            JobState::Expired,
            JobState::Cancelled,
        ]
        .map(|state| format!("'{}'", state.as_str()))
        .join(", ");
        assert_eq!(TERMINAL, format!("({terminal})"));
    }
}
