//! Review completion delivery over the platform dispatch core.
//!
//! Casework keeps the completion outbox table, the columns that say what to
//! deliver and for how long it may be delivered, and the send itself. The
//! core owns the claim, the fenced lease, retry scheduling, and the terminal
//! states.
//!
//! The delivery policy is read from the runtime's configured destination at
//! every claim and lease recovery, not frozen when the review completed: the
//! attempt timeout, the attempt count, and one constant retry delay, with
//! the row's `retained_until` as its expiry. A lapsed lease and a failed
//! attempt are retried alike, because every wake-up carries the terminal
//! event's id as its idempotency key and holds no review content. A row the
//! claim cannot take is set aside without a send so it never stalls the rows
//! behind it. A row whose destination this runtime does not configure is
//! blocked: neither the claim nor the lease sweep selects it, so it stays as
//! it is until the destination is configured again or review retention
//! erases it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use registry_platform_dispatch::postgres::{
    AttemptAudit, ClaimRefusal, Decoded, DispatchConfig, DispatchConnection, DispatchEvent,
    DispatchSql, DispatchStore, DispatchTransport, Dispatcher, Disposition, JobKey, JobState,
    JobTable, LapsedJob, LeasedJob, PooledClient, Quarantine, QuarantineDisposition,
    QuarantineReason, ReplayAudit, SelectSql, TargetAction, TransitionAudit, TransitionOutcome,
};
use registry_platform_dispatch::{
    AttemptTimeoutBound, DispatchError, FailureCode, JobPolicy, RetrySchedule, SendOutcome, Sent,
    UncertainOutcome,
};
use tokio_postgres::{Row, Transaction};

use super::{completion_failure_diagnostic, deliver_review_completion, ReviewCompletionTarget};
use crate::config::{
    MAXIMUM_REVIEW_COMPLETION_TIMEOUT_MILLISECONDS, MINIMUM_REVIEW_COMPLETION_TIMEOUT_MILLISECONDS,
};
use crate::{LeasedReviewCompletion, PostgresStore, StoreError};

/// How many completion deliveries wait in each state an operator acts on,
/// and how long the oldest undelivered one has waited.
///
/// `retrying` is a pending delivery that has already been attempted. A
/// delivery that was accepted (`delivered`) or withdrawn (`cancelled`) is not
/// backlog. The age runs from the moment the delivery was last due or last
/// changed: its next attempt time while pending, its attempt start while
/// leased, and its last update once it is unknown. A `dead-lettered` or
/// `expired` delivery is terminal: it is counted until retention erases it
/// but never sets the age, so one dead letter cannot hold the age high.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CompletionBacklog {
    pub pending: i64,
    pub retrying: i64,
    pub leased: i64,
    pub unknown: i64,
    pub dead_lettered: i64,
    pub expired: i64,
    pub oldest_undelivered_seconds: i64,
}

impl PostgresStore {
    /// Count the completion outbox by state in one read-only statement
    /// bounded by the scrape `deadline`, or return the error class of why
    /// it could not.
    pub async fn completion_backlog(
        &self,
        deadline: registry_platform_metrics::ScrapeDeadline,
    ) -> Result<CompletionBacklog, String> {
        let mut client = self.sample_client().await?;
        let transaction = crate::metrics::begin_sample(&mut client, deadline).await?;
        let row = transaction
            .query_one(&completion_backlog_sql(), &[])
            .await
            .map_err(|error| crate::metrics::database_error_class(&error))?;
        transaction
            .commit()
            .await
            .map_err(|error| crate::metrics::database_error_class(&error))?;
        Ok(CompletionBacklog {
            pending: row.get(0),
            retrying: row.get(1),
            leased: row.get(2),
            unknown: row.get(3),
            dead_lettered: row.get(4),
            expired: row.get(5),
            oldest_undelivered_seconds: row.get(6),
        })
    }
}

fn completion_backlog_sql() -> String {
    format!(
        "SELECT \
           count(*) FILTER (WHERE state = 'pending' AND attempt = 0), \
           count(*) FILTER (WHERE state = 'pending' AND attempt > 0), \
           count(*) FILTER (WHERE state = 'leased'), \
           count(*) FILTER (WHERE state = 'unknown'), \
           count(*) FILTER (WHERE state = 'dead-lettered'), \
           count(*) FILTER (WHERE state = 'expired'), \
           COALESCE(floor(extract(epoch FROM greatest( \
             transaction_timestamp() - min(CASE state \
               WHEN 'pending' THEN next_attempt_at \
               WHEN 'leased' THEN attempt_started_at \
               ELSE updated_at END) \
             FILTER (WHERE state IN ('pending', 'leased', 'unknown')), \
             interval '0'))), 0)::bigint \
         FROM {COMPLETION_TABLE} \
         WHERE state NOT IN ('delivered', 'cancelled')"
    )
}

/// The completion outbox table.
pub(super) const COMPLETION_TABLE: &str = "casework_review_completion_outbox";

/// The failure class of an attempt that was not acknowledged, including one
/// whose lease lapsed before its outcome was recorded.
const DELIVERY_FAILED: &str = "delivery_failed";

/// The failure class of a row whose destination this runtime does not
/// configure.
const DESTINATION_UNCONFIGURED: &str = "destination_unconfigured";

/// Set, for one transaction, to the destinations this runtime configures as a
/// JSON array of their ids.
const CONFIGURED_DESTINATIONS_SETTING: &str = "casework.completion_destinations";

/// Selects the rows whose destination this runtime configures. A transaction
/// that did not name its destinations selects none.
const DESTINATION_CONFIGURED: &str =
    "NULLIF(current_setting('casework.completion_destinations', true), '')::jsonb \
     ? state.destination_id";

/// The failure class of a row the claim could not read as a delivery.
const DELIVERY_UNREADABLE: &str = "delivery_unreadable";

/// The failure class of a row whose attempts already reach its
/// destination's configured `maximumAttempts`, as after an operator lowers
/// it.
const ATTEMPTS_EXHAUSTED: &str = "attempts_exhausted";

/// The failure class of a row whose destination configuration does not fit
/// a dispatch policy.
const POLICY_REFUSED: &str = "policy_refused";

/// The failure class of a row whose lapsed lease could not be recovered.
const RECOVERY_FAILED: &str = "recovery_failed";

/// The failure class of a row that could not be expired past its window.
const EXPIRY_FAILED: &str = "expiry_failed";

/// The configured completion destinations, by destination id.
pub(super) type CompletionTargets = Arc<BTreeMap<String, Arc<ReviewCompletionTarget>>>;

/// The dispatcher over the completion outbox.
pub(super) type CompletionDispatcher = Dispatcher<CompletionStore>;

/// The Casework consumer of the platform dispatch core.
pub(super) struct CompletionStore {
    store: PostgresStore,
    schema: String,
    targets: CompletionTargets,
}

impl CompletionStore {
    /// The policy a delivery to `destination_id` runs under, or `None` when
    /// this runtime does not configure the destination or its configuration
    /// does not fit a dispatch policy.
    fn policy(&self, destination_id: &str, retained_until: SystemTime) -> Option<JobPolicy> {
        let target = self.targets.get(destination_id)?;
        completion_policy(target, retained_until)
    }

    fn decode_policy(
        &self,
        row: &Row,
        destination: usize,
        retained_until: usize,
    ) -> Result<Option<JobPolicy>, tokio_postgres::Error> {
        let destination_id: String = row.try_get(destination)?;
        let retained_until: SystemTime = row.try_get(retained_until)?;
        Ok(self.policy(&destination_id, retained_until))
    }
}

fn completion_policy(
    target: &ReviewCompletionTarget,
    retained_until: SystemTime,
) -> Option<JobPolicy> {
    let maximum_attempts = i16::try_from(target.maximum_attempts).ok()?;
    let retry_delays = usize::try_from(maximum_attempts.checked_sub(1)?).ok()?;
    let delay_ms = i64::try_from(target.retry.as_millis()).ok()?;
    Some(JobPolicy {
        attempt_timeout: target.timeout,
        maximum_attempts,
        retry: RetrySchedule::Frozen {
            delays_ms: vec![delay_ms; retry_delays],
        },
        on_uncertain: UncertainOutcome::Retry,
        expires_at: Some(retained_until),
    })
}

/// The failure class a row set aside for `reason`, after `attempt`
/// attempts, records, given its destination's configuration when this
/// runtime has one.
fn quarantine_class(
    reason: QuarantineReason,
    attempt: i16,
    target: Option<&ReviewCompletionTarget>,
) -> &'static str {
    let Some(target) = target else {
        return DESTINATION_UNCONFIGURED;
    };
    match reason {
        QuarantineReason::ClaimUnreadable
            if u32::try_from(attempt).is_ok_and(|made| made >= target.maximum_attempts) =>
        {
            ATTEMPTS_EXHAUSTED
        }
        QuarantineReason::ClaimUnreadable => DELIVERY_UNREADABLE,
        QuarantineReason::PolicyRefused => POLICY_REFUSED,
        QuarantineReason::RecoveryFailed => RECOVERY_FAILED,
        QuarantineReason::ExpiryFailed | QuarantineReason::ClaimExpiryFailed => EXPIRY_FAILED,
    }
}

/// The attempt timeouts the runtime configuration accepts.
fn attempt_bound() -> Result<AttemptTimeoutBound, StoreError> {
    AttemptTimeoutBound::new(
        Duration::from_millis(MINIMUM_REVIEW_COMPLETION_TIMEOUT_MILLISECONDS),
        Duration::from_millis(MAXIMUM_REVIEW_COMPLETION_TIMEOUT_MILLISECONDS),
    )
    .map_err(|_| StoreError::Configuration)
}

fn dispatch_sql() -> DispatchSql {
    DispatchSql {
        claim: SelectSql {
            columns: "state.destination_id, state.recipient_binding, state.retained_until, \
                      terminal.request_id, terminal.result_id, terminal.completed_at",
            joins: "JOIN {schema}.casework_review_terminal_events AS terminal \
                    ON terminal.event_id = state.event_id",
            predicate: DESTINATION_CONFIGURED,
        },
        lapsed: SelectSql {
            columns: "state.destination_id, state.retained_until",
            joins: "",
            predicate: DESTINATION_CONFIGURED,
        },
        expiry: None,
        // Casework commits a redelivery with its review idempotency receipt.
        // The worker does not expose a separate replay or cancellation path.
        target: SelectSql {
            columns: "",
            joins: "",
            predicate: "FALSE",
        },
    }
}

/// The dispatcher over `store`'s completion outbox, in the schema its
/// sessions resolve names in, delivering to `targets`.
pub(super) async fn completion_dispatcher(
    store: PostgresStore,
    targets: CompletionTargets,
) -> Result<CompletionDispatcher, StoreError> {
    let schema: Option<String> = store
        .client()
        .await?
        .query_one("SELECT current_schema()", &[])
        .await?
        .try_get(0)?;
    let schema = schema.ok_or(StoreError::Configuration)?;
    let table = JobTable::new(&schema, COMPLETION_TABLE, "event_id", "destination_id")
        .map_err(|_| StoreError::Configuration)?;
    Dispatcher::new(
        CompletionStore {
            store,
            schema,
            targets,
        },
        DispatchConfig {
            table,
            sql: dispatch_sql(),
            attempt_timeout: attempt_bound()?,
            replayable: &[],
        },
    )
    .map_err(|_| StoreError::Configuration)
}

#[async_trait]
impl DispatchStore for CompletionStore {
    type Job = LeasedReviewCompletion;
    type Record = ();
    type Detail = ();
    type Context = tracing::Dispatch;

    fn capture_context(&self) -> Self::Context {
        tracing::dispatcher::get_default(Clone::clone)
    }

    async fn connection(&self) -> Result<DispatchConnection, DispatchError> {
        let client = self
            .store
            .client()
            .await
            .map_err(|_| DispatchError::Unavailable)?;
        Ok(PooledClient::boxed(client))
    }

    async fn verify_transaction(&self, transaction: &Transaction<'_>) -> Result<(), DispatchError> {
        let schema: Option<String> = transaction
            .query_one("SELECT current_schema()", &[])
            .await?
            .try_get(0)?;
        if schema.as_deref() != Some(self.schema.as_str()) {
            return Err(DispatchError::Unavailable);
        }
        let configured = serde_json::to_string(&self.targets.keys().collect::<Vec<_>>())
            .map_err(|_| DispatchError::Unavailable)?;
        transaction
            .execute(
                "SELECT set_config($1,$2,true)",
                &[&CONFIGURED_DESTINATIONS_SETTING, &configured],
            )
            .await?;
        Ok(())
    }

    fn decode_claim(
        &self,
        row: &Row,
        first: usize,
    ) -> Result<Decoded<LeasedReviewCompletion>, ClaimRefusal> {
        let policy = self
            .decode_policy(row, first, first + 2)
            .map_err(|_| ClaimRefusal::Unavailable)?
            .ok_or(ClaimRefusal::PolicyRefused)?;
        let read = || -> Result<LeasedReviewCompletion, tokio_postgres::Error> {
            Ok(LeasedReviewCompletion {
                event: registry_casework_core::ReviewCompletion {
                    event_type: registry_casework_core::ReviewCompletionType::ReviewCompleted,
                    event_id: row.try_get(0)?,
                    request_id: row.try_get(first + 3)?,
                    result_id: row.try_get(first + 4)?,
                    completed_at: row.try_get(first + 5)?,
                },
                destination_id: row.try_get(first)?,
                recipient_binding: row.try_get(first + 1)?,
            })
        };
        let job = read().map_err(|_| ClaimRefusal::Unavailable)?;
        Ok(Decoded { policy, job })
    }

    fn claim_record(&self, _job: &LeasedReviewCompletion) {}

    fn decode_lapsed(&self, row: &Row, first: usize) -> Result<Decoded<()>, DispatchError> {
        let policy = self
            .decode_policy(row, first, first + 1)?
            .ok_or(DispatchError::Unavailable)?;
        Ok(Decoded { policy, job: () })
    }

    fn decode_expired(&self, _row: &Row, _first: usize) -> Result<(), DispatchError> {
        // The core sweeps no expiry: a row past its retention is expired when
        // it is next claimed, and erased by review retention.
        Err(DispatchError::Unavailable)
    }

    fn decode_target(
        &self,
        _row: &Row,
        _first: usize,
        _key: &JobKey,
        _action: TargetAction,
    ) -> Result<Option<()>, DispatchError> {
        Ok(None)
    }

    // Completion wake-ups carry no review content and have no audit
    // lifecycle of their own: the review's terminal event is the audited
    // fact, and the outbox row records where its delivery stands.
    async fn record_attempt_audit(
        &self,
        job: &LeasedJob<LeasedReviewCompletion>,
        audit: AttemptAudit<'_, ()>,
        context: &Self::Context,
    ) -> Result<(), DispatchError> {
        if let AttemptAudit::Finished { sent, disposition } = audit {
            if !matches!(sent.outcome, SendOutcome::Accepted { .. }) {
                tracing::dispatcher::with_default(context, || {
                    completion_failure_diagnostic(
                        &job.job.destination_id,
                        i32::from(job.attempt),
                        disposition,
                    );
                });
            }
        }
        Ok(())
    }

    async fn record_transition_audit(
        &self,
        _audit: &TransitionAudit<()>,
        _outcome: TransitionOutcome,
        _context: &Self::Context,
    ) -> Result<(), DispatchError> {
        Ok(())
    }

    async fn record_replay_audit(
        &self,
        _audit: &ReplayAudit<()>,
        _context: &Self::Context,
    ) -> Result<(), DispatchError> {
        Err(DispatchError::Unavailable)
    }

    fn operational_event(&self, event: DispatchEvent) {
        match event {
            DispatchEvent::JobExpired => {
                tracing::info!(
                    "a Casework review completion delivery reached the end of its retention undelivered"
                );
            }
            DispatchEvent::JobQuarantined(reason) => {
                tracing::info!(
                    reason = ?reason,
                    "a Casework review completion delivery was set aside without a send"
                );
            }
            DispatchEvent::TransitionFailed(code) => {
                tracing::warn!(
                    code = ?code,
                    "a Casework review completion claim did not complete"
                );
            }
            DispatchEvent::IterationFailed => {
                tracing::warn!("a Casework review completion delivery pass did not complete");
            }
        }
    }

    async fn lapsed_columns(
        &self,
        _transaction: &Transaction<'_>,
        _lapsed: &LapsedJob<()>,
        _disposition: Disposition,
    ) -> Result<registry_platform_dispatch::postgres::Columns, DispatchError> {
        Ok(registry_platform_dispatch::postgres::Columns::new()
            .set("last_failure_class", DELIVERY_FAILED))
    }

    fn finished_columns(
        &self,
        _job: &LeasedJob<LeasedReviewCompletion>,
        sent: &Sent<()>,
        _disposition: Disposition,
    ) -> Result<registry_platform_dispatch::postgres::Columns, DispatchError> {
        let class = match &sent.outcome {
            SendOutcome::Accepted { .. } => None,
            SendOutcome::Permanent { .. } => Some(DESTINATION_UNCONFIGURED),
            SendOutcome::Transient { .. } | SendOutcome::MaybeSent => Some(DELIVERY_FAILED),
        };
        Ok(registry_platform_dispatch::postgres::Columns::new().set("last_failure_class", class))
    }

    async fn may_have_reached_receiver(
        &self,
        _transaction: &Transaction<'_>,
        _key: &JobKey,
        _generation: i64,
        _attempt: i16,
    ) -> Result<bool, DispatchError> {
        // Every receiver deduplicates on the event id, so a delivery that
        // may have arrived is retried or set aside like one that did not.
        Ok(false)
    }

    fn quarantines(&self) -> bool {
        true
    }

    async fn quarantine(
        &self,
        transaction: &Transaction<'_>,
        quarantine: Quarantine<'_>,
    ) -> Result<QuarantineDisposition, DispatchError> {
        // A row with an attempt behind it is dead-lettered like one whose
        // attempts ran out; one never attempted expires, so the shape check
        // and the claim both leave it alone for good.
        let (state, stamp) = if quarantine.attempt > 0 {
            (
                JobState::DeadLettered,
                "dead_lettered_at = transaction_timestamp(), ",
            )
        } else {
            (JobState::Expired, "expired_at = transaction_timestamp(), ")
        };
        let class = quarantine_class(
            quarantine.reason,
            quarantine.attempt,
            self.targets.get(quarantine.key.part()).map(Arc::as_ref),
        );
        let changed = transaction
            .execute(
                &format!(
                    "UPDATE {COMPLETION_TABLE} \
                        SET state = $4, next_attempt_at = NULL, attempt_started_at = NULL, \
                            lease_expires_at = NULL, lease_token = NULL, \
                            last_failure_class = $5, \
                            {stamp}updated_at = transaction_timestamp() \
                      WHERE event_id = $1 AND destination_id = $2 AND generation = $3"
                ),
                &[
                    &quarantine.key.id(),
                    &quarantine.key.part(),
                    &quarantine.generation,
                    &state.as_str(),
                    &class,
                ],
            )
            .await?;
        if changed != 1 {
            return Err(DispatchError::Unavailable);
        }
        // The core reports a committed quarantine without its row, so the
        // row is named here, once the claim transaction has set it aside
        // and before that transaction commits.
        tracing::warn!(
            event_id = %quarantine.key.id(),
            destination_id = quarantine.key.part(),
            attempt = quarantine.attempt,
            reason = ?quarantine.reason,
            failure_class = class,
            state = state.as_str(),
            "setting a Casework review completion delivery aside without a send"
        );
        Ok(QuarantineDisposition::Quarantined(state))
    }
}

/// The send half: one wake-up to one configured destination.
pub(super) struct CompletionTransport {
    targets: CompletionTargets,
}

impl CompletionTransport {
    pub(super) fn new(targets: CompletionTargets) -> Self {
        Self { targets }
    }
}

#[async_trait]
impl DispatchTransport for CompletionTransport {
    type Job = LeasedReviewCompletion;
    type Detail = ();

    async fn send(
        &self,
        job: &LeasedJob<LeasedReviewCompletion>,
    ) -> Result<Sent<()>, DispatchError> {
        let Some(target) = self.targets.get(&job.job.destination_id) else {
            return Ok(Sent {
                outcome: SendOutcome::Permanent {
                    code: FailureCode::new(DESTINATION_UNCONFIGURED)
                        .map_err(|_| DispatchError::Unavailable)?,
                },
                detail: (),
            });
        };
        let outcome = if deliver_review_completion(target, &job.job).await {
            SendOutcome::Accepted {
                receiver_reference: None,
            }
        } else {
            SendOutcome::Transient { retry_after: None }
        };
        Ok(Sent {
            outcome,
            detail: (),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_crypto::delivery_signature::{DeliveryKey, DeliveryKeys};

    fn normalized(sql: &str) -> String {
        sql.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn the_completion_outbox_migration_is_exactly_the_dispatch_core_shape() {
        let migration = include_str!("../../migrations/0200_reviews.sql");
        let table = JobTable::new("public", COMPLETION_TABLE, "event_id", "destination_id")
            .expect("the completion outbox table names");
        let declared = normalized(&table.create_statements().join("\n").replace("public.", ""));
        let start = migration
            .find("CREATE TABLE IF NOT EXISTS casework_review_completion_outbox")
            .expect("the completion outbox table");
        let end = migration
            .find("ALTER TABLE casework_review_completion_outbox")
            .expect("the completion outbox table's own columns");
        assert_eq!(normalized(&migration[start..end]), declared);
    }

    fn target(maximum_attempts: u32, retry: Duration) -> ReviewCompletionTarget {
        ReviewCompletionTarget::for_test(
            "http://127.0.0.1/completion",
            DeliveryKeys::new(DeliveryKey::new(&[0; 32]).unwrap(), None).unwrap(),
            Duration::from_secs(10),
            maximum_attempts,
            retry,
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        )
    }

    #[test]
    fn every_configured_destination_maps_to_a_valid_frozen_policy() {
        let bound = attempt_bound().expect("the configured attempt timeout bound");
        let retained_until = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        for (attempts, retry) in [
            (1, Duration::from_secs(1)),
            (3, Duration::from_secs(30)),
            (20, Duration::from_secs(30)),
        ] {
            let policy = completion_policy(&target(attempts, retry), retained_until)
                .expect("a configured destination policy");
            assert!(policy.is_valid(&bound), "{attempts} attempts");
            assert_eq!(i64::from(policy.maximum_attempts), i64::from(attempts));
            assert_eq!(policy.on_uncertain, UncertainOutcome::Retry);
            assert_eq!(policy.expires_at, Some(retained_until));
            let RetrySchedule::Frozen { delays_ms } = policy.retry else {
                panic!("a frozen retry schedule");
            };
            assert_eq!(
                delays_ms.len(),
                usize::try_from(attempts - 1).expect("delays")
            );
            assert!(delays_ms
                .iter()
                .all(|delay| *delay == i64::try_from(retry.as_millis()).expect("delay")));
        }
    }

    #[test]
    fn a_destination_outside_the_dispatch_bounds_has_no_policy() {
        let retained_until = SystemTime::UNIX_EPOCH;
        assert!(completion_policy(&target(0, Duration::from_secs(1)), retained_until).is_none());
        assert!(completion_policy(
            &target(u32::from(u16::MAX), Duration::from_secs(1)),
            retained_until
        )
        .is_none());
    }

    #[test]
    fn a_set_aside_delivery_records_the_class_of_its_reason() {
        let configured = target(3, Duration::from_secs(1));
        for (reason, attempt, target, class) in [
            (
                QuarantineReason::ClaimUnreadable,
                1,
                None,
                DESTINATION_UNCONFIGURED,
            ),
            (
                QuarantineReason::RecoveryFailed,
                1,
                None,
                DESTINATION_UNCONFIGURED,
            ),
            (
                QuarantineReason::ClaimUnreadable,
                3,
                Some(&configured),
                ATTEMPTS_EXHAUSTED,
            ),
            (
                QuarantineReason::ClaimUnreadable,
                2,
                Some(&configured),
                DELIVERY_UNREADABLE,
            ),
            (
                QuarantineReason::PolicyRefused,
                0,
                Some(&configured),
                POLICY_REFUSED,
            ),
            (
                QuarantineReason::RecoveryFailed,
                1,
                Some(&configured),
                RECOVERY_FAILED,
            ),
            (
                QuarantineReason::ExpiryFailed,
                0,
                Some(&configured),
                EXPIRY_FAILED,
            ),
            (
                QuarantineReason::ClaimExpiryFailed,
                0,
                Some(&configured),
                EXPIRY_FAILED,
            ),
        ] {
            assert_eq!(
                quarantine_class(reason, attempt, target),
                class,
                "{reason:?} after {attempt} attempts"
            );
        }
    }

    #[test]
    fn completion_backlog_query_matches_partial_index_predicate() {
        let sql = completion_backlog_sql();
        assert!(sql.contains("FROM casework_review_completion_outbox"));
        assert!(sql.contains("WHERE state NOT IN ('delivered', 'cancelled')"));
    }
}
