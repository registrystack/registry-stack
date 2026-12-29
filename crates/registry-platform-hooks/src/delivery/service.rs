// SPDX-License-Identifier: Apache-2.0

//! The at-least-once delivery worker: claim, send, finalize, and the
//! operator status and replay surface.
//!
//! The shared dispatcher owns leases, retries, dead-lettering, expiry, and
//! replay through the hook store. The worker signs the captured envelope
//! bytes for each attempt and sends them unchanged through the destination
//! seam under the remaining attempt budget.

use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use registry_platform_dispatch::postgres::{
    ClaimMaintenance, DispatchConfig, DispatchOutcome, DispatchTransport, Dispatcher, Fence,
    JobKey, JobTable, LeasedJob, LeasedReadError, MaintenanceCadence, SelectSql,
    DEFAULT_MAINTENANCE_INTERVAL,
};
use registry_platform_dispatch::{
    remaining_attempt_budget, DispatchError, FailureCode, SendOutcome, Sent,
};
use registry_platform_httputil::destination::{DestinationSendError, SignedEventHeaders};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time::Instant;
use uuid::Uuid;

use super::binding::{
    blocked_deliveries_in_transaction, passes_refused_bindings, BlockedDeliveries, CapturedBinding,
};
use super::seams::{
    DeliveryAuditDisposition, DeliveryAuditOutcome, DeliveryAuditPhase, DeliveryAuditRecord,
    DeliveryError, DeliveryOperationalEvent, DeliverySeams, DeliverySignatureFields,
    DestinationAnswer, HookDestination, HookHandler, HookHandlerBinding, ProposalApplication,
    ProposalOutcome, ProposalReceiptRecovery,
};
use super::store::{
    attempt_timeout_bound, binding_is_activated, HookJob, HookStore, DEAD_LETTER_REASON_ABSENT,
    DEAD_LETTER_REASON_PRESENT, DEAD_LETTER_REASON_UNKNOWN, DISPATCH_SQL, ID_COLUMN, PART_COLUMN,
    REPLAYABLE, STATE_TABLE,
};
use crate::delivery_schema;
use crate::envelope::{EnvelopeLimits, HookEnvelope};
use crate::{ErrorCategory, HandlerOutputLimits, HookHandlerKind, HookMessage};

/// Whether a COMMIT that returned `error` is known to have rolled back. Only
/// an error the server reported at `ERROR` severity proves it. A session that
/// ended while it committed, with a `FATAL` report or none, may have
/// committed first, and the commit may become visible after any read.
fn rolled_back(error: &tokio_postgres::Error) -> bool {
    error.as_db_error().is_some_and(|error| {
        error.parsed_severity() == Some(tokio_postgres::error::Severity::Error)
    })
}

impl From<tokio_postgres::Error> for DeliveryError {
    fn from(_error: tokio_postgres::Error) -> Self {
        Self::Unavailable
    }
}

const WORKER_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// The longest pause between two claims of an idle additional loop, so that
/// many destinations do not keep the database busy with empty claims.
pub const DESTINATION_IDLE_INTERVAL: Duration = Duration::from_secs(1);

/// The part of the due work one service claims. Without one it claims all.
enum ClaimScope {
    /// Local work of one package revision.
    LocalPackage(String),
    /// Work of these compiled deliveries.
    Deliveries(Vec<String>),
    /// Everything except work of these compiled deliveries.
    OtherThan(Vec<String>),
}

/// Joins a claim to the oldest due row among several queues, one queue for
/// each compiled delivery. `$queues` selects the queues as rows of `id`.
///
/// Each queue is read from its own range of the index
/// [`delivery_schema::queue_index_spec`] declares, so a claim never walks past
/// the due rows of a receiver it does not serve. A row another worker holds
/// is skipped here, where its queue still offers the next one. So is a row
/// whose recipient this deployment does not have.
///
/// The two bounds select one compiled delivery, as an equality would. Only the
/// queue index returns such a range in order. With an equality, PostgreSQL may
/// take the index on `next_attempt_at` instead when one receiver fills the
/// table, and then a claim reads every entry of that receiver.
macro_rules! join_oldest_due {
    ($queues:literal) => {
        concat!(
            "JOIN (SELECT head.event_id, head.compiled_delivery_id
                     FROM (",
            $queues,
            ") AS queue
                    CROSS JOIN LATERAL (
                        SELECT queued.event_id, queued.compiled_delivery_id,
                               queued.next_attempt_at
                          FROM {schema}.registry_webhook_delivery_state AS queued
                          JOIN {schema}.registry_webhook_deliveries AS queued_delivery
                            ON queued_delivery.event_id = queued.event_id
                           AND queued_delivery.compiled_delivery_id = queued.compiled_delivery_id
                          JOIN {schema}.registry_outbox AS queued_outbox
                            ON queued_outbox.event_id = queued.event_id
                         WHERE queued.state = 'pending'
                           AND queued.compiled_delivery_id >= queue.id
                           AND (queued.compiled_delivery_id, queued.next_attempt_at)
                               <= (queue.id, transaction_timestamp())
                           AND queued.attempt < queued_delivery.deployed_maximum_attempts
                           AND queued_outbox.payload IS NOT NULL
                           AND queued_outbox.payload_expires_at > transaction_timestamp()
                           AND ",
            passes_refused_bindings!("queued_delivery"),
            "
                         ORDER BY queued.compiled_delivery_id, queued.next_attempt_at,
                                  queued.event_id
                         LIMIT 1
                           FOR UPDATE OF queued SKIP LOCKED
                    ) AS head
                    ORDER BY head.next_attempt_at, head.event_id
                    LIMIT 1) AS due
               ON due.event_id = state.event_id
              AND due.compiled_delivery_id = state.compiled_delivery_id
             JOIN {schema}.registry_webhook_deliveries AS delivery
               ON delivery.event_id = state.event_id
              AND delivery.compiled_delivery_id = state.compiled_delivery_id
             JOIN {schema}.registry_outbox AS outbox
               ON outbox.event_id = delivery.event_id"
        )
    };
}

const JOIN_OWN_QUEUES: &str = join_oldest_due!(
    "SELECT unnest(string_to_array(
                current_setting('registry_hooks.deliveries', true), ',')) AS id"
);

// The recursion steps from one waiting compiled delivery to the next in the
// index, so it reads a few entries for each and none of the rows between.
const JOIN_OTHER_QUEUES: &str = join_oldest_due!(
    "WITH RECURSIVE waiting(id) AS (
         (SELECT first.compiled_delivery_id
            FROM {schema}.registry_webhook_delivery_state AS first
           WHERE first.state = 'pending'
           ORDER BY first.compiled_delivery_id
           LIMIT 1)
         UNION ALL
         SELECT (SELECT following.compiled_delivery_id
                   FROM {schema}.registry_webhook_delivery_state AS following
                  WHERE following.state = 'pending'
                    AND following.compiled_delivery_id > waiting.id
                  ORDER BY following.compiled_delivery_id
                  LIMIT 1)
           FROM waiting
          WHERE waiting.id IS NOT NULL
     )
     SELECT waiting.id
       FROM waiting
      WHERE waiting.id <> ALL (string_to_array(
                current_setting('registry_hooks.other_deliveries', true), ','))"
);

/// The columns one attempt reloads under its live lease: the stored
/// envelope and the delivery row it must agree with.
const MATERIAL_SELECT: SelectSql = SelectSql {
    columns: "outbox.event_type, outbox.payload,
              outbox.package_revision, outbox.schema_fingerprint,
              delivery.destination_binding_digest,
              delivery.logical_destination_id,
              delivery.maximum_payload_bytes,
              delivery.payload_digest,
              delivery.deployed_attempt_timeout_ms,
              delivery.deployed_maximum_attempts,
              delivery.authentication_profile,
              delivery.delivery_mode,
              delivery.dead_letter,
              delivery.data_schema,
              outbox.created_at",
    joins: "JOIN {schema}.registry_webhook_deliveries AS delivery
              ON delivery.event_id = state.event_id
             AND delivery.compiled_delivery_id = state.compiled_delivery_id
            JOIN {schema}.registry_outbox AS outbox
              ON outbox.event_id = delivery.event_id
             AND outbox.package_revision = delivery.package_revision
             AND outbox.schema_fingerprint = delivery.schema_fingerprint",
    predicate: "outbox.payload IS NOT NULL
                AND outbox.payload_expires_at > transaction_timestamp()",
};
pub const MAX_DELIVERY_STATUS_RESULTS: u16 = 100;

#[derive(Clone, Copy)]
struct DiscardAuditIdentity<'a> {
    event_id: Uuid,
    compiled_delivery_id: &'a str,
    package_revision: &'a str,
    generation: i64,
    attempt: i16,
}

impl<'a> DiscardAuditIdentity<'a> {
    fn record(
        self,
        outcome: DeliveryAuditOutcome,
        disposition: DeliveryAuditDisposition,
    ) -> DeliveryAuditRecord<'a> {
        DeliveryAuditRecord {
            event_id: self.event_id,
            compiled_delivery_id: self.compiled_delivery_id,
            package_revision: self.package_revision,
            generation: self.generation,
            attempt: self.attempt,
            phase: DeliveryAuditPhase::Discard,
            outcome,
            disposition,
        }
    }
}

/// A retained binding mismatch is distinct from an unavailable verification
/// dependency so operator diagnostics can name the supported recovery path.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RetainedBindingError {
    #[error("retained hook deliveries require superseded bindings")]
    Mismatch { retained_deliveries: u64 },
    #[error("retained hook delivery verification is unavailable")]
    Unavailable,
}

/// How many retained deliveries `blocked` covers.
fn retained_count<'a>(
    blocked: impl IntoIterator<Item = &'a BlockedDeliveries>,
) -> Result<u64, RetainedBindingError> {
    blocked
        .into_iter()
        .try_fold(0_u64, |total, entry| {
            total
                .checked_add(entry.unfinished)?
                .checked_add(entry.dead_lettered)
        })
        .ok_or(RetainedBindingError::Unavailable)
}

impl From<DeliveryError> for RetainedBindingError {
    fn from(_error: DeliveryError) -> Self {
        Self::Unavailable
    }
}

impl From<tokio_postgres::Error> for RetainedBindingError {
    fn from(_error: tokio_postgres::Error) -> Self {
        Self::Unavailable
    }
}

/// The product-supplied constants the worker cannot derive.
#[derive(Clone)]
pub struct DeliveryConfig {
    /// The product schema that holds the delivery tables. The name is
    /// interpolated into SQL, so only a plain lowercase SQL identifier is
    /// accepted.
    pub schema: String,
    /// The producing product and deployment identity expected in the envelope.
    pub delivery_source: String,
}

/// The delivery worker over one product's seams.
pub struct DeliveryService<S: DeliverySeams> {
    dispatcher: Dispatcher<HookStore<S>>,
    schema: String,
    delivery_source: String,
    execution_deadline: Option<Instant>,
}

impl<S: DeliverySeams> Clone for DeliveryService<S> {
    fn clone(&self) -> Self {
        Self {
            dispatcher: self.dispatcher.clone(),
            schema: self.schema.clone(),
            delivery_source: self.delivery_source.clone(),
            execution_deadline: self.execution_deadline,
        }
    }
}

impl<S: DeliverySeams> DeliveryService<S> {
    /// Bind the worker to one product's seams and constants.
    ///
    /// # Panics
    ///
    /// Panics when `config.schema` is not a plain lowercase SQL identifier of
    /// at most 63 bytes, because the schema name is interpolated into SQL.
    #[must_use]
    pub fn new(seams: S, config: DeliveryConfig) -> Self {
        Self::new_scoped(seams, config, None)
    }

    fn new_scoped(seams: S, config: DeliveryConfig, scope: Option<ClaimScope>) -> Self {
        let mut sql = DISPATCH_SQL;
        let claim_scope = scope.map(|scope| match scope {
            ClaimScope::LocalPackage(revision) => {
                sql.claim.predicate = "state.attempt < delivery.deployed_maximum_attempts
                    AND outbox.payload IS NOT NULL
                    AND outbox.payload_expires_at > transaction_timestamp()
                    AND delivery.handler_kind = 'rhai'
                    AND delivery.package_revision = current_setting('registry_hooks.local_package_revision', true)";
                sql.lapsed.predicate = "delivery.handler_kind = 'rhai'
                    AND delivery.package_revision = current_setting('registry_hooks.local_package_revision', true)";
                // A local drain attempts due work and recovers expired leases.
                // Payload expiry and dead-letter recovery remain explicit duties
                // of the ordinary worker and operator surfaces.
                sql.expiry = None;
                ("registry_hooks.local_package_revision", revision)
            }
            ClaimScope::Deliveries(ids) => {
                sql.claim.joins = JOIN_OWN_QUEUES;
                ("registry_hooks.deliveries", ids.join(","))
            }
            ClaimScope::OtherThan(ids) => {
                sql.claim.joins = JOIN_OTHER_QUEUES;
                ("registry_hooks.other_deliveries", ids.join(","))
            }
        });
        let schema = delivery_schema::require_plain_identifier(&config.schema).to_owned();
        let table = JobTable::new(&schema, STATE_TABLE, ID_COLUMN, PART_COLUMN)
            .expect("the delivery state table is a plain identifier in a plain schema");
        let dispatcher = Dispatcher::new(
            HookStore {
                seams,
                claim_scope,
                schema: schema.clone(),
                dead_letter_reason_column: std::sync::atomic::AtomicU8::new(
                    DEAD_LETTER_REASON_UNKNOWN,
                ),
                backlog: super::backlog::BacklogExpiryGuard::default(),
                blocked: super::binding::BlockedBindings::default(),
            },
            DispatchConfig {
                table,
                sql,
                attempt_timeout: attempt_timeout_bound(),
                replayable: REPLAYABLE,
            },
        )
        .expect("the hook delivery statements are contained and well formed");
        Self {
            dispatcher,
            schema,
            delivery_source: config.delivery_source,
            execution_deadline: None,
        }
    }

    /// Create a worker that can claim only local work from the named package.
    /// Product identity and handler checks still decide authority on every
    /// transaction and execution. The deadline also caps the local executor
    /// budget. URL work and other packages are untouched.
    pub fn local_only_for_package(
        &self,
        revision: &str,
        deadline: Instant,
    ) -> Result<Self, DeliveryError>
    where
        S: Clone,
    {
        if revision.is_empty() || revision.len() > 256 {
            return Err(DeliveryError::Unavailable);
        }
        let mut local = self.claiming(ClaimScope::LocalPackage(revision.to_owned()));
        local.execution_deadline = Some(deadline);
        Ok(local)
    }

    fn claiming(&self, scope: ClaimScope) -> Self
    where
        S: Clone,
    {
        Self::new_scoped(
            self.seams().clone(),
            DeliveryConfig {
                schema: self.schema.clone(),
                delivery_source: self.delivery_source.clone(),
            },
            Some(scope),
        )
    }

    fn seams(&self) -> &S {
        &self.dispatcher.store().seams
    }

    /// Claim, audit, send, settle, and finalize at most one due delivery.
    ///
    /// The pre-egress audit and lease commit before request rendering or
    /// destination policy execution. Delivery is therefore explicitly
    /// at-least-once when a process stops after network I/O and before CAS
    /// finalization. An accepted answer that is a proposal is applied
    /// through the product's apply seam between the answer and
    /// finalization; an uncertain apply leaves the lease for expiry
    /// recovery rather than recording a disposition.
    pub async fn deliver_once(&self) -> Result<DeliveryOutcome, DeliveryError> {
        self.deliver_once_with_maintenance(ClaimMaintenance::Run)
            .await
    }

    async fn deliver_once_with_maintenance(
        &self,
        maintenance: ClaimMaintenance,
    ) -> Result<DeliveryOutcome, DeliveryError> {
        self.load_dead_letter_reason_capability().await?;
        let blocked = &self.dispatcher.store().blocked;
        let outcome = loop {
            let known = blocked.count();
            let outcome = self
                .dispatcher
                .dispatch_once_with_maintenance(&HookTransport { service: self }, maintenance)
                .await;
            // The claim met a binding it had not refused before and rolled
            // back. The next claim passes over it, so each binding adds at
            // most one round.
            if outcome.is_ok() || blocked.count() == known {
                break outcome?;
            }
        };
        match outcome {
            DispatchOutcome::Idle => Ok(DeliveryOutcome::Idle),
            DispatchOutcome::Delivered => Ok(DeliveryOutcome::Delivered),
            DispatchOutcome::RetryScheduled => Ok(DeliveryOutcome::RetryScheduled),
            DispatchOutcome::DeadLettered => Ok(DeliveryOutcome::DeadLettered),
            // Hook policies retry an uncertain attempt and carry no job
            // expiry, so the core never ends a hook attempt in either.
            DispatchOutcome::Unknown | DispatchOutcome::Expired => Err(DeliveryError::Unavailable),
        }
    }

    async fn load_dead_letter_reason_capability(&self) -> Result<bool, DeliveryError> {
        let store = self.dispatcher.store();
        match store.dead_letter_reason_column.load(Ordering::Relaxed) {
            DEAD_LETTER_REASON_PRESENT => return Ok(true),
            DEAD_LETTER_REASON_ABSENT => return Ok(false),
            DEAD_LETTER_REASON_UNKNOWN => {}
            _ => return Err(DeliveryError::Unavailable),
        }
        let mut client = self.seams().connection().await?;
        let transaction = client.transaction().await?;
        self.seams().verify_transaction(&transaction).await?;
        let available = transaction
            .query_one(
                "SELECT EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                     WHERE attrelid = to_regclass($1)
                       AND attname = 'dead_letter_reason'
                       AND NOT attisdropped
                 )",
                &[&format!("{}.{}", self.schema, STATE_TABLE)],
            )
            .await?
            .try_get::<_, bool>(0)?;
        transaction.commit().await?;
        store.dead_letter_reason_column.store(
            if available {
                DEAD_LETTER_REASON_PRESENT
            } else {
                DEAD_LETTER_REASON_ABSENT
            },
            Ordering::Relaxed,
        );
        Ok(available)
    }

    /// Retained deliveries whose captured binding the active deployment does
    /// not hold, with the reason each is blocked.
    ///
    /// The answer reports and refuses nothing. A product may start with
    /// `destination-binding-refused` entries: the worker checks the binding
    /// of every URL delivery before it takes a lease, whether or not the
    /// product asked first. An entry with `handler-binding-refused` is not
    /// held back that way, so a product that runs local handlers settles or
    /// refuses it before it starts a worker.
    ///
    /// # Errors
    ///
    /// [`DeliveryError::Unavailable`] when the identity preflight refuses or
    /// the retained deliveries cannot be read.
    pub async fn blocked_deliveries(&self) -> Result<Vec<BlockedDeliveries>, DeliveryError> {
        let mut client = self.seams().connection().await?;
        let transaction = client.transaction().await?;
        self.seams().verify_transaction(&transaction).await?;
        let blocked = blocked_deliveries_in_transaction(&transaction, &self.schema, |captured| {
            binding_is_activated(self.seams(), captured)
        })
        .await?;
        transaction.commit().await?;
        Ok(blocked)
    }

    /// The blocked deliveries of a product that runs no local handler. Such a
    /// product may start and activate with them, because the worker holds
    /// each one back at the claim.
    ///
    /// # Errors
    ///
    /// [`RetainedBindingError::Mismatch`] when a retained delivery names a
    /// local handler, which the worker would dead-letter instead of holding,
    /// and [`RetainedBindingError::Unavailable`] when the retained deliveries
    /// cannot be read.
    pub async fn blocked_destinations(
        &self,
    ) -> Result<Vec<BlockedDeliveries>, RetainedBindingError> {
        let blocked = self.blocked_deliveries().await?;
        let retained_deliveries = retained_count(
            blocked
                .iter()
                .filter(|entry| entry.reason != DeliveryFailureReason::DestinationBindingRefused),
        )?;
        if retained_deliveries == 0 {
            Ok(blocked)
        } else {
            Err(RetainedBindingError::Mismatch {
                retained_deliveries,
            })
        }
    }

    /// Refuse startup or operator use if any retained work is in
    /// [`Self::blocked_deliveries`].
    pub async fn verify_retained_bindings(&self) -> Result<(), RetainedBindingError> {
        let retained_deliveries = retained_count(&self.blocked_deliveries().await?)?;
        if retained_deliveries == 0 {
            Ok(())
        } else {
            Err(RetainedBindingError::Mismatch {
                retained_deliveries,
            })
        }
    }

    /// Return bounded, value-free pending and terminal operator metadata.
    pub async fn list(&self, limit: u16) -> Result<Vec<DeliveryStatus>, DeliveryError> {
        if limit == 0 || limit > MAX_DELIVERY_STATUS_RESULTS {
            return Err(DeliveryError::Unavailable);
        }
        let dead_letter_reason_available = self.load_dead_letter_reason_capability().await?;
        let mut client = self.seams().connection().await?;
        let transaction = client.transaction().await?;
        self.seams().verify_transaction(&transaction).await?;
        let rows = transaction
            .query(
                &self.sql(&format!(
                    "SELECT state.event_id, state.compiled_delivery_id,
                        state.generation, state.state, state.attempt,
                        state.state <> 'expired'
                            AND outbox.payload IS NOT NULL
                            AND outbox.payload_expires_at > transaction_timestamp()
                            AS payload_available,
                        outbox.payload_expires_at,
                        {dead_letter_reason},
                        state.state IN ('pending', 'dead-lettered')
                            OR (state.state = 'leased'
                                AND state.lease_expires_at <= transaction_timestamp()),
                        delivery.handler_kind,
                        delivery.logical_destination_id,
                        delivery.package_revision,
                        delivery.destination_binding_digest,
                        delivery.operator_replay, state.proposal_code, state.proposal_summary,
                        delivery.deployed_attempt_timeout_ms,
                        delivery.deployed_maximum_attempts
                   FROM {{schema}}.registry_webhook_delivery_state AS state
                   JOIN {{schema}}.registry_webhook_deliveries AS delivery
                     ON delivery.event_id = state.event_id
                    AND delivery.compiled_delivery_id = state.compiled_delivery_id
                   JOIN {{schema}}.registry_outbox AS outbox
                     ON outbox.event_id = state.event_id
                  WHERE state.state IN ('pending', 'leased', 'dead-lettered', 'expired')
                  ORDER BY payload_available DESC, state.updated_at DESC, state.event_id,
                           state.compiled_delivery_id
                  LIMIT $1",
                    dead_letter_reason = if dead_letter_reason_available {
                        "state.dead_letter_reason"
                    } else {
                        "NULL::text"
                    },
                )),
                &[&i64::from(limit)],
            )
            .await?;
        let mut statuses = Vec::with_capacity(rows.len());
        for row in rows {
            let event_id = row.try_get::<_, Uuid>(0)?;
            let compiled_delivery_id = bounded_delivery_id(&row, 1)?;
            let generation = row.try_get::<_, i64>(2)?;
            let stored_state = bounded_text(&row, 3, 32)?;
            let attempt = row.try_get::<_, i16>(4)?;
            let payload_available = row.try_get::<_, bool>(5)?;
            let payload_expires_at = row.try_get::<_, SystemTime>(6)?;
            let stored_reason = row
                .try_get::<_, Option<String>>(7)?
                .map(|reason| DeliveryFailureReason::from_spelling(&reason))
                .transpose()?;
            let dead_letter_reason = stored_reason.filter(|_| stored_state == "dead-lettered");
            // A replayed delivery still holds the reason of its earlier
            // generation until its first new attempt ends.
            let last_failure_reason = stored_reason.filter(|_| {
                matches!(stored_state.as_str(), "pending" | "expired")
                    && attempt > 0
                    && self.seams().keeps_last_failure_reason()
            });
            let mut discard_eligible = row.try_get::<_, bool>(8)? && payload_available;
            if discard_eligible {
                discard_eligible = self
                    .seams()
                    .recover_proposal_receipt_in_transaction(
                        &transaction,
                        ProposalReceiptRecovery {
                            event_id,
                            compiled_delivery_id: &compiled_delivery_id,
                        },
                    )
                    .await?
                    .is_none();
            }
            let handler_kind = bounded_text(&row, 9, 8)
                .ok()
                .and_then(|kind| HookHandlerKind::from_spelling(&kind));
            let logical_destination_id = row
                .try_get::<_, Option<String>>(10)?
                .filter(|id| id.len() <= 64);
            let package_revision = bounded_text(&row, 11, 256)?;
            let destination_binding_digest = bounded_text(&row, 12, 71)?;
            let binding_active = binding_is_activated(
                self.seams(),
                &CapturedBinding {
                    handler_kind,
                    logical_destination_id: logical_destination_id.as_deref(),
                    compiled_delivery_id: &compiled_delivery_id,
                    package_revision: &package_revision,
                    binding_digest: &destination_binding_digest,
                    attempt_timeout_ms: row.try_get(16)?,
                    maximum_attempts: row.try_get(17)?,
                },
            );
            let blocked_reason = (stored_state == "pending"
                && payload_available
                && !binding_active
                && handler_kind == Some(HookHandlerKind::Url))
            .then_some(DeliveryFailureReason::DestinationBindingRefused);
            let proposal_code = row.try_get::<_, Option<String>>(14)?;
            let proposal_summary = row.try_get::<_, Option<String>>(15)?;
            if proposal_code
                .as_ref()
                .is_some_and(|code| code.len() > crate::MAX_REFUSAL_CODE_BYTES)
                || proposal_summary
                    .as_ref()
                    .is_some_and(|summary| summary.len() > crate::MAX_REFUSAL_SUMMARY_BYTES)
            {
                return Err(DeliveryError::Unavailable);
            }
            let replay_eligible = stored_state == "dead-lettered"
                && payload_available
                && binding_active
                && row.try_get::<_, bool>(13)?
                && self
                    .seams()
                    .proposal_replay_allowed(proposal_code.as_deref());
            let state = delivery_status_kind(&stored_state, payload_available)?;
            statuses.push(DeliveryStatus {
                event_id,
                compiled_delivery_id,
                generation,
                state,
                attempt,
                payload_available,
                payload_expires_at: OffsetDateTime::from(payload_expires_at)
                    .format(&Rfc3339)
                    .map_err(|_| DeliveryError::Unavailable)?,
                dead_letter_reason,
                blocked_reason,
                last_failure_reason,
                binding_active,
                discard_eligible,
                replay_eligible,
                proposal_code,
                proposal_summary,
            });
        }
        transaction.commit().await?;
        Ok(statuses)
    }

    /// Reset one terminal delivery for an explicitly permitted operator replay
    /// and return the committed replacement generation.
    ///
    /// Every absent, stale, forbidden, or nonterminal target returns the same
    /// value-free refusal.
    pub async fn replay(
        &self,
        event_id: Uuid,
        compiled_delivery_id: &str,
        expected_generation: i64,
    ) -> Result<i64, DeliveryError> {
        if compiled_delivery_id.is_empty()
            || compiled_delivery_id.len() > 256
            || expected_generation <= 0
        {
            return Err(DeliveryError::Unavailable);
        }
        // The binding a replay re-opens must still be the one the row was
        // written against; the hook store refuses the target otherwise.
        let key =
            JobKey::new(event_id, compiled_delivery_id).map_err(|_| DeliveryError::Unavailable)?;
        Ok(self.dispatcher.replay(&key, expected_generation).await?)
    }

    /// Irreversibly discard one retained pending or dead-lettered delivery,
    /// or one lease whose deadline has passed, using the generation shown by
    /// [`Self::list`]. The state transition and any last-sibling payload
    /// erasure commit in one transaction. A live lease is never discarded.
    pub async fn discard(
        &self,
        event_id: Uuid,
        compiled_delivery_id: &str,
        expected_generation: i64,
    ) -> Result<i64, DeliveryError> {
        if compiled_delivery_id.is_empty()
            || compiled_delivery_id.len() > 256
            || expected_generation <= 0
        {
            return Err(DeliveryError::Unavailable);
        }
        let service = self.clone();
        let compiled_delivery_id = compiled_delivery_id.to_owned();
        tokio::spawn(async move {
            service
                .discard_owned(event_id, compiled_delivery_id, expected_generation)
                .await
        })
        .await
        .map_err(|_| DeliveryError::Unavailable)?
    }

    async fn discard_owned(
        &self,
        event_id: Uuid,
        compiled_delivery_id: String,
        expected_generation: i64,
    ) -> Result<i64, DeliveryError> {
        let mut client = self.seams().connection().await?;
        let transaction = client.transaction().await?;
        self.seams().verify_transaction(&transaction).await?;
        let row = transaction
            .query_opt(
                &self.sql(
                    "SELECT state.generation, state.state, state.attempt,
                            state.state <> 'leased'
                                OR state.lease_expires_at <= transaction_timestamp(),
                            delivery.package_revision,
                            outbox.payload IS NOT NULL
                                AND outbox.payload_expires_at > transaction_timestamp()
                       FROM {schema}.registry_webhook_delivery_state AS state
                       JOIN {schema}.registry_webhook_deliveries AS delivery
                         ON delivery.event_id = state.event_id
                        AND delivery.compiled_delivery_id = state.compiled_delivery_id
                       JOIN {schema}.registry_outbox AS outbox
                         ON outbox.event_id = state.event_id
                      WHERE state.event_id = $1
                        AND state.compiled_delivery_id = $2
                      FOR UPDATE OF state, outbox",
                ),
                &[&event_id, &compiled_delivery_id],
            )
            .await?
            .ok_or(DeliveryError::Unavailable)?;
        let generation = row.try_get::<_, i64>(0)?;
        let state = bounded_text(&row, 1, 32)?;
        let attempt = row.try_get::<_, i16>(2)?;
        let lease_inactive = row.try_get::<_, bool>(3)?;
        let package_revision = bounded_text(&row, 4, 256)?;
        let payload_available = row.try_get::<_, bool>(5)?;
        if generation != expected_generation
            || !matches!(state.as_str(), "pending" | "leased" | "dead-lettered")
            || !lease_inactive
            || !payload_available
        {
            return Err(DeliveryError::Unavailable);
        }
        let next_generation = generation
            .checked_add(1)
            .ok_or(DeliveryError::Unavailable)?;
        let audit = DiscardAuditIdentity {
            event_id,
            compiled_delivery_id: &compiled_delivery_id,
            package_revision: &package_revision,
            generation: next_generation,
            attempt,
        };
        self.seams()
            .record_audit(audit.record(
                DeliveryAuditOutcome::DiscardRequested,
                DeliveryAuditDisposition::DiscardPending,
            ))
            .await?;

        // An expired worker may still be inside the product-owned proposal
        // serialization boundary, or may have committed a receipt before it
        // lost its lease. Resolve that boundary before discarding the row so
        // an operator action cannot hide an applied proposal. Any recovered
        // receipt makes the delivery ineligible for discard.
        let proposal = self
            .seams()
            .recover_proposal_receipt_in_transaction(
                &transaction,
                ProposalReceiptRecovery {
                    event_id,
                    compiled_delivery_id: &compiled_delivery_id,
                },
            )
            .await;
        match proposal {
            Ok(None) => {}
            Ok(Some(_)) => {
                self.record_discard_response(
                    &audit,
                    DeliveryAuditOutcome::DiscardRefused,
                    DeliveryAuditDisposition::DiscardPending,
                )
                .await?;
                return Err(DeliveryError::Unavailable);
            }
            Err(_) => {
                self.record_discard_response(
                    &audit,
                    DeliveryAuditOutcome::DiscardUnfinished,
                    DeliveryAuditDisposition::Unknown,
                )
                .await?;
                return Err(DeliveryError::Unavailable);
            }
        }

        let changed = transaction
            .execute(
                &self.sql(
                    "UPDATE {schema}.registry_webhook_delivery_state
                        SET generation = $4,
                            state = 'expired',
                            next_attempt_at = NULL,
                            attempt_started_at = NULL,
                            lease_expires_at = NULL,
                            lease_token = NULL,
                            delivered_at = NULL,
                            dead_lettered_at = NULL,
                            expired_at = transaction_timestamp(),
                            updated_at = transaction_timestamp()
                      WHERE event_id = $1
                        AND compiled_delivery_id = $2
                        AND generation = $3
                        AND (
                            state IN ('pending', 'dead-lettered')
                            OR (state = 'leased'
                                AND lease_expires_at <= transaction_timestamp())
                        )",
                ),
                &[
                    &event_id,
                    &compiled_delivery_id,
                    &generation,
                    &next_generation,
                ],
            )
            .await;
        if !matches!(changed, Ok(1)) {
            self.record_discard_response(
                &audit,
                DeliveryAuditOutcome::DiscardRefused,
                DeliveryAuditDisposition::DiscardPending,
            )
            .await?;
            return Err(DeliveryError::Unavailable);
        }
        let erased = transaction
            .execute(
                &self.sql(
                    "UPDATE {schema}.registry_outbox
                        SET payload = NULL
                      WHERE event_id = $1
                        AND payload IS NOT NULL
                        AND payload_expires_at > transaction_timestamp()
                        AND NOT EXISTS (
                            SELECT 1
                              FROM {schema}.registry_webhook_delivery_state AS sibling
                              JOIN {schema}.registry_webhook_deliveries AS sibling_delivery
                                ON sibling_delivery.event_id = sibling.event_id
                               AND sibling_delivery.compiled_delivery_id =
                                   sibling.compiled_delivery_id
                             WHERE sibling.event_id = $1
                               AND sibling.compiled_delivery_id <> $2
                               AND (
                                   sibling.state IN ('pending', 'leased')
                                   OR (sibling.state = 'dead-lettered'
                                       AND sibling_delivery.operator_replay)
                               )
                        )",
                ),
                &[&event_id, &compiled_delivery_id],
            )
            .await;
        if erased.is_err() {
            self.record_discard_response(
                &audit,
                DeliveryAuditOutcome::DiscardRefused,
                DeliveryAuditDisposition::DiscardPending,
            )
            .await?;
            return Err(DeliveryError::Unavailable);
        }
        let commit = transaction.commit().await;
        drop(client);
        // Only the server's own refusal shows a failed commit rolled back,
        // and only the delivery expired at the next generation shows it
        // committed. An unchanged delivery may still expire after the read.
        let committed = match commit {
            Ok(()) => Some(true),
            Err(error) if rolled_back(&error) => Some(false),
            Err(_) => (self
                .discard_committed(event_id, &compiled_delivery_id, next_generation)
                .await
                == Some(true))
            .then_some(true),
        };
        let (audit_outcome, disposition) = match committed {
            Some(true) => (
                DeliveryAuditOutcome::DiscardCommitted,
                DeliveryAuditDisposition::Discarded,
            ),
            Some(false) => (
                DeliveryAuditOutcome::DiscardRefused,
                DeliveryAuditDisposition::DiscardPending,
            ),
            None => (
                DeliveryAuditOutcome::DiscardUnfinished,
                DeliveryAuditDisposition::Unknown,
            ),
        };
        self.record_discard_response(&audit, audit_outcome, disposition)
            .await?;
        if committed == Some(true) {
            Ok(next_generation)
        } else {
            Err(DeliveryError::Unavailable)
        }
    }

    async fn record_discard_response(
        &self,
        audit: &DiscardAuditIdentity<'_>,
        outcome: DeliveryAuditOutcome,
        disposition: DeliveryAuditDisposition,
    ) -> Result<(), DeliveryError> {
        self.seams()
            .record_audit(audit.record(outcome, disposition))
            .await
    }

    async fn discard_committed(
        &self,
        event_id: Uuid,
        compiled_delivery_id: &str,
        generation: i64,
    ) -> Option<bool> {
        let mut client = self.seams().connection().await.ok()?;
        let transaction = client.transaction().await.ok()?;
        self.seams().verify_transaction(&transaction).await.ok()?;
        let committed = transaction
            .query_opt(
                &self.sql(
                    "SELECT state.state = 'expired'
                       FROM {schema}.registry_webhook_delivery_state AS state
                      WHERE state.event_id = $1
                        AND state.compiled_delivery_id = $2
                        AND state.generation = $3",
                ),
                &[&event_id, &compiled_delivery_id, &generation],
            )
            .await
            .ok()?
            .map(|row| row.try_get::<_, bool>(0).ok())
            .unwrap_or(Some(false))?;
        transaction.commit().await.ok()?;
        Some(committed)
    }

    async fn reload_and_send(&self, claim: &DeliveryClaim) -> Result<AttemptResult, DeliveryError> {
        let material = match self.reload_material(claim).await {
            Ok(material) => material,
            Err(MaterialLoadError::Unavailable) => return Err(DeliveryError::Unavailable),
            Err(MaterialLoadError::PayloadRefused) => {
                return Ok(DeliveryAuditOutcome::PayloadRefused.into())
            }
            Err(MaterialLoadError::BindingRefused) => {
                return Ok(material_binding_refusal(claim.handler_kind).into())
            }
        };
        if claim.handler_kind.is_local() {
            return self.run_local_handler(claim, material).await;
        }
        let Some(destination_id) = material.logical_destination_id.as_deref() else {
            return Ok(DeliveryAuditOutcome::DestinationBindingRefused.into());
        };
        let Some(destination) = self.seams().destination(destination_id) else {
            return Ok(DeliveryAuditOutcome::DestinationBindingRefused.into());
        };
        if !destination.accepts(&CapturedBinding {
            handler_kind: Some(claim.handler_kind),
            logical_destination_id: Some(destination_id),
            compiled_delivery_id: &claim.compiled_delivery_id,
            package_revision: &claim.package_revision,
            binding_digest: &material.destination_binding_digest,
            attempt_timeout_ms: material.deployed_attempt_timeout_ms,
            maximum_attempts: material.deployed_maximum_attempts,
        }) {
            return Ok(DeliveryAuditOutcome::DestinationBindingRefused.into());
        }
        let (event_id, timestamp) = delivery_header_values(claim)?;
        let signature = destination.sign_delivery(DeliverySignatureFields {
            id: &event_id,
            timestamp,
            body: &material.body,
        });
        let Ok(signature) = signature else {
            return Ok(DeliveryAuditOutcome::DestinationPolicyRefused.into());
        };
        let timestamp = timestamp.to_string();
        // The envelope bytes outlive the request: a proposal answer hands
        // them to the product's apply seam after the send returns.
        let envelope = material.body.clone();
        let request = match destination.render_delivery(
            SignedEventHeaders {
                id: event_id.as_bytes(),
                timestamp: timestamp.as_bytes(),
                signature: signature.as_bytes(),
            },
            material.body,
        ) {
            Ok(request) => request,
            Err(_) => return Ok(DeliveryAuditOutcome::DestinationPolicyRefused.into()),
        };
        let attempt_timeout = Duration::from_millis(
            u64::try_from(material.deployed_attempt_timeout_ms)
                .map_err(|_| DeliveryError::Unavailable)?,
        );
        let Some(remaining) =
            remaining_attempt_budget(attempt_timeout, claim.attempt_started_at, SystemTime::now())
        else {
            return Ok(DeliveryAuditOutcome::DestinationTimeout.into());
        };
        if remaining.is_zero() {
            return Ok(DeliveryAuditOutcome::DestinationTimeout.into());
        }
        let monotonic_deadline = Instant::now() + remaining;
        match destination.send_delivery(request, remaining).await {
            // The destination answered: its bounded body is the handler
            // message, read under the same ceiling and the same canonical
            // rule a local answer is read under. A proposal in that message
            // is applied through the product's seam before finalize.
            Ok(DestinationAnswer::Delivered { body }) => {
                let result = accepted_answer_result(&body);
                self.settle_answer(claim, &envelope, result).await
            }
            Ok(DestinationAnswer::NonSuccess { .. }) => {
                Ok(DeliveryAuditOutcome::HttpNonSuccess.into())
            }
            Ok(DestinationAnswer::AnswerRefused(failure)) => {
                Ok(DeliveryAuditOutcome::handler_failure(failure.category).into())
            }
            Err(error) => Ok(AttemptResult::failure(
                classify_send_error(
                    error,
                    monotonic_deadline.saturating_duration_since(Instant::now())
                        <= Duration::from_millis(1),
                ),
                DeliveryFailureReason::from_send_error(error),
            )),
        }
    }

    /// Run one local-kind attempt: resolve the product's handler for the
    /// binding the row recorded, run it over the stored envelope bytes with
    /// the remaining attempt budget, and read its answer.
    ///
    /// A local row is signed by nothing and sent nowhere: the engine holds
    /// the reviewed program, so there is no destination to resolve, no
    /// signature to compute, and no request to render. The binding check is
    /// the same one the `url` path makes, against the handler the product
    /// resolved rather than the destination it activated.
    async fn run_local_handler(
        &self,
        claim: &DeliveryClaim,
        material: DeliveryMaterial,
    ) -> Result<AttemptResult, DeliveryError> {
        let Some(handler) = self.seams().handler(HookHandlerBinding {
            kind: claim.handler_kind,
            compiled_delivery_id: &claim.compiled_delivery_id,
            package_revision: &claim.package_revision,
            handler_digest: &material.destination_binding_digest,
        }) else {
            return Ok(DeliveryAuditOutcome::HandlerBindingRefused.into());
        };
        let deployed_timeout_ms = i64::try_from(handler.attempt_timeout().as_millis())
            .map_err(|_| DeliveryError::Unavailable)?;
        if handler.handler_digest() != material.destination_binding_digest
            || deployed_timeout_ms != material.deployed_attempt_timeout_ms
            || i16::from(handler.maximum_attempts()) != material.deployed_maximum_attempts
        {
            return Ok(DeliveryAuditOutcome::HandlerBindingRefused.into());
        }
        let attempt_timeout = Duration::from_millis(
            u64::try_from(material.deployed_attempt_timeout_ms)
                .map_err(|_| DeliveryError::Unavailable)?,
        );
        let Some(remaining) =
            remaining_attempt_budget(attempt_timeout, claim.attempt_started_at, SystemTime::now())
        else {
            return Ok(DeliveryAuditOutcome::handler_failure(ErrorCategory::Deadline).into());
        };
        // Executors may run on blocking threads after their awaiting future
        // is cancelled. Pass the drain deadline into their own execution
        // budget, while never widening the captured attempt timeout.
        let remaining = self.execution_deadline.map_or(remaining, |deadline| {
            remaining.min(deadline.saturating_duration_since(Instant::now()))
        });
        if remaining.is_zero() {
            return Ok(DeliveryAuditOutcome::handler_failure(ErrorCategory::Deadline).into());
        }
        match handler.run(&material.body, remaining).await {
            Ok(answer) => {
                let result = accepted_answer_result(&answer);
                self.settle_answer(claim, &material.body, result).await
            }
            Err(failure) => Ok(DeliveryAuditOutcome::handler_failure(failure.category).into()),
        }
    }

    /// Hand an accepted proposal to the product's apply seam.
    ///
    /// The settle step runs after the answer is accepted and before the
    /// finalize transaction, so the disposition the row records is the one
    /// the apply produced and the two can never disagree. An answer that is
    /// not a proposal never reaches the seam. An uncertain apply (`Err`)
    /// propagates: the row keeps its lease and expiry recovery retries, and
    /// the retry relies on the seam's idempotent application identity so the
    /// same answer applies once.
    async fn settle_answer(
        &self,
        claim: &DeliveryClaim,
        envelope: &[u8],
        mut result: AttemptResult,
    ) -> Result<AttemptResult, DeliveryError> {
        let Some(answer) = result.answer.as_ref() else {
            return Ok(result);
        };
        if !matches!(answer.message, HookMessage::Proposal { .. }) {
            result.proposal = self
                .seams()
                .recover_proposal_receipt(ProposalReceiptRecovery {
                    event_id: claim.event_id,
                    compiled_delivery_id: &claim.compiled_delivery_id,
                })
                .await?;
            return Ok(result);
        }
        let outcome = self
            .seams()
            .apply_proposal(ProposalApplication {
                event_id: claim.event_id,
                compiled_delivery_id: &claim.compiled_delivery_id,
                generation: claim.generation,
                attempt: claim.attempt,
                lease_token: claim.lease_token,
                package_revision: &claim.package_revision,
                envelope,
                answer: &answer.bytes,
                answer_digest: &answer.digest,
            })
            .await?;
        result.proposal = Some(outcome);
        Ok(result)
    }

    async fn reload_material(
        &self,
        claim: &DeliveryClaim,
    ) -> Result<DeliveryMaterial, MaterialLoadError> {
        let fence = Fence {
            id: claim.event_id,
            part: &claim.compiled_delivery_id,
            generation: claim.generation,
            attempt: claim.attempt,
            lease_token: claim.lease_token,
        };
        let (material, binding) = self
            .dispatcher
            .read_leased(fence, &MATERIAL_SELECT, decode_material)
            .await
            .map_err(|error| match error {
                LeasedReadError::Unavailable => MaterialLoadError::Unavailable,
                LeasedReadError::Refused(refusal) => refusal,
            })?;
        // A row carries a destination when, and only when, it binds the
        // `url` kind: a local kind runs the engine's own reviewed program
        // and has nowhere to send.
        if material.logical_destination_id.is_some() != (claim.handler_kind == HookHandlerKind::Url)
        {
            return Err(MaterialLoadError::BindingRefused);
        }
        if binding.outbox_package_revision != claim.package_revision
            || binding.outbox_schema_fingerprint.is_empty()
            || binding.authentication_profile != "hmac-sha256-v1"
            || binding.delivery_mode != "after-commit"
            || binding.dead_letter != "required"
            || !(100..=10_000).contains(&material.deployed_attempt_timeout_ms)
            || !DELIVERY_ATTEMPTS.contains(&material.deployed_maximum_attempts)
        {
            return Err(MaterialLoadError::BindingRefused);
        }
        // Resolve from the captured binding before parsing the untrusted body.
        let source = self
            .seams()
            .delivery_source_for_schema(&self.delivery_source, &material.data_schema)
            .ok_or(MaterialLoadError::PayloadRefused)?;
        accept_stored_envelope(
            &material.body,
            &StoredEnvelope {
                event_id: claim.event_id,
                event_type: &material.event_type,
                source: &source,
                data_schema: &material.data_schema,
                event_time: material.event_time,
                maximum_payload_bytes: binding.maximum_payload_bytes,
                payload_digest: &material.payload_digest,
            },
        )?;
        Ok(material)
    }

    /// Render one SQL template with this deployment's schema name. The
    /// schema was validated as a plain identifier at construction, so the
    /// interpolation is safe.
    fn sql(&self, template: &str) -> String {
        delivery_schema::render(&self.schema, template)
    }
}

/// The post-commit delivery loop: claim, send, finalize, until shutdown.
///
/// Lapsed-lease recovery and payload-expiry sweeps run on the first tick and
/// then at most once per maintenance interval (defaulting to
/// [`DEFAULT_MAINTENANCE_INTERVAL`]).
///
/// One loop sends one delivery at a time. [`Self::with_destination_loops`]
/// adds a loop for each destination.
pub struct DeliveryWorker<S: DeliverySeams> {
    service: DeliveryService<S>,
    additional_services: Vec<DeliveryService<S>>,
    maintenance_interval: Duration,
}

impl<S: DeliverySeams> DeliveryWorker<S> {
    #[must_use]
    pub fn new(service: DeliveryService<S>) -> Self {
        Self {
            service,
            additional_services: Vec::new(),
            maintenance_interval: DEFAULT_MAINTENANCE_INTERVAL,
        }
    }

    /// Send to each destination from a loop of its own, so one that never
    /// answers delays only its own deliveries. `destinations` holds the
    /// compiled deliveries of each.
    ///
    /// The first loop keeps all maintenance and the deliveries in `local`,
    /// which run inside the product. Every delivery that is in neither list
    /// gets one more loop, because its receiver may be one that never answers.
    ///
    /// The loops need the index [`delivery_schema::queue_index_spec`]
    /// declares: without it, each claim walks past every waiting delivery.
    ///
    /// An idle additional loop slows down to one claim per
    /// [`DESTINATION_IDLE_INTERVAL`], which bounds how long a new delivery
    /// waits for it. The ids must not contain a comma.
    #[must_use]
    pub fn with_destination_loops(mut self, destinations: &[Vec<String>], local: &[String]) -> Self
    where
        S: Clone,
    {
        if destinations.is_empty() {
            return self;
        }
        let named: Vec<String> = destinations
            .iter()
            .flatten()
            .chain(local)
            .cloned()
            .collect();
        debug_assert!(named.iter().all(|id| !id.contains(',')));
        self.additional_services = destinations
            .iter()
            .map(|ids| ClaimScope::Deliveries(ids.clone()))
            .chain([ClaimScope::OtherThan(named)])
            .map(|scope| self.service.claiming(scope))
            .collect();
        self.service = self
            .service
            .claiming(ClaimScope::Deliveries(local.to_vec()));
        self
    }

    /// Override the minimum interval between lapsed-lease recovery and
    /// payload-expiry sweeps. The default is [`DEFAULT_MAINTENANCE_INTERVAL`].
    /// Passing [`Duration::ZERO`] runs maintenance on every claim.
    #[must_use]
    pub fn with_maintenance_interval(mut self, interval: Duration) -> Self {
        self.maintenance_interval = interval;
        self
    }

    /// The minimum interval between maintenance runs in this worker's loop.
    #[must_use]
    pub fn maintenance_interval(&self) -> Duration {
        self.maintenance_interval
    }

    /// Run until the shutdown watch closes or carries `true`.
    pub async fn run(self, shutdown: watch::Receiver<bool>) {
        let cadence = MaintenanceCadence::new(self.maintenance_interval);
        // A panic in one loop ends them all with this task, so the product's
        // supervisor sees it.
        let additional = self
            .additional_services
            .iter()
            .map(|service| run_service(service, shutdown.clone(), None, DESTINATION_IDLE_INTERVAL));
        tokio::join!(
            run_service(
                &self.service,
                shutdown.clone(),
                Some(cadence),
                WORKER_POLL_INTERVAL
            ),
            futures::future::join_all(additional),
        );
    }
}

async fn run_service<S: DeliverySeams>(
    service: &DeliveryService<S>,
    shutdown: watch::Receiver<bool>,
    maintenance: Option<MaintenanceCadence>,
    longest_pause: Duration,
) {
    run_poll_loop(
        shutdown,
        maintenance,
        longest_pause,
        |mode| service.deliver_once_with_maintenance(mode),
        || service.seams().iteration_succeeded(),
        || {
            service
                .seams()
                .operational_event(DeliveryOperationalEvent::IterationFailed);
        },
    )
    .await;
}

async fn run_poll_loop<F, Fut>(
    mut shutdown: watch::Receiver<bool>,
    maintenance: impl Into<Option<MaintenanceCadence>>,
    longest_pause: Duration,
    mut deliver_once: F,
    mut on_success: impl FnMut(),
    mut on_failure: impl FnMut(),
) where
    F: FnMut(ClaimMaintenance) -> Fut,
    Fut: std::future::Future<Output = Result<DeliveryOutcome, DeliveryError>>,
{
    let maintenance = maintenance.into();
    let mut pause = WORKER_POLL_INTERVAL;
    loop {
        if *shutdown.borrow() {
            return;
        }
        let mode = maintenance
            .as_ref()
            .map_or(ClaimMaintenance::Skip, MaintenanceCadence::next_claim);
        let should_sleep = match deliver_once(mode).await {
            Ok(outcome) => {
                on_success();
                outcome == DeliveryOutcome::Idle
            }
            Err(_) => {
                on_failure();
                true
            }
        };
        if should_sleep {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                () = tokio::time::sleep(pause) => {}
            }
            pause = (pause * 2).min(longest_pause);
        } else {
            pause = WORKER_POLL_INTERVAL;
        }
    }
}

/// One claimed delivery, frozen between the lease commit and finalization.
struct DeliveryClaim {
    event_id: Uuid,
    compiled_delivery_id: String,
    generation: i64,
    attempt: i16,
    attempt_started_at: SystemTime,
    lease_token: Uuid,
    deployed_maximum_attempts: i16,
    package_revision: String,
    handler_kind: HookHandlerKind,
}

struct DeliveryMaterial {
    event_type: String,
    body: Vec<u8>,
    payload_digest: Vec<u8>,
    destination_binding_digest: String,
    logical_destination_id: Option<String>,
    deployed_attempt_timeout_ms: i64,
    deployed_maximum_attempts: i16,
    data_schema: String,
    event_time: SystemTime,
}

/// The reloaded columns the material is checked against before it is
/// accepted.
struct MaterialBinding {
    outbox_package_revision: String,
    outbox_schema_fingerprint: String,
    maximum_payload_bytes: i64,
    authentication_profile: String,
    delivery_mode: String,
    dead_letter: String,
}

enum MaterialLoadError {
    Unavailable,
    BindingRefused,
    PayloadRefused,
}

/// Decode the [`MATERIAL_SELECT`] columns from index `first`.
fn decode_material(
    row: &tokio_postgres::Row,
    first: usize,
) -> Result<(DeliveryMaterial, MaterialBinding), MaterialLoadError> {
    let column = |offset: usize| first + offset;
    let event_type =
        bounded_text(row, column(0), 256).map_err(|_| MaterialLoadError::PayloadRefused)?;
    let body = row
        .try_get::<_, Option<Vec<u8>>>(column(1))
        .map_err(|_| MaterialLoadError::PayloadRefused)?;
    let body = body.ok_or(MaterialLoadError::PayloadRefused)?;
    let outbox_package_revision =
        bounded_text(row, column(2), 256).map_err(|_| MaterialLoadError::PayloadRefused)?;
    let outbox_schema_fingerprint =
        bounded_text(row, column(3), 256).map_err(|_| MaterialLoadError::PayloadRefused)?;
    let destination_binding_digest =
        bounded_text(row, column(4), 71).map_err(|_| MaterialLoadError::PayloadRefused)?;
    let logical_destination_id = row
        .try_get::<_, Option<String>>(column(5))
        .map_err(|_| MaterialLoadError::PayloadRefused)?
        .map(|id| {
            (id.len() <= 64)
                .then_some(id)
                .ok_or(MaterialLoadError::PayloadRefused)
        })
        .transpose()?;
    let maximum_payload_bytes = row
        .try_get::<_, i64>(column(6))
        .map_err(|_| MaterialLoadError::PayloadRefused)?;
    let payload_digest = row
        .try_get::<_, Vec<u8>>(column(7))
        .map_err(|_| MaterialLoadError::PayloadRefused)?;
    let deployed_attempt_timeout_ms = row
        .try_get::<_, i64>(column(8))
        .map_err(|_| MaterialLoadError::PayloadRefused)?;
    let deployed_maximum_attempts = row
        .try_get::<_, i16>(column(9))
        .map_err(|_| MaterialLoadError::PayloadRefused)?;
    let authentication_profile =
        bounded_text(row, column(10), 32).map_err(|_| MaterialLoadError::PayloadRefused)?;
    let delivery_mode =
        bounded_text(row, column(11), 32).map_err(|_| MaterialLoadError::PayloadRefused)?;
    let dead_letter =
        bounded_text(row, column(12), 32).map_err(|_| MaterialLoadError::PayloadRefused)?;
    let data_schema =
        bounded_text(row, column(13), 2_048).map_err(|_| MaterialLoadError::PayloadRefused)?;
    let event_time = row
        .try_get::<_, SystemTime>(column(14))
        .map_err(|_| MaterialLoadError::PayloadRefused)?;
    Ok((
        DeliveryMaterial {
            event_type,
            body,
            payload_digest,
            destination_binding_digest,
            logical_destination_id,
            deployed_attempt_timeout_ms,
            deployed_maximum_attempts,
            data_schema,
            event_time,
        },
        MaterialBinding {
            outbox_package_revision,
            outbox_schema_fingerprint,
            maximum_payload_bytes,
            authentication_profile,
            delivery_mode,
            dead_letter,
        },
    ))
}

/// One hook attempt as the dispatch core's send: reload the material under
/// the lease, send or run it, settle any proposal, and classify the result.
///
/// Hook delivery retries every failure until its attempts are spent. The
/// only failure that stops early is a dead-lettered proposal, which a retry
/// cannot apply.
struct HookTransport<'a, S: DeliverySeams> {
    service: &'a DeliveryService<S>,
}

#[async_trait]
impl<S: DeliverySeams> DispatchTransport for HookTransport<'_, S> {
    type Job = HookJob;
    type Detail = AttemptResult;

    async fn send(&self, job: &LeasedJob<HookJob>) -> Result<Sent<AttemptResult>, DispatchError> {
        let claim = DeliveryClaim {
            event_id: job.key.id(),
            compiled_delivery_id: job.key.part().to_owned(),
            generation: job.generation,
            attempt: job.attempt,
            attempt_started_at: job.attempt_started_at,
            lease_token: job.lease_token,
            deployed_maximum_attempts: job.policy.maximum_attempts,
            package_revision: job.job.package_revision.clone(),
            handler_kind: job.job.handler_kind,
        };
        let mut result = self.service.reload_and_send(&claim).await?;
        // A proposal may have committed before an earlier worker lost its
        // lease or failed to finalize. If every later attempt fails before
        // accepting an answer, recover that receipt before the last attempt
        // becomes an all-null dead letter. Nonterminal failures keep the
        // ordinary retry path and avoid an extra database lookup.
        if result.proposal.is_none()
            && result.answer.is_none()
            && claim.attempt >= claim.deployed_maximum_attempts
        {
            result.proposal = self
                .service
                .seams()
                .recover_proposal_receipt(ProposalReceiptRecovery {
                    event_id: claim.event_id,
                    compiled_delivery_id: &claim.compiled_delivery_id,
                })
                .await?;
        }
        let outcome = if matches!(result.proposal, Some(ProposalOutcome::DeadLettered { .. })) {
            // A dead-lettered proposal is deterministic: retrying the
            // delivery cannot apply it, so the row is terminal now regardless
            // of the attempts it has left.
            result.failure_reason = Some(DeliveryFailureReason::ProposalDeadLettered);
            SendOutcome::Permanent {
                code: FailureCode::new("proposal-dead-lettered")
                    .map_err(|_| DispatchError::Unavailable)?,
            }
        } else if result.outcome == DeliveryAuditOutcome::Delivered {
            SendOutcome::Accepted {
                receiver_reference: None,
            }
        } else {
            SendOutcome::Transient { retry_after: None }
        };
        Ok(Sent {
            outcome,
            detail: result,
        })
    }
}

/// What one attempt produced: its audited outcome, the accepted message to
/// record with it when the handler answered, and, when that message carried
/// a proposal, what became of it.
#[derive(Clone)]
pub(super) struct AttemptResult {
    pub(super) outcome: DeliveryAuditOutcome,
    pub(super) failure_reason: Option<DeliveryFailureReason>,
    pub(super) answer: Option<AcceptedAnswer>,
    /// The settled outcome of the proposal the answer carried, set once the
    /// product's apply seam has answered. Always `None` for an answer that
    /// proposed nothing.
    pub(super) proposal: Option<ProposalOutcome>,
}

impl From<DeliveryAuditOutcome> for AttemptResult {
    fn from(outcome: DeliveryAuditOutcome) -> Self {
        Self {
            outcome,
            failure_reason: DeliveryFailureReason::from_audit_outcome(outcome),
            answer: None,
            proposal: None,
        }
    }
}

impl AttemptResult {
    const fn failure(outcome: DeliveryAuditOutcome, failure_reason: DeliveryFailureReason) -> Self {
        Self {
            outcome,
            failure_reason: Some(failure_reason),
            answer: None,
            proposal: None,
        }
    }
}

/// One accepted handler message and the digest of exactly the bytes
/// recorded for it.
#[derive(Clone, Debug)]
pub(super) struct AcceptedAnswer {
    message: HookMessage,
    bytes: Vec<u8>,
    pub(super) digest: [u8; 32],
}

/// The refusal recorded when the delivery row and its binding disagree,
/// named for the kind the row binds.
const fn material_binding_refusal(kind: HookHandlerKind) -> DeliveryAuditOutcome {
    if kind.is_local() {
        DeliveryAuditOutcome::HandlerBindingRefused
    } else {
        DeliveryAuditOutcome::DestinationBindingRefused
    }
}

/// Read one handler answer and turn it into the attempt result it implies.
///
/// An accepted answer is a delivered attempt carrying the message; a refused
/// one is the failure category the taxonomy assigns it, and nothing is
/// recorded.
fn accepted_answer_result(body: &[u8]) -> AttemptResult {
    match accept_handler_answer(body) {
        Ok(answer) => AttemptResult {
            outcome: DeliveryAuditOutcome::Delivered,
            failure_reason: None,
            answer: Some(answer),
            proposal: None,
        },
        Err(category) => DeliveryAuditOutcome::handler_failure(category).into(),
    }
}

/// Accept one handler answer: bound it, read it, and digest exactly the
/// bytes that will be recorded.
///
/// Both kinds answer the same way. An empty answer is the `none` answer: a
/// handler that observes and proposes nothing need not write a body, and the
/// record still carries the message it means. Anything else is read as the
/// handler message under the library ceiling, so an answer over the ceiling
/// is a resource failure and a malformed or non-canonical answer is a source
/// failure, exactly as the taxonomy states.
///
/// The recorded bytes are the message's own canonical encoding rather than
/// the bytes as they arrived, so the digest covers what the state holds and
/// the two can never disagree. Reading requires the arriving bytes to equal
/// their canonicalization, so for a non-empty answer the two are the same
/// bytes.
fn accept_handler_answer(body: &[u8]) -> Result<AcceptedAnswer, ErrorCategory> {
    let limits = HandlerOutputLimits::default();
    let message = if body.is_empty() {
        HookMessage::Nothing
    } else {
        HookMessage::from_canonical_json(body, &limits).map_err(|error| error.category())?
    };
    let bytes = message
        .to_canonical_json(&limits)
        .map_err(|error| error.category())?;
    let digest = Sha256::digest(&bytes).into();
    Ok(AcceptedAnswer {
        message,
        bytes,
        digest,
    })
}

/// The proposal bookkeeping values one terminal UPDATE writes: the
/// disposition the answer's proposal earned, the revision an applied
/// proposal produced, or the bounded reason a proposal was refused or
/// dead-lettered.
///
/// A delivered row always states one of `none`, `applied`, or `refused`. A
/// row the proposal path dead-letters states `dead-lettered` with its
/// reason. A row that dead-letters without accepting an answer keeps the
/// all-null legacy shape: it never had a proposal to settle.
pub(super) fn proposal_columns<'a>(
    state: &str,
    proposal: Option<&'a ProposalOutcome>,
) -> Result<ProposalColumns<'a>, DeliveryError> {
    match (state, proposal) {
        ("delivered", None) => Ok(ProposalColumns {
            disposition: Some("none"),
            resulting_revision: None,
            code: None,
            summary: None,
        }),
        ("delivered", Some(ProposalOutcome::Applied { resulting_revision })) => {
            Ok(ProposalColumns {
                disposition: Some("applied"),
                resulting_revision: Some(*resulting_revision),
                code: None,
                summary: None,
            })
        }
        ("delivered", Some(ProposalOutcome::Refused { code, summary })) => Ok(ProposalColumns {
            disposition: Some("refused"),
            resulting_revision: None,
            code: Some(code.as_str()),
            summary: Some(summary.as_str()),
        }),
        ("dead-lettered", Some(ProposalOutcome::DeadLettered { code, summary })) => {
            Ok(ProposalColumns {
                disposition: Some("dead-lettered"),
                resulting_revision: None,
                code: Some(code.as_str()),
                summary: Some(summary.as_str()),
            })
        }
        ("dead-lettered", None) => Ok(ProposalColumns {
            disposition: None,
            resulting_revision: None,
            code: None,
            summary: None,
        }),
        // A settled outcome the finalize routing never pairs with this
        // state: an applied or refused proposal delivers, a dead-lettered
        // one never does.
        _ => Err(DeliveryError::Unavailable),
    }
}

/// The proposal columns one terminal UPDATE writes, borrowed from the
/// settled outcome they record.
pub(super) struct ProposalColumns<'a> {
    pub(super) disposition: Option<&'a str>,
    pub(super) resulting_revision: Option<i64>,
    pub(super) code: Option<&'a str>,
    pub(super) summary: Option<&'a str>,
}

/// What the delivery row and the worker's own configuration say the stored
/// envelope must be.
struct StoredEnvelope<'a> {
    event_id: Uuid,
    event_type: &'a str,
    source: &'a str,
    data_schema: &'a str,
    event_time: SystemTime,
    maximum_payload_bytes: i64,
    payload_digest: &'a [u8],
}

/// Accept the stored envelope bytes the worker is about to deliver unchanged.
///
/// The stored bytes are the delivery body, so the worker re-reads them as an
/// envelope and refuses a row whose headers could disagree with the body it is
/// about to sign. The per-delivery bound measures those same bytes, so an
/// envelope over the bound is refused here rather than sent.
fn accept_stored_envelope(
    body: &[u8],
    expected: &StoredEnvelope<'_>,
) -> Result<(), MaterialLoadError> {
    let maximum = usize::try_from(expected.maximum_payload_bytes)
        .map_err(|_| MaterialLoadError::PayloadRefused)?;
    let envelope = HookEnvelope::from_canonical_bytes(body, &EnvelopeLimits::tightened_to(maximum))
        .map_err(|_| MaterialLoadError::PayloadRefused)?;
    if expected.payload_digest.len() != 32
        || expected.payload_digest != Sha256::digest(body).as_slice()
    {
        return Err(MaterialLoadError::PayloadRefused);
    }
    if envelope.id != expected.event_id.to_string()
        || envelope.event_type != expected.event_type
        || envelope.source != expected.source
        || envelope.dataschema != expected.data_schema
        || envelope.time != OffsetDateTime::from(expected.event_time)
    {
        return Err(MaterialLoadError::PayloadRefused);
    }
    Ok(())
}

/// The work result of one delivery iteration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryOutcome {
    Idle,
    Delivered,
    RetryScheduled,
    DeadLettered,
}

/// Bounded, value-free operator delivery state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryStatusKind {
    Pending,
    Leased,
    DeadLettered,
    Expired,
}

/// One operator status result: pending and terminal delivery metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryStatus {
    pub event_id: Uuid,
    pub compiled_delivery_id: String,
    pub generation: i64,
    pub state: DeliveryStatusKind,
    pub attempt: i16,
    pub payload_available: bool,
    pub payload_expires_at: String,
    pub dead_letter_reason: Option<DeliveryFailureReason>,
    /// Why a pending delivery is not being sent. A blocked delivery keeps
    /// its attempts and continues once its captured recipient is active
    /// again; it still expires with its payload and can be discarded.
    pub blocked_reason: Option<DeliveryFailureReason>,
    /// Why the last attempt of a delivery that waits for its next one failed,
    /// when the product keeps it.
    pub last_failure_reason: Option<DeliveryFailureReason>,
    pub binding_active: bool,
    pub discard_eligible: bool,
    /// The same captured permission, product policy, payload and binding
    /// checks the replay mutation uses, before its optimistic generation check.
    pub replay_eligible: bool,
    pub proposal_code: Option<String>,
    pub proposal_summary: Option<String>,
}

/// Closed, bounded cause retained with a dead letter. Every spelling is a
/// low-cardinality token and carries no URL, address, payload, or secret.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryFailureReason {
    HttpNonSuccess,
    DestinationTimeout,
    InvalidRemainingTimeout,
    InvalidFrozenPolicy,
    InvalidFrozenRequest,
    ResolutionFailed,
    ResolutionCapacityUnavailable,
    TooManyResolverAnswers,
    NoResolverAnswers,
    ResolverPortMismatch,
    ResolverAddressFamilyMismatch,
    LiteralOriginMismatch,
    CloudMetadataDenied,
    AlwaysDeniedAddress,
    PrivateAddressNotAllowed,
    NonGlobalAddressDenied,
    DevelopmentAddressDenied,
    TlsMaterialUnavailable,
    ClientBuildFailed,
    TransportFailed,
    TransportFailedAfterConnect,
    DeadlineExceeded,
    DeadlineExceededAfterConnect,
    TooManyResponseHeaders,
    ResponseHeaderBytesExceeded,
    DestinationPolicyRefused,
    DestinationBindingRefused,
    HandlerBindingRefused,
    HandlerDeadline,
    HandlerResource,
    HandlerExecution,
    HandlerSource,
    HandlerUnavailable,
    PayloadRefused,
    WorkerInterrupted,
    ProposalDeadLettered,
}

impl DeliveryFailureReason {
    /// Every reason, in declaration order.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 36] = [
        Self::HttpNonSuccess,
        Self::DestinationTimeout,
        Self::InvalidRemainingTimeout,
        Self::InvalidFrozenPolicy,
        Self::InvalidFrozenRequest,
        Self::ResolutionFailed,
        Self::ResolutionCapacityUnavailable,
        Self::TooManyResolverAnswers,
        Self::NoResolverAnswers,
        Self::ResolverPortMismatch,
        Self::ResolverAddressFamilyMismatch,
        Self::LiteralOriginMismatch,
        Self::CloudMetadataDenied,
        Self::AlwaysDeniedAddress,
        Self::PrivateAddressNotAllowed,
        Self::NonGlobalAddressDenied,
        Self::DevelopmentAddressDenied,
        Self::TlsMaterialUnavailable,
        Self::ClientBuildFailed,
        Self::TransportFailed,
        Self::TransportFailedAfterConnect,
        Self::DeadlineExceeded,
        Self::DeadlineExceededAfterConnect,
        Self::TooManyResponseHeaders,
        Self::ResponseHeaderBytesExceeded,
        Self::DestinationPolicyRefused,
        Self::DestinationBindingRefused,
        Self::HandlerBindingRefused,
        Self::HandlerDeadline,
        Self::HandlerResource,
        Self::HandlerExecution,
        Self::HandlerSource,
        Self::HandlerUnavailable,
        Self::PayloadRefused,
        Self::WorkerInterrupted,
        Self::ProposalDeadLettered,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpNonSuccess => "http-non-success",
            Self::DestinationTimeout => "destination-timeout",
            Self::InvalidRemainingTimeout => "invalid-remaining-timeout",
            Self::InvalidFrozenPolicy => "invalid-frozen-policy",
            Self::InvalidFrozenRequest => "invalid-frozen-request",
            Self::ResolutionFailed => "resolution-failed",
            Self::ResolutionCapacityUnavailable => "resolution-capacity-unavailable",
            Self::TooManyResolverAnswers => "too-many-resolver-answers",
            Self::NoResolverAnswers => "no-resolver-answers",
            Self::ResolverPortMismatch => "resolver-port-mismatch",
            Self::ResolverAddressFamilyMismatch => "resolver-address-family-mismatch",
            Self::LiteralOriginMismatch => "literal-origin-mismatch",
            Self::CloudMetadataDenied => "cloud-metadata-denied",
            Self::AlwaysDeniedAddress => "always-denied-address",
            Self::PrivateAddressNotAllowed => "private-address-not-allowed",
            Self::NonGlobalAddressDenied => "non-global-address-denied",
            Self::DevelopmentAddressDenied => "development-address-denied",
            Self::TlsMaterialUnavailable => "tls-material-unavailable",
            Self::ClientBuildFailed => "client-build-failed",
            Self::TransportFailed => "transport-failed",
            Self::TransportFailedAfterConnect => "transport-failed-after-connect",
            Self::DeadlineExceeded => "deadline-exceeded",
            Self::DeadlineExceededAfterConnect => "deadline-exceeded-after-connect",
            Self::TooManyResponseHeaders => "too-many-response-headers",
            Self::ResponseHeaderBytesExceeded => "response-header-bytes-exceeded",
            Self::DestinationPolicyRefused => "destination-policy-refused",
            Self::DestinationBindingRefused => "destination-binding-refused",
            Self::HandlerBindingRefused => "handler-binding-refused",
            Self::HandlerDeadline => "handler-deadline",
            Self::HandlerResource => "handler-resource",
            Self::HandlerExecution => "handler-execution",
            Self::HandlerSource => "handler-source",
            Self::HandlerUnavailable => "handler-unavailable",
            Self::PayloadRefused => "payload-refused",
            Self::WorkerInterrupted => "worker-interrupted",
            Self::ProposalDeadLettered => "proposal-dead-lettered",
        }
    }

    /// The reason a stored spelling names, for a product that reads the
    /// delivery state table itself. A spelling outside the closed
    /// vocabulary is refused as [`DeliveryError::Unavailable`].
    pub fn from_spelling(value: &str) -> Result<Self, DeliveryError> {
        match value {
            "http-non-success" => Ok(Self::HttpNonSuccess),
            "destination-timeout" => Ok(Self::DestinationTimeout),
            "invalid-remaining-timeout" => Ok(Self::InvalidRemainingTimeout),
            "invalid-frozen-policy" => Ok(Self::InvalidFrozenPolicy),
            "invalid-frozen-request" => Ok(Self::InvalidFrozenRequest),
            "resolution-failed" => Ok(Self::ResolutionFailed),
            "resolution-capacity-unavailable" => Ok(Self::ResolutionCapacityUnavailable),
            "too-many-resolver-answers" => Ok(Self::TooManyResolverAnswers),
            "no-resolver-answers" => Ok(Self::NoResolverAnswers),
            "resolver-port-mismatch" => Ok(Self::ResolverPortMismatch),
            "resolver-address-family-mismatch" => Ok(Self::ResolverAddressFamilyMismatch),
            "literal-origin-mismatch" => Ok(Self::LiteralOriginMismatch),
            "cloud-metadata-denied" => Ok(Self::CloudMetadataDenied),
            "always-denied-address" => Ok(Self::AlwaysDeniedAddress),
            "private-address-not-allowed" => Ok(Self::PrivateAddressNotAllowed),
            "non-global-address-denied" => Ok(Self::NonGlobalAddressDenied),
            "development-address-denied" => Ok(Self::DevelopmentAddressDenied),
            "tls-material-unavailable" => Ok(Self::TlsMaterialUnavailable),
            "client-build-failed" => Ok(Self::ClientBuildFailed),
            "transport-failed" => Ok(Self::TransportFailed),
            "transport-failed-after-connect" => Ok(Self::TransportFailedAfterConnect),
            "deadline-exceeded" => Ok(Self::DeadlineExceeded),
            "deadline-exceeded-after-connect" => Ok(Self::DeadlineExceededAfterConnect),
            "too-many-response-headers" => Ok(Self::TooManyResponseHeaders),
            "response-header-bytes-exceeded" => Ok(Self::ResponseHeaderBytesExceeded),
            "destination-policy-refused" => Ok(Self::DestinationPolicyRefused),
            "destination-binding-refused" => Ok(Self::DestinationBindingRefused),
            "handler-binding-refused" => Ok(Self::HandlerBindingRefused),
            "handler-deadline" => Ok(Self::HandlerDeadline),
            "handler-resource" => Ok(Self::HandlerResource),
            "handler-execution" => Ok(Self::HandlerExecution),
            "handler-source" => Ok(Self::HandlerSource),
            "handler-unavailable" => Ok(Self::HandlerUnavailable),
            "payload-refused" => Ok(Self::PayloadRefused),
            "worker-interrupted" => Ok(Self::WorkerInterrupted),
            "proposal-dead-lettered" => Ok(Self::ProposalDeadLettered),
            _ => Err(DeliveryError::Unavailable),
        }
    }

    const fn from_send_error(error: DestinationSendError) -> Self {
        match error {
            DestinationSendError::InvalidRemainingTimeout => Self::InvalidRemainingTimeout,
            DestinationSendError::InvalidFrozenPolicy => Self::InvalidFrozenPolicy,
            DestinationSendError::InvalidFrozenRequest => Self::InvalidFrozenRequest,
            DestinationSendError::ResolutionFailed => Self::ResolutionFailed,
            DestinationSendError::ResolutionCapacityUnavailable => {
                Self::ResolutionCapacityUnavailable
            }
            DestinationSendError::TooManyResolverAnswers => Self::TooManyResolverAnswers,
            DestinationSendError::NoResolverAnswers => Self::NoResolverAnswers,
            DestinationSendError::ResolverPortMismatch => Self::ResolverPortMismatch,
            DestinationSendError::ResolverAddressFamilyMismatch => {
                Self::ResolverAddressFamilyMismatch
            }
            DestinationSendError::LiteralOriginMismatch => Self::LiteralOriginMismatch,
            DestinationSendError::CloudMetadataDenied => Self::CloudMetadataDenied,
            DestinationSendError::AlwaysDeniedAddress => Self::AlwaysDeniedAddress,
            DestinationSendError::PrivateAddressNotAllowed => Self::PrivateAddressNotAllowed,
            DestinationSendError::NonGlobalAddressDenied => Self::NonGlobalAddressDenied,
            DestinationSendError::DevelopmentAddressDenied => Self::DevelopmentAddressDenied,
            DestinationSendError::TlsMaterialUnavailable => Self::TlsMaterialUnavailable,
            DestinationSendError::ClientBuildFailed => Self::ClientBuildFailed,
            DestinationSendError::DeadlineExceeded => Self::DeadlineExceeded,
            DestinationSendError::TransportFailed => Self::TransportFailed,
            DestinationSendError::DeadlineExceededAfterConnect => {
                Self::DeadlineExceededAfterConnect
            }
            DestinationSendError::TransportFailedAfterConnect => Self::TransportFailedAfterConnect,
            DestinationSendError::TooManyResponseHeaders => Self::TooManyResponseHeaders,
            DestinationSendError::ResponseHeaderBytesExceeded => Self::ResponseHeaderBytesExceeded,
            DestinationSendError::DevelopmentPeer => Self::DestinationPolicyRefused,
            // An event delivery carries no credential, since its template
            // forbids authorization, and is sent by the fixed family, never by
            // a selected client, so neither refusal reaches a hook. Each keeps
            // a word the stored dead-letter constraint already admits.
            DestinationSendError::CredentialRequiresProtectedTransport
            | DestinationSendError::DestinationNameMismatch => Self::InvalidFrozenRequest,
        }
    }

    const fn from_audit_outcome(outcome: DeliveryAuditOutcome) -> Option<Self> {
        match outcome {
            DeliveryAuditOutcome::HttpNonSuccess => Some(Self::HttpNonSuccess),
            DeliveryAuditOutcome::DestinationTimeout => Some(Self::DestinationTimeout),
            DeliveryAuditOutcome::DestinationResolutionRefused
            | DeliveryAuditOutcome::DestinationTransportUnavailable => None,
            DeliveryAuditOutcome::DestinationPolicyRefused => Some(Self::DestinationPolicyRefused),
            DeliveryAuditOutcome::DestinationBindingRefused => {
                Some(Self::DestinationBindingRefused)
            }
            DeliveryAuditOutcome::HandlerBindingRefused => Some(Self::HandlerBindingRefused),
            DeliveryAuditOutcome::HandlerDeadline => Some(Self::HandlerDeadline),
            DeliveryAuditOutcome::HandlerResource => Some(Self::HandlerResource),
            DeliveryAuditOutcome::HandlerExecution => Some(Self::HandlerExecution),
            DeliveryAuditOutcome::HandlerSource => Some(Self::HandlerSource),
            DeliveryAuditOutcome::HandlerUnavailable => Some(Self::HandlerUnavailable),
            DeliveryAuditOutcome::PayloadRefused => Some(Self::PayloadRefused),
            DeliveryAuditOutcome::WorkerInterrupted => Some(Self::WorkerInterrupted),
            DeliveryAuditOutcome::AttemptStarted
            | DeliveryAuditOutcome::Delivered
            | DeliveryAuditOutcome::PayloadExpired
            | DeliveryAuditOutcome::ReplayRequested
            | DeliveryAuditOutcome::ReplayCommitted
            | DeliveryAuditOutcome::ReplayRefused
            | DeliveryAuditOutcome::ReplayUnfinished
            | DeliveryAuditOutcome::DiscardRequested
            | DeliveryAuditOutcome::DiscardCommitted
            | DeliveryAuditOutcome::DiscardRefused
            | DeliveryAuditOutcome::DiscardUnfinished => None,
        }
    }
}

/// The stored delivery state and payload availability, mapped onto the
/// operator's status kind. A pending row whose payload has expired reports
/// `Expired`, exactly as a stored `expired` row does.
fn delivery_status_kind(
    stored_state: &str,
    payload_available: bool,
) -> Result<DeliveryStatusKind, DeliveryError> {
    match stored_state {
        "pending" if payload_available => Ok(DeliveryStatusKind::Pending),
        "pending" | "expired" => Ok(DeliveryStatusKind::Expired),
        "leased" => Ok(DeliveryStatusKind::Leased),
        "dead-lettered" => Ok(DeliveryStatusKind::DeadLettered),
        _ => Err(DeliveryError::Unavailable),
    }
}

fn classify_send_error(
    error: DestinationSendError,
    deadline_reached: bool,
) -> DeliveryAuditOutcome {
    match error {
        DestinationSendError::DeadlineExceeded
        | DestinationSendError::DeadlineExceededAfterConnect => {
            DeliveryAuditOutcome::DestinationTimeout
        }
        DestinationSendError::ResolutionFailed
        | DestinationSendError::TooManyResolverAnswers
        | DestinationSendError::NoResolverAnswers
        | DestinationSendError::ResolverPortMismatch
        | DestinationSendError::ResolverAddressFamilyMismatch
        | DestinationSendError::LiteralOriginMismatch
        | DestinationSendError::CloudMetadataDenied
        | DestinationSendError::AlwaysDeniedAddress
        | DestinationSendError::PrivateAddressNotAllowed
        | DestinationSendError::NonGlobalAddressDenied
        | DestinationSendError::DevelopmentAddressDenied => {
            DeliveryAuditOutcome::DestinationResolutionRefused
        }
        DestinationSendError::ResolutionCapacityUnavailable
        | DestinationSendError::TlsMaterialUnavailable
        | DestinationSendError::ClientBuildFailed
        | DestinationSendError::TooManyResponseHeaders
        | DestinationSendError::ResponseHeaderBytesExceeded => {
            DeliveryAuditOutcome::DestinationTransportUnavailable
        }
        DestinationSendError::TransportFailed
        | DestinationSendError::TransportFailedAfterConnect
            if deadline_reached =>
        {
            DeliveryAuditOutcome::DestinationTimeout
        }
        DestinationSendError::TransportFailed
        | DestinationSendError::TransportFailedAfterConnect => {
            DeliveryAuditOutcome::DestinationTransportUnavailable
        }
        DestinationSendError::InvalidRemainingTimeout
        | DestinationSendError::InvalidFrozenPolicy
        | DestinationSendError::InvalidFrozenRequest
        | DestinationSendError::DevelopmentPeer
        | DestinationSendError::CredentialRequiresProtectedTransport
        | DestinationSendError::DestinationNameMismatch => {
            DeliveryAuditOutcome::DestinationPolicyRefused
        }
    }
}

pub(super) fn bounded_delivery_id(
    row: &tokio_postgres::Row,
    index: usize,
) -> Result<String, DeliveryError> {
    bounded_text(row, index, 256)
}

pub(super) fn bounded_text(
    row: &tokio_postgres::Row,
    index: usize,
    maximum: usize,
) -> Result<String, DeliveryError> {
    let value = row
        .try_get::<_, String>(index)
        .map_err(|_| DeliveryError::Unavailable)?;
    if value.is_empty() || value.len() > maximum {
        return Err(DeliveryError::Unavailable);
    }
    Ok(value)
}

/// The attempt counts a captured delivery may carry.
const DELIVERY_ATTEMPTS: std::ops::RangeInclusive<i16> = 1..=crate::MAX_DELIVERY_ATTEMPTS as i16;

pub(super) fn validate_captured_policy(
    deployed_attempt_timeout_ms: i64,
    deployed_maximum_attempts: i16,
    retry_delays_ms: &[i64],
) -> Result<(), DeliveryError> {
    let expected_delays = usize::try_from(deployed_maximum_attempts.saturating_sub(1))
        .map_err(|_| DeliveryError::Unavailable)?;
    if !(100..=10_000).contains(&deployed_attempt_timeout_ms)
        || !DELIVERY_ATTEMPTS.contains(&deployed_maximum_attempts)
        || retry_delays_ms.len() < expected_delays
        || retry_delays_ms
            .iter()
            .any(|delay| !(100..=3_600_000).contains(delay))
    {
        return Err(DeliveryError::Unavailable);
    }
    Ok(())
}

fn delivery_header_values(claim: &DeliveryClaim) -> Result<(String, u64), DeliveryError> {
    let timestamp = claim
        .attempt_started_at
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| DeliveryError::Unavailable)?
        .as_secs();
    Ok((claim.event_id.to_string(), timestamp))
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::{Arc, Mutex};

    use registry_platform_httputil::destination::{
        DestinationRequestError, EventDestinationRequest,
    };

    use tokio_postgres::Transaction;

    use super::*;
    use crate::delivery::{
        insert_delivery, DeliveryAuditDisposition, DeliveryAuditPhase, DeliveryAuditRecord,
        DeliveryCapture, DeliveryConnection, DeliverySignatureRefused, DeliveryTransitionCode,
    };

    // A destination the tests below never reach: it exists only so the seam
    // fixtures can name their associated destination type.
    #[derive(Clone, Copy, Debug)]
    struct UnusedDestination;

    #[async_trait::async_trait]
    impl HookDestination for UnusedDestination {
        fn binding_digest(&self) -> &str {
            ""
        }

        fn attempt_timeout(&self) -> Duration {
            Duration::ZERO
        }

        fn maximum_attempts(&self) -> u8 {
            1
        }

        fn accepts(&self, _captured: &CapturedBinding<'_>) -> bool {
            false
        }

        fn sign_delivery(
            &self,
            _fields: DeliverySignatureFields<'_>,
        ) -> Result<String, DeliverySignatureRefused> {
            Err(DeliverySignatureRefused)
        }

        fn render_delivery(
            &self,
            _headers: SignedEventHeaders<'_>,
            _body: Vec<u8>,
        ) -> Result<EventDestinationRequest, DestinationRequestError> {
            unreachable!("no test below reaches a destination")
        }

        async fn send_delivery(
            &self,
            _request: EventDestinationRequest,
            _remaining: Duration,
        ) -> Result<DestinationAnswer, DestinationSendError> {
            unreachable!("no test below reaches a destination")
        }
    }

    /// A handler no test below resolves: the seams under test refuse every
    /// binding, so nothing ever runs.
    pub(in crate::delivery) struct UnusedHandler;

    #[async_trait::async_trait]
    impl HookHandler for UnusedHandler {
        fn handler_digest(&self) -> &str {
            ""
        }

        fn attempt_timeout(&self) -> Duration {
            Duration::ZERO
        }

        fn maximum_attempts(&self) -> u8 {
            1
        }

        async fn run(
            &self,
            _envelope: &[u8],
            _remaining: Duration,
        ) -> Result<Vec<u8>, crate::delivery::HandlerRunFailure> {
            unreachable!("no test below reaches a handler")
        }
    }

    /// A seam set that refuses every connection and records every
    /// operational event it is given.
    struct RefusingSeams {
        events: Arc<Mutex<Vec<DeliveryOperationalEvent>>>,
    }

    #[async_trait::async_trait]
    impl DeliverySeams for RefusingSeams {
        type Destination = UnusedDestination;
        type Handler = UnusedHandler;

        async fn connection(&self) -> Result<DeliveryConnection, DeliveryError> {
            Err(DeliveryError::Unavailable)
        }

        async fn verify_transaction(
            &self,
            _transaction: &Transaction<'_>,
        ) -> Result<(), DeliveryError> {
            Err(DeliveryError::Unavailable)
        }

        fn destination(&self, _logical_destination_id: &str) -> Option<Self::Destination> {
            None
        }

        fn handler(&self, _binding: HookHandlerBinding<'_>) -> Option<Self::Handler> {
            None
        }

        async fn record_audit(
            &self,
            _record: DeliveryAuditRecord<'_>,
        ) -> Result<(), DeliveryError> {
            Err(DeliveryError::Unavailable)
        }

        fn operational_event(&self, event: DeliveryOperationalEvent) {
            self.events.lock().expect("events lock").push(event);
        }

        fn iteration_succeeded(&self) {
            panic!("an iteration whose connection was refused is never a success");
        }

        async fn apply_proposal(
            &self,
            _application: ProposalApplication<'_>,
        ) -> Result<ProposalOutcome, DeliveryError> {
            Err(DeliveryError::Unavailable)
        }

        async fn recover_proposal_receipt(
            &self,
            _recovery: ProposalReceiptRecovery<'_>,
        ) -> Result<Option<ProposalOutcome>, DeliveryError> {
            Err(DeliveryError::Unavailable)
        }

        async fn recover_proposal_receipt_in_transaction(
            &self,
            _transaction: &Transaction<'_>,
            _recovery: ProposalReceiptRecovery<'_>,
        ) -> Result<Option<ProposalOutcome>, DeliveryError> {
            Err(DeliveryError::Unavailable)
        }
    }

    pub(in crate::delivery) const STORED_EVENT_ID: &str = "4e2f6d6c-6f0a-4c2f-9c1a-2d0f7a8b6c51";
    pub(in crate::delivery) const STORED_SOURCE: &str =
        "urn:registrystack:test:instance:hooks-delivery";
    pub(in crate::delivery) const STORED_DATA_SCHEMA: &str = "urn:test:event-schema:permit.granted";

    pub(in crate::delivery) fn stored_envelope() -> HookEnvelope {
        HookEnvelope {
            id: STORED_EVENT_ID.to_owned(),
            event_type: "permit.granted".to_owned(),
            source: STORED_SOURCE.to_owned(),
            time: OffsetDateTime::from_unix_timestamp_nanos(1_767_225_600_123_000_000)
                .expect("capture instant"),
            subject: crate::EventSubject::record(
                "8f14e45fceea467a9cc18b2a4b9e2a1103b41d5ad4c88c8f2a0a9ac4f4c0d2b7",
                3,
            ),
            dataschema: STORED_DATA_SCHEMA.to_owned(),
            data: serde_json::json!({ "values": { "status": "granted" } }),
            causation: crate::Causation::root(STORED_EVENT_ID),
        }
    }

    fn stored_binding<'a>(body: &'a [u8], digest: &'a [u8]) -> StoredEnvelope<'a> {
        StoredEnvelope {
            event_id: Uuid::parse_str(STORED_EVENT_ID).expect("event id"),
            event_type: "permit.granted",
            source: STORED_SOURCE,
            data_schema: STORED_DATA_SCHEMA,
            event_time: SystemTime::UNIX_EPOCH + Duration::from_millis(1_767_225_600_123),
            maximum_payload_bytes: i64::try_from(body.len()).expect("bound"),
            payload_digest: digest,
        }
    }

    #[test]
    fn the_worker_accepts_the_stored_envelope_it_will_deliver_unchanged() {
        let body = stored_envelope()
            .to_canonical_bytes(&EnvelopeLimits::default())
            .expect("envelope bytes");
        let digest = Sha256::digest(&body).to_vec();
        assert!(
            accept_stored_envelope(&body, &stored_binding(&body, &digest)).is_ok(),
            "the stored envelope matches the delivery row that governs it"
        );
    }

    #[test]
    fn the_worker_refuses_a_body_that_is_not_an_envelope() {
        let body = br#"{"entity":"permit","recordId":"8f14e45f","revision":3}"#.to_vec();
        let digest = Sha256::digest(&body).to_vec();
        assert!(
            accept_stored_envelope(&body, &stored_binding(&body, &digest)).is_err(),
            "a stored body in the pre-envelope shape is refused, never delivered"
        );
    }

    #[test]
    fn the_worker_refuses_an_envelope_that_disagrees_with_its_delivery_row() {
        let mut envelope = stored_envelope();
        envelope.source = "urn:registrystack:test:instance:other".to_owned();
        let body = envelope
            .to_canonical_bytes(&EnvelopeLimits::default())
            .expect("envelope bytes");
        let digest = Sha256::digest(&body).to_vec();
        assert!(
            accept_stored_envelope(&body, &stored_binding(&body, &digest)).is_err(),
            "an envelope whose source differs from the header the worker would sign is refused"
        );

        let mut envelope = stored_envelope();
        envelope.time += Duration::from_millis(1);
        let body = envelope
            .to_canonical_bytes(&EnvelopeLimits::default())
            .expect("envelope bytes");
        let digest = Sha256::digest(&body).to_vec();
        assert!(
            accept_stored_envelope(&body, &stored_binding(&body, &digest)).is_err(),
            "an envelope whose time differs from the stored capture instant is refused"
        );
    }

    #[test]
    fn the_per_delivery_bound_measures_the_whole_stored_envelope() {
        let body = stored_envelope()
            .to_canonical_bytes(&EnvelopeLimits::default())
            .expect("envelope bytes");
        let digest = Sha256::digest(&body).to_vec();
        let data_bytes = serde_json::to_vec(&stored_envelope().data).expect("data bytes");
        assert!(data_bytes.len() < body.len());
        let mut binding = stored_binding(&body, &digest);
        binding.maximum_payload_bytes = i64::try_from(body.len() - 1).expect("bound");
        assert!(
            accept_stored_envelope(&body, &binding).is_err(),
            "the bound refuses envelope bytes, not the product projection alone"
        );
    }

    #[test]
    fn the_worker_refuses_an_envelope_whose_captured_digest_does_not_match() {
        let body = stored_envelope()
            .to_canonical_bytes(&EnvelopeLimits::default())
            .expect("envelope bytes");
        let digest = Sha256::digest(b"other bytes").to_vec();
        assert!(
            accept_stored_envelope(&body, &stored_binding(&body, &digest)).is_err(),
            "the captured payload digest still pins the delivered envelope"
        );
    }

    #[test]
    fn attempt_budget_is_unspent_when_the_claim_clock_runs_ahead_of_this_process() {
        let attempt_timeout = Duration::from_millis(2_000);
        let attempt_started_at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let ahead_of_this_process = attempt_started_at - Duration::from_millis(5);
        assert_eq!(
            remaining_attempt_budget(attempt_timeout, attempt_started_at, ahead_of_this_process),
            Some(attempt_timeout),
            "a claim that appears to start in the local future has spent none of its budget"
        );
    }

    #[test]
    fn attempt_budget_is_exhausted_once_the_captured_attempt_timeout_elapses() {
        let attempt_timeout = Duration::from_millis(2_000);
        let attempt_started_at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        assert_eq!(
            remaining_attempt_budget(
                attempt_timeout,
                attempt_started_at,
                attempt_started_at + Duration::from_millis(1_500)
            ),
            Some(Duration::from_millis(500))
        );
        assert_eq!(
            remaining_attempt_budget(
                attempt_timeout,
                attempt_started_at,
                attempt_started_at + Duration::from_millis(2_001)
            ),
            None,
            "an attempt that outlives its captured timeout never reaches the destination"
        );
    }

    #[test]
    fn webhook_header_values_project_the_claim_event_id_and_attempt_start() {
        let mut claim = proposal_claim();
        claim.attempt_started_at = SystemTime::UNIX_EPOCH + Duration::from_millis(1_123);
        for (generation, attempt, timestamp) in [(1, 1, 1), (1, 2, 2), (2, 1, 3)] {
            claim.generation = generation;
            claim.attempt = attempt;
            let (id, actual_timestamp) = delivery_header_values(&claim).unwrap();
            assert_eq!(id, STORED_EVENT_ID);
            assert_eq!(actual_timestamp, timestamp);
            claim.attempt_started_at += Duration::from_secs(1);
        }
    }

    #[test]
    fn transport_failure_is_separate_from_a_reached_attempt_deadline() {
        assert_eq!(
            classify_send_error(DestinationSendError::TransportFailed, false),
            DeliveryAuditOutcome::DestinationTransportUnavailable
        );
        assert_eq!(
            classify_send_error(DestinationSendError::TransportFailed, true),
            DeliveryAuditOutcome::DestinationTimeout
        );
        assert_eq!(
            classify_send_error(DestinationSendError::DeadlineExceeded, false),
            DeliveryAuditOutcome::DestinationTimeout
        );
    }

    #[test]
    fn retained_failure_reasons_preserve_the_closed_send_cause() {
        assert_eq!(
            DeliveryFailureReason::from_send_error(DestinationSendError::AlwaysDeniedAddress),
            DeliveryFailureReason::AlwaysDeniedAddress
        );
        assert_eq!(
            DeliveryFailureReason::from_send_error(DestinationSendError::ResolutionFailed),
            DeliveryFailureReason::ResolutionFailed
        );
        assert_ne!(
            DeliveryFailureReason::from_send_error(DestinationSendError::AlwaysDeniedAddress),
            DeliveryFailureReason::from_send_error(DestinationSendError::ResolutionFailed),
            "operator metadata must not collapse distinct resolver refusals"
        );
    }

    #[test]
    fn a_development_peer_uses_the_existing_policy_refusal_outcomes() {
        let refusal = DestinationSendError::DevelopmentPeer;
        let reason = DeliveryFailureReason::from_send_error(refusal);
        assert_eq!(reason, DeliveryFailureReason::DestinationPolicyRefused);
        assert!(DeliveryFailureReason::ALL.contains(&reason));
        for deadline_reached in [false, true] {
            assert_eq!(
                classify_send_error(refusal, deadline_reached),
                DeliveryAuditOutcome::DestinationPolicyRefused
            );
        }
    }

    /// A refusal an event delivery cannot raise keeps a word the stored
    /// dead-letter constraint already admits, so no schema change follows a
    /// new platform refusal.
    #[test]
    fn a_refusal_no_event_delivery_raises_keeps_an_admitted_word() {
        for refusal in [
            DestinationSendError::CredentialRequiresProtectedTransport,
            DestinationSendError::DestinationNameMismatch,
        ] {
            let reason = DeliveryFailureReason::from_send_error(refusal);
            assert_eq!(reason, DeliveryFailureReason::InvalidFrozenRequest);
            assert!(DeliveryFailureReason::ALL.contains(&reason));
            assert_eq!(
                classify_send_error(refusal, false),
                DeliveryAuditOutcome::DestinationPolicyRefused
            );
        }
    }

    #[test]
    fn failures_after_connect_keep_the_outcome_of_their_pre_connect_counterpart() {
        for deadline_reached in [false, true] {
            assert_eq!(
                classify_send_error(
                    DestinationSendError::TransportFailedAfterConnect,
                    deadline_reached
                ),
                classify_send_error(DestinationSendError::TransportFailed, deadline_reached)
            );
            assert_eq!(
                classify_send_error(
                    DestinationSendError::DeadlineExceededAfterConnect,
                    deadline_reached
                ),
                classify_send_error(DestinationSendError::DeadlineExceeded, deadline_reached)
            );
        }
    }

    #[test]
    fn captured_policy_bounds_are_enforced_exactly() {
        let delays = [1_000, 2_000];
        assert!(validate_captured_policy(100, 1, &[]).is_ok());
        assert!(validate_captured_policy(10_000, 3, &delays).is_ok());
        assert!(validate_captured_policy(99, 1, &[]).is_err());
        assert!(validate_captured_policy(10_001, 1, &[]).is_err());
        assert!(validate_captured_policy(100, 0, &[]).is_err());
        assert!(validate_captured_policy(100, 100, &[3_600_000; 99]).is_ok());
        assert!(validate_captured_policy(100, 101, &[3_600_000; 100]).is_err());
        assert!(
            validate_captured_policy(100, 2, &[99]).is_err(),
            "a delay below the floor is refused"
        );
        assert!(
            validate_captured_policy(100, 3, &[1_000]).is_err(),
            "a shortened delay list is refused"
        );
    }

    #[test]
    fn every_dead_letter_reason_is_spelled_in_kebab_case_and_reads_back() {
        let mut spellings = std::collections::BTreeSet::new();
        for reason in DeliveryFailureReason::ALL {
            let spelling = reason.as_str();
            assert!(
                !spelling.is_empty()
                    && spelling.split('-').all(|word| !word.is_empty()
                        && word.bytes().all(|byte| byte.is_ascii_lowercase())),
                "{spelling} is lowercase words joined by single hyphens"
            );
            assert_eq!(DeliveryFailureReason::from_spelling(spelling), Ok(reason));
            assert_eq!(
                DeliveryFailureReason::from_spelling(&spelling.replace('-', "_")),
                Err(DeliveryError::Unavailable),
                "the underscore spelling of {spelling} is not read"
            );
            spellings.insert(spelling);
        }
        assert_eq!(spellings.len(), 36, "every reason has its own spelling");
    }

    #[test]
    fn a_stored_state_in_the_underscore_spelling_is_not_a_status() {
        assert_eq!(
            delivery_status_kind("dead_lettered", false),
            Err(DeliveryError::Unavailable)
        );
        assert!(proposal_columns("dead_lettered", None).is_err());
    }

    #[test]
    fn the_operator_status_reflects_payload_expiry_on_pending_rows() {
        assert_eq!(
            delivery_status_kind("pending", true),
            Ok(DeliveryStatusKind::Pending)
        );
        assert_eq!(
            delivery_status_kind("pending", false),
            Ok(DeliveryStatusKind::Expired)
        );
        assert_eq!(
            delivery_status_kind("expired", false),
            Ok(DeliveryStatusKind::Expired)
        );
        assert_eq!(
            delivery_status_kind("dead-lettered", false),
            Ok(DeliveryStatusKind::DeadLettered)
        );
        assert_eq!(
            delivery_status_kind("leased", true),
            Ok(DeliveryStatusKind::Leased)
        );
    }

    #[test]
    #[should_panic(expected = "delivery schema must be a plain lowercase SQL identifier")]
    fn a_service_refuses_a_schema_that_is_not_a_plain_identifier() {
        let seams = RefusingSeams {
            events: Arc::new(Mutex::new(Vec::new())),
        };
        let _ = DeliveryService::new(
            seams,
            DeliveryConfig {
                schema: "registry; drop table users".to_owned(),
                delivery_source: "urn:registrystack:test:instance:hooks-delivery".to_owned(),
            },
        );
    }

    #[tokio::test]
    async fn the_worker_loop_reports_iteration_failures_and_stops_on_shutdown() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let service = DeliveryService::new(
            RefusingSeams {
                events: Arc::clone(&events),
            },
            DeliveryConfig {
                schema: "hooks_delivery_loop_test".to_owned(),
                delivery_source: "urn:registrystack:test:instance:hooks-delivery".to_owned(),
            },
        );
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(DeliveryWorker::new(service).run(shutdown_rx));
        tokio::time::sleep(Duration::from_millis(250)).await;
        shutdown_tx
            .send(true)
            .expect("the shutdown receiver is alive");
        handle.await.expect("the worker task joins");
        let recorded = events.lock().expect("events lock");
        assert!(
            recorded.contains(&DeliveryOperationalEvent::IterationFailed),
            "a failed iteration is reported through the operational seam"
        );
        assert!(
            recorded.iter().all(|event| *event
                != DeliveryOperationalEvent::TransitionFailed(
                    DeliveryTransitionCode::ClaimIdentityRefused
                )),
            "a failure before the claim transaction emits no transition code"
        );
    }

    #[tokio::test]
    async fn worker_loop_drains_deliverable_work_without_poll_sleep() {
        let outcomes = Arc::new(Mutex::new(std::collections::VecDeque::from([
            Ok(DeliveryOutcome::Delivered),
            Ok(DeliveryOutcome::RetryScheduled),
            Ok(DeliveryOutcome::DeadLettered),
            Ok(DeliveryOutcome::Delivered),
            Ok(DeliveryOutcome::Delivered),
            Ok(DeliveryOutcome::Idle),
        ])));
        let successes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let failures = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let started = Instant::now();
        let outcomes_ref = Arc::clone(&outcomes);
        let successes_ref = Arc::clone(&successes);
        let failures_ref = Arc::clone(&failures);
        run_poll_loop(
            shutdown_rx,
            MaintenanceCadence::new(DEFAULT_MAINTENANCE_INTERVAL),
            WORKER_POLL_INTERVAL,
            |_maintenance| {
                let outcome = outcomes_ref
                    .lock()
                    .expect("outcomes lock")
                    .pop_front()
                    .unwrap_or(Ok(DeliveryOutcome::Idle));
                let tx = shutdown_tx.clone();
                async move {
                    if outcome == Ok(DeliveryOutcome::Idle) {
                        let _ = tx.send(true);
                    }
                    outcome
                }
            },
            || {
                successes_ref.fetch_add(1, Ordering::Relaxed);
            },
            || {
                failures_ref.fetch_add(1, Ordering::Relaxed);
            },
        )
        .await;
        let elapsed = started.elapsed();

        assert_eq!(successes.load(Ordering::Relaxed), 6);
        assert_eq!(failures.load(Ordering::Relaxed), 0);
        assert!(
            elapsed < WORKER_POLL_INTERVAL,
            "5 back-to-back deliverable outcomes drained in {elapsed:?}, expected < {WORKER_POLL_INTERVAL:?}"
        );
    }

    #[tokio::test]
    async fn worker_loop_runs_maintenance_on_first_tick_skips_until_interval_and_reruns() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        // Slightly longer than two WORKER_POLL_INTERVAL sleeps (200ms) so at
        // least one idle sleep tick occurs before maintenance reruns, and the
        // following idle sleep tick reaches the interval.
        let maintenance_interval = WORKER_POLL_INTERVAL * 2 + Duration::from_millis(50);
        let outcomes = Arc::new(Mutex::new(std::collections::VecDeque::from([
            Ok(DeliveryOutcome::Delivered),
            Ok(DeliveryOutcome::Delivered),
            Ok(DeliveryOutcome::Idle),
            Ok(DeliveryOutcome::Idle),
            Ok(DeliveryOutcome::Idle),
            Ok(DeliveryOutcome::Delivered),
            Ok(DeliveryOutcome::Idle),
        ])));
        let recorded_ref = Arc::clone(&recorded);
        let outcomes_ref = Arc::clone(&outcomes);
        run_poll_loop(
            shutdown_rx,
            MaintenanceCadence::new(maintenance_interval),
            WORKER_POLL_INTERVAL,
            move |mode| {
                recorded_ref.lock().expect("recorded lock").push(mode);
                let mut queue = outcomes_ref.lock().expect("outcomes lock");
                let outcome = queue.pop_front().unwrap_or(Ok(DeliveryOutcome::Idle));
                let done = queue.is_empty();
                let tx = shutdown_tx.clone();
                async move {
                    if done {
                        let _ = tx.send(true);
                    }
                    outcome
                }
            },
            || {},
            || {},
        )
        .await;

        let modes = recorded.lock().expect("recorded lock");
        // Tick 0 (t=0ms, Delivered): Run
        // Tick 1 (t=0ms, Delivered): Skip (back-to-back drain)
        // Tick 2 (t=0ms, Idle): Skip -> sleeps 100ms
        // Tick 3 (t~100ms, Idle): Skip -> sleeps 100ms
        // Tick 4 (t~200ms, Idle): Skip -> sleeps 100ms
        // Tick 5 (t~300ms >= 250ms, Delivered): Run (back-to-back next)
        // Tick 6 (t~300ms, Idle): Skip
        assert_eq!(modes.len(), 7);
        assert_eq!(modes[0], ClaimMaintenance::Run);
        assert_eq!(modes[1], ClaimMaintenance::Skip);
        assert_eq!(modes[2], ClaimMaintenance::Skip);
        assert!(
            modes[1..5].contains(&ClaimMaintenance::Skip),
            "ticks within the maintenance interval skip maintenance: {modes:?}"
        );
        // Under heavy local CPU load an idle sleep can occasionally overshoot
        // 250ms by tick 4; either way at least ticks 1..=2 skip and exactly
        // one rerun happens once the interval elapses, followed by a Skip.
        let run_positions: Vec<usize> = modes
            .iter()
            .enumerate()
            .filter_map(|(i, m)| (*m == ClaimMaintenance::Run).then_some(i))
            .collect();
        assert_eq!(
            run_positions.len(),
            2,
            "maintenance runs once at start and once after the interval elapses: {modes:?}"
        );
        assert_eq!(run_positions[0], 0);
        assert!(
            run_positions[1] >= 3 && run_positions[1] <= 5,
            "second maintenance run occurs after idle sleep crosses the interval: {modes:?}"
        );
        assert_eq!(
            modes[run_positions[1] + 1],
            ClaimMaintenance::Skip,
            "tick immediately after the second maintenance run skips maintenance: {modes:?}"
        );
    }

    #[test]
    fn delivery_worker_defaults_to_shared_maintenance_interval_and_allows_override() {
        let service = DeliveryService::new(
            RefusingSeams {
                events: Arc::new(Mutex::new(Vec::new())),
            },
            DeliveryConfig {
                schema: "hooks_delivery_interval_test".to_owned(),
                delivery_source: "urn:registrystack:test:instance:hooks-delivery".to_owned(),
            },
        );
        let worker = DeliveryWorker::new(service);
        assert_eq!(worker.maintenance_interval(), DEFAULT_MAINTENANCE_INTERVAL);
        let custom = worker.with_maintenance_interval(Duration::from_secs(5));
        assert_eq!(custom.maintenance_interval(), Duration::from_secs(5));
    }

    #[tokio::test]
    async fn worker_loop_sleeps_poll_interval_after_idle_and_error() {
        for first_outcome in [Ok(DeliveryOutcome::Idle), Err(DeliveryError::Unavailable)] {
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let second_call = Arc::new(tokio::sync::Notify::new());
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            let calls_ref = Arc::clone(&calls);
            let second_ref = Arc::clone(&second_call);
            let handle = tokio::spawn(run_poll_loop(
                shutdown_rx,
                MaintenanceCadence::new(DEFAULT_MAINTENANCE_INTERVAL),
                WORKER_POLL_INTERVAL,
                move |_maintenance| {
                    let index = calls_ref.fetch_add(1, Ordering::SeqCst);
                    let second = Arc::clone(&second_ref);
                    async move {
                        if index == 0 {
                            first_outcome
                        } else {
                            second.notify_one();
                            Ok(DeliveryOutcome::Idle)
                        }
                    }
                },
                || {},
                || {},
            ));

            // Immediately after Idle or Err, the worker must wait WORKER_POLL_INTERVAL
            // rather than hot-spinning.
            assert!(
                tokio::time::timeout(WORKER_POLL_INTERVAL / 2, second_call.notified())
                    .await
                    .is_err(),
                "worker must sleep after {first_outcome:?} before polling again"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            tokio::time::timeout(WORKER_POLL_INTERVAL * 2, second_call.notified())
                .await
                .expect("worker polls again after WORKER_POLL_INTERVAL");
            shutdown_tx.send(true).expect("shutdown receiver alive");
            handle.await.expect("worker loop joins");
        }
    }

    #[tokio::test]
    async fn an_idle_loop_slows_down_to_its_longest_pause_and_work_wakes_it_up() {
        let outcomes = [
            DeliveryOutcome::Idle,
            DeliveryOutcome::Idle,
            DeliveryOutcome::Idle,
            DeliveryOutcome::Delivered,
            DeliveryOutcome::Idle,
            DeliveryOutcome::Idle,
        ];
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (stop, stopped) = watch::channel(false);
        let seen = Arc::clone(&calls);
        run_poll_loop(
            stopped,
            None,
            WORKER_POLL_INTERVAL * 3,
            move |mode| {
                assert_eq!(mode, ClaimMaintenance::Skip);
                let mut calls = seen.lock().expect("calls lock");
                calls.push(Instant::now());
                let outcome = outcomes[calls.len() - 1];
                if calls.len() == outcomes.len() {
                    stop.send(true).expect("the loop listens");
                }
                async move { Ok(outcome) }
            },
            || {},
            || {},
        )
        .await;

        let calls = calls.lock().expect("calls lock");
        let pauses: Vec<Duration> = calls.windows(2).map(|pair| pair[1] - pair[0]).collect();
        // Doubling, then the limit, then no pause after work, then the start
        // again. A loaded host may only lengthen a pause.
        for (pause, multiple) in pauses.iter().zip([1, 2, 3, 0, 1]) {
            assert!(*pause >= WORKER_POLL_INTERVAL * multiple, "{pauses:?}");
        }
        assert!(pauses[3] < WORKER_POLL_INTERVAL, "{pauses:?}");
    }

    #[test]
    fn default_proposal_replay_policy_preserves_existing_product_behavior() {
        let seams = RefusingSeams {
            events: Arc::new(Mutex::new(Vec::new())),
        };
        for code in [
            None,
            Some("product.proposal.unavailable"),
            Some("product.proposal.refused"),
        ] {
            assert!(seams.proposal_replay_allowed(code));
        }
    }

    #[test]
    fn an_empty_answer_body_reads_as_the_none_answer() {
        let accepted = accept_handler_answer(b"").expect("an empty body is the none answer");
        assert_eq!(
            accepted.bytes,
            br#"{"answer":"none"}"#.to_vec(),
            "an empty body is recorded as the canonical none answer"
        );
    }

    #[test]
    fn an_answer_over_the_output_ceiling_is_a_resource_failure() {
        let mut body = br#"{"answer":"proposal","document":{"padding":""#.to_vec();
        body.resize(body.len() + crate::MAX_OUTPUT_BYTES, b'x');
        body.extend_from_slice(br#""}}"#);
        assert_eq!(
            accept_handler_answer(&body).expect_err("an oversize answer is refused"),
            ErrorCategory::Resource,
            "a body over the ceiling is a resource failure"
        );
    }

    #[test]
    fn a_malformed_answer_is_a_source_failure() {
        assert_eq!(
            accept_handler_answer(b"not json").expect_err("a malformed answer is refused"),
            ErrorCategory::Source,
            "a body that is not the handler message is a source failure"
        );
        assert_eq!(
            accept_handler_answer(br#"{"answer":"maybe"}"#)
                .expect_err("an unknown answer is refused"),
            ErrorCategory::Source,
            "a body outside the closed answer vocabulary is a source failure"
        );
    }

    #[test]
    fn a_non_canonical_answer_is_a_source_failure() {
        assert_eq!(
            accept_handler_answer(br#"{"answer": "none"}"#)
                .expect_err("a non-canonical answer is refused"),
            ErrorCategory::Source,
            "a body that is not its own canonicalization is a source failure"
        );
    }

    #[test]
    fn the_recorded_answer_digest_covers_the_canonical_message_bytes() {
        let body =
            br#"{"answer":"refusal","code":"permit.expired","summary":"The permit lapsed."}"#;
        let accepted = accept_handler_answer(body).expect("a refusal answer is accepted");
        assert_eq!(
            accepted.bytes,
            body.to_vec(),
            "the recorded message is the canonical answer the handler produced"
        );
        assert_eq!(
            accepted.digest.to_vec(),
            Sha256::digest(body).to_vec(),
            "the recorded digest covers exactly the recorded message bytes"
        );
    }

    /// A seam set that records every proposal it is handed and answers with a
    /// programmed outcome. Every method the delivery path before the apply
    /// step uses still refuses, so nothing but the apply seam is reachable.
    struct ProposalSeams {
        applications: Arc<Mutex<Vec<RecordedApplication>>>,
        recoveries: Arc<Mutex<Vec<RecordedRecovery>>>,
        answer: Result<ProposalOutcome, DeliveryError>,
        recovery: Result<Option<ProposalOutcome>, DeliveryError>,
    }

    struct RecordedApplication {
        event_id: Uuid,
        compiled_delivery_id: String,
        package_revision: String,
        envelope: Vec<u8>,
        answer: Vec<u8>,
        answer_digest: [u8; 32],
    }

    struct RecordedRecovery {
        event_id: Uuid,
        compiled_delivery_id: String,
    }

    #[async_trait::async_trait]
    impl DeliverySeams for ProposalSeams {
        type Destination = UnusedDestination;
        type Handler = UnusedHandler;

        async fn connection(&self) -> Result<DeliveryConnection, DeliveryError> {
            Err(DeliveryError::Unavailable)
        }

        async fn verify_transaction(
            &self,
            _transaction: &Transaction<'_>,
        ) -> Result<(), DeliveryError> {
            Err(DeliveryError::Unavailable)
        }

        fn destination(&self, _logical_destination_id: &str) -> Option<Self::Destination> {
            None
        }

        fn handler(&self, _binding: HookHandlerBinding<'_>) -> Option<Self::Handler> {
            None
        }

        async fn record_audit(
            &self,
            _record: DeliveryAuditRecord<'_>,
        ) -> Result<(), DeliveryError> {
            Err(DeliveryError::Unavailable)
        }

        fn operational_event(&self, _event: DeliveryOperationalEvent) {}

        async fn apply_proposal(
            &self,
            application: ProposalApplication<'_>,
        ) -> Result<ProposalOutcome, DeliveryError> {
            self.applications
                .lock()
                .expect("applications lock")
                .push(RecordedApplication {
                    event_id: application.event_id,
                    compiled_delivery_id: application.compiled_delivery_id.to_owned(),
                    package_revision: application.package_revision.to_owned(),
                    envelope: application.envelope.to_vec(),
                    answer: application.answer.to_vec(),
                    answer_digest: *application.answer_digest,
                });
            self.answer.clone()
        }

        async fn recover_proposal_receipt(
            &self,
            recovery: ProposalReceiptRecovery<'_>,
        ) -> Result<Option<ProposalOutcome>, DeliveryError> {
            self.recoveries
                .lock()
                .expect("recoveries lock")
                .push(RecordedRecovery {
                    event_id: recovery.event_id,
                    compiled_delivery_id: recovery.compiled_delivery_id.to_owned(),
                });
            self.recovery.clone()
        }

        async fn recover_proposal_receipt_in_transaction(
            &self,
            _transaction: &Transaction<'_>,
            recovery: ProposalReceiptRecovery<'_>,
        ) -> Result<Option<ProposalOutcome>, DeliveryError> {
            self.recoveries
                .lock()
                .expect("recoveries lock")
                .push(RecordedRecovery {
                    event_id: recovery.event_id,
                    compiled_delivery_id: recovery.compiled_delivery_id.to_owned(),
                });
            self.recovery.clone()
        }
    }

    fn proposal_claim() -> DeliveryClaim {
        DeliveryClaim {
            event_id: Uuid::parse_str(STORED_EVENT_ID).expect("event id"),
            compiled_delivery_id: "events.permit.granted.webhook".to_owned(),
            generation: 1,
            attempt: 1,
            attempt_started_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_000),
            lease_token: Uuid::new_v4(),
            deployed_maximum_attempts: 2,
            package_revision:
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            handler_kind: HookHandlerKind::Rhai,
        }
    }

    fn proposal_service(
        applications: Arc<Mutex<Vec<RecordedApplication>>>,
        recoveries: Arc<Mutex<Vec<RecordedRecovery>>>,
        answer: Result<ProposalOutcome, DeliveryError>,
        recovery: Result<Option<ProposalOutcome>, DeliveryError>,
    ) -> DeliveryService<ProposalSeams> {
        DeliveryService::new(
            ProposalSeams {
                applications,
                recoveries,
                answer,
                recovery,
            },
            DeliveryConfig {
                schema: "hooks_delivery_proposal_test".to_owned(),
                delivery_source: STORED_SOURCE.to_owned(),
            },
        )
    }

    fn stored_envelope_bytes() -> Vec<u8> {
        stored_envelope()
            .to_canonical_bytes(&EnvelopeLimits::default())
            .expect("envelope bytes")
    }

    #[tokio::test]
    async fn an_accepted_proposal_is_handed_to_the_product_seam() {
        let applications = Arc::new(Mutex::new(Vec::new()));
        let recoveries = Arc::new(Mutex::new(Vec::new()));
        let service = proposal_service(
            Arc::clone(&applications),
            Arc::clone(&recoveries),
            Ok(ProposalOutcome::Applied {
                resulting_revision: 7,
            }),
            Ok(None),
        );
        let claim = proposal_claim();
        let envelope = stored_envelope_bytes();
        let answer = br#"{"answer":"proposal","document":{"kind":"action-outcome"}}"#;
        let settled = service
            .settle_answer(&claim, &envelope, accepted_answer_result(answer))
            .await
            .expect("the apply seam answers");
        assert!(matches!(
            settled.proposal,
            Some(ProposalOutcome::Applied {
                resulting_revision: 7
            })
        ));
        let recorded = applications.lock().expect("applications lock");
        assert_eq!(recorded.len(), 1, "exactly one application per proposal");
        assert_eq!(recorded[0].event_id, claim.event_id);
        assert_eq!(recorded[0].compiled_delivery_id, claim.compiled_delivery_id);
        assert_eq!(recorded[0].package_revision, claim.package_revision);
        assert_eq!(recorded[0].envelope, envelope);
        assert_eq!(recorded[0].answer, answer.to_vec());
        let expected_digest: [u8; 32] = Sha256::digest(answer).into();
        assert_eq!(
            recorded[0].answer_digest, expected_digest,
            "the application identity is the digest of exactly the recorded answer bytes"
        );
    }

    #[tokio::test]
    async fn an_uncertain_apply_fails_closed_before_any_finalization() {
        // The seam's error means the apply may have committed and the worker
        // cannot know: the attempt result must not become a delivered row, so
        // the error propagates and the lease is left for expiry recovery.
        let applications = Arc::new(Mutex::new(Vec::new()));
        let recoveries = Arc::new(Mutex::new(Vec::new()));
        let service = proposal_service(
            Arc::clone(&applications),
            Arc::clone(&recoveries),
            Err(DeliveryError::Unavailable),
            Ok(None),
        );
        let claim = proposal_claim();
        let envelope = stored_envelope_bytes();
        let answer = br#"{"answer":"proposal","document":{"kind":"action-outcome"}}"#;
        let settled = service
            .settle_answer(&claim, &envelope, accepted_answer_result(answer))
            .await;
        assert!(
            matches!(settled, Err(DeliveryError::Unavailable)),
            "an uncertain apply never reaches finalize as a settled outcome"
        );
        assert_eq!(
            applications.lock().expect("applications lock").len(),
            1,
            "the seam was asked exactly once before the uncertainty"
        );
    }

    #[tokio::test]
    async fn an_answer_that_proposes_nothing_checks_only_for_a_committed_proposal() {
        let applications = Arc::new(Mutex::new(Vec::new()));
        let recoveries = Arc::new(Mutex::new(Vec::new()));
        let service = proposal_service(
            Arc::clone(&applications),
            Arc::clone(&recoveries),
            Ok(ProposalOutcome::Applied {
                resulting_revision: 7,
            }),
            Ok(None),
        );
        let claim = proposal_claim();
        let envelope = stored_envelope_bytes();
        for body in [
            b"".as_slice(),
            br#"{"answer":"none"}"#.as_slice(),
            br#"{"answer":"refusal","code":"permit.expired","summary":"The permit lapsed."}"#
                .as_slice(),
        ] {
            let settled = service
                .settle_answer(&claim, &envelope, accepted_answer_result(body))
                .await
                .expect("an answer without a proposal checks for an earlier receipt");
            assert!(
                settled.proposal.is_none(),
                "a none or refusal answer carries no proposal to apply"
            );
        }
        assert!(
            applications.lock().expect("applications lock").is_empty(),
            "the apply seam is only asked for a proposal answer"
        );
        let recoveries = recoveries.lock().expect("recoveries lock");
        assert_eq!(recoveries.len(), 3);
        assert!(recoveries.iter().all(|recovery| {
            recovery.event_id == claim.event_id
                && recovery.compiled_delivery_id == claim.compiled_delivery_id
        }));
    }

    #[tokio::test]
    async fn a_non_proposal_answer_keeps_a_recovered_proposal_conflict() {
        let applications = Arc::new(Mutex::new(Vec::new()));
        let recoveries = Arc::new(Mutex::new(Vec::new()));
        let conflict = ProposalOutcome::DeadLettered {
            code: crate::BoundedText::try_from("hook.proposal.answer-conflict")
                .expect("within the code bound"),
            summary: crate::BoundedText::try_from(
                "This delivery already applied a different answer; the first application stands.",
            )
            .expect("within the summary bound"),
        };
        let service = proposal_service(
            Arc::clone(&applications),
            Arc::clone(&recoveries),
            Err(DeliveryError::Unavailable),
            Ok(Some(conflict.clone())),
        );
        let claim = proposal_claim();
        let settled = service
            .settle_answer(
                &claim,
                &stored_envelope_bytes(),
                accepted_answer_result(br#"{"answer":"none"}"#),
            )
            .await
            .expect("the committed proposal receipt settles the changed answer");
        assert_eq!(settled.proposal, Some(conflict));
        assert!(applications.lock().expect("applications lock").is_empty());
        assert_eq!(recoveries.lock().expect("recoveries lock").len(), 1);
    }

    #[test]
    fn the_terminal_transition_writes_the_disposition_it_earned() {
        let applied = ProposalOutcome::Applied {
            resulting_revision: 3,
        };
        let refused = ProposalOutcome::Refused {
            code: crate::BoundedText::try_from("hook.proposal.outcome-refused")
                .expect("within the code bound"),
            summary: crate::BoundedText::try_from("the proposal failed validation")
                .expect("within the summary bound"),
        };
        let dead_lettered = ProposalOutcome::DeadLettered {
            code: crate::BoundedText::try_from("hook.proposal.no-principal")
                .expect("within the code bound"),
            summary: crate::BoundedText::try_from("the hook declares no principal")
                .expect("within the summary bound"),
        };

        let none = proposal_columns("delivered", None).expect("delivered always states one");
        assert_eq!(none.disposition, Some("none"));
        assert_eq!(none.resulting_revision, None);
        assert_eq!(none.code, None);
        assert_eq!(none.summary, None);

        let applied_columns =
            proposal_columns("delivered", Some(&applied)).expect("applied is recorded");
        assert_eq!(applied_columns.disposition, Some("applied"));
        assert_eq!(applied_columns.resulting_revision, Some(3));
        assert_eq!(applied_columns.code, None);
        assert_eq!(applied_columns.summary, None);

        let refused_columns =
            proposal_columns("delivered", Some(&refused)).expect("a refusal is recorded");
        assert_eq!(refused_columns.disposition, Some("refused"));
        assert_eq!(refused_columns.resulting_revision, None);
        assert_eq!(refused_columns.code, Some("hook.proposal.outcome-refused"));
        assert_eq!(
            refused_columns.summary,
            Some("the proposal failed validation")
        );

        let dead_columns = proposal_columns("dead-lettered", Some(&dead_lettered))
            .expect("a dead-lettered proposal is recorded");
        assert_eq!(dead_columns.disposition, Some("dead-lettered"));
        assert_eq!(dead_columns.resulting_revision, None);
        assert_eq!(dead_columns.code, Some("hook.proposal.no-principal"));
        assert_eq!(dead_columns.summary, Some("the hook declares no principal"));

        // A row that dead-letters without accepting an answer keeps the
        // legacy all-null shape: it never had a proposal to settle.
        let exhausted = proposal_columns("dead-lettered", None).expect("legacy shape holds");
        assert_eq!(exhausted.disposition, None);
        assert_eq!(exhausted.resulting_revision, None);
        assert_eq!(exhausted.code, None);
        assert_eq!(exhausted.summary, None);
    }

    pub(in crate::delivery) struct DirectClient(pub(in crate::delivery) tokio_postgres::Client);

    impl std::ops::Deref for DirectClient {
        type Target = tokio_postgres::Client;

        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl std::ops::DerefMut for DirectClient {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.0
        }
    }

    impl registry_platform_dispatch::postgres::LentClient for DirectClient {
        fn close(self: Box<Self>) {}
    }

    pub(in crate::delivery) async fn connect_test_database(url: &str) -> tokio_postgres::Client {
        let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
            .await
            .expect("connect to the local PostgreSQL test database");
        tokio::spawn(async move {
            let _closed = connection.await;
        });
        client
    }

    pub(in crate::delivery) type RecordedAudit = (
        DeliveryAuditPhase,
        DeliveryAuditOutcome,
        DeliveryAuditDisposition,
    );

    struct RealHandler(String, Arc<Mutex<Vec<Duration>>>);

    #[async_trait::async_trait]
    impl HookHandler for RealHandler {
        fn handler_digest(&self) -> &str {
            &self.0
        }

        fn attempt_timeout(&self) -> Duration {
            Duration::from_secs(1)
        }

        fn maximum_attempts(&self) -> u8 {
            2
        }

        async fn run(
            &self,
            envelope: &[u8],
            remaining: Duration,
        ) -> Result<Vec<u8>, crate::delivery::HandlerRunFailure> {
            if self.0 == STORED_HANDLER_DIGEST {
                assert_eq!(envelope, stored_envelope_bytes());
            }
            self.1.lock().unwrap().push(remaining);
            Ok(Vec::new())
        }
    }

    #[derive(Clone)]
    struct RealDbSeams {
        budgets: Arc<Mutex<Vec<Duration>>>,
        url: String,
        handler_digest: String,
        audit: Arc<Mutex<Vec<RecordedAudit>>>,
        successes: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl DeliverySeams for RealDbSeams {
        type Destination = UnusedDestination;
        type Handler = RealHandler;

        fn delivery_source_for_schema(
            &self,
            configured: &str,
            data_schema: &str,
        ) -> Option<String> {
            match (configured, data_schema) {
                (NEW_SOURCE, STORED_DATA_SCHEMA) => Some(STORED_SOURCE.to_owned()),
                (NEW_SOURCE, _) => None,
                _ => Some(configured.to_owned()),
            }
        }

        async fn connection(&self) -> Result<DeliveryConnection, DeliveryError> {
            Ok(Box::new(DirectClient(
                connect_test_database(&self.url).await,
            )))
        }

        async fn verify_transaction(
            &self,
            _transaction: &Transaction<'_>,
        ) -> Result<(), DeliveryError> {
            Ok(())
        }

        fn destination(&self, _logical_destination_id: &str) -> Option<Self::Destination> {
            None
        }

        fn handler(&self, binding: HookHandlerBinding<'_>) -> Option<Self::Handler> {
            (binding.handler_digest == self.handler_digest)
                .then(|| RealHandler(self.handler_digest.clone(), Arc::clone(&self.budgets)))
        }

        async fn record_audit(&self, record: DeliveryAuditRecord<'_>) -> Result<(), DeliveryError> {
            self.audit.lock().expect("audit lock").push((
                record.phase,
                record.outcome,
                record.disposition,
            ));
            Ok(())
        }

        fn operational_event(&self, _event: DeliveryOperationalEvent) {}

        fn iteration_succeeded(&self) {
            self.successes.fetch_add(1, Ordering::Relaxed);
        }

        async fn apply_proposal(
            &self,
            _application: ProposalApplication<'_>,
        ) -> Result<ProposalOutcome, DeliveryError> {
            Err(DeliveryError::Unavailable)
        }

        async fn recover_proposal_receipt(
            &self,
            _recovery: ProposalReceiptRecovery<'_>,
        ) -> Result<Option<ProposalOutcome>, DeliveryError> {
            Ok(None)
        }

        async fn recover_proposal_receipt_in_transaction(
            &self,
            _transaction: &Transaction<'_>,
            _recovery: ProposalReceiptRecovery<'_>,
        ) -> Result<Option<ProposalOutcome>, DeliveryError> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn local_drain_passes_only_remaining_time_to_the_executor() {
        let budgets = Arc::new(Mutex::new(Vec::new()));
        let service = DeliveryService::new(
            RealDbSeams {
                budgets: Arc::clone(&budgets),
                url: String::new(),
                handler_digest: "digest".to_owned(),
                audit: Arc::default(),
                successes: Arc::default(),
            },
            DeliveryConfig {
                schema: "test".to_owned(),
                delivery_source: STORED_SOURCE.to_owned(),
            },
        );
        let mut claim = proposal_claim();
        claim.attempt_started_at = SystemTime::now();
        let material = || DeliveryMaterial {
            event_type: String::new(),
            body: Vec::new(),
            payload_digest: Vec::new(),
            destination_binding_digest: "digest".to_owned(),
            logical_destination_id: None,
            deployed_attempt_timeout_ms: 1000,
            deployed_maximum_attempts: 2,
            data_schema: String::new(),
            event_time: SystemTime::now(),
        };
        let local = service
            .local_only_for_package(
                &claim.package_revision,
                Instant::now() + Duration::from_millis(500),
            )
            .unwrap();
        local.run_local_handler(&claim, material()).await.unwrap();
        assert_eq!(budgets.lock().unwrap().len(), 1);
        assert!(
            budgets.lock().unwrap()[0] <= Duration::from_millis(500),
            "the executor must receive the drain's remaining budget"
        );
        let local = service
            .local_only_for_package(
                &claim.package_revision,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        local.run_local_handler(&claim, material()).await.unwrap();
        assert!(
            budgets.lock().unwrap()[1] <= Duration::from_secs(1),
            "the drain cannot widen the captured attempt budget"
        );
        let local = service
            .local_only_for_package(&claim.package_revision, Instant::now())
            .unwrap();
        let result = local.run_local_handler(&claim, material()).await.unwrap();
        assert_eq!(result.outcome, DeliveryAuditOutcome::HandlerDeadline);
        assert_eq!(
            budgets.lock().unwrap().len(),
            2,
            "expired drain never runs the executor"
        );
    }

    #[tokio::test]
    #[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
    async fn the_worker_loop_notes_an_idle_iteration_without_failure_as_a_success() {
        let url = std::env::var("HOOKS_TEST_DATABASE_URL")
            .expect("HOOKS_TEST_DATABASE_URL is required for the real PostgreSQL test");
        let schema = "hooks_delivery_success_test";
        let client = connect_test_database(&url).await;
        client
            .batch_execute(&format!(
                "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema};"
            ))
            .await
            .expect("reset the test schema");
        delivery_schema::install(&client, schema)
            .await
            .expect("install the delivery schema");
        let successes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let service = DeliveryService::new(
            RealDbSeams {
                budgets: Arc::default(),
                url,
                handler_digest: String::new(),
                audit: Arc::new(Mutex::new(Vec::new())),
                successes: Arc::clone(&successes),
            },
            DeliveryConfig {
                schema: schema.to_owned(),
                delivery_source: STORED_SOURCE.to_owned(),
            },
        );
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(DeliveryWorker::new(service).run(shutdown_rx));
        tokio::time::sleep(Duration::from_millis(250)).await;
        shutdown_tx
            .send(true)
            .expect("the shutdown receiver is alive");
        handle.await.expect("the worker task joins");
        assert!(
            successes.load(Ordering::Relaxed) >= 1,
            "an idle iteration that completed without failure is noted as a success"
        );
    }

    const STORED_DELIVERY_ID: &str = "events.permit.granted.webhook";
    const STORED_HANDLER_DIGEST: &str =
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// Install the delivery schema in a fresh `schema` and capture one
    /// pending local delivery of the stored event in it.
    async fn stored_delivery(url: &str, schema: &str) -> tokio_postgres::Client {
        let mut client = connect_test_database(url).await;
        client
            .batch_execute(&format!(
                "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema};"
            ))
            .await
            .expect("reset the test schema");
        delivery_schema::install(&client, schema)
            .await
            .expect("install the delivery schema");
        let event_id = Uuid::parse_str(STORED_EVENT_ID).expect("event id");
        let compiled_delivery_id = STORED_DELIVERY_ID;
        let package_revision =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let handler_digest = STORED_HANDLER_DIGEST;
        let schema_fingerprint =
            "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let payload = stored_envelope_bytes();
        client
            .execute(
                &format!(
                    "INSERT INTO {schema}.registry_outbox
                     (event_id, event_type, trigger, entity_id, record_reference,
                      record_revision, package_revision, schema_fingerprint, payload,
                      payload_expires_at, created_at)
                     VALUES ($1, 'permit.granted', 'test', 'permit', $2, 3, $3, $4, $5,
                             transaction_timestamp() + interval '1 day',
                             to_timestamp(1767225600.123))"
                ),
                &[
                    &event_id,
                    &"8f14e45fceea467a9cc18b2a4b9e2a1103b41d5ad4c88c8f2a0a9ac4f4c0d2b7",
                    &package_revision,
                    &schema_fingerprint,
                    &payload,
                ],
            )
            .await
            .expect("insert the outbox row");
        let transaction = client.transaction().await.expect("insert transaction");
        insert_delivery(
            &transaction,
            schema,
            event_id,
            DeliveryCapture {
                compiled_delivery_id,
                handler_kind: HookHandlerKind::Rhai,
                logical_destination_id: None,
                destination_binding_digest: handler_digest,
                package_revision,
                schema_fingerprint,
                data_schema: STORED_DATA_SCHEMA,
                classification_ceiling: "public",
                authentication_profile: "hmac-sha256-v1",
                delivery_mode: "after-commit",
                attempt_timeout_ms: 1_000,
                initial_backoff_ms: 1_000,
                maximum_backoff_ms: 1_000,
                exponential_backoff_multiplier: 2,
                maximum_attempts: 2,
                retry_delays_ms: &[1_000],
                maximum_payload_bytes: 65_536,
                payload: &payload,
                deployed_attempt_timeout_ms: 1_000,
                deployed_maximum_attempts: 2,
                dead_letter: "required",
                operator_replay: false,
            },
        )
        .await
        .expect("insert the delivery row");
        transaction.commit().await.expect("commit the delivery");
        client
    }

    /// A claim reads a few pages however many deliveries wait for others. The
    /// pages do not depend on the load of the machine, as a time would. The
    /// statistics know only the backlog, which is the hardest case for the plan.
    #[tokio::test]
    #[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
    async fn a_claim_reads_no_page_of_another_receivers_backlog() {
        const SILENT_DELIVERY_ID: &str = "events.permit.silent.webhook";
        const READER: &str = "hooks_claim_pages";
        let url = std::env::var("HOOKS_TEST_DATABASE_URL")
            .expect("HOOKS_TEST_DATABASE_URL is required for the real PostgreSQL test");
        let schema = "hooks_delivery_claim_pages_test";
        let client = stored_delivery(&url, schema).await;
        client
            .batch_execute(&delivery_schema::queue_index_spec(schema).statement)
            .await
            .expect("add the queue index");
        client
            .batch_execute(&delivery_schema::render(
                schema,
                &format!(
                    "ALTER TABLE {{schema}}.registry_outbox SET (autovacuum_enabled = false);
                     ALTER TABLE {{schema}}.registry_webhook_deliveries
                       SET (autovacuum_enabled = false);
                     ALTER TABLE {{schema}}.registry_webhook_delivery_state
                       SET (autovacuum_enabled = false);
                     CREATE TEMP TABLE copied AS
                     SELECT number, gen_random_uuid() AS event_id
                       FROM generate_series(1, 60000) AS number;
                     INSERT INTO {{schema}}.registry_outbox
                         (event_id, event_type, trigger, entity_id, record_reference,
                          record_revision, package_revision, schema_fingerprint, payload,
                          payload_expires_at, created_at)
                     SELECT copied.event_id, event_type, trigger, entity_id, record_reference,
                            record_revision, package_revision, schema_fingerprint, payload,
                            payload_expires_at, created_at
                       FROM {{schema}}.registry_outbox, copied;
                     INSERT INTO {{schema}}.registry_webhook_deliveries
                     SELECT (jsonb_populate_record(saved, jsonb_build_object(
                                 'event_id', copied.event_id,
                                 'compiled_delivery_id', '{SILENT_DELIVERY_ID}'))).*
                       FROM {{schema}}.registry_webhook_deliveries AS saved, copied;
                     INSERT INTO {{schema}}.registry_webhook_delivery_state
                         (event_id, compiled_delivery_id, generation, state, attempt,
                          next_attempt_at)
                     SELECT event_id, '{SILENT_DELIVERY_ID}', 1, 'pending', 1,
                            transaction_timestamp() - number * interval '1 millisecond'
                       FROM copied;
                     ANALYZE {{schema}}.registry_outbox;
                     ANALYZE {{schema}}.registry_webhook_deliveries;
                     ANALYZE {{schema}}.registry_webhook_delivery_state;"
                ),
            ))
            .await
            .expect("leave a backlog for the silent receiver");
        let separator = if url.contains('?') { '&' } else { '?' };
        let service = DeliveryService::new(
            RealDbSeams {
                budgets: Arc::default(),
                url: format!("{url}{separator}application_name={READER}"),
                handler_digest: STORED_HANDLER_DIGEST.to_owned(),
                audit: Arc::new(Mutex::new(Vec::new())),
                successes: Arc::default(),
            },
            DeliveryConfig {
                schema: schema.to_owned(),
                delivery_source: STORED_SOURCE.to_owned(),
            },
        );
        let pages = || async {
            // A session reports what it read when it ends.
            while client
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE application_name = $1)",
                    &[&READER],
                )
                .await
                .expect("look for open sessions")
                .get::<_, bool>(0)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            client
                .query_one(
                    "SELECT sum(heap_blks_read + heap_blks_hit
                                + coalesce(idx_blks_read + idx_blks_hit, 0))::bigint
                       FROM pg_statio_user_tables WHERE schemaname = $1",
                    &[&schema],
                )
                .await
                .expect("read the page counts")
                .get::<_, i64>(0)
        };
        // Report this session's own writes before the first count.
        client
            .batch_execute("SELECT pg_stat_force_next_flush()")
            .await
            .expect("flush the writes of the fixture");
        for scope in [
            ClaimScope::Deliveries(vec![STORED_DELIVERY_ID.to_owned()]),
            ClaimScope::OtherThan(vec![
                STORED_DELIVERY_ID.to_owned(),
                SILENT_DELIVERY_ID.to_owned(),
            ]),
        ] {
            let claiming = service.claiming(scope);
            for _ in 0..3 {
                let before = pages().await;
                claiming
                    .deliver_once_with_maintenance(ClaimMaintenance::Skip)
                    .await
                    .expect("the claim is answered");
                let read = pages().await - before;
                assert!(read < 300, "one claim read {read} pages");
            }
        }
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE;"))
            .await
            .expect("drop the test schema");
    }

    #[tokio::test]
    #[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
    async fn a_retired_handler_blocks_startup_and_stays_pending_during_local_drain() {
        let schema = "hooks_retired_handler_test";
        let url = std::env::var("HOOKS_TEST_DATABASE_URL")
            .expect("HOOKS_TEST_DATABASE_URL is required for the real PostgreSQL test");
        let client = stored_delivery(&url, schema).await;
        let worker = DeliveryService::new(
            RealDbSeams {
                budgets: Arc::default(),
                url,
                handler_digest: STORED_HANDLER_DIGEST.to_owned(),
                audit: Arc::default(),
                successes: Arc::default(),
            },
            DeliveryConfig {
                schema: schema.to_owned(),
                delivery_source: STORED_SOURCE.to_owned(),
            },
        );
        worker
            .verify_retained_bindings()
            .await
            .expect("active Rhai binding");
        // Simulate a row from an older installation. Everything but the kind
        // still matches the reviewed program held by this deployment.
        let revision: String = client
            .query_one(
                &format!(
                    "UPDATE {schema}.registry_webhook_deliveries
                     SET handler_kind = 'wasm' RETURNING package_revision"
                ),
                &[],
            )
            .await
            .expect("the catalog still represents historical deliveries")
            .get(0);
        assert_eq!(
            worker.verify_retained_bindings().await,
            Err(RetainedBindingError::Mismatch {
                retained_deliveries: 1
            })
        );
        let drain = worker
            .local_only_for_package(&revision, Instant::now() + Duration::from_secs(5))
            .expect("scoped drain");
        assert_eq!(drain.deliver_once().await, Ok(DeliveryOutcome::Idle));
        let state = format!(
            "SELECT state, attempt, generation FROM {schema}.registry_webhook_delivery_state"
        );
        let row = client
            .query_one(&state, &[])
            .await
            .expect("the historical delivery remains");
        assert_eq!(row.get::<_, &str>(0), "pending");
        assert_eq!(row.get::<_, i16>(1), 0);

        // The retained payload and captured policy permit replay. A retired
        // kind must still block both startup and a direct operator request.
        let generation: i64 = row.get(2);
        let event_id = Uuid::parse_str(STORED_EVENT_ID).expect("event id");
        client
            .batch_execute(&format!(
                "UPDATE {schema}.registry_webhook_deliveries SET operator_replay = true;
                 UPDATE {schema}.registry_webhook_delivery_state
                    SET state = 'dead-lettered', attempt = 2, next_attempt_at = NULL,
                        dead_lettered_at = transaction_timestamp(), dead_letter_reason = 'handler-execution';"
            ))
            .await
            .expect("seed a replayable historical dead letter");
        assert_eq!(
            worker.verify_retained_bindings().await,
            Err(RetainedBindingError::Mismatch {
                retained_deliveries: 1
            })
        );
        assert_eq!(
            worker
                .replay(event_id, STORED_DELIVERY_ID, generation)
                .await,
            Err(DeliveryError::Unavailable)
        );
        let row = client
            .query_one(&state, &[])
            .await
            .expect("retained dead letter");
        assert_eq!(row.get::<_, &str>(0), "dead-lettered");
        assert_eq!(row.get::<_, i16>(1), 2);
        assert_eq!(row.get::<_, i64>(2), generation);

        // Positive control: only the handler kind distinguishes this
        // fixture from a replayable delivery under the active program.
        client
            .batch_execute(&format!(
                "UPDATE {schema}.registry_webhook_deliveries SET handler_kind = 'rhai'"
            ))
            .await
            .expect("restore the original Rhai fixture");
        assert_eq!(
            worker
                .replay(event_id, STORED_DELIVERY_ID, generation)
                .await,
            Ok(generation + 1)
        );
    }

    const NEW_SOURCE: &str = "urn:registrystack:test:successor:hooks-delivery";

    #[tokio::test]
    #[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
    async fn retained_delivery_uses_only_the_source_for_its_captured_schema() {
        let url = std::env::var("HOOKS_TEST_DATABASE_URL").expect("test database");
        let schema = "hooks_retained_source_test";
        let _client = stored_delivery(&url, schema).await;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let worker = DeliveryService::new(
            RealDbSeams {
                budgets: Arc::clone(&calls),
                url: url.clone(),
                handler_digest: STORED_HANDLER_DIGEST.to_owned(),
                audit: Arc::default(),
                successes: Arc::default(),
            },
            DeliveryConfig {
                schema: schema.to_owned(),
                delivery_source: NEW_SOURCE.to_owned(),
            },
        );
        assert_eq!(worker.deliver_once().await, Ok(DeliveryOutcome::Delivered));
        assert_eq!(worker.deliver_once().await, Ok(DeliveryOutcome::Idle));
        assert_eq!(calls.lock().unwrap().len(), 1);

        // Recompute the digest as well, so neither mismatch can be caught
        // by the hash check alone.
        for (source, data_schema) in [
            (NEW_SOURCE, STORED_DATA_SCHEMA),
            (STORED_SOURCE, "urn:test:event-schema:unknown"),
        ] {
            let client = stored_delivery(&url, schema).await;
            let mut envelope = stored_envelope();
            envelope.source = source.to_owned();
            envelope.dataschema = data_schema.to_owned();
            let payload = envelope
                .to_canonical_bytes(&EnvelopeLimits::default())
                .unwrap();
            let digest = Sha256::digest(&payload).to_vec();
            client
                .execute(
                    &format!("UPDATE {schema}.registry_outbox SET payload = $1"),
                    &[&payload],
                )
                .await
                .unwrap();
            let update = format!(
                "UPDATE {schema}.registry_webhook_deliveries
                 SET payload_digest = $1, data_schema = $2"
            );
            client
                .execute(&update, &[&digest, &data_schema])
                .await
                .unwrap();
            assert_eq!(
                worker.deliver_once().await,
                Ok(DeliveryOutcome::RetryScheduled)
            );
            assert_eq!(calls.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    #[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
    async fn the_real_hook_adapter_records_attempt_and_terminal_around_committed_delivery() {
        let schema = "hooks_dispatch_adapter_test";
        let url = std::env::var("HOOKS_TEST_DATABASE_URL")
            .expect("HOOKS_TEST_DATABASE_URL is required for the real PostgreSQL test");
        let _client = stored_delivery(&url, schema).await;
        let handler_digest = STORED_HANDLER_DIGEST;
        let audit = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let service = || {
            DeliveryService::new(
                RealDbSeams {
                    budgets: Arc::clone(&calls),
                    url: url.clone(),
                    handler_digest: handler_digest.to_owned(),
                    audit: Arc::clone(&audit),
                    successes: Arc::default(),
                },
                DeliveryConfig {
                    schema: schema.to_owned(),
                    delivery_source: STORED_SOURCE.to_owned(),
                },
            )
        };

        let worker = service();
        assert_eq!(worker.deliver_once().await, Ok(DeliveryOutcome::Delivered));
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(
            *audit.lock().expect("audit lock"),
            vec![
                (
                    DeliveryAuditPhase::Attempt,
                    DeliveryAuditOutcome::AttemptStarted,
                    DeliveryAuditDisposition::Leased,
                ),
                (
                    DeliveryAuditPhase::Terminal,
                    DeliveryAuditOutcome::Delivered,
                    DeliveryAuditDisposition::Delivered,
                ),
            ]
        );
        // The stored payload was captured in January 2026 and expires a day
        // from now, so the claim read well under a quarter of its retention
        // left and warned.
        assert!(worker.dispatcher.store().backlog.has_warned());
    }

    /// Discard the stored pending delivery in `schema` while a deferred
    /// trigger runs `statement` at the discard's commit, and answer what the
    /// discard returned, its audit outcomes, and the delivery's state and
    /// generation after it.
    async fn discard_failing_at_commit(
        schema: &str,
        statement: &str,
    ) -> (
        Result<i64, DeliveryError>,
        Vec<DeliveryAuditOutcome>,
        (String, i64),
    ) {
        let url = std::env::var("HOOKS_TEST_DATABASE_URL")
            .expect("HOOKS_TEST_DATABASE_URL is required for the real PostgreSQL test");
        let client = stored_delivery(&url, schema).await;
        client
            .batch_execute(&format!(
                "CREATE FUNCTION {schema}.fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN {statement}; RETURN NULL; END $$;
                 CREATE CONSTRAINT TRIGGER fail_commit
                 AFTER UPDATE ON {schema}.registry_webhook_delivery_state
                 DEFERRABLE INITIALLY DEFERRED
                 FOR EACH ROW WHEN (NEW.state = 'expired')
                 EXECUTE FUNCTION {schema}.fail_commit();"
            ))
            .await
            .expect("install the commit failure");
        let event_id = Uuid::parse_str(STORED_EVENT_ID).expect("event id");
        let state = format!(
            "SELECT state, generation FROM {schema}.registry_webhook_delivery_state
              WHERE event_id = $1 AND compiled_delivery_id = $2"
        );
        let generation: i64 = client
            .query_one(&state, &[&event_id, &STORED_DELIVERY_ID])
            .await
            .expect("read the delivery")
            .get(1);
        let audit = Arc::new(Mutex::new(Vec::new()));
        let service = DeliveryService::new(
            RealDbSeams {
                budgets: Arc::default(),
                url,
                handler_digest: STORED_HANDLER_DIGEST.to_owned(),
                audit: Arc::clone(&audit),
                successes: Arc::default(),
            },
            DeliveryConfig {
                schema: schema.to_owned(),
                delivery_source: STORED_SOURCE.to_owned(),
            },
        );

        let discarded = service
            .discard(event_id, STORED_DELIVERY_ID, generation)
            .await;
        let outcomes = audit
            .lock()
            .expect("audit lock")
            .iter()
            .map(|(_, outcome, _)| *outcome)
            .collect();
        let row = client
            .query_one(&state, &[&event_id, &STORED_DELIVERY_ID])
            .await
            .expect("read the delivery again");
        (discarded, outcomes, (row.get(0), row.get(1)))
    }

    #[tokio::test]
    #[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
    async fn a_discard_whose_session_ended_at_its_commit_is_unfinished() {
        // The read after the failed commit finds the delivery unchanged,
        // which a commit made visible later would change.
        let (discarded, outcomes, row) = discard_failing_at_commit(
            "hooks_discard_session_ended_test",
            "PERFORM pg_terminate_backend(pg_backend_pid())",
        )
        .await;
        assert_eq!(discarded, Err(DeliveryError::Unavailable));
        assert_eq!(
            outcomes,
            vec![
                DeliveryAuditOutcome::DiscardRequested,
                DeliveryAuditOutcome::DiscardUnfinished,
            ]
        );
        assert_eq!(row, ("pending".to_owned(), 1));
    }

    #[tokio::test]
    #[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
    async fn a_discard_the_server_rolled_back_at_its_commit_is_refused() {
        let (discarded, outcomes, row) = discard_failing_at_commit(
            "hooks_discard_rolled_back_test",
            "RAISE EXCEPTION 'discard commit refused'",
        )
        .await;
        assert_eq!(discarded, Err(DeliveryError::Unavailable));
        assert_eq!(
            outcomes,
            vec![
                DeliveryAuditOutcome::DiscardRequested,
                DeliveryAuditOutcome::DiscardRefused,
            ]
        );
        assert_eq!(row, ("pending".to_owned(), 1));
    }
}
