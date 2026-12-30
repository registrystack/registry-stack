// SPDX-License-Identifier: Apache-2.0

//! The hook delivery tables over the generic dispatch core.
//!
//! `registry_webhook_delivery_state` is the job table, keyed by `event_id`
//! and `compiled_delivery_id`. The captured policy and payload live in the
//! delivery and outbox rows the statements below join; every lease, fence,
//! reap, retry, dead letter, expiry, and replay transition runs in
//! [`registry_platform_dispatch::postgres::Dispatcher`], and this store
//! supplies only what is hook-owned: the frozen policy decoding, the audit
//! mapping, the proposal and answer bookkeeping columns, and the retained
//! payload erasure.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use registry_platform_dispatch::postgres::{
    AttemptAudit, ClaimRefusal, Columns, Decoded, DispatchConnection, DispatchEvent, DispatchSql,
    DispatchStore, Disposition, ExpirySql, JobKey, JobState, LapsedJob, LeasedJob, ReplayAudit,
    ReplayOutcome, SelectSql, TargetAction, Transition, TransitionAudit, TransitionCode,
    TransitionOutcome,
};
use registry_platform_dispatch::{
    AttemptTimeoutBound, DispatchError, JobPolicy, RetrySchedule, SendOutcome, Sent,
    UncertainOutcome,
};
use tokio_postgres::{Row, Transaction};

use super::backlog::{BacklogExpiryGuard, PayloadHeadroom};
use super::binding::{BlockedBindings, CapturedBinding, CLAIM_PREDICATE};
use super::seams::{
    DeliveryAuditDisposition, DeliveryAuditOutcome, DeliveryAuditPhase, DeliveryAuditRecord,
    DeliveryError, DeliveryOperationalEvent, DeliverySeams, DeliveryTransitionCode,
    HookDestination, HookHandler, HookHandlerBinding, ProposalOutcome, ProposalReceiptRecovery,
};
use super::service::{
    bounded_delivery_id, bounded_text, proposal_columns, validate_captured_policy, AttemptResult,
    DeliveryFailureReason, ProposalColumns,
};
use crate::{delivery_schema, HookHandlerKind};

pub(super) const STATE_TABLE: &str = "registry_webhook_delivery_state";
pub(super) const ID_COLUMN: &str = "event_id";
pub(super) const PART_COLUMN: &str = "compiled_delivery_id";

/// The operator may replay only a dead-lettered delivery.
pub(super) const REPLAYABLE: &[JobState] = &[JobState::DeadLettered];
pub(super) const DEAD_LETTER_REASON_UNKNOWN: u8 = 0;
pub(super) const DEAD_LETTER_REASON_ABSENT: u8 = 1;
pub(super) const DEAD_LETTER_REASON_PRESENT: u8 = 2;

/// The captured attempt timeouts a hook delivery may carry.
pub(super) fn attempt_timeout_bound() -> AttemptTimeoutBound {
    AttemptTimeoutBound::new(Duration::from_millis(100), Duration::from_secs(10))
        .expect("the hook attempt-timeout bound is well formed")
}

/// The hook-owned halves of the core's statements.
pub(super) const DISPATCH_SQL: DispatchSql = DispatchSql {
    claim: SelectSql {
        columns: "delivery.deployed_attempt_timeout_ms,
                  delivery.deployed_maximum_attempts,
                  delivery.retry_delays_ms,
                  delivery.package_revision,
                  delivery.handler_kind,
                  GREATEST(EXTRACT(EPOCH FROM outbox.payload_expires_at
                                              - transaction_timestamp()), 0)::bigint,
                  GREATEST(EXTRACT(EPOCH FROM outbox.payload_expires_at
                                              - outbox.created_at), 0)::bigint,
                  delivery.compiled_delivery_id,
                  delivery.logical_destination_id,
                  delivery.destination_binding_digest",
        joins: "JOIN {schema}.registry_webhook_deliveries AS delivery
                  ON delivery.event_id = state.event_id
                 AND delivery.compiled_delivery_id = state.compiled_delivery_id
                JOIN {schema}.registry_outbox AS outbox
                  ON outbox.event_id = delivery.event_id",
        predicate: CLAIM_PREDICATE,
    },
    lapsed: SelectSql {
        columns: "delivery.deployed_attempt_timeout_ms,
                  delivery.deployed_maximum_attempts,
                  delivery.retry_delays_ms,
                  delivery.package_revision",
        joins: "JOIN {schema}.registry_webhook_deliveries AS delivery
                  ON delivery.event_id = state.event_id
                 AND delivery.compiled_delivery_id = state.compiled_delivery_id",
        predicate: "TRUE",
    },
    expiry: Some(ExpirySql {
        states: &[JobState::Pending, JobState::DeadLettered],
        select: SelectSql {
            columns: "delivery.package_revision",
            joins: "JOIN {schema}.registry_webhook_deliveries AS delivery
                      ON delivery.event_id = state.event_id
                     AND delivery.compiled_delivery_id = state.compiled_delivery_id
                    JOIN {schema}.registry_outbox AS outbox
                      ON outbox.event_id = delivery.event_id",
            predicate: "outbox.payload_expires_at <= transaction_timestamp()",
        },
        order_by: "outbox.payload_expires_at",
        lock_of: "state, outbox",
    }),
    target: SelectSql {
        columns: "delivery.operator_replay,
                  delivery.package_revision,
                  delivery.logical_destination_id,
                  delivery.destination_binding_digest,
                  delivery.handler_kind,
                  state.proposal_code,
                  delivery.deployed_attempt_timeout_ms,
                  delivery.deployed_maximum_attempts",
        joins: "JOIN {schema}.registry_webhook_deliveries AS delivery
                  ON delivery.event_id = state.event_id
                 AND delivery.compiled_delivery_id = state.compiled_delivery_id
                JOIN {schema}.registry_outbox AS outbox
                  ON outbox.event_id = delivery.event_id",
        predicate: "outbox.payload IS NOT NULL
                    AND outbox.payload_expires_at > transaction_timestamp()",
    },
};

impl From<DispatchError> for DeliveryError {
    fn from(_error: DispatchError) -> Self {
        Self::Unavailable
    }
}

impl From<DeliveryError> for DispatchError {
    fn from(_error: DeliveryError) -> Self {
        Self::Unavailable
    }
}

/// What a claim decodes for the send: the revision the row was captured
/// under and the handler kind it binds.
#[derive(Clone)]
pub(super) struct HookJob {
    pub(super) package_revision: String,
    pub(super) handler_kind: HookHandlerKind,
}

/// What a recovery, expiry, or replay row decodes for its audit.
#[derive(Clone)]
pub(super) struct HookRecord {
    package_revision: String,
}

/// The dispatch store over one product's delivery seams.
pub(super) struct HookStore<S: DeliverySeams> {
    pub(super) seams: S,
    pub(super) schema: String,
    pub(super) dead_letter_reason_column: AtomicU8,
    /// The transaction-local setting the claim statements read, when this
    /// service claims only part of the due work.
    pub(super) claim_scope: Option<(&'static str, String)>,
    pub(super) backlog: BacklogExpiryGuard,
    pub(super) blocked: BlockedBindings,
}

impl<S: DeliverySeams> HookStore<S> {
    /// Check the product's identity and scope one delivery transaction.
    async fn prepare_transaction(
        &self,
        transaction: &Transaction<'_>,
    ) -> Result<(), DispatchError> {
        self.seams.verify_transaction(transaction).await?;
        if let Some((setting, value)) = &self.claim_scope {
            // The scope is transaction-local and bound as data. Every claim
            // and expired-lease recovery uses it after the product preflight.
            transaction
                .query_one("SELECT set_config($1, $2, true)", &[setting, value])
                .await?;
        }
        if let Some(blocked) = self.blocked.as_setting() {
            transaction
                .query_one(
                    "SELECT set_config('registry_hooks.blocked_bindings', $1, true)",
                    &[&blocked],
                )
                .await?;
        }
        Ok(())
    }

    /// The reason column of a delivery that goes back to waiting. A waiting
    /// row shares the column with a dead letter, and the row's state says
    /// which of the two the reason belongs to.
    fn last_failure_columns(&self, reason: Option<DeliveryFailureReason>) -> Columns {
        if !self.seams.keeps_last_failure_reason()
            || self.dead_letter_reason_column.load(Ordering::Relaxed) != DEAD_LETTER_REASON_PRESENT
        {
            return Columns::new();
        }
        Columns::new().set(
            "dead_letter_reason",
            reason.map(|reason| reason.as_str().to_owned()),
        )
    }

    fn sql(&self, template: &str) -> String {
        delivery_schema::render(&self.schema, template)
    }
}

/// Whether the binding a retained row was written against is still the
/// active one: for the `url` kind that is the activated destination, which
/// decides through [`HookDestination::accepts`], and for a local kind it is
/// the reviewed program the deployed package holds under the same digest.
pub(super) fn binding_is_activated<S: DeliverySeams>(
    seams: &S,
    captured: &CapturedBinding<'_>,
) -> bool {
    match captured.handler_kind {
        Some(HookHandlerKind::Url) => captured
            .logical_destination_id
            .and_then(|id| seams.destination(id))
            .is_some_and(|destination| destination.accepts(captured)),
        Some(kind @ HookHandlerKind::Rhai) => {
            captured.logical_destination_id.is_none()
                && seams
                    .handler(HookHandlerBinding {
                        kind,
                        compiled_delivery_id: captured.compiled_delivery_id,
                        package_revision: captured.package_revision,
                        handler_digest: captured.binding_digest,
                    })
                    .is_some_and(|handler| handler.handler_digest() == captured.binding_digest)
        }
        None => false,
    }
}

// Only a consistent terminal decision can use the product's completion
// preflight. Transient, uncertain, non-proposal and local outcomes keep the
// ordinary identity fence, even if detail incorrectly carries a proposal.
fn settled_url_proposal(
    handler_kind: HookHandlerKind,
    sent: &Sent<AttemptResult>,
) -> Option<&ProposalOutcome> {
    if handler_kind != HookHandlerKind::Url {
        return None;
    }
    let outcome = sent.detail.proposal.as_ref()?;
    match (&sent.outcome, outcome) {
        (
            SendOutcome::Accepted { .. },
            ProposalOutcome::Applied { .. } | ProposalOutcome::Refused { .. },
        )
        | (SendOutcome::Permanent { .. }, ProposalOutcome::DeadLettered { .. }) => Some(outcome),
        _ => None,
    }
}

/// The captured frozen profile as the core's policy. Hook delivery retries
/// every failure, including a lapsed lease, and never expires a retry early:
/// payload expiry is its own transition.
fn captured_policy(
    deployed_attempt_timeout_ms: i64,
    deployed_maximum_attempts: i16,
    retry_delays_ms: Vec<i64>,
) -> Result<JobPolicy, DeliveryError> {
    Ok(JobPolicy {
        attempt_timeout: Duration::from_millis(
            u64::try_from(deployed_attempt_timeout_ms).map_err(|_| DeliveryError::Unavailable)?,
        ),
        maximum_attempts: deployed_maximum_attempts,
        retry: RetrySchedule::Frozen {
            delays_ms: retry_delays_ms,
        },
        on_uncertain: UncertainOutcome::Retry,
        expires_at: None,
    })
}

/// The captured policy columns, validated exactly as the delivery tables
/// bound them.
fn decode_policy(row: &Row, first: usize) -> Result<JobPolicy, DeliveryError> {
    let deployed_attempt_timeout_ms = row.try_get::<_, i64>(first)?;
    let deployed_maximum_attempts = row.try_get::<_, i16>(first + 1)?;
    let retry_delays_ms = row.try_get::<_, Vec<i64>>(first + 2)?;
    validate_captured_policy(
        deployed_attempt_timeout_ms,
        deployed_maximum_attempts,
        &retry_delays_ms,
    )?;
    captured_policy(
        deployed_attempt_timeout_ms,
        deployed_maximum_attempts,
        retry_delays_ms,
    )
}

const fn audit_disposition(
    disposition: Disposition,
) -> Result<DeliveryAuditDisposition, DispatchError> {
    match disposition {
        Disposition::Leased => Ok(DeliveryAuditDisposition::Leased),
        Disposition::Delivered => Ok(DeliveryAuditDisposition::Delivered),
        Disposition::RetryPending => Ok(DeliveryAuditDisposition::RetryPending),
        Disposition::DeadLettered => Ok(DeliveryAuditDisposition::DeadLettered),
        Disposition::Expired => Ok(DeliveryAuditDisposition::Expired),
        Disposition::ReplayPending => Ok(DeliveryAuditDisposition::ReplayPending),
        // A failed lease/finalize COMMIT whose fate cannot be read claims no
        // database state through the neutral unknown disposition.
        Disposition::Unknown => Ok(DeliveryAuditDisposition::Unknown),
        // Hook delivery cancels nothing.
        Disposition::Cancelled => Err(DispatchError::Unavailable),
    }
}

const fn transition_code(code: TransitionCode) -> DeliveryTransitionCode {
    match code {
        TransitionCode::ClaimIdentityRefused => DeliveryTransitionCode::ClaimIdentityRefused,
        TransitionCode::ClaimRecoveryFailed => DeliveryTransitionCode::ClaimRecoveryFailed,
        TransitionCode::ClaimSelectFailed => DeliveryTransitionCode::ClaimSelectFailed,
        TransitionCode::ClaimPolicyRefused => DeliveryTransitionCode::ClaimPolicyRefused,
        TransitionCode::ClaimUpdateFailed => DeliveryTransitionCode::ClaimUpdateFailed,
        TransitionCode::ClaimAuditFailed => DeliveryTransitionCode::ClaimAuditFailed,
        TransitionCode::ClaimCommitFailed => DeliveryTransitionCode::ClaimCommitFailed,
    }
}

/// The proposal bookkeeping columns as owned extra columns of one terminal
/// transition.
fn with_proposal_columns(columns: Columns, proposal: &ProposalColumns<'_>) -> Columns {
    columns
        .set(
            "proposal_disposition",
            proposal.disposition.map(str::to_owned),
        )
        .set("proposal_resulting_revision", proposal.resulting_revision)
        .set("proposal_code", proposal.code.map(str::to_owned))
        .set("proposal_summary", proposal.summary.map(str::to_owned))
}

#[async_trait]
impl<S: DeliverySeams> DispatchStore for HookStore<S> {
    type Job = HookJob;
    type Record = HookRecord;
    type Detail = AttemptResult;
    type Context = ();

    fn capture_context(&self) -> Self::Context {}

    async fn connection(&self) -> Result<DispatchConnection, DispatchError> {
        Ok(self.seams.connection().await?)
    }

    async fn verify_transaction(&self, transaction: &Transaction<'_>) -> Result<(), DispatchError> {
        self.prepare_transaction(transaction).await?;
        // Before the maintenance sweep and the claim select anything. The
        // finish path does not run this: it settles one leased row.
        self.seams.retire_obsolete_events(transaction).await?;
        Ok(())
    }

    async fn verify_finish_transaction(
        &self,
        transaction: &Transaction<'_>,
        job: &LeasedJob<HookJob>,
        sent: &Sent<AttemptResult>,
    ) -> Result<(), DispatchError> {
        if let Some(outcome) = settled_url_proposal(job.job.handler_kind, sent) {
            self.seams
                .verify_proposal_completion(transaction, outcome)
                .await?;
            return Ok(());
        }
        self.prepare_transaction(transaction).await
    }

    fn claim_record(&self, job: &HookJob) -> HookRecord {
        HookRecord {
            package_revision: job.package_revision.clone(),
        }
    }

    fn decode_claim(&self, row: &Row, first: usize) -> Result<Decoded<HookJob>, ClaimRefusal> {
        let deployed_attempt_timeout_ms = row
            .try_get::<_, i64>(first)
            .map_err(|_| ClaimRefusal::Unavailable)?;
        let deployed_maximum_attempts = row
            .try_get::<_, i16>(first + 1)
            .map_err(|_| ClaimRefusal::Unavailable)?;
        let retry_delays_ms = row
            .try_get::<_, Vec<i64>>(first + 2)
            .map_err(|_| ClaimRefusal::Unavailable)?;
        let package_revision =
            bounded_text(row, first + 3, 256).map_err(|_| ClaimRefusal::Unavailable)?;
        let Some(handler_kind) = bounded_text(row, first + 4, 8)
            .ok()
            .and_then(|kind| HookHandlerKind::from_spelling(&kind))
        else {
            return Err(ClaimRefusal::PolicyRefused);
        };
        validate_captured_policy(
            deployed_attempt_timeout_ms,
            deployed_maximum_attempts,
            &retry_delays_ms,
        )
        .map_err(|_| ClaimRefusal::PolicyRefused)?;
        let policy = captured_policy(
            deployed_attempt_timeout_ms,
            deployed_maximum_attempts,
            retry_delays_ms,
        )
        .map_err(|_| ClaimRefusal::PolicyRefused)?;
        if handler_kind == HookHandlerKind::Url {
            let compiled_delivery_id =
                bounded_delivery_id(row, first + 7).map_err(|_| ClaimRefusal::Unavailable)?;
            let logical_destination_id = row
                .try_get::<_, Option<String>>(first + 8)
                .map_err(|_| ClaimRefusal::Unavailable)?;
            let binding_digest =
                bounded_text(row, first + 9, 71).map_err(|_| ClaimRefusal::Unavailable)?;
            let captured = CapturedBinding {
                handler_kind: Some(handler_kind),
                logical_destination_id: logical_destination_id.as_deref(),
                compiled_delivery_id: &compiled_delivery_id,
                package_revision: &package_revision,
                binding_digest: &binding_digest,
                attempt_timeout_ms: deployed_attempt_timeout_ms,
                maximum_attempts: deployed_maximum_attempts,
            };
            // Refused before the lease: the claim rolls back, and the next
            // one passes over every delivery captured under this binding.
            if !binding_is_activated(&self.seams, &captured) {
                self.blocked.refuse(&captured);
                return Err(ClaimRefusal::Unavailable);
            }
        }
        // The headroom only informs a warning, so a row that cannot report
        // it is still delivered.
        if let (Ok(remaining_seconds), Ok(retention_seconds)) = (
            row.try_get::<_, i64>(first + 5),
            row.try_get::<_, i64>(first + 6),
        ) {
            self.backlog.check(PayloadHeadroom {
                remaining_seconds,
                retention_seconds,
            });
        }
        Ok(Decoded {
            policy,
            job: HookJob {
                package_revision,
                handler_kind,
            },
        })
    }

    fn decode_lapsed(&self, row: &Row, first: usize) -> Result<Decoded<HookRecord>, DispatchError> {
        let policy = decode_policy(row, first)?;
        let package_revision = bounded_text(row, first + 3, 256)?;
        Ok(Decoded {
            policy,
            job: HookRecord { package_revision },
        })
    }

    fn decode_expired(&self, row: &Row, first: usize) -> Result<HookRecord, DispatchError> {
        Ok(HookRecord {
            package_revision: bounded_text(row, first, 256)?,
        })
    }

    fn decode_target(
        &self,
        row: &Row,
        first: usize,
        key: &JobKey,
        action: TargetAction,
    ) -> Result<Option<HookRecord>, DispatchError> {
        if action != TargetAction::Replay {
            return Ok(None);
        }
        let operator_replay = row.try_get::<_, bool>(first)?;
        let package_revision = bounded_text(row, first + 1, 256)?;
        let logical_destination_id = row
            .try_get::<_, Option<String>>(first + 2)?
            .filter(|id| id.len() <= 64);
        let destination_binding_digest = bounded_text(row, first + 3, 71)?;
        let handler_kind = bounded_text(row, first + 4, 8)
            .ok()
            .and_then(|kind| HookHandlerKind::from_spelling(&kind));
        // The binding a replay re-opens must still be the one the row was
        // written against.
        let binding_activated = binding_is_activated(
            &self.seams,
            &CapturedBinding {
                handler_kind,
                logical_destination_id: logical_destination_id.as_deref(),
                compiled_delivery_id: key.part(),
                package_revision: &package_revision,
                binding_digest: &destination_binding_digest,
                attempt_timeout_ms: row.try_get(first + 6)?,
                maximum_attempts: row.try_get(first + 7)?,
            },
        );
        let proposal_code = row.try_get::<_, Option<String>>(first + 5)?;
        Ok((operator_replay
            && binding_activated
            && self.seams.proposal_replay_allowed(proposal_code.as_deref()))
        .then_some(HookRecord { package_revision }))
    }

    async fn record_attempt_audit(
        &self,
        job: &LeasedJob<HookJob>,
        audit: AttemptAudit<'_, AttemptResult>,
        _context: &(),
    ) -> Result<(), DispatchError> {
        let (phase, outcome, disposition) = match audit {
            AttemptAudit::Started => (
                DeliveryAuditPhase::Attempt,
                DeliveryAuditOutcome::AttemptStarted,
                DeliveryAuditDisposition::Leased,
            ),
            AttemptAudit::Finished { sent, disposition } => (
                DeliveryAuditPhase::Terminal,
                sent.detail.outcome,
                audit_disposition(disposition)?,
            ),
            AttemptAudit::Interrupted { disposition } => (
                DeliveryAuditPhase::Terminal,
                DeliveryAuditOutcome::WorkerInterrupted,
                audit_disposition(disposition)?,
            ),
        };
        Ok(self
            .seams
            .record_audit(DeliveryAuditRecord {
                event_id: job.key.id(),
                compiled_delivery_id: job.key.part(),
                package_revision: &job.job.package_revision,
                generation: job.generation,
                attempt: job.attempt,
                phase,
                outcome,
                disposition,
            })
            .await?)
    }

    async fn record_transition_audit(
        &self,
        audit: &TransitionAudit<HookRecord>,
        outcome: TransitionOutcome,
        _context: &(),
    ) -> Result<(), DispatchError> {
        if outcome != TransitionOutcome::Committed {
            return Ok(());
        }
        let (phase, outcome) = match audit.transition {
            Transition::LeaseLapsed(_) => (
                DeliveryAuditPhase::Terminal,
                DeliveryAuditOutcome::WorkerInterrupted,
            ),
            Transition::Expired { .. } => (
                DeliveryAuditPhase::Terminal,
                DeliveryAuditOutcome::PayloadExpired,
            ),
            Transition::Cancelled => return Err(DispatchError::Unavailable),
        };
        Ok(self
            .seams
            .record_audit(DeliveryAuditRecord {
                event_id: audit.key.id(),
                compiled_delivery_id: audit.key.part(),
                package_revision: &audit.record.package_revision,
                generation: audit.generation,
                attempt: audit.attempt,
                phase,
                outcome,
                disposition: audit_disposition(audit.transition.disposition())?,
            })
            .await?)
    }

    async fn record_replay_audit(
        &self,
        audit: &ReplayAudit<HookRecord>,
        _context: &(),
    ) -> Result<(), DispatchError> {
        let (outcome, disposition) = match audit.outcome {
            ReplayOutcome::Requested => (
                DeliveryAuditOutcome::ReplayRequested,
                DeliveryAuditDisposition::ReplayPending,
            ),
            ReplayOutcome::Committed => (
                DeliveryAuditOutcome::ReplayCommitted,
                DeliveryAuditDisposition::ReplayPending,
            ),
            ReplayOutcome::Refused => (
                DeliveryAuditOutcome::ReplayRefused,
                DeliveryAuditDisposition::DeadLettered,
            ),
            ReplayOutcome::Unfinished => (
                DeliveryAuditOutcome::ReplayUnfinished,
                DeliveryAuditDisposition::ReplayPending,
            ),
        };
        Ok(self
            .seams
            .record_audit(DeliveryAuditRecord {
                event_id: audit.key.id(),
                compiled_delivery_id: audit.key.part(),
                package_revision: &audit.record.package_revision,
                generation: audit.generation,
                attempt: 0,
                phase: DeliveryAuditPhase::Replay,
                outcome,
                disposition,
            })
            .await?)
    }

    fn operational_event(&self, event: DispatchEvent) {
        self.seams.operational_event(match event {
            DispatchEvent::IterationFailed => DeliveryOperationalEvent::IterationFailed,
            DispatchEvent::TransitionFailed(code) => {
                DeliveryOperationalEvent::TransitionFailed(transition_code(code))
            }
            // The hook operational vocabulary reports failures only; an
            // expiry is recorded by its delivery audit.
            DispatchEvent::JobExpired => return,
            // The hook store never quarantines, so the core never reports
            // one: a refused hook row fails its claim instead.
            DispatchEvent::JobQuarantined(_) => return,
        });
    }

    async fn lapsed_columns(
        &self,
        transaction: &Transaction<'_>,
        lapsed: &LapsedJob<HookRecord>,
        disposition: Disposition,
    ) -> Result<Columns, DispatchError> {
        if disposition != Disposition::DeadLettered {
            return Ok(self.last_failure_columns(Some(DeliveryFailureReason::WorkerInterrupted)));
        }
        // The final worker may have committed a proposal before dying or
        // losing its lease. Recover under the same delivery-scoped boundary
        // before the reaper makes that row terminal; otherwise this direct
        // dead-letter path would hide the committed application behind an
        // all-null proposal disposition.
        let proposal = self
            .seams
            .recover_proposal_receipt_in_transaction(
                transaction,
                ProposalReceiptRecovery {
                    event_id: lapsed.key.id(),
                    compiled_delivery_id: lapsed.key.part(),
                },
            )
            .await?;
        let columns = proposal_columns("dead-lettered", proposal.as_ref())?;
        let mut retained = Columns::new();
        if self.dead_letter_reason_column.load(Ordering::Relaxed) == DEAD_LETTER_REASON_PRESENT {
            retained = retained.set(
                "dead_letter_reason",
                Some(DeliveryFailureReason::WorkerInterrupted.as_str().to_owned()),
            );
        }
        Ok(with_proposal_columns(retained, &columns))
    }

    fn finished_columns(
        &self,
        _job: &LeasedJob<HookJob>,
        sent: &Sent<AttemptResult>,
        disposition: Disposition,
    ) -> Result<Columns, DispatchError> {
        // The raw answer is erased when delivery becomes terminal: the row
        // retains the digest, disposition, code, and bounded summary, never
        // the answer bytes, so nothing delivered stays readable as a payload.
        let (state, message_digest) = match disposition {
            Disposition::Delivered => (
                "delivered",
                sent.detail
                    .answer
                    .as_ref()
                    .map(|answer| answer.digest.to_vec()),
            ),
            Disposition::DeadLettered => ("dead-lettered", None),
            Disposition::RetryPending => {
                return Ok(self.last_failure_columns(sent.detail.failure_reason))
            }
            _ => return Err(DispatchError::Unavailable),
        };
        let columns = proposal_columns(state, sent.detail.proposal.as_ref())?;
        let mut retained = Columns::new()
            .set("handler_message", None::<Vec<u8>>)
            .set("handler_message_digest", message_digest);
        if self.dead_letter_reason_column.load(Ordering::Relaxed) == DEAD_LETTER_REASON_PRESENT {
            retained = retained.set(
                "dead_letter_reason",
                (disposition == Disposition::DeadLettered)
                    .then(|| {
                        sent.detail
                            .failure_reason
                            .map(DeliveryFailureReason::as_str)
                    })
                    .flatten()
                    .map(str::to_owned),
            );
        }
        Ok(with_proposal_columns(retained, &columns))
    }

    async fn after_finished(
        &self,
        transaction: &Transaction<'_>,
        job: &LeasedJob<HookJob>,
        disposition: Disposition,
    ) -> Result<(), DispatchError> {
        if disposition != Disposition::Delivered {
            return Ok(());
        }
        // Serialize every terminal sibling on the shared outbox row. The
        // following statement then gets a fresh READ COMMITTED snapshot, so
        // the last sibling to finish observes earlier terminal commits and
        // erases the envelope exactly once.
        transaction
            .query_opt(
                &self.sql(
                    "SELECT outbox_id
                       FROM {schema}.registry_outbox
                      WHERE event_id = $1
                      FOR UPDATE",
                ),
                &[&job.key.id()],
            )
            .await?
            .ok_or(DispatchError::Unavailable)?;
        let erased = transaction
            .execute(
                &self.sql(
                    "UPDATE {schema}.registry_outbox
                        SET payload = NULL
                      WHERE event_id = $1
                        AND payload IS NOT NULL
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
                &[&job.key.id(), &job.key.part()],
            )
            .await?;
        if erased > 1 {
            return Err(DispatchError::Unavailable);
        }
        Ok(())
    }

    async fn after_expired(
        &self,
        transaction: &Transaction<'_>,
        key: &JobKey,
        _record: &HookRecord,
    ) -> Result<(), DispatchError> {
        let payload_changed = transaction
            .execute(
                &self.sql(
                    "UPDATE {schema}.registry_outbox
                    SET payload = NULL
                  WHERE event_id = $1
                    AND payload IS NOT NULL
                    AND payload_expires_at <= transaction_timestamp()",
                ),
                &[&key.id()],
            )
            .await?;
        // Another sibling or product erasure may already have removed the
        // shared payload. Each delivery still needs its own expiry and audit.
        if payload_changed > 1 {
            return Err(DispatchError::Unavailable);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::seams::{ProposalCode, ProposalSummary};
    use super::*;
    use registry_platform_dispatch::FailureCode;

    #[test]
    fn only_consistent_terminal_url_proposals_use_completion_verification() {
        let outcomes = [
            SendOutcome::Accepted {
                receiver_reference: None,
            },
            SendOutcome::Permanent {
                code: FailureCode::new("proposal-refused").unwrap(),
            },
            SendOutcome::Transient { retry_after: None },
            SendOutcome::MaybeSent,
        ];
        let proposals = [
            None,
            Some(ProposalOutcome::Applied {
                resulting_revision: 1,
            }),
            Some(ProposalOutcome::Refused {
                code: ProposalCode::new("test.refused".to_owned()).unwrap(),
                summary: ProposalSummary::new("The proposal was refused.".to_owned()).unwrap(),
            }),
            Some(ProposalOutcome::DeadLettered {
                code: ProposalCode::new("test.dead_lettered".to_owned()).unwrap(),
                summary: ProposalSummary::new("The proposal cannot be applied.".to_owned())
                    .unwrap(),
            }),
        ];
        // Rows are transport outcomes, columns are no proposal, applied,
        // refused, and dead-lettered. Inconsistent pairs stay fail-closed.
        let allowed = [
            [false, true, true, false],
            [false, false, false, true],
            [false; 4],
            [false; 4],
        ];
        for kind in HookHandlerKind::ALL {
            for (send_index, outcome) in outcomes.iter().enumerate() {
                for (proposal_index, proposal) in proposals.iter().enumerate() {
                    let mut detail = AttemptResult::from(DeliveryAuditOutcome::Delivered);
                    detail.proposal = proposal.clone();
                    let sent = Sent {
                        outcome: outcome.clone(),
                        detail,
                    };
                    assert_eq!(
                        settled_url_proposal(kind, &sent).is_some(),
                        kind == HookHandlerKind::Url && allowed[send_index][proposal_index],
                        "kind: {kind:?}; send: {outcome:?}; proposal: {proposal:?}"
                    );
                }
            }
        }
    }
}
