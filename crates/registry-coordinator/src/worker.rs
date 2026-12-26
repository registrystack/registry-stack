// SPDX-License-Identifier: Apache-2.0
//! One bounded step per tick, with leases and checkpoints owned by Dispatch.

use crate::{
    brake::{Asks, Reply},
    contracts::CompletionContract,
    definition::{CallAs, CompletionKind, Definition, Step, DEFINITION_REFUSED, MANDATE_NOT_HELD},
    kept::in_lane,
    metrics::StepAttempt,
    protocol::{
        AdapterSet, AttemptCaller, CallOutcome, CallRequest, CompletionObservation, ReadyCall,
        RepeatWindow, SubmitFailure,
    },
    store::{
        Detail, FrozenCommand, Job, RunSnapshot, Store, NOTICE_UNCONFIRMED, RESULT_EXPIRED,
        RETRY_MAXIMUM_DELAY, WAIT_READ_SPACING_SECONDS,
    },
    CoordinatorError, Result,
};
use async_trait::async_trait;
use registry_platform_dispatch::postgres::{
    DispatchOutcome, DispatchTransport, Fence, LeasedJob, LEASE_FINALIZATION_ALLOWANCE,
};
use registry_platform_dispatch::{
    Backoff, DispatchError, FailureCode, Jitter, JobPolicy, RetrySchedule, SendOutcome, Sent,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, SystemTime},
};

pub struct Worker {
    store: Arc<Store>,
    adapters: Arc<dyn AdapterSet>,
}
impl Worker {
    pub fn new(store: Arc<Store>, adapters: Arc<dyn AdapterSet>) -> Self {
        Self { store, adapters }
    }
    pub async fn tick(&self) -> Result<bool> {
        self.store.may_claim()?;
        let result = self
            .store
            .dispatcher()?
            .dispatch_once(self)
            .await
            .map_err(|_| {
                CoordinatorError::new(
                    "worker-unavailable",
                    "the durable worker could not complete this tick",
                )
            })?;
        Ok(result != DispatchOutcome::Idle)
    }
}
/// What an attempt asked of its service, for the brake. A clear answer from
/// before the send proves nothing about the work itself.
fn asked_for(request: &CallRequest, reply: Option<Reply>, went_out: bool) -> Asks {
    if went_out || reply != Some(Reply::Clear) {
        request.operation.asks()
    } else {
        Asks::Read
    }
}
fn accepted(detail: Detail) -> Sent<Detail> {
    Sent {
        outcome: SendOutcome::Accepted {
            receiver_reference: None,
        },
        detail,
    }
}
fn failed(code: &'static str, uncertain: bool) -> Sent<Detail> {
    Sent {
        outcome: if uncertain {
            SendOutcome::MaybeSent
        } else {
            SendOutcome::Permanent {
                code: FailureCode::new(code).expect("static bounded code"),
            }
        },
        detail: Detail::failure(code, uncertain),
    }
}
/// Only reviewed categories may become persisted operator diagnostics.
fn safe_code(code: &str, fallback: &'static str) -> &'static str {
    match code {
        "credential-unavailable" => "credential-unavailable",
        "credential-configuration" => "credential-configuration",
        "credential-refused" => "credential-refused",
        "product-forbidden" => "product-forbidden",
        "product-not-found" => "product-not-found",
        "product-refused" => "product-refused",
        "invalid-command" => "invalid-command",
        "invalid-response" => "invalid-response",
        "transport-unavailable" => "transport-unavailable",
        "transport-uncertain" => "transport-uncertain",
        "rate-limited" => "rate-limited",
        "operation-unbound" => "operation-unbound",
        "attempt-timeout" => "attempt-timeout",
        "protected-state-invalid" => "protected-state-invalid",
        _ => crate::operations::failure_code(code).unwrap_or(fallback),
    }
}

fn advance(next: String, output: Option<Value>) -> Detail {
    Detail {
        next: Some(next),
        output,
        outcome: None,
        failure_code: None,
        failure_path: None,
        routed_failure: false,
        service_deadline_routed: false,
        uncertain: false,
        recovery_hold: false,
        observation_pause_seconds: None,
        opening_interval: None,
        receipt_expired: false,
        completed_without_effect: false,
        draft_accepted: false,
        marked_not_sent: None,
        revision_read: None,
        recheck_seconds: None,
        follow: None,
        hold_detail: None,
        result_of: None,
    }
}

fn deadline_route(target: &str) -> Detail {
    Detail {
        service_deadline_routed: true,
        ..advance(target.to_owned(), None)
    }
}

/// The receiver refused the command, and an earlier attempt got no clear answer.
/// The refusal does not say what the earlier attempt did, and as long as nothing
/// changed there, the same command gets the same answer. A person looks at the
/// receiver and ends the run.
const REFUSED_AFTER_DOUBT: &str = "refused-after-doubt";

/// The reasons that hold a review request or a BReg command until a person puts
/// them right.
fn person_hold(code: &str) -> Option<&'static str> {
    use crate::own_work::{
        CASEWORK_CONTRACT_DIFFERS, CASEWORK_TOO_OLD, OFFICE_POLICY_CHANGED, QUESTION_CHANGED,
        REVIEW_POLICY_DIFFERS,
    };
    [
        OFFICE_POLICY_CHANGED,
        QUESTION_CHANGED,
        RESULT_EXPIRED,
        CASEWORK_TOO_OLD,
        CASEWORK_CONTRACT_DIFFERS,
        REVIEW_POLICY_DIFFERS,
    ]
    .into_iter()
    .chain(crate::breg_action::REGISTER_HOLDS)
    .find(|reason| *reason == code)
}

/// Whether this refusal proves that the receiver holds no open request of this
/// run. `QUESTION_CHANGED` says why.
fn nothing_open(code: &str) -> bool {
    code == crate::own_work::QUESTION_CHANGED
}

fn call_result(
    result: CallOutcome,
    next: &str,
    on_declared_refusal: Option<&str>,
    uncertain: bool,
) -> Sent<Detail> {
    call_result_with_failure(
        result,
        CallAs::Service,
        next,
        None,
        on_declared_refusal,
        uncertain,
        false,
    )
}

fn preparation_failure(
    result: CallOutcome,
    call_as: CallAs,
    next: &str,
    on_declared_refusal: Option<&str>,
    uncertain: bool,
) -> Sent<Detail> {
    // A party's mandate can already be refused while reading target conditions.
    // No other preparation failure takes an authored route.
    let route = match (call_as, &result) {
        (CallAs::Party, CallOutcome::DeclaredRefusal(refusal))
            if refusal.refusal_code() == MANDATE_NOT_HELD =>
        {
            on_declared_refusal
        }
        _ => None,
    };
    call_result_with_failure(result, call_as, next, None, route, uncertain, false)
}

fn call_result_with_failure(
    result: CallOutcome,
    call_as: CallAs,
    next: &str,
    on_failure: Option<&str>,
    on_declared_refusal: Option<&str>,
    uncertain: bool,
    exhausted: bool,
) -> Sent<Detail> {
    let draft_accepted = matches!(result, CallOutcome::SubmitFailed(_));
    let mut sent = match result {
        CallOutcome::Success(value) => accepted(advance(next.to_owned(), Some(value))),
        CallOutcome::Retryable { code, .. } if !uncertain && exhausted && on_failure.is_some() => {
            let Some(category) = availability_failure(&code) else {
                return failed(safe_code(&code, "remote-retryable"), false);
            };
            let mut detail = advance(on_failure.expect("checked above").to_owned(), None);
            detail.failure_code = Some(category);
            detail.routed_failure = true;
            accepted(detail)
        }
        CallOutcome::Retryable { code, retry_after }
        | CallOutcome::SubmitFailed(SubmitFailure::Retryable { code, retry_after })
            if !uncertain =>
        {
            Sent {
                outcome: SendOutcome::Transient { retry_after },
                detail: Detail::failure(safe_code(&code, "remote-retryable"), false),
            }
        }
        CallOutcome::Retryable { code, .. }
        | CallOutcome::SubmitFailed(SubmitFailure::Retryable { code, .. }) => {
            failed(safe_code(&code, "remote-retryable"), true)
        }
        // The retry is automatic, and the attempt stays uncertain so that an
        // expiry before a later attempt settles it holds the run.
        CallOutcome::UncertainRetryable { code, retry_after } => Sent {
            outcome: SendOutcome::Transient { retry_after },
            detail: Detail::failure(safe_code(&code, "remote-uncertain"), true),
        },
        CallOutcome::Refused { code } if code == "evidence-unavailable" => {
            held("evidence-unavailable")
        }
        // Two records in force on one date is a fault in the register, not in
        // the run. Retrying cannot clear it and failing the run would hide it,
        // so the run is held for a person to correct the register.
        CallOutcome::Refused { code } if code == crate::read_in_force::IN_FORCE_AMBIGUOUS => {
            held(crate::read_in_force::IN_FORCE_AMBIGUOUS)
        }
        // A person can put right why Casework refused this request, or decide
        // about a command that the register does not take. An earlier attempt
        // may still have arrived, so an unknown effect stays unknown, unless
        // the reason proves that this run has no open request. After an expired
        // result, only a person can find out how the request ended.
        CallOutcome::Refused { code } if person_hold(&code).is_some() => {
            let reason = person_hold(&code).expect("checked above");
            let mut sent = failed(reason, uncertain && !nothing_open(reason));
            sent.detail.recovery_hold = true;
            sent
        }
        CallOutcome::InForceAmbiguous(detail) => {
            let mut sent = held(crate::read_in_force::IN_FORCE_AMBIGUOUS);
            sent.detail.hold_detail = Some(detail);
            sent
        }
        CallOutcome::Refused { code }
        | CallOutcome::SubmitFailed(SubmitFailure::Refused { code })
            if uncertain && code == "product-refused" =>
        {
            failed(REFUSED_AFTER_DOUBT, true)
        }
        CallOutcome::Refused { code }
        | CallOutcome::SubmitFailed(SubmitFailure::Refused { code }) => {
            failed(safe_code(&code, "remote-refused"), uncertain)
        }
        CallOutcome::DeclaredRefusal(refusal)
        | CallOutcome::SubmitFailed(SubmitFailure::DeclaredRefusal(refusal)) => {
            if uncertain {
                failed(REFUSED_AFTER_DOUBT, true)
            } else if let Some(step) = on_declared_refusal {
                match serde_json::to_value(refusal) {
                    Ok(output) => {
                        let mut detail = advance(step.to_owned(), Some(output));
                        detail.completed_without_effect = !draft_accepted;
                        accepted(detail)
                    }
                    Err(_) => failed("invalid-response", false),
                }
            } else if call_as == CallAs::Party && refusal.refusal_code() == MANDATE_NOT_HELD {
                failed(MANDATE_NOT_HELD, false)
            } else {
                failed("product-refused", false)
            }
        }
        CallOutcome::Uncertain { code } => failed(safe_code(&code, "remote-uncertain"), true),
        CallOutcome::ReceiptExpired => {
            let mut sent = failed("receipt-expired", true);
            sent.detail.receipt_expired = true;
            sent
        }
    };
    sent.detail.draft_accepted = draft_accepted;
    sent
}

/// A blocked submitted Proposal read holds immediately in attention rather than
/// failing or advancing to a wait. Scoped strictly to `breg.read-proposal/v1`
/// dispatch so preparation or unrelated operations carrying a refusal cannot
/// enter a blocked-Proposal hold.
fn read_proposal_blocked_hold(
    operation: crate::protocol::Operation,
    result: &CallOutcome,
    uncertain: bool,
) -> Option<Sent<Detail>> {
    if operation != crate::protocol::Operation::ReadProposal {
        return None;
    }
    let CallOutcome::Refused { code } = result else {
        return None;
    };
    let hold = crate::breg_proposal::blocked_hold_code(code)?;
    Some(if uncertain {
        failed(hold, true)
    } else {
        held(hold)
    })
}

/// Definite, effect-free availability categories that an authored failure
/// edge may handle after the ordinary retry policy is exhausted. Credential,
/// configuration, authorization, preparation, binding and protocol failures
/// are deliberately absent.
pub(crate) fn availability_failure(code: &str) -> Option<&'static str> {
    match code {
        "transport-unavailable" => Some("transport-unavailable"),
        "rate-limited" => Some("rate-limited"),
        "attempt-timeout" => Some("attempt-timeout"),
        "external-unavailable" => Some("external-unavailable"),
        "external-rate-limited" => Some("external-rate-limited"),
        "decision-unavailable" => Some("decision-unavailable"),
        _ => None,
    }
}

/// An answer that may follow an effect keeps its automatic retry only
/// when Dispatch is sure to schedule it. Dispatch expires a job whose retry
/// would land at or after its expiry, and an expired job cannot be replayed,
/// so such an answer holds the command as unknown instead: the operator can
/// still send it again under the same request id.
fn retry_or_hold(result: CallOutcome, job: &LeasedJob<Job>) -> CallOutcome {
    match result {
        CallOutcome::UncertainRetryable { code, retry_after }
            if !retry_fits(
                &job.policy,
                job.attempt,
                job.attempt_started_at,
                retry_after,
            ) =>
        {
            CallOutcome::Uncertain { code }
        }
        result => result,
    }
}

/// Casework repeats its first reply under the same key, so an unclear reply
/// never ends a withdrawal: the same command is sent again until Casework
/// confirms, or the run limit ends the run. A definite failure after an
/// unclear attempt does not settle that attempt.
fn repeat_withdrawal(result: CallOutcome, uncertain: bool) -> CallOutcome {
    match result {
        CallOutcome::Retryable { code, retry_after } if uncertain => {
            CallOutcome::UncertainRetryable { code, retry_after }
        }
        result => result,
    }
}

/// A product command can go again after a timeout or a lost connection.
/// Once in doubt it also waits out an outage or a rate limit, even when
/// the register is down during the binding check before the next mark.
/// A service with a declaration also covers a busy service or a Transform
/// that found no result (`no_result`). After an unclear attempt a definite
/// failure settles nothing, so the command never takes the route of a failure.
///
/// Any other unclear answer holds. A service that keeps an error under the key
/// would repeat only that error. The command holds with the same code when no
/// attempt is left, or when the next one could end after the run limit or after
/// the time that the service recognises the key.
fn repeat_command(
    window: RepeatWindow,
    result: CallOutcome,
    no_result: bool,
    job: &LeasedJob<Job>,
    repeatable_until: Option<SystemTime>,
) -> CallOutcome {
    let product = window == RepeatWindow::Product;
    let (code, retry_after) = match result {
        CallOutcome::Uncertain { code }
            if (!product && no_result)
                || matches!(code.as_str(), "attempt-timeout" | "transport-uncertain") =>
        {
            (code, None)
        }
        CallOutcome::UncertainRetryable { code, retry_after } if !product => (code, retry_after),
        CallOutcome::UncertainRetryable { code, .. } => return CallOutcome::Uncertain { code },
        CallOutcome::Retryable { code, retry_after } if !product && job.job.uncertain => {
            (code, retry_after)
        }
        CallOutcome::Retryable { code, retry_after }
        | CallOutcome::SubmitFailed(SubmitFailure::Retryable { code, retry_after })
            if product
                && job.job.uncertain
                && matches!(code.as_str(), "transport-unavailable" | "rate-limited") =>
        {
            (code, retry_after)
        }
        result => return result,
    };
    let pause = job.job.pause_before_repeat();
    let retry_after = Some(retry_after.map_or(pause, |asked| asked.max(pause)));
    let until = if product {
        let Some(until) =
            repeatable_until.or_else(|| job.job.product_repeat_until.map(SystemTime::from))
        else {
            return CallOutcome::Uncertain { code };
        };
        Some(
            job.policy
                .expires_at
                .map_or(until, |deadline| until.min(deadline)),
        )
    } else {
        repeatable_until
    };
    let last_start = until.map(|until| {
        until
            .checked_sub(job.policy.attempt_timeout)
            .unwrap_or(SystemTime::UNIX_EPOCH)
    });
    let policy = JobPolicy {
        expires_at: job.policy.expires_at.into_iter().chain(last_start).min(),
        ..job.policy.clone()
    };
    if job.attempt < policy.maximum_attempts
        && retry_fits(&policy, job.attempt, job.attempt_started_at, retry_after)
    {
        CallOutcome::UncertainRetryable { code, retry_after }
    } else {
        CallOutcome::Uncertain { code }
    }
}

/// A command that could not be sent now stays due, as this attempt found it.
fn try_later(code: &'static str, uncertain: bool) -> Sent<Detail> {
    Sent {
        outcome: SendOutcome::Transient { retry_after: None },
        detail: Detail::failure(code, uncertain),
    }
}

/// The mark of a command may take this long. After it, the call still has its
/// whole time, and what was checked before it still holds.
const MARK_TIME: Duration = Duration::from_secs(1);

/// The attempt has no time left for a call, and this call was not sent.
fn out_of_time() -> CallOutcome {
    CallOutcome::Retryable {
        code: "attempt-timeout".to_owned(),
        retry_after: None,
    }
}

/// The office's answer in the reply to a withdrawal that came too late.
/// `already-terminal` alone does not say who ended the request: after a change
/// of the service identity Casework no longer recognizes the first attempt,
/// and reports the run's own withdrawal as the terminal result.
pub(crate) fn answer_before_withdrawal(reply: &Value) -> Option<&Value> {
    (reply["outcome"] == "already-terminal" && reply["result"]["status"] != "cancelled")
        .then(|| &reply["result"])
}

/// Whether the retry after `attempt` lands before the job's expiry whatever
/// the finish draws: the longest delay the schedule allows, counted from the
/// end of the attempt's lease, by which the finish records its answer.
fn retry_fits(
    policy: &JobPolicy,
    attempt: i16,
    attempt_started_at: SystemTime,
    retry_after: Option<Duration>,
) -> bool {
    let Some(expires_at) = policy.expires_at else {
        return true;
    };
    let longest = match &policy.retry {
        RetrySchedule::Backoff(backoff) => RetrySchedule::Backoff(Backoff {
            jitter: Jitter::None,
            ..*backoff
        }),
        schedule => schedule.clone(),
    };
    longest
        .delay_after(attempt, retry_after, 0)
        .ok()
        .and_then(|delay| u64::try_from(delay).ok())
        .and_then(|delay| {
            attempt_started_at
                .checked_add(policy.attempt_timeout)?
                .checked_add(LEASE_FINALIZATION_ALLOWANCE)?
                .checked_add(Duration::from_millis(delay))
        })
        .is_some_and(|latest| latest < expires_at)
}

/// A Proposal read showing a submission no one needs to act on, so BReg's
/// automatic application is queued or running. BReg applies a review-free
/// Proposal just after Submit, so the next read is scheduled at the read floor
/// rather than at `resultCheckSeconds`.
fn awaits_automatic_application(read: &CompletionObservation) -> bool {
    matches!(
        read,
        CompletionObservation::Followed { proposal, read }
            if proposal.state == "submitted"
                && proposal.turn.as_deref() == Some("nobody")
                && proposal.handoff_refusal.is_none()
                && matches!(**read, CompletionObservation::Pending { .. })
    )
}

/// Casework has correlated the result to the accepted request. A late
/// decision leaves this wait without a qualifying result. Let the usual
/// timeout handling select the pinned route, including a service deadline.
fn apply_completion_cutoff(
    contract: &CompletionContract,
    read: CompletionObservation,
    timeout_at: chrono::DateTime<chrono::Utc>,
) -> CompletionObservation {
    let invalid = || CompletionObservation::Hold {
        code: "invalid-response".into(),
    };
    match &read {
        CompletionObservation::Settled(value) => {
            let Ok(completed_at) = crate::definition::parse_timestamp(&value["completedAt"]) else {
                return invalid();
            };
            if completed_at > timeout_at {
                if contract.check(value).is_err() {
                    return invalid();
                }
                return CompletionObservation::Pending { retry_after: None };
            }
        }
        CompletionObservation::Followed { .. } => return invalid(),
        _ => {}
    }
    read
}

/// One authenticated observation. Business refusal is a typed terminal result;
/// unavailable or invalid evidence can never enter a success/refusal edge.
fn wait_result(
    contract: &CompletionContract,
    read: Option<CompletionObservation>,
    next: &str,
    on_timeout: Option<&str>,
    on_service_deadline: Option<&str>,
    timed_out: bool,
    recheck_seconds: u32,
) -> Sent<Detail> {
    let pending = |code: Option<&'static str>, hint: Option<Duration>| {
        if hint.is_some_and(|delay| {
            delay
                > Duration::from_secs(u64::from(
                    crate::operations::MAXIMUM_OBSERVATION_INTERVAL_SECONDS,
                ))
        }) {
            return held("completion-unusable-retry-after");
        }
        let seconds = hint.map(|delay| {
            u32::try_from(
                delay
                    .as_secs()
                    .saturating_add(u64::from(delay.subsec_nanos() > 0)),
            )
            .unwrap_or(u32::MAX)
        });
        let pause = seconds
            .unwrap_or(recheck_seconds)
            .max(WAIT_READ_SPACING_SECONDS);
        accepted(Detail {
            recheck_seconds: Some(pause),
            observation_pause_seconds: seconds,
            failure_code: code,
            next: None,
            ..Detail::failure("observation-pending", false)
        })
    };
    match read {
        Some(CompletionObservation::Settled(value)) => {
            if contract.check(&value).is_ok() {
                accepted(advance(next.to_owned(), Some(value)))
            } else {
                held("completion-invalid-response")
            }
        }
        Some(CompletionObservation::Hold { code }) => {
            held(safe_code(&code, "completion-unavailable"))
        }
        Some(CompletionObservation::Followed { proposal, read }) => {
            let mut result = wait_result(
                contract,
                Some(*read),
                next,
                on_timeout,
                on_service_deadline,
                timed_out,
                recheck_seconds,
            );
            result.detail.follow = Some(proposal);
            result
        }
        _ if timed_out => match (on_service_deadline, on_timeout) {
            (Some(target), _) => accepted(deadline_route(target)),
            (None, Some(step)) => accepted(advance(step.to_owned(), None)),
            (None, None) => failed("wait-timed-out", false),
        },
        Some(CompletionObservation::Pending { retry_after }) => pending(None, retry_after),
        Some(CompletionObservation::Retryable { code, retry_after }) => pending(
            Some(safe_code(&code, "remote-retryable")),
            retry_after.or(Some(RETRY_MAXIMUM_DELAY)),
        ),
        None => pending(Some("attempt-timeout"), Some(RETRY_MAXIMUM_DELAY)),
    }
}

fn held(code: &'static str) -> Sent<Detail> {
    let mut result = failed(code, false);
    result.detail.recovery_hold = true;
    result
}

fn attempt_caller<'a>(
    call_as: CallAs,
    snapshot: &'a RunSnapshot,
    lease: Fence<'a>,
) -> Option<AttemptCaller<'a>> {
    match (call_as, snapshot) {
        (CallAs::Service, _) => Some(AttemptCaller::Service),
        (CallAs::Party, RunSnapshot::Unpaired(_) | RunSnapshot::Continuation { .. }) => None,
        (CallAs::Party, RunSnapshot::Paired(_, pair)) => Some(AttemptCaller::Party {
            party: pair.party,
            subject: &pair.subject,
            run_id: lease.id,
            step: lease.part,
            number: lease.attempt,
        }),
    }
}

/// What became of one notice: the state to keep, and the code of the log line
/// when a person must act. A refusal of the service's own access can be
/// repaired, so that message goes out later. Any other refusal is final. While
/// an earlier attempt is in doubt, only a receipt settles the notice, and a
/// refusal still names what a person has to repair. A spent key without a
/// receipt leaves it unconfirmed for good.
fn notice_state(
    outcome: Option<&CallOutcome>,
    valid: bool,
    in_doubt: bool,
) -> (&'static str, Option<&'static str>) {
    match outcome {
        Some(CallOutcome::Success(_)) if valid => ("accepted", None),
        Some(CallOutcome::ReceiptExpired) => ("unknown", Some(NOTICE_UNCONFIRMED)),
        Some(CallOutcome::Refused { code }) => {
            let (state, code) = match code.as_str() {
                "product-forbidden" | "credential-refused" => ("retry", "notice-not-allowed"),
                _ => ("rejected", "notice-refused"),
            };
            (if in_doubt { "unknown" } else { state }, Some(code))
        }
        Some(CallOutcome::Retryable { .. }) if !in_doubt => ("retry", None),
        _ => ("unknown", None),
    }
}

impl Worker {
    /// Count a reply of which only declared fields stay. No name of a field
    /// goes anywhere.
    fn note_missing(&self, connection: &str, declared: Option<&Arc<Value>>, reply: &Value) {
        if let Some(declared) = declared {
            self.store
                .metrics()
                .record_kept_reply(connection, crate::kept::lacks_a_field(declared, reply));
        }
    }

    /// Send the notice of the correction that this read waits for, unless it is
    /// settled. Messaging recognizes the key of an earlier attempt, so an
    /// attempt whose answer was lost goes out again without a second message.
    /// Nothing here ends the wait: the read that follows keeps half the time.
    async fn tell_applicant(
        &self,
        job: &LeasedJob<Job>,
        definition: &Definition,
        input: &Value,
        outputs: &BTreeMap<String, Value>,
        round: i32,
    ) -> std::result::Result<(), DispatchError> {
        let read = job.key.part();
        let Some((window, message)) = definition
            .workflow
            .correction_windows
            .get(read)
            .and_then(|window| Some((window, window.notice.as_ref()?)))
        else {
            return Ok(());
        };
        let build = || {
            let input = definition
                .evaluate_notice(read, input, outputs, false)
                .ok()?;
            Some(CallRequest {
                connection: message.call.connection.clone(),
                operation: message.call.operation,
                operation_contract: None,
                idempotency_key: Some(self.store.command_key(
                    &job.job.start_identity,
                    &format!("{}/notice/{round}", window.step),
                )),
                input,
            })
        };
        let Some(notice) = self
            .store
            .reserve_notice(job, &window.step, round, build)
            .await?
        else {
            return Ok(());
        };
        let outcome = match (&notice.request, job.time_left()) {
            (Some(request), Some(budget)) => {
                tokio::time::timeout(budget / 2, self.adapters.call(request))
                    .await
                    .ok()
            }
            (Some(_), None) => None,
            (None, _) => Some(CallOutcome::Refused {
                code: "invalid-command".into(),
            }),
        };
        let receipt = match &outcome {
            Some(CallOutcome::Success(value)) => definition
                .operation_contract(&message.call)
                .is_ok_and(|contract| contract.check_output(value).is_ok())
                .then_some(value),
            _ => None,
        };
        let (state, code) = notice_state(outcome.as_ref(), receipt.is_some(), notice.in_doubt);
        self.store
            .settle_notice(job, (&window.step, round), &notice, receipt, state, code)
            .await
    }

    /// One step attempt, as Dispatch receives it.
    async fn attempt(
        &self,
        job: &LeasedJob<Job>,
    ) -> std::result::Result<Sent<Detail>, DispatchError> {
        let mut payload = match self.store.payload(job.key.id(), job.key.part(), &job.job) {
            Ok(value) => value,
            Err(_) => return Ok(failed("protected-state-invalid", job.job.uncertain)),
        };
        let definition = match self.store.definition(&payload.snapshot) {
            Ok(value) => value,
            // The serving check holds such a run before it can be claimed.
            // A claim that still reaches one holds the run, audited first.
            // Nothing runs for it, and the store gives the step back as it was.
            Err(finding) => {
                self.store
                    .hold_definition_refused(job.key.id(), &finding.code)
                    .await
                    .map_err(|_| DispatchError::Unavailable)?;
                return Ok(failed(DEFINITION_REFUSED, job.job.uncertain));
            }
        };
        if job.job.binding_digest != self.adapters.binding_digest_for(&definition.workflow) {
            // Other settings say nothing about the case, so it waits for a
            // person, and an earlier attempt in doubt stays in doubt.
            let mut sent = failed("binding-conflict", job.job.uncertain);
            sent.detail.recovery_hold = true;
            return Ok(sent);
        }
        let Some(step) = definition.workflow.steps.get(job.key.part()) else {
            return Ok(failed("step-invalid", job.job.uncertain));
        };
        // Recheck a committed Evidence receipt under the original run and
        // step at its sole point of use, including after lease recovery.
        if let Step::Choose { .. } = step {
            for (source, producer) in &definition.workflow.steps {
                let Step::Call { call, next, .. } = producer else {
                    continue;
                };
                if next != job.key.part()
                    || call.operation != crate::protocol::Operation::RequestEvidence
                {
                    continue;
                }
                let Some(command) = self
                    .store
                    .accepted_command(job, source)
                    .await
                    .map_err(|_| DispatchError::Unavailable)?
                else {
                    return Ok(held("evidence-unavailable"));
                };
                let (Some(question), Some(connection), Some(bytes), Some(output)) = (
                    definition.workflow.operation(call).evidence.as_ref(),
                    self.adapters.evidence(&call.connection),
                    command.preparation(),
                    payload.outputs.get(source),
                ) else {
                    return Ok(held("evidence-unavailable"));
                };
                let visit = crate::evidence::Visit {
                    run_id: job.key.id(),
                    step: source,
                    question,
                };
                if !command.matches_call(&definition, call)
                    || !connection
                        .current(&command.request().input, visit, bytes, output)
                        .await
                {
                    return Ok(held("evidence-unavailable"));
                }
            }
        }
        let evaluate = || definition.evaluate(job.key.part(), &payload.input, &payload.outputs);
        let deadline_target = definition
            .workflow
            .service_deadline
            .as_ref()
            .map(|deadline| deadline.next.as_str());
        match step {
            // Acceptance checkpoints the timer wake. Store checks the current
            // deadline atomically before advancing the workflow at commit.
            // The service deadline takes the route only when it falls at or
            // before the wait's authored instant. A wait that fell due first
            // keeps its own route, however late a worker picks it up.
            Step::WaitUntil { next, .. } => {
                let service_deadline_first = match (deadline_target, job.job.service_deadline_at) {
                    (Some(_), Some(service_deadline_at)) => {
                        match evaluate()
                            .and_then(|value| crate::definition::parse_timestamp(&value))
                        {
                            Ok(due) => service_deadline_at <= due,
                            Err(_) => return Ok(failed("mapping-invalid", false)),
                        }
                    }
                    _ => false,
                };
                let detail = deadline_target
                    .filter(|_| service_deadline_first)
                    .map_or_else(|| advance(next.clone(), None), deadline_route);
                Ok(accepted(detail))
            }
            Step::WaitFor {
                wait_for,
                next,
                on_timeout,
                result_of,
                ..
            } => {
                let (Some(Step::Call { call, .. }), Some(accepted_value)) = (
                    definition.workflow.steps.get(&wait_for.step),
                    payload.outputs.get(&wait_for.step),
                ) else {
                    return Ok(held("protected-state-invalid"));
                };
                let Some(caller) = attempt_caller(call.call_as, &payload.snapshot, job.fence())
                else {
                    return Ok(held("protected-state-invalid"));
                };
                if self
                    .store
                    .before_io(job, None)
                    .await
                    .map_err(|_| DispatchError::Unavailable)?
                    .is_err()
                {
                    return Ok(failed("deadline-reached", false));
                }
                let completion = match definition.completion(wait_for) {
                    Ok(completion) => completion,
                    Err(_) => return Ok(held("protected-state-invalid")),
                };
                let completion_contract = match definition.completion_contract(wait_for) {
                    Ok(contract) => contract,
                    Err(_) => return Ok(held("protected-state-invalid")),
                };
                let Some(command) = self
                    .store
                    .accepted_command(job, &wait_for.step)
                    .await
                    .map_err(|_| DispatchError::Unavailable)?
                else {
                    return Ok(held("protected-state-invalid"));
                };
                let request = command.request();
                if !command.matches_call(&definition, call) {
                    return Ok(held("protected-state-invalid"));
                }
                let recheck_seconds = self
                    .adapters
                    .observation_interval(&call.connection, completion);
                let read_floor = self
                    .adapters
                    .minimum_observation_interval(&call.connection, completion);
                let require_final_read =
                    crate::store::requires_final_read(&definition, job.key.part());
                let permit = self
                    .store
                    .begin_observation(
                        job,
                        read_floor,
                        require_final_read,
                        matches!(completion.kind, CompletionKind::BoundedPoll { .. }),
                    )
                    .await
                    .map_err(|_| DispatchError::Unavailable)?;
                let (timeout_at, timed_out, service_deadline, started_at, observed_at) =
                    match permit {
                        Some(crate::store::ObservationPermit::Opening {
                            interval,
                            at_service_deadline,
                        }) => {
                            if request.operation != crate::protocol::Operation::ExternalGet
                                || !matches!(caller, AttemptCaller::Service)
                            {
                                return Ok(held("operation-unbound"));
                            }
                            // The instant the reply was recorded decides whether it
                            // crossed the service deadline. Restart time does not.
                            let first = in_lane(|| {
                                crate::completion::interpret_poll(
                                    &definition,
                                    request,
                                    wait_for,
                                    accepted_value.clone(),
                                    false,
                                    &payload.outputs,
                                )
                            });
                            let mut result = wait_result(
                                completion_contract,
                                Some(first),
                                next,
                                on_timeout.as_deref(),
                                deadline_target.filter(|_| at_service_deadline),
                                at_service_deadline,
                                recheck_seconds,
                            );
                            result.detail.opening_interval = Some(interval);
                            return Ok(result);
                        }
                        Some(crate::store::ObservationPermit::Observe {
                            timeout_at,
                            timed_out,
                            service_deadline,
                            started_at,
                            observed_at,
                        }) => (
                            timeout_at,
                            timed_out,
                            service_deadline,
                            started_at,
                            observed_at,
                        ),
                        Some(crate::store::ObservationPermit::Pause { seconds }) => {
                            return Ok(accepted(Detail {
                                recheck_seconds: Some(seconds),
                                failure_code: None,
                                ..Detail::failure("observation-pending", false)
                            }));
                        }
                        Some(crate::store::ObservationPermit::TimedOut { service_deadline }) => {
                            return Ok(wait_result(
                                completion_contract,
                                None,
                                next,
                                on_timeout.as_deref(),
                                deadline_target.filter(|_| service_deadline),
                                true,
                                recheck_seconds,
                            ));
                        }
                        Some(crate::store::ObservationPermit::Exhausted) => {
                            return Ok(held("observation-budget-exhausted"))
                        }
                        None => return Ok(held("protected-state-invalid")),
                    };
                let on_service_deadline = deadline_target.filter(|_| service_deadline);
                let Some(budget) = job.time_left() else {
                    return Ok(wait_result(
                        completion_contract,
                        None,
                        next,
                        on_timeout.as_deref(),
                        on_service_deadline,
                        timed_out && !require_final_read,
                        recheck_seconds,
                    ));
                };
                let declared_reply = definition
                    .operation_contract(call)
                    .map_err(|_| DispatchError::Unavailable)?
                    .declared_reply
                    .as_ref();
                let read = tokio::time::timeout(budget, async {
                    if matches!(completion.kind, CompletionKind::BoundedPoll { .. }) {
                        // The only repeated command is the immutable read frozen
                        // before the original accepted call. No mutation is allowed.
                        if request.operation != crate::protocol::Operation::ExternalGet
                            || !matches!(caller, AttemptCaller::Service)
                        {
                            return CompletionObservation::Hold {
                                code: "operation-unbound".into(),
                            };
                        }
                        let answer = match declared_reply {
                            Some(declared) => {
                                match self
                                    .adapters
                                    .ready_kept(request, declared, None, false)
                                    .await
                                {
                                    Ok(call) => call.go().await,
                                    Err(outcome) => outcome,
                                }
                            }
                            None => self.adapters.call(request).await,
                        };
                        match answer {
                            CallOutcome::Success(response) => {
                                self.note_missing(&request.connection, declared_reply, &response);
                                in_lane(|| {
                                    crate::completion::interpret_poll(
                                        &definition,
                                        request,
                                        wait_for,
                                        response,
                                        false,
                                        &payload.outputs,
                                    )
                                })
                            }
                            outcome => CompletionObservation::from_failure(outcome),
                        }
                    } else {
                        self.adapters
                            .observe_completion_as(request, accepted_value, completion, caller)
                            .await
                    }
                })
                .await
                .ok();
                job.job
                    .hear(crate::brake::observed(read.as_ref()), Asks::Read);
                if let Some(CompletionObservation::Settled(value)) = &read {
                    if !definition.workflow.accept_answer(
                        definition.workflow.answer_step(job.key.part()),
                        value,
                        &payload.outputs,
                        &mut payload.review_ids,
                    ) {
                        return Ok(held("invalid-response"));
                    }
                }
                if let (Some(reminder), Some(CompletionObservation::Pending { .. })) =
                    (definition.workflow.reminders.get(job.key.part()), &read)
                {
                    if observed_at
                        >= started_at + chrono::Duration::seconds(reminder.after_seconds.into())
                        && !timed_out
                    {
                        let visit = payload
                            .review_ids
                            .used
                            .get(&wait_for.step)
                            .map_or(1, |ids| ids.len() as i32);
                        let request = definition
                            .evaluate_reminder(
                                job.key.part(),
                                &payload.input,
                                &payload.outputs,
                                false,
                            )
                            .ok()
                            .map(|input| CallRequest {
                                connection: reminder.call.connection.clone(),
                                operation: reminder.call.operation,
                                operation_contract: None,
                                idempotency_key: Some(self.store.command_key(
                                    &job.job.start_identity,
                                    &format!("{}/reminder/{visit}", job.key.part()),
                                )),
                                input,
                            });
                        if self
                            .store
                            .reserve_reminder(job, visit, reminder.after_seconds, request.as_ref())
                            .await?
                        {
                            let outcome = match (request, job.time_left()) {
                                (Some(request), Some(budget)) => {
                                    tokio::time::timeout(budget, self.adapters.call(&request))
                                        .await
                                        .ok()
                                }
                                _ => Some(CallOutcome::Refused {
                                    code: "invalid-command".into(),
                                }),
                            };
                            let (state, receipt) = match &outcome {
                                Some(CallOutcome::Success(value))
                                    if definition.operation_contract(&reminder.call).is_ok_and(
                                        |contract| contract.check_output(value).is_ok(),
                                    ) =>
                                {
                                    ("accepted", Some(value))
                                }
                                Some(
                                    CallOutcome::Refused { .. } | CallOutcome::Retryable { .. },
                                ) => ("rejected", None),
                                _ => ("unknown", None),
                            };
                            self.store
                                .settle_reminder(job, visit, receipt, state)
                                .await?;
                        }
                    }
                }
                let read = if definition
                    .workflow
                    .completion_cutoffs
                    .contains(job.key.part())
                {
                    read.map(|observation| {
                        apply_completion_cutoff(completion_contract, observation, timeout_at)
                    })
                } else {
                    read
                };
                let recheck_seconds = if matches!(completion.kind, CompletionKind::BregProposal {})
                    && read.as_ref().is_some_and(awaits_automatic_application)
                {
                    read_floor
                } else {
                    recheck_seconds
                };
                // A failed observation proves nothing about the state at
                // cutoff. The original floor, read budget and run limit still apply.
                let final_read = !require_final_read
                    || !matches!(read, None | Some(CompletionObservation::Retryable { .. }));
                let recheck_seconds = definition
                    .workflow
                    .reminders
                    .get(job.key.part())
                    .and_then(|reminder| {
                        let remaining = started_at
                            + chrono::Duration::seconds(reminder.after_seconds.into())
                            - observed_at;
                        (remaining > chrono::Duration::zero())
                            .then(|| (remaining.num_milliseconds() as u64).div_ceil(1000) as u32)
                    })
                    .map_or(recheck_seconds, |seconds| seconds.min(recheck_seconds));
                let mut sent = wait_result(
                    completion_contract,
                    read,
                    next,
                    on_timeout.as_deref(),
                    on_service_deadline,
                    timed_out && final_read,
                    recheck_seconds,
                );
                if sent.detail.output.is_some() {
                    sent.detail.result_of.clone_from(result_of);
                }
                Ok(sent)
            }
            Step::Choose { cases, .. } => {
                let value = match evaluate() {
                    Ok(value) => value,
                    // The office gave an answer this version does not know. It
                    // is saved, so a repeat would read the same one again.
                    Err(_) if definition.workflow.reads_own_answer(job.key.part()) => {
                        return Ok(held(crate::own_work::OFFICE_POLICY_CHANGED))
                    }
                    Err(error) => return Ok(failed(crate::compare::failure_code(&error), false)),
                };
                let Some(next) = value.as_str().and_then(|case| cases.get(case)) else {
                    return Ok(failed("choice-invalid", false));
                };
                Ok(accepted(advance(next.clone(), None)))
            }
            Step::Finish { finish, output, .. } => {
                let value = match output {
                    Some(_) => match evaluate() {
                        Ok(value) => value,
                        Err(_) => return Ok(failed("mapping-invalid", false)),
                    },
                    None => Value::Null,
                };
                if definition.validate_outcome(finish, &value).is_err() {
                    return Ok(failed("outcome-invalid", false));
                }
                Ok(accepted(Detail {
                    next: None,
                    output: Some(value),
                    outcome: Some(finish.clone()),
                    failure_code: None,
                    failure_path: None,
                    routed_failure: false,
                    service_deadline_routed: false,
                    uncertain: false,
                    recovery_hold: false,
                    observation_pause_seconds: None,
                    opening_interval: None,
                    receipt_expired: false,
                    completed_without_effect: false,
                    draft_accepted: false,
                    marked_not_sent: None,
                    revision_read: None,
                    recheck_seconds: None,
                    follow: None,
                    hold_detail: None,
                    result_of: None,
                }))
            }
            Step::Call {
                call,
                next,
                on_failure,
                on_declared_refusal,
                result_of,
                ..
            } => {
                // A recovery race or stale queue state cannot turn unknown
                // non-repeatable work into a second remote effect.
                if job.job.uncertain
                    && (!call.operation.can_retry_after_unknown()
                        || payload.snapshot.receipt_only(call.operation))
                {
                    let code = if call.operation.is_evaluation() {
                        "evaluation-uncertain"
                    } else {
                        "mutation-uncertain"
                    };
                    return Ok(failed(code, true));
                }
                // Recovery reuses the command, but always takes the caller from
                // the admitted snapshot and the attempt from this lease.
                let Some(caller) = attempt_caller(call.call_as, &payload.snapshot, job.fence())
                else {
                    return Ok(failed("protected-state-invalid", job.job.uncertain));
                };
                let continuation =
                    if let RunSnapshot::Continuation { authority, .. } = &payload.snapshot {
                        if !authority.allowed(self.adapters.as_ref(), &definition) {
                            return Ok(failed("operation-unbound", job.job.uncertain));
                        }
                        let Some(record) = payload.outputs.get(&definition.workflow.start) else {
                            return Ok(held("protected-state-invalid"));
                        };
                        Some((authority, record))
                    } else {
                        None
                    };
                let flow = &definition.workflow;
                let guarded = if let Some(read) = flow.unchanged_records.get(job.key.part()) {
                    let (Some(target), Some(record)) = (
                        flow.guarded_target(job.key.part(), read),
                        payload.outputs.get(read),
                    ) else {
                        return Ok(held("protected-state-invalid"));
                    };
                    Some((read, target, record))
                } else {
                    None
                };
                let evidence = if call.operation == crate::protocol::Operation::RequestEvidence {
                    let (Some(question), Some(connection)) = (
                        definition.workflow.operation(call).evidence.as_ref(),
                        self.adapters.evidence(&call.connection),
                    ) else {
                        return Ok(held("evidence-unavailable"));
                    };
                    Some((
                        connection,
                        crate::evidence::Visit {
                            run_id: job.key.id(),
                            step: job.key.part(),
                            question,
                        },
                    ))
                } else {
                    None
                };
                let command = if let Some(command) = &payload.command {
                    command.clone()
                } else {
                    let value = match evaluate() {
                        Ok(value) => value,
                        Err(_) => return Ok(failed("mapping-invalid", job.job.uncertain)),
                    };
                    // The input is held to the contract the adapter decodes
                    // before anything is prepared, frozen or sent. Only the
                    // declared path is recorded, never the computed value.
                    let operation = definition.workflow.operation(call);
                    let Ok(contract) = definition.operation_contract(call) else {
                        return Ok(held("snapshot-incompatible"));
                    };
                    if let Err(violation) = contract.check_input(&value) {
                        let mut sent = failed("invalid-command", job.job.uncertain);
                        sent.detail.failure_path =
                            Some(violation.declared_path(&contract.input, &value));
                        return Ok(sent);
                    }
                    if let Some(refusal) = definition.workflow.question_refusal(
                        job.key.part(),
                        &value,
                        &payload.outputs,
                    ) {
                        return Ok(failed(refusal.code, job.job.uncertain));
                    }
                    if !definition
                        .workflow
                        .review_capacity(job.key.part(), &payload.review_ids)
                    {
                        return Ok(held("review-history-full"));
                    }
                    let request = CallRequest {
                        connection: call.connection.clone(),
                        operation: call.operation,
                        operation_contract: operation.action.clone(),
                        idempotency_key: call.operation.requires_key().then(|| {
                            self.store.command_key(
                                &job.job.start_identity,
                                &definition
                                    .workflow
                                    .command_name(job.key.part(), &payload.outputs),
                            )
                        }),
                        input: value,
                    };
                    let preparation = if request.operation.requires_preparation() {
                        // Preparation may read current metadata and target conditions,
                        // but must never dispatch a mutation or model evaluation.
                        // A crash here can prepare
                        // again because no external effect has been dispatched.
                        if self
                            .store
                            .before_io(job, None)
                            .await
                            .map_err(|_| DispatchError::Unavailable)?
                            .is_err()
                        {
                            return Ok(failed("deadline-reached", job.job.uncertain));
                        }
                        let Some(budget) = job.time_left() else {
                            return Ok(failed("attempt-timeout", job.job.uncertain));
                        };
                        let preparation = async {
                            if let Some((connection, visit)) = evidence {
                                connection
                                    .prepare(&request.input, visit)
                                    .await
                                    .map(Some)
                                    .ok_or_else(|| crate::adapters::refused("evidence-unavailable"))
                            } else if let Some((read, target, record)) = guarded {
                                let Some(record_type) = record["meta"]["recordTypeId"].as_str()
                                else {
                                    return Err(crate::adapters::refused("invalid-response"));
                                };
                                if request.input["input"][target] != record["data"]["recordId"] {
                                    return Err(crate::adapters::refused("invalid-command"));
                                }
                                let prepared = self
                                    .adapters
                                    .prepare_reviewed_action(&request, target, record_type)
                                    .await?;
                                // BReg binds the condition to the revision at preparation.
                                // Verify the earlier read only after acquiring that condition.
                                // A later edit then invalidates the write at commit. A retry
                                // reuses the frozen command, even if the first reply was lost.
                                if continuation.is_none() {
                                    let Some(Step::Call { call: source, .. }) =
                                        flow.steps.get(read)
                                    else {
                                        return Err(crate::adapters::refused("invalid-command"));
                                    };
                                    let original = CallRequest {
                                        connection: source.connection.clone(),
                                        operation: source.operation,
                                        input: definition
                                            .evaluate(read, &payload.input, &payload.outputs)
                                            .map_err(|_| {
                                                crate::adapters::refused("invalid-command")
                                            })?,
                                        operation_contract: None,
                                        idempotency_key: None,
                                    };
                                    original
                                        .verify_record(self.adapters.as_ref(), record)
                                        .await?;
                                }
                                Ok(prepared)
                            } else {
                                self.adapters.prepare_as(&request, caller).await
                            }
                        };
                        let prepared = tokio::time::timeout(budget, preparation).await;
                        // The preparation only reads. Its failure keeps the work
                        // away, and its refusal proves nothing about the work.
                        let reply = match &prepared {
                            Ok(Ok(_)) => None,
                            Ok(Err(outcome)) => crate::brake::replied(request.operation, outcome),
                            Err(_) => Some(Reply::Missing),
                        };
                        job.job.hear(reply, asked_for(&request, reply, false));
                        let value = match prepared {
                            Ok(Ok(Some(value))) => Some(value),
                            Ok(Ok(None)) => {
                                return Ok(failed("preparation-invalid", job.job.uncertain))
                            }
                            Ok(Err(CallOutcome::Success(_))) => {
                                return Ok(failed("preparation-invalid", job.job.uncertain));
                            }
                            Ok(Err(CallOutcome::Refused { code }))
                                if guarded.is_some() && code == "target-conditions-mismatch" =>
                            {
                                return Ok(held("target-conditions-mismatch"));
                            }
                            Ok(Err(outcome)) => {
                                return Ok(preparation_failure(
                                    outcome,
                                    call.call_as,
                                    next,
                                    on_declared_refusal.as_deref(),
                                    job.job.uncertain,
                                ))
                            }
                            Err(_) => {
                                return Ok(call_result(
                                    CallOutcome::Retryable {
                                        code: "attempt-timeout".into(),
                                        retry_after: None,
                                    },
                                    next,
                                    None,
                                    job.job.uncertain,
                                ))
                            }
                        };
                        if value.as_ref().is_some_and(|bytes| {
                            bytes.len() > crate::operations::MAXIMUM_PREPARATION_BYTES
                        }) {
                            return Ok(failed("preparation-too-large", job.job.uncertain));
                        }
                        value
                    } else {
                        None
                    };
                    self.store
                        .freeze(job, FrozenCommand::new(request, preparation))
                        .await
                        .map_err(|_| DispatchError::Unavailable)?
                };
                let request = command.request();
                if !command.matches_call(&definition, call) {
                    return Ok(failed("protected-state-invalid", job.job.uncertain));
                }
                // Acquire the register's condition first, then verify that
                // we are still on the exact reviewed revision. Any later
                // edit invalidates that condition at commit. Never refresh
                // a frozen condition to retry an ambiguous invocation.
                if let Some((authority, record)) = continuation {
                    if request.operation == crate::protocol::Operation::InvokeBregAction
                        && guarded.is_none_or(|(_, target, _)| {
                            request.input["input"][target] != record["data"]["recordId"]
                        })
                    {
                        return Ok(held("invalid-command"));
                    }
                    let Some(budget) = job.time_left() else {
                        return Ok(held("deadline-reached"));
                    };
                    if !matches!(
                        tokio::time::timeout(
                            budget,
                            authority.current(self.adapters.as_ref(), record)
                        )
                        .await,
                        Ok(true)
                    ) {
                        return Ok(held("target-conditions-mismatch"));
                    }
                }
                // Only a changes-requested edge creates a revision wait.
                // Reserve each observation before I/O, including after a
                // process restart or a lease that expired mid-read.
                let mut revision_wait = None;
                if let Some([_, submit, wait, _]) =
                    definition.workflow.corrections().find(|route| {
                        route[0] == job.key.part() && payload.outputs.contains_key(route[1])
                    })
                {
                    let Step::WaitFor { wait_for, .. } = &definition.workflow.steps[wait] else {
                        return Ok(held("protected-state-invalid"));
                    };
                    let Ok(completion) = definition.completion(wait_for) else {
                        return Ok(held("protected-state-invalid"));
                    };
                    let floor = self
                        .adapters
                        .minimum_observation_interval(&call.connection, completion);
                    let permit = self
                        .store
                        .begin_observation(
                            job,
                            floor,
                            definition
                                .workflow
                                .correction_windows
                                .contains_key(job.key.part()),
                            false,
                        )
                        .await
                        .map_err(|_| DispatchError::Unavailable)?;
                    use crate::store::ObservationPermit;
                    if matches!(
                        permit,
                        Some(ObservationPermit::Observe {
                            timed_out: false,
                            ..
                        })
                    ) {
                        let round = payload.review_ids.round(submit);
                        self.tell_applicant(
                            job,
                            &definition,
                            &payload.input,
                            &payload.outputs,
                            round,
                        )
                        .await?;
                    }
                    match permit {
                        Some(ObservationPermit::Observe {
                            timed_out,
                            timeout_at,
                            started_at,
                            observed_at,
                            ..
                        }) if !timed_out
                            || definition
                                .workflow
                                .correction_windows
                                .contains_key(job.key.part()) =>
                        {
                            revision_wait = Some((
                                started_at,
                                timeout_at,
                                observed_at,
                                &payload.outputs[submit]["subject"],
                                self.adapters
                                    .observation_interval(&call.connection, completion),
                            ));
                        }
                        Some(ObservationPermit::Pause { seconds }) => {
                            return Ok(recheck_revision(seconds))
                        }
                        Some(
                            ObservationPermit::Observe {
                                service_deadline, ..
                            }
                            | ObservationPermit::TimedOut { service_deadline },
                        ) => {
                            return Ok(match deadline_target.filter(|_| service_deadline) {
                                Some(target) => accepted(deadline_route(target)),
                                None => failed("deadline-reached", false),
                            });
                        }
                        Some(ObservationPermit::Exhausted) => {
                            return Ok(held("observation-budget-exhausted"))
                        }
                        Some(ObservationPermit::Opening { .. }) | None => {
                            return Ok(held("protected-state-invalid"))
                        }
                    }
                }
                let withdraws =
                    request.operation == crate::protocol::Operation::CancelReviewRequest;
                let stopped = |reason| {
                    if withdraws
                        || reason == crate::store::DATABASE_UNREAD
                        || reason == crate::store::AUDIT_UNAVAILABLE
                    {
                        try_later(reason, job.job.uncertain)
                    } else if reason == "cancelled"
                        && job.job.uncertain
                        && job.job.repeat == Some(RepeatWindow::Product)
                    {
                        failed(
                            safe_code(
                                job.job.failure_code.as_deref().unwrap_or_default(),
                                "remote-uncertain",
                            ),
                            true,
                        )
                    } else if crate::store::SEND_REFUSALS.contains(&reason) {
                        // An accepted Proposal draft can be behind this without
                        // any doubt, so the run is held and never fails.
                        held(reason)
                    } else {
                        failed("deadline-reached", job.job.uncertain)
                    }
                };
                // A sign-in can ask for authority, so the attempt has to be
                // allowed before it, too.
                if request.operation.is_mutating() {
                    if let Err(reason) = self
                        .store
                        .before_io(job, None)
                        .await
                        .map_err(|_| DispatchError::Unavailable)?
                    {
                        return Ok(stopped(reason));
                    }
                }
                let final_attempt = job.attempt >= job.policy.maximum_attempts;
                // Preserve the retryable category on the final external GET
                // when the workflow declares an availability edge.
                let adapter_final_attempt = final_attempt
                    && !(request.operation == crate::protocol::Operation::ExternalGet
                        && on_failure.is_some());
                let outside = matches!(
                    request.operation,
                    crate::protocol::Operation::ExternalCommand
                        | crate::protocol::Operation::InvokeServiceFunction
                );
                // Both count on the clock of this process from just before the
                // claim. The clock of the database can differ by seconds.
                let started = tokio::time::Instant::from_std(job.claimed_at);
                let deadline = started + job.policy.attempt_timeout;
                let ready_by = if outside {
                    started + crate::external_http::PREPARATION_TIMEOUT
                } else {
                    deadline
                };
                let function = crate::protocol::FunctionAttempt {
                    run_id: job.key.id(),
                    step: job.key.part(),
                    number: job.attempt,
                    deadline,
                };
                let contract = definition
                    .operation_contract(call)
                    .map_err(|_| DispatchError::Unavailable)?;
                let declared_reply = contract.declared_reply.as_ref();
                // Whether this attempt says anything about the service.
                let mut asked = true;
                let ready = tokio::time::timeout_at(ready_by, async {
                    if let Some((connection, visit)) = evidence {
                        match command.preparation() {
                            Some(bytes) => Ok(ReadyCall::new(
                                request.operation,
                                Duration::ZERO,
                                connection.dispatch(&request.input, visit, bytes),
                            )),
                            None => Err(crate::adapters::refused("evidence-unavailable")),
                        }
                    } else if let Some(declared) = declared_reply {
                        let function = (request.operation
                            == crate::protocol::Operation::InvokeServiceFunction)
                            .then_some(&function);
                        self.adapters
                            .ready_kept(request, declared, function, adapter_final_attempt)
                            .await
                    } else if request.operation == crate::protocol::Operation::InvokeServiceFunction
                    {
                        self.adapters
                            .ready_function(request, &function, adapter_final_attempt)
                            .await
                    } else {
                        self.adapters
                            .ready_call(
                                request,
                                command.preparation(),
                                adapter_final_attempt,
                                caller,
                            )
                            .await
                    }
                })
                .await
                .unwrap_or_else(|_| {
                    Err(if outside {
                        crate::external_http::unavailable()
                    } else {
                        out_of_time()
                    })
                })
                .and_then(|ready| {
                    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if request.operation.has_dispatch_risk() && left < ready.time() + MARK_TIME {
                        asked = false;
                        Err(out_of_time())
                    } else {
                        Ok(ready)
                    }
                });
                let mut marked_not_sent = None;
                let mut went_out = false;
                let mut repeatable_until = None;
                let result = match ready {
                    Err(outcome) => outcome,
                    Ok(mut ready) => {
                        let ready_at = tokio::time::Instant::now();
                        let register_change = ready.take_register_change();
                        let permit = match self
                            .store
                            .before_send(job, ready.sending(), register_change.as_ref())
                            .await
                            .map_err(|_| DispatchError::Unavailable)?
                        {
                            Ok(permit) => permit,
                            Err(reason) => return Ok(stopped(reason)),
                        };
                        if request.operation.has_dispatch_risk() && ready_at.elapsed() > MARK_TIME {
                            // Nothing was sent, and what was checked is old.
                            // The step goes back as this attempt found it.
                            marked_not_sent = Some(permit.unused());
                            asked = false;
                            out_of_time()
                        } else {
                            went_out = true;
                            // A send without a covered window cannot repeat.
                            repeatable_until = Some(
                                permit
                                    .repeatable_until
                                    .map_or(SystemTime::UNIX_EPOCH, SystemTime::from),
                            );
                            tokio::time::timeout_at(deadline, ready.send(permit, job.fence()))
                                .await
                                .unwrap_or_else(|_| {
                                    let code = "attempt-timeout".to_owned();
                                    if withdraws {
                                        CallOutcome::UncertainRetryable {
                                            code,
                                            retry_after: None,
                                        }
                                    } else if request.operation.has_dispatch_risk() {
                                        CallOutcome::Uncertain { code }
                                    } else {
                                        out_of_time()
                                    }
                                })
                        }
                    }
                };
                if let CallOutcome::Success(response) = &result {
                    self.note_missing(&request.connection, declared_reply, response);
                }
                // A command's provider response becomes its step result only
                // through the project's pinned interpretation Transform.
                let interpreted = request.operation.interprets_response()
                    && matches!(result, CallOutcome::Success(_));
                let mut result = match result {
                    CallOutcome::Success(response) if request.operation.interprets_response() => {
                        in_lane(|| {
                            crate::external_http::interpret_command(
                                &definition,
                                call,
                                &request.input,
                                response,
                                false,
                            )
                        })
                    }
                    result => result,
                };
                if let CallOutcome::Success(value) = &mut result {
                    contract.drop_unnamed_empty_fields(value);
                }
                let valid = match &result {
                    CallOutcome::Success(value) => {
                        in_lane(|| contract.check_output(value)).is_ok()
                            && guarded.is_none_or(|(_, _, record)| {
                                flow.target_receipt_matches(call, record, value)
                            })
                            && definition.workflow.review_acceptance_matches(
                                job.key.part(),
                                &request.input,
                                value,
                                &payload.outputs,
                                &mut payload.review_ids,
                            )
                    }
                    CallOutcome::DeclaredRefusal(refusal)
                    | CallOutcome::SubmitFailed(SubmitFailure::DeclaredRefusal(refusal)) => {
                        serde_json::to_value(refusal)
                            .is_ok_and(|value| contract.check_refusal(&value).is_ok())
                    }
                    _ => true,
                };
                if asked {
                    let reply = if valid {
                        crate::brake::replied(request.operation, &result)
                    } else {
                        Some(Reply::Unclear)
                    };
                    job.job.hear(reply, asked_for(request, reply, went_out));
                }
                // The opening read of a bounded poll is an observation like its
                // later checks: an answer the run cannot accept holds it for
                // another read instead of failing it.
                let opens_poll = matches!(
                    definition.workflow.steps.get(next),
                    Some(Step::WaitFor { wait_for, .. })
                        if wait_for.step == job.key.part()
                            && definition.completion(wait_for).is_ok_and(|completion| {
                                matches!(completion.kind, CompletionKind::BoundedPoll { .. })
                            })
                );
                if opens_poll {
                    if let CallOutcome::Refused { code } = &result {
                        return Ok(held(safe_code(code, "completion-unavailable")));
                    }
                    if !valid {
                        return Ok(held("completion-invalid-response"));
                    }
                }
                if !valid {
                    // BReg's typed refusal of an Action proves that this
                    // attempt wrote nothing, also when the saved contract does
                    // not know its code. Such a code takes no authored route.
                    if request.operation == crate::protocol::Operation::InvokeBregAction
                        && matches!(result, CallOutcome::DeclaredRefusal(_))
                    {
                        return Ok(call_result_with_failure(
                            result,
                            call.call_as,
                            next,
                            None,
                            None,
                            job.job.uncertain,
                            false,
                        ));
                    }
                    // An answer from before the mark is about no command.
                    return Ok(failed(
                        "invalid-response",
                        went_out && request.operation.has_dispatch_risk() || job.job.uncertain,
                    ));
                }
                if let (CallOutcome::Success(reply), Some(wait)) = (&result, result_of) {
                    if let Some(answer) = answer_before_withdrawal(reply) {
                        let Some(Step::WaitFor { wait_for, next, .. }) =
                            definition.workflow.steps.get(wait)
                        else {
                            return Ok(failed("protected-state-invalid", true));
                        };
                        let contract = definition
                            .completion_contract(wait_for)
                            .map_err(|_| DispatchError::Unavailable)?;
                        // The same proof and the same settlement as an answer
                        // read at the wait. Its time is Casework's own.
                        if !definition.workflow.accept_answer(
                            wait,
                            answer,
                            &payload.outputs,
                            &mut payload.review_ids,
                        ) {
                            return Ok(failed("invalid-response", true));
                        }
                        let mut sent = wait_result(
                            contract,
                            Some(CompletionObservation::Settled(answer.clone())),
                            next,
                            None,
                            None,
                            false,
                            0,
                        );
                        if sent.detail.recovery_hold {
                            return Ok(failed("invalid-response", true));
                        }
                        // Casework never shows an expired result at the wait,
                        // but it repeats its first reply to a withdrawal.
                        let now = self
                            .store
                            .database_now()
                            .await
                            .map_err(|_| DispatchError::Unavailable)?;
                        if !crate::definition::parse_timestamp(&answer["availableUntil"])
                            .is_ok_and(|until| until > now)
                        {
                            return Ok(held(RESULT_EXPIRED));
                        }
                        sent.detail.result_of = Some(wait.clone());
                        return Ok(sent);
                    }
                }
                let mut revision_read = None;
                if let CallOutcome::Success(value) = &result {
                    if !definition.workflow.record_read_matches(
                        job.key.part(),
                        request,
                        value,
                        &payload.outputs,
                    ) {
                        return Ok(held("invalid-response"));
                    }
                    if let Some((started, cutoff, read_started, previous, interval)) = revision_wait
                    {
                        if let Some(window) =
                            definition.workflow.correction_windows.get(job.key.part())
                        {
                            use crate::definition::RevisionObservation;
                            let read_finished = self
                                .store
                                .database_now()
                                .await
                                .map_err(|_| DispatchError::Unavailable)?;
                            // The case follows its own clock either way. Only
                            // the operator can correct the binding or register.
                            let finding = window.finding(previous, value, started);
                            revision_read = Some(finding);
                            if finding == Some("revision-unrecognized") {
                                tracing::warn!(
                                    run = %job.key.id(),
                                    step = job.key.part(),
                                    "the register's newer revision has a status or submission time the correction binding cannot read"
                                );
                            }
                            match window.observe(
                                previous,
                                value,
                                started,
                                cutoff,
                                read_started,
                                read_finished,
                            ) {
                                RevisionObservation::Submitted => (),
                                RevisionObservation::Pending => {
                                    let mut sent = recheck_revision(interval);
                                    sent.detail.revision_read = revision_read;
                                    return Ok(sent);
                                }
                                RevisionObservation::Expired => {
                                    let mut sent = accepted(advance(window.expired.clone(), None));
                                    sent.detail.revision_read = revision_read;
                                    return Ok(sent);
                                }
                            }
                        } else if previous["version"] == value["data"]["revisionId"] {
                            return Ok(recheck_revision(interval));
                        }
                    }
                }
                // The automatic retries are exhausted at the attempt limit,
                // and also when the run deadline leaves no room for the next
                // retry: Dispatch would expire the job rather than send it.
                let exhausted = final_attempt
                    || matches!(
                        &result,
                        CallOutcome::Retryable { retry_after, .. }
                            if !retry_fits(
                                &job.policy,
                                job.attempt,
                                job.attempt_started_at,
                                *retry_after,
                            )
                    );
                // Scheduling another submit must not lose the accepted draft
                // when repeat_command turns the failure into an uncertain retry.
                let draft_accepted = matches!(result, CallOutcome::SubmitFailed(_));
                let result = if withdraws {
                    repeat_withdrawal(result, job.job.uncertain)
                } else if let Some(window) = job.job.repeat {
                    let no_result = interpreted
                        && matches!(&result, CallOutcome::Uncertain { code } if code == "external-uncertain");
                    repeat_command(window, result, no_result, job, repeatable_until)
                } else {
                    retry_or_hold(result, job)
                };
                if let Some(sent) =
                    read_proposal_blocked_hold(request.operation, &result, job.job.uncertain)
                {
                    return Ok(sent);
                }
                let mut sent = call_result_with_failure(
                    result,
                    call.call_as,
                    next,
                    on_failure.as_deref(),
                    on_declared_refusal.as_deref(),
                    job.job.uncertain,
                    exhausted,
                );
                sent.detail.draft_accepted |= draft_accepted;
                sent.detail.revision_read = revision_read;
                sent.detail.marked_not_sent = marked_not_sent;
                Ok(sent)
            }
        }
    }
}

fn recheck_revision(seconds: u32) -> Sent<Detail> {
    accepted(Detail {
        recheck_seconds: Some(seconds),
        failure_code: None,
        ..Detail::failure("observation-pending", false)
    })
}

/// A stop or a hold says why this attempt ended. It never proves that an
/// earlier attempt of the step had no effect, so only an accepted answer
/// clears that uncertainty here, or the one refusal that proves that nothing is
/// left open.
fn keep_uncertain(mut sent: Sent<Detail>, uncertain: bool) -> Sent<Detail> {
    let settled = matches!(sent.outcome, SendOutcome::Accepted { .. })
        || sent.detail.failure_code.is_some_and(nothing_open);
    if uncertain && !settled {
        sent.detail.uncertain = true;
        if matches!(sent.outcome, SendOutcome::Permanent { .. }) {
            sent.outcome = SendOutcome::MaybeSent;
        }
    }
    sent
}

/// What an attempt came to, by its closed class alone. A review read that
/// failed and left its wait open counts as transient.
fn attempt_class(result: &std::result::Result<Sent<Detail>, DispatchError>) -> StepAttempt {
    match result {
        Ok(sent) => match sent.outcome {
            SendOutcome::Accepted { .. } if sent.detail.failure_code.is_some() => {
                StepAttempt::Transient
            }
            SendOutcome::Accepted { .. } => StepAttempt::Accepted,
            SendOutcome::Transient { .. } => StepAttempt::Transient,
            SendOutcome::Permanent { .. } => StepAttempt::Permanent,
            SendOutcome::MaybeSent => StepAttempt::MaybeSent,
        },
        Err(_) => StepAttempt::Unavailable,
    }
}

#[async_trait]
impl DispatchTransport for Worker {
    type Job = Job;
    type Detail = Detail;
    async fn send(&self, job: &LeasedJob<Job>) -> std::result::Result<Sent<Detail>, DispatchError> {
        let result = self
            .attempt(job)
            .await
            .map(|sent| keep_uncertain(sent, job.job.uncertain));
        self.store
            .metrics()
            .record_step_attempt(attempt_class(&result));
        result
    }
}

#[cfg(all(test, feature = "postgres-test"))]
#[path = "../tests/support/leased_wait_deadline.rs"]
mod leased_wait_deadline_tests;

#[cfg(all(test, feature = "postgres-test"))]
#[path = "../tests/support/leased_withdrawal.rs"]
mod leased_withdrawal_tests;

#[cfg(test)]
mod tests {
    use super::{
        accepted, advance, attempt_class, call_result, call_result_with_failure, failed, held,
        keep_uncertain, notice_state, preparation_failure, read_proposal_blocked_hold,
        recheck_revision, retry_fits, safe_code, wait_result, NOTICE_UNCONFIRMED, RESULT_EXPIRED,
    };
    use crate::{
        contracts::CompletionContract,
        definition::CallAs,
        metrics::StepAttempt,
        protocol::{CallOutcome, CompletionObservation, DeclaredRefusal, SubmitFailure},
    };
    use registry_platform_dispatch::{
        Backoff, Jitter, JobPolicy, RetrySchedule, SendOutcome, UncertainOutcome,
    };
    use serde_json::{json, Value};
    use std::time::{Duration, SystemTime};

    /// A sign-in that needs all of its time is still followed by a send,
    /// however long the call of the connection may take.
    #[test]
    fn preparation_mark_and_the_call_fit_into_one_attempt() {
        use crate::external_http::{attempt_timeout, LONGEST_ATTEMPT, PREPARATION_TIMEOUT};
        for milliseconds in [1, 2_000, 4_000, 4_001, 10_000, 120_000] {
            let call = Duration::from_millis(milliseconds);
            let attempt = attempt_timeout(milliseconds);
            assert!(PREPARATION_TIMEOUT + super::MARK_TIME + call <= attempt);
            assert!(attempt <= LONGEST_ATTEMPT);
        }
    }

    /// While an earlier attempt may have sent the notice, no answer but a
    /// receipt settles it. A refusal still names the repair in both cases.
    #[test]
    fn a_refused_notice_names_its_repair_also_in_doubt() {
        let refused = |code: &str| CallOutcome::Refused { code: code.into() };
        for (outcome, code, settled) in [
            (
                refused("product-forbidden"),
                Some("notice-not-allowed"),
                "retry",
            ),
            (
                refused("credential-refused"),
                Some("notice-not-allowed"),
                "retry",
            ),
            (
                refused("product-refused"),
                Some("notice-refused"),
                "rejected",
            ),
            (
                CallOutcome::ReceiptExpired,
                Some(NOTICE_UNCONFIRMED),
                "unknown",
            ),
            (
                CallOutcome::Retryable {
                    code: "product-unavailable".into(),
                    retry_after: None,
                },
                None,
                "retry",
            ),
        ] {
            assert_eq!(notice_state(Some(&outcome), false, false), (settled, code));
            assert_eq!(notice_state(Some(&outcome), false, true), ("unknown", code));
        }
        for in_doubt in [false, true] {
            assert_eq!(notice_state(None, false, in_doubt), ("unknown", None));
        }
    }

    #[test]
    fn party_attempt_uses_the_admitted_pair_and_each_current_lease() {
        use crate::{protocol::AttemptCaller, store::RunSnapshot};
        use registry_platform_dispatch::postgres::Fence;
        use uuid::Uuid;

        let party = Uuid::from_u128(1);
        let run_id = Uuid::from_u128(2);
        let unpaired = RunSnapshot::Unpaired("workflow".into());
        for basis in ["starter", "context"] {
            let snapshot: RunSnapshot = serde_json::from_value(json!(["workflow", {
                "issuer": "https://issuer.example.test",
                "subject": "verified-subject",
                "party": party,
                "basis": basis,
            }]))
            .unwrap();
            // Same-command recovery can start again at attempt one.
            for (part, generation, attempt) in [
                ("file-change", 1, 1),
                ("file-change", 1, 2),
                ("file-change", 2, 1),
                ("wait-for-decision", 1, 2),
                ("wait-for-decision", 2, 1),
            ] {
                let lease = Fence {
                    id: run_id,
                    part,
                    generation,
                    attempt,
                    lease_token: Uuid::new_v4(),
                };
                assert!(matches!(
                    super::attempt_caller(CallAs::Party, &snapshot, lease),
                    Some(AttemptCaller::Party {
                        party: admitted,
                        subject: "verified-subject",
                        run_id: id,
                        step,
                        number,
                    }) if admitted == party && id == run_id && step == part && number == attempt
                ));
                assert!(matches!(
                    super::attempt_caller(CallAs::Service, &snapshot, lease),
                    Some(AttemptCaller::Service)
                ));
                assert!(super::attempt_caller(CallAs::Party, &unpaired, lease).is_none());
            }
        }
    }

    fn review() -> &'static CompletionContract {
        static CONTRACT: std::sync::OnceLock<CompletionContract> = std::sync::OnceLock::new();
        CONTRACT.get_or_init(|| {
            CompletionContract::new(crate::contracts::casework_completion_schema()).unwrap()
        })
    }

    fn result(status: &str) -> Value {
        let digest = |c: char| format!("sha256:{}", c.to_string().repeat(64));
        let mut result = json!({
            "resultId": "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
            "requestId": "1b2c3d4e-5f60-4a7b-8c9d-0e1f2a3b4c5d",
            "subject": {"source": "applications", "type": "application",
                "id": "c8e1f0a2-3b4c-4d5e-8f60-7a8b9c0d1e2f", "version": "1",
                "digest": digest('a')},
            "policy": {"id": "application-review", "version": "1", "digest": digest('b')},
            "submissionDigest": digest('c'),
            "status": status,
            "completedAt": "2026-10-11T10:00:00Z",
            "availableUntil": "2026-11-11T10:00:00Z",
        });
        if status == "rejected" {
            result["outcome"] = json!("not-eligible");
        }
        result
    }

    fn wait(
        read: Option<CompletionObservation>,
        on_timeout: Option<&str>,
        timed_out: bool,
    ) -> super::Sent<super::Detail> {
        wait_result(review(), read, "decide", on_timeout, None, timed_out, 900)
    }

    #[test]
    fn missing_or_invalid_decision_time_holds_even_at_timeout() {
        let cutoff = crate::definition::parse_timestamp(&json!("2026-10-11T10:00:00Z")).unwrap();
        for time in [None, Some(json!("invalid"))] {
            let mut value = result("approved");
            if let Some(time) = time {
                value["completedAt"] = time;
            } else {
                value.as_object_mut().unwrap().remove("completedAt");
            }
            let observation = super::apply_completion_cutoff(
                review(),
                CompletionObservation::Settled(value),
                cutoff,
            );
            let sent = wait(Some(observation), Some("withdraw"), true);
            assert!(sent.detail.recovery_hold);
            assert!(sent.detail.next.is_none());
            assert!(sent.detail.output.is_none());
        }
    }

    #[test]
    fn settled_result_at_the_service_deadline_wins() {
        let settled = wait_result(
            review(),
            Some(CompletionObservation::Settled(result("approved"))),
            "decide",
            Some("retry"),
            Some("escalate"),
            true,
            900,
        );
        assert_eq!(settled.detail.next.as_deref(), Some("decide"));
        assert!(!settled.detail.service_deadline_routed);
        let pending = wait_result(
            review(),
            Some(CompletionObservation::Pending { retry_after: None }),
            "decide",
            Some("retry"),
            Some("escalate"),
            true,
            900,
        );
        assert_eq!(pending.detail.next.as_deref(), Some("escalate"));
        assert!(pending.detail.service_deadline_routed);
        assert!(pending.detail.output.is_none());
    }

    fn permanent(sent: &super::Sent<super::Detail>) -> Option<&'static str> {
        matches!(sent.outcome, SendOutcome::Permanent { .. })
            .then_some(sent.detail.failure_code)
            .flatten()
    }

    #[test]
    fn only_an_accepted_answer_clears_an_earlier_uncertain_attempt() {
        for code in [
            "completion-invalid-response",
            "completion-unavailable",
            "completion-unusable-retry-after",
            "deadline-reached",
            "evidence-unavailable",
            crate::read_in_force::IN_FORCE_AMBIGUOUS,
            "invalid-command",
            "invalid-response",
            "observation-budget-exhausted",
            "operation-unbound",
            "protected-state-invalid",
            "review-history-full",
            "snapshot-incompatible",
            "target-conditions-mismatch",
        ] {
            // Nothing was sent before: the hold stays as it is.
            let first = keep_uncertain(held(code), false);
            assert_eq!(permanent(&first), Some(code));
            assert!(first.detail.recovery_hold && !first.detail.uncertain);

            let later = keep_uncertain(held(code), true);
            assert_eq!(later.outcome, SendOutcome::MaybeSent, "{code}");
            assert_eq!(later.detail.failure_code, Some(code));
            assert!(later.detail.recovery_hold && later.detail.uncertain);

            let stopped = keep_uncertain(failed(code, false), true);
            assert_eq!(stopped.outcome, SendOutcome::MaybeSent, "{code}");
            assert!(!stopped.detail.recovery_hold && stopped.detail.uncertain);
        }

        // A retry that is already scheduled stays scheduled.
        let retried = keep_uncertain(
            call_result(
                CallOutcome::UncertainRetryable {
                    code: "rate-limited".into(),
                    retry_after: None,
                },
                "next",
                None,
                true,
            ),
            true,
        );
        assert!(matches!(retried.outcome, SendOutcome::Transient { .. }));
        assert!(retried.detail.uncertain);

        // An accepted answer settles the step, and a read that looks again
        // later is an answer too.
        for answer in [accepted(advance("next".into(), None)), recheck_revision(60)] {
            let settled = keep_uncertain(answer, true);
            assert!(matches!(settled.outcome, SendOutcome::Accepted { .. }));
            assert!(!settled.detail.uncertain);
        }
    }

    /// Scheduling checks the grant before it looks for an earlier answer, and a
    /// payout can still arrive after a refusal. Neither refusal says what became
    /// of the attempt before it.
    #[test]
    fn a_refusal_after_a_lost_answer_leaves_a_booking_and_a_payout_in_doubt() {
        for code in ["product-forbidden", "invalid-command", "payment-refused"] {
            let refused = CallOutcome::Refused { code: code.into() };
            let kept = keep_uncertain(call_result(refused, "next", None, true), true);
            assert_eq!(kept.outcome, SendOutcome::MaybeSent, "{code}");
            assert!(kept.detail.uncertain, "{code}");
        }
    }

    #[test]
    fn only_a_changed_question_proves_that_no_request_is_open() {
        use crate::own_work::{
            CASEWORK_CONTRACT_DIFFERS, CASEWORK_TOO_OLD, OFFICE_POLICY_CHANGED, QUESTION_CHANGED,
            REVIEW_POLICY_DIFFERS,
        };
        for (code, uncertain) in [
            (QUESTION_CHANGED, false),
            (RESULT_EXPIRED, true),
            (OFFICE_POLICY_CHANGED, true),
            (CASEWORK_TOO_OLD, true),
            (CASEWORK_CONTRACT_DIFFERS, true),
            (REVIEW_POLICY_DIFFERS, true),
        ] {
            let refused = CallOutcome::Refused { code: code.into() };
            let sent = keep_uncertain(call_result(refused, "next", None, true), true);
            assert_eq!(sent.detail.failure_code, Some(code));
            assert!(sent.detail.recovery_hold, "{code}");
            assert_eq!(sent.detail.uncertain, uncertain, "{code}");
        }
    }

    #[test]
    fn a_settled_result_advances_with_the_result_as_the_step_output() {
        for status in [
            "approved",
            "rejected",
            "changes-requested",
            "answered",
            "cancelled",
            "superseded",
        ] {
            for timed_out in [false, true] {
                let sent = wait(
                    Some(CompletionObservation::Settled(result(status))),
                    Some("withdraw"),
                    timed_out,
                );
                assert!(
                    matches!(sent.outcome, SendOutcome::Accepted { .. }),
                    "{status}"
                );
                assert_eq!(sent.detail.next.as_deref(), Some("decide"), "{status}");
                assert_eq!(sent.detail.output, Some(result(status)), "{status}");
                assert_eq!(sent.detail.recheck_seconds, None);
            }
        }
        let mut carried = result("approved");
        carried["unexpected"] = json!("value");
        let sent = wait(Some(CompletionObservation::Settled(carried)), None, false);
        assert_eq!(permanent(&sent), Some("completion-invalid-response"));
    }

    #[test]
    fn a_pending_result_keeps_waiting_until_the_timeout() {
        let sent = wait(
            Some(CompletionObservation::Pending { retry_after: None }),
            None,
            false,
        );
        assert!(matches!(sent.outcome, SendOutcome::Accepted { .. }));
        assert_eq!(sent.detail.next, None);
        assert_eq!(sent.detail.output, None);
        assert_eq!(sent.detail.recheck_seconds, Some(900));
        let sent = wait(
            Some(CompletionObservation::Pending { retry_after: None }),
            Some("withdraw"),
            true,
        );
        assert!(matches!(sent.outcome, SendOutcome::Accepted { .. }));
        assert_eq!(sent.detail.next.as_deref(), Some("withdraw"));
        assert_eq!(sent.detail.output, None);
        assert_eq!(sent.detail.recheck_seconds, None);
        assert_eq!(
            permanent(&wait(
                Some(CompletionObservation::Pending { retry_after: None }),
                None,
                true
            )),
            Some("wait-timed-out")
        );
    }

    #[test]
    fn an_unreadable_result_at_the_timeout_takes_the_timeout_route() {
        let busy = || {
            Some(CompletionObservation::from_failure(
                CallOutcome::Retryable {
                    code: "rate-limited".into(),
                    retry_after: None,
                },
            ))
        };
        for read in [busy(), None] {
            let sent = wait(read, Some("withdraw"), true);
            assert_eq!(sent.detail.next.as_deref(), Some("withdraw"));
        }
        for read in [busy(), None] {
            assert_eq!(permanent(&wait(read, None, true)), Some("wait-timed-out"));
        }
    }

    #[test]
    fn not_held_on_an_observation_never_routes_and_never_fails_the_run() {
        let contract = CompletionContract::new(&crate::breg_proposal::completion_schema(
            crate::protocol::Operation::SubmitProposal,
            json!({"type": "object"}),
        ))
        .unwrap();
        for timed_out in [false, true] {
            let sent = wait_result(
                &contract,
                Some(CompletionObservation::Hold {
                    code: "mandate-not-held".into(),
                }),
                "decide",
                Some("withdraw"),
                Some("escalate"),
                timed_out,
                900,
            );
            assert_eq!(permanent(&sent), Some("mandate-not-held"));
            assert!(sent.detail.recovery_hold);
            assert!(!sent.detail.uncertain);
            assert_eq!(sent.detail.next, None);
            assert_eq!(sent.detail.output, None);
            assert_eq!(sent.detail.recheck_seconds, None);
            assert!(
                sent.detail.follow.is_none(),
                "keep the last good observation"
            );
        }
    }

    #[test]
    fn a_request_the_producer_no_longer_holds_fails_with_its_own_code() {
        for timed_out in [false, true] {
            assert_eq!(
                permanent(&wait(
                    Some(CompletionObservation::Hold {
                        code: "review-request-unknown".into()
                    }),
                    Some("withdraw"),
                    timed_out
                )),
                Some("review-request-unknown")
            );
            assert_eq!(
                permanent(&wait(
                    Some(CompletionObservation::Hold {
                        code: "review-result-expired".into()
                    }),
                    Some("withdraw"),
                    timed_out
                )),
                Some("review-result-expired")
            );
            assert_eq!(
                permanent(&wait(
                    Some(CompletionObservation::from_failure(CallOutcome::Refused {
                        code: "product-forbidden".into()
                    })),
                    Some("withdraw"),
                    timed_out
                )),
                Some("product-forbidden")
            );
        }
        for outcome in [
            CallOutcome::Success(Value::Null),
            CallOutcome::ReceiptExpired,
        ] {
            assert_eq!(
                permanent(&wait(
                    Some(CompletionObservation::from_failure(outcome)),
                    None,
                    false
                )),
                Some("invalid-response")
            );
        }
        assert_eq!(
            permanent(&wait(
                Some(CompletionObservation::from_failure(CallOutcome::Refused {
                    code: "Bearer synthetic-secret-canary".into()
                })),
                None,
                false
            )),
            Some("completion-unavailable")
        );
    }

    #[test]
    fn a_failed_read_before_the_timeout_keeps_waiting_at_its_hint_or_the_retry_ceiling() {
        for (hint, expected) in [
            (None, 300),
            (Some(Duration::from_secs(5)), 30),
            (Some(Duration::from_secs(120)), 120),
            (Some(Duration::from_secs(3600)), 3600),
        ] {
            let sent = wait(
                Some(CompletionObservation::from_failure(
                    CallOutcome::Retryable {
                        code: "rate-limited".into(),
                        retry_after: hint,
                    },
                )),
                None,
                false,
            );
            assert!(matches!(sent.outcome, SendOutcome::Accepted { .. }));
            assert_eq!(sent.detail.next, None);
            assert_eq!(sent.detail.output, None);
            assert_eq!(sent.detail.recheck_seconds, Some(expected), "{hint:?}");
            assert_eq!(sent.detail.failure_code, Some("rate-limited"));
            assert_eq!(attempt_class(&Ok(sent)), StepAttempt::Transient);
        }
        let sent = wait(None, None, false);
        assert!(matches!(sent.outcome, SendOutcome::Accepted { .. }));
        assert_eq!(sent.detail.recheck_seconds, Some(300));
        assert_eq!(sent.detail.failure_code, Some("attempt-timeout"));
        let sent = wait_result(review(), None, "decide", None, None, false, 120);
        assert_eq!(
            sent.detail.recheck_seconds,
            Some(300),
            "a failed transport retains its bounded retry pause"
        );
        assert_eq!(attempt_class(&Ok(sent)), StepAttempt::Transient);
        assert_eq!(
            attempt_class(&Ok(wait(
                Some(CompletionObservation::Pending { retry_after: None }),
                None,
                false
            ))),
            StepAttempt::Accepted
        );
    }

    #[test]
    fn a_product_pause_hint_reaches_the_retry_schedule_only_for_definite_retries() {
        let rate_limited = |retry_after| CallOutcome::Retryable {
            code: "rate-limited".into(),
            retry_after,
        };
        let hint = Some(Duration::from_secs(30));
        let sent = call_result(rate_limited(hint), "next", None, false);
        assert_eq!(sent.outcome, SendOutcome::Transient { retry_after: hint });
        assert_eq!(sent.detail.failure_code, Some("rate-limited"));
        assert_eq!(
            call_result(rate_limited(None), "next", None, false).outcome,
            SendOutcome::Transient { retry_after: None }
        );
        // An attempt after an unknown outcome stays held: a hint never turns
        // it into an automatic resend.
        assert_eq!(
            call_result(rate_limited(hint), "next", None, true).outcome,
            SendOutcome::MaybeSent
        );
    }

    #[test]
    fn only_exhausted_explicit_availability_can_take_a_failure_edge() {
        let retryable = |code: &str| CallOutcome::Retryable {
            code: code.into(),
            retry_after: None,
        };
        for category in [
            "transport-unavailable",
            "rate-limited",
            "attempt-timeout",
            "external-unavailable",
            "external-rate-limited",
            "decision-unavailable",
        ] {
            let routed = call_result_with_failure(
                retryable(category),
                CallAs::Service,
                "success",
                Some("manual"),
                None,
                false,
                true,
            );
            assert!(matches!(routed.outcome, SendOutcome::Accepted { .. }));
            assert_eq!(routed.detail.next.as_deref(), Some("manual"));
            assert_eq!(routed.detail.failure_code, Some(category));
            assert!(routed.detail.routed_failure);
            assert_eq!(routed.detail.output, None);
        }

        for (code, uncertain, exhausted) in [
            ("product-forbidden", false, true),
            ("credential-configuration", false, true),
            ("credential-unavailable", false, true),
            ("operation-unbound", false, true),
            ("transport-unavailable", true, true),
            ("transport-unavailable", false, false),
        ] {
            let stopped = call_result_with_failure(
                retryable(code),
                CallAs::Service,
                "success",
                Some("manual"),
                None,
                uncertain,
                exhausted,
            );
            assert_eq!(stopped.detail.next, None, "{code}");
            assert!(!stopped.detail.routed_failure, "{code}");
            assert_eq!(stopped.detail.output, None, "{code}");
        }

        let authorization = call_result_with_failure(
            CallOutcome::Refused {
                code: "product-forbidden".into(),
            },
            CallAs::Service,
            "success",
            Some("manual"),
            None,
            false,
            true,
        );
        assert_eq!(authorization.detail.next, None);
        assert_eq!(authorization.detail.failure_code, Some("product-forbidden"));
        assert!(!authorization.detail.routed_failure);
    }

    #[test]
    fn an_uncertain_function_answer_holds_with_only_a_reviewed_code() {
        for (code, expected) in [
            ("function-answer-encoded-extra", "remote-uncertain"),
            ("function-answer-encoded", "function-answer-encoded"),
        ] {
            let sent = call_result(
                CallOutcome::Uncertain { code: code.into() },
                "next",
                Some("refused"),
                false,
            );
            assert_eq!(sent.outcome, SendOutcome::MaybeSent);
            assert!(sent.detail.uncertain);
            assert!(sent.detail.next.is_none());
            assert!(sent.detail.output.is_none());
            assert_eq!(sent.detail.failure_code, Some(expected));
        }
    }

    #[test]
    fn a_busy_answer_that_may_follow_an_effect_retries_with_the_effect_unknown() {
        let unavailable = |code: &str, retry_after| CallOutcome::UncertainRetryable {
            code: code.into(),
            retry_after,
        };
        let hint = Some(Duration::from_secs(30));
        // The retry is scheduled like a definite one, and the attempt stays
        // uncertain, so an expiry before a later attempt settles it holds the
        // run instead of ending it.
        for prior_uncertainty in [false, true] {
            let sent = call_result(
                unavailable("external-unavailable", hint),
                "next",
                None,
                prior_uncertainty,
            );
            assert_eq!(sent.outcome, SendOutcome::Transient { retry_after: hint });
            assert_eq!(sent.detail.failure_code, Some("external-unavailable"));
            assert!(sent.detail.uncertain);
            assert_eq!(sent.detail.next, None);
            assert_eq!(sent.detail.output, None);
        }
        let sent = call_result(
            unavailable("Bearer synthetic-secret-canary", None),
            "next",
            None,
            false,
        );
        assert_eq!(sent.outcome, SendOutcome::Transient { retry_after: None });
        assert_eq!(sent.detail.failure_code, Some("remote-uncertain"));
    }

    #[test]
    fn a_busy_answer_that_may_follow_an_effect_retries_only_when_the_retry_fits() {
        let started = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let policy = |expires_in: Option<u64>| JobPolicy {
            attempt_timeout: Duration::from_secs(10),
            maximum_attempts: 10,
            retry: RetrySchedule::Backoff(Backoff {
                initial: Duration::from_secs(1),
                maximum: Duration::from_secs(300),
                multiplier: 2,
                jitter: Jitter::Equal,
            }),
            on_uncertain: UncertainOutcome::Hold,
            expires_at: expires_in.map(|seconds| started + Duration::from_secs(seconds)),
        };
        // The lease ends 15 seconds after the attempt starts, so a retry a
        // 120-second hint asks for lands 135 seconds in at the latest, and
        // Dispatch expires a job whose retry would land at its expiry.
        let hint = Some(Duration::from_secs(120));
        assert!(retry_fits(&policy(Some(136)), 1, started, hint));
        assert!(!retry_fits(&policy(Some(135)), 1, started, hint));
        // Without a hint the longest backoff draw counts: 16 seconds after
        // the fifth attempt, whatever the jitter.
        assert!(retry_fits(&policy(Some(32)), 5, started, None));
        assert!(!retry_fits(&policy(Some(31)), 5, started, None));
        // A job without an expiry is always retried.
        assert!(retry_fits(&policy(None), 1, started, hint));
    }

    #[test]
    fn an_unusable_completion_pause_is_held_instead_of_shortened() {
        let delay = Some(Duration::from_secs(
            u64::from(crate::operations::MAXIMUM_OBSERVATION_INTERVAL_SECONDS) + 1,
        ));
        for observation in [
            CompletionObservation::Pending { retry_after: delay },
            CompletionObservation::Retryable {
                code: "rate-limited".into(),
                retry_after: delay,
            },
        ] {
            let sent = wait(Some(observation), None, false);
            assert_eq!(permanent(&sent), Some("completion-unusable-retry-after"));
            assert_eq!(sent.detail.recheck_seconds, None);
            assert_eq!(sent.detail.output, None);
        }
    }

    fn mandate_not_held() -> CallOutcome {
        CallOutcome::DeclaredRefusal(DeclaredRefusal::new("mandate-not-held").unwrap())
    }

    #[test]
    fn a_service_refusal_keeps_only_the_effect_of_an_accepted_start() {
        for accepted_start in [false, true] {
            let code = "product-forbidden".to_owned();
            let outcome = if accepted_start {
                CallOutcome::SubmitFailed(SubmitFailure::Refused { code })
            } else {
                CallOutcome::Refused { code }
            };
            let sent = call_result(outcome, "success", Some("refused"), false);
            assert_eq!(permanent(&sent), Some("product-forbidden"));
            assert_eq!(sent.detail.draft_accepted, accepted_start);
            assert!(!sent.detail.uncertain);
            assert_eq!(sent.detail.next, None);
            assert_eq!(sent.detail.output, None);
        }
    }

    #[test]
    fn a_refused_submit_keeps_the_draft_with_or_without_a_mandate_route() {
        let submit = |route, uncertain| {
            call_result_with_failure(
                CallOutcome::SubmitFailed(SubmitFailure::DeclaredRefusal(
                    DeclaredRefusal::new("mandate-not-held").unwrap(),
                )),
                CallAs::Party,
                "success",
                None,
                route,
                uncertain,
                false,
            )
        };
        let routed = submit(Some("refused"), false);
        assert!(matches!(routed.outcome, SendOutcome::Accepted { .. }));
        assert_eq!(routed.detail.next.as_deref(), Some("refused"));
        assert_eq!(
            routed.detail.output,
            Some(json!({"refusalCode":"mandate-not-held"}))
        );
        assert_eq!(routed.detail.failure_code, None);
        let unrouted = submit(None, false);
        assert_eq!(permanent(&unrouted), Some("mandate-not-held"));
        assert_eq!(unrouted.detail.next, None);
        assert_eq!(unrouted.detail.output, None);
        for sent in [routed, unrouted] {
            assert!(sent.detail.draft_accepted);
            assert!(!sent.detail.completed_without_effect);
            assert!(!sent.detail.uncertain);
        }

        let held = submit(Some("refused"), true);
        assert_eq!(held.outcome, SendOutcome::MaybeSent);
        assert!(held.detail.uncertain);
        assert!(!held.detail.completed_without_effect);
        assert_eq!(held.detail.next, None);
        assert_eq!(held.detail.output, None);
    }

    #[test]
    fn an_unknown_submit_neither_routes_nor_completes_without_effect() {
        for outcome in [
            CallOutcome::Uncertain {
                code: "transport-uncertain".into(),
            },
            CallOutcome::ReceiptExpired,
        ] {
            let sent = call_result(outcome, "success", Some("refused"), false);
            assert_eq!(sent.outcome, SendOutcome::MaybeSent);
            assert!(sent.detail.uncertain);
            assert!(!sent.detail.draft_accepted);
            assert!(!sent.detail.completed_without_effect);
            assert_eq!(sent.detail.next, None);
            assert_eq!(sent.detail.output, None);
        }
    }

    #[test]
    fn a_retryable_submit_keeps_the_draft_and_the_retry_schedule() {
        let retry_after = Some(Duration::from_secs(5));
        let sent = call_result(
            CallOutcome::SubmitFailed(SubmitFailure::Retryable {
                code: "rate-limited".into(),
                retry_after,
            }),
            "success",
            None,
            false,
        );
        assert_eq!(sent.outcome, SendOutcome::Transient { retry_after });
        assert_eq!(sent.detail.failure_code, Some("rate-limited"));
        assert!(sent.detail.draft_accepted);
        assert!(!sent.detail.completed_without_effect);
    }

    #[test]
    fn mandate_not_held_takes_only_the_declared_refusal_route() {
        let sent = call_result_with_failure(
            mandate_not_held(),
            CallAs::Party,
            "success",
            Some("unavailable"),
            Some("refused"),
            false,
            true,
        );
        assert!(matches!(sent.outcome, SendOutcome::Accepted { .. }));
        assert_eq!(sent.detail.next.as_deref(), Some("refused"));
        assert_eq!(
            sent.detail.output,
            Some(json!({"refusalCode":"mandate-not-held"}))
        );
        assert_eq!(sent.detail.failure_code, None);
        assert!(sent.detail.completed_without_effect);
        assert!(!sent.detail.draft_accepted);
    }

    #[test]
    fn unrouted_mandate_not_held_fails_the_run_with_that_code() {
        let sent = call_result_with_failure(
            mandate_not_held(),
            CallAs::Party,
            "success",
            Some("unavailable"),
            None,
            false,
            true,
        );
        assert_eq!(
            sent.outcome,
            SendOutcome::Permanent {
                code: registry_platform_dispatch::FailureCode::new("mandate-not-held").unwrap(),
            }
        );
        assert_eq!(sent.detail.failure_code, Some("mandate-not-held"));
        assert_eq!(sent.detail.next, None);
        assert_eq!(sent.detail.output, None);
        assert!(!sent.detail.uncertain);

        let service = call_result(mandate_not_held(), "success", None, false);
        assert_eq!(permanent(&service), Some("product-refused"));
    }

    #[test]
    fn mandate_not_held_during_preparation_routes_only_for_a_party() {
        let prepare = |call_as, uncertain| {
            preparation_failure(
                mandate_not_held(),
                call_as,
                "success",
                Some("refused"),
                uncertain,
            )
        };
        let routed = prepare(CallAs::Party, false);
        assert_eq!(routed.detail.next.as_deref(), Some("refused"));
        assert_eq!(
            routed.detail.output,
            Some(json!({"refusalCode":"mandate-not-held"}))
        );
        assert_eq!(
            permanent(&prepare(CallAs::Service, false)),
            Some("product-refused")
        );
        let held = prepare(CallAs::Party, true);
        assert_eq!(held.outcome, SendOutcome::MaybeSent);
        assert_eq!(held.detail.next, None);
    }

    #[test]
    fn revocation_after_unknown_outcome_holds_the_run() {
        let held = call_result_with_failure(
            mandate_not_held(),
            CallAs::Party,
            "success",
            None,
            Some("refused"),
            true,
            false,
        );
        assert_eq!(held.outcome, SendOutcome::MaybeSent);
        assert!(held.detail.uncertain);
        assert!(!held.detail.completed_without_effect);
        assert_eq!(held.detail.next, None);
        assert_eq!(held.detail.output, None);
    }

    #[test]
    fn declared_refusal_routes_only_with_opt_in_and_no_prior_uncertainty() {
        let refusal =
            || CallOutcome::DeclaredRefusal(DeclaredRefusal::new("label-not-eligible").unwrap());
        let routed = call_result(refusal(), "success", Some("not-eligible"), false);
        assert!(matches!(routed.outcome, SendOutcome::Accepted { .. }));
        assert_eq!(routed.detail.next.as_deref(), Some("not-eligible"));
        assert_eq!(
            routed.detail.output,
            Some(json!({"refusalCode":"label-not-eligible"}))
        );
        assert!(routed.detail.completed_without_effect);

        for prior_uncertainty in [false, true] {
            let refused = call_result(refusal(), "success", None, prior_uncertainty);
            assert_eq!(
                refused.detail.failure_code,
                Some(if prior_uncertainty {
                    "refused-after-doubt"
                } else {
                    "product-refused"
                })
            );
            assert_eq!(refused.detail.next, None);
            assert_eq!(refused.detail.output, None);
            assert_eq!(
                refused.outcome,
                if prior_uncertainty {
                    SendOutcome::MaybeSent
                } else {
                    SendOutcome::Permanent {
                        code: registry_platform_dispatch::FailureCode::new("product-refused")
                            .unwrap(),
                    }
                }
            );
        }
        let held = call_result(refusal(), "success", Some("not-eligible"), true);
        assert_eq!(held.outcome, SendOutcome::MaybeSent);
        assert_eq!(held.detail.next, None);
        assert_eq!(held.detail.failure_code, Some("refused-after-doubt"));
        assert!(!held.detail.completed_without_effect);
    }

    #[test]
    fn a_refusal_without_a_name_has_the_same_code_after_an_unclear_attempt() {
        let refused = || CallOutcome::Refused {
            code: "product-refused".into(),
        };
        let first = call_result(refused(), "success", None, false);
        assert_eq!(permanent(&first), Some("product-refused"));
        let later = call_result(refused(), "success", None, true);
        assert_eq!(later.outcome, SendOutcome::MaybeSent);
        assert_eq!(later.detail.failure_code, Some("refused-after-doubt"));
        assert!(later.detail.uncertain);
        // The service can take the same command once its access is back.
        let forbidden = CallOutcome::Refused {
            code: "product-forbidden".into(),
        };
        let forbidden = call_result(forbidden, "success", None, true);
        assert_eq!(forbidden.detail.failure_code, Some("product-forbidden"));
    }

    #[test]
    fn a_refused_review_request_holds_the_run_and_keeps_what_is_unknown() {
        for reason in [
            "office-policy-changed",
            "question-changed",
            "review-result-expired",
            "casework-too-old",
            "casework-contract-differs",
            "review-policy-differs",
        ] {
            for uncertain in [false, true] {
                let sent = call_result(
                    CallOutcome::Refused {
                        code: reason.into(),
                    },
                    "success",
                    None,
                    uncertain,
                );
                assert_eq!(sent.detail.failure_code, Some(reason));
                assert!(sent.detail.recovery_hold, "the run waits for a person");
                // A changed question proves that this run has no open request.
                let unknown = uncertain && reason != "question-changed";
                assert_eq!(sent.detail.uncertain, unknown, "{reason}");
                assert_eq!(sent.detail.next, None);
            }
        }
    }

    #[test]
    fn a_register_that_no_longer_takes_the_saved_action_holds_the_run() {
        for reason in [
            "action-contract-changed",
            "action-unavailable",
            "prepared-command-mismatch",
        ] {
            for uncertain in [false, true] {
                let refused = || CallOutcome::Refused {
                    code: reason.into(),
                };
                for sent in [
                    call_result(refused(), "success", Some("refused"), uncertain),
                    preparation_failure(
                        refused(),
                        CallAs::Service,
                        "success",
                        Some("refused"),
                        uncertain,
                    ),
                ] {
                    assert_eq!(sent.detail.failure_code, Some(reason));
                    assert!(sent.detail.recovery_hold, "the run waits for a person");
                    assert_eq!(sent.detail.uncertain, uncertain, "{reason}");
                    assert_eq!(sent.detail.next, None);
                }
            }
        }
    }

    #[test]
    fn two_records_in_force_hold_the_run_for_a_person() {
        for uncertain in [false, true] {
            let sent = call_result(
                CallOutcome::Refused {
                    code: "in-force-ambiguous".into(),
                },
                "success",
                Some("none-in-force"),
                uncertain,
            );
            assert_eq!(sent.detail.failure_code, Some("in-force-ambiguous"));
            assert!(sent.detail.recovery_hold, "the run waits for a person");
            assert_eq!(sent.detail.next, None);
            assert_eq!(sent.detail.output, None);
        }
        let other = call_result(
            CallOutcome::Refused {
                code: "product-forbidden".into(),
            },
            "success",
            None,
            false,
        );
        assert!(!other.detail.recovery_hold, "other refusals still fail");
    }

    #[test]
    fn operator_codes_preserve_reviewed_categories_and_scrub_runtime_text() {
        for code in [
            "review-result-expired",
            "action-contract-changed",
            "target-conditions-mismatch",
            "external-rate-limited",
        ] {
            assert_eq!(safe_code(code, "completion-unavailable"), code);
        }
        assert_eq!(
            safe_code("credential-refused", "remote-refused"),
            "credential-refused"
        );
        assert_eq!(
            safe_code("credential-configuration", "remote-refused"),
            "credential-configuration"
        );
        assert_eq!(
            safe_code("rate-limited", "remote-retryable"),
            "rate-limited"
        );
        assert_eq!(
            safe_code("Bearer synthetic-secret-canary", "remote-refused"),
            "remote-refused"
        );
        assert_eq!(
            safe_code("403-canary-secret", "remote-refused"),
            "remote-refused"
        );
    }

    #[test]
    fn blocked_proposal_reads_and_waits_hold_with_allowlisted_codes() {
        use crate::protocol::Operation;

        let contract = CompletionContract::new(&crate::breg_proposal::completion_schema(
            Operation::SubmitProposal,
            json!({"type": "object"}),
        ))
        .unwrap();
        for code in ["proposal-package-changed", "proposal-application-blocked"] {
            let refused = CallOutcome::Refused { code: code.into() };
            let sent = read_proposal_blocked_hold(Operation::ReadProposal, &refused, false)
                .expect("ReadProposal dispatch holds on blocked Proposal");
            assert_eq!(permanent(&sent), Some(code));
            assert!(sent.detail.recovery_hold);
            assert!(!sent.detail.uncertain);
            assert_eq!(sent.detail.next, None);
            assert_eq!(sent.detail.output, None);

            let uncertain = read_proposal_blocked_hold(Operation::ReadProposal, &refused, true)
                .expect("prior uncertainty stays uncertain");
            assert_eq!(uncertain.outcome, SendOutcome::MaybeSent);
            assert_eq!(uncertain.detail.failure_code, Some(code));
            assert!(!uncertain.detail.recovery_hold && uncertain.detail.uncertain);

            for other in [
                Operation::StartProposal,
                Operation::SubmitProposal,
                Operation::CancelProposal,
                Operation::ReadRecord,
                Operation::InvokeBregAction,
            ] {
                assert!(
                    read_proposal_blocked_hold(other, &refused, false).is_none(),
                    "{other:?} must not trigger a blocked-Proposal hold"
                );
            }

            for unrelated in [
                call_result_with_failure(
                    CallOutcome::Refused { code: code.into() },
                    CallAs::Party,
                    "await",
                    Some("unavailable"),
                    Some("refused"),
                    false,
                    true,
                ),
                preparation_failure(
                    CallOutcome::Refused { code: code.into() },
                    CallAs::Party,
                    "await",
                    Some("refused"),
                    false,
                ),
            ] {
                assert_eq!(permanent(&unrelated), Some(code));
                assert!(!unrelated.detail.recovery_hold);
                assert!(!unrelated.detail.uncertain);
            }

            for timed_out in [false, true] {
                let waited = wait_result(
                    &contract,
                    Some(CompletionObservation::Hold { code: code.into() }),
                    "decide",
                    Some("late"),
                    Some("escalate"),
                    timed_out,
                    900,
                );
                assert_eq!(permanent(&waited), Some(code));
                assert!(waited.detail.recovery_hold);
                assert!(!waited.detail.uncertain);
                assert_eq!(waited.detail.next, None);
                assert_eq!(waited.detail.output, None);
            }
        }
        assert_eq!(
            safe_code("proposal-blocked", "remote-refused"),
            "remote-refused"
        );
        assert!(read_proposal_blocked_hold(
            Operation::ReadProposal,
            &CallOutcome::Refused {
                code: "proposal-blocked".into(),
            },
            false,
        )
        .is_none());
        let invalid = call_result(
            CallOutcome::Refused {
                code: "invalid-response".into(),
            },
            "await",
            None,
            false,
        );
        assert_eq!(permanent(&invalid), Some("invalid-response"));
        assert!(!invalid.detail.recovery_hold);
    }
}
