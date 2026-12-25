// SPDX-License-Identifier: Apache-2.0
//! The way out for a run whose retained definition this version refuses. A
//! cancel ends it, and so does its limit. Nothing here compiles the definition:
//! what the run did is read from its saved commands.
use super::{recovery::Named, *};
use crate::{
    definition::FrozenFacts,
    protocol::{
        AdapterSet, CallRequest, Operation, ReceiptCheck, ReceiptCheckResult, ReconciliationOutcome,
    },
    reason::{validate_reason, CoordinatorReason},
};
use serde_json::json;

/// The failure code of a held run that a cancel ended while an office may still
/// have its review. Nobody will withdraw that request.
pub(crate) const REVIEW_LEFT_OPEN: &str = "review-left-open";
/// The failure code of a step in doubt that a person closed after they looked at
/// its receiver. The doubt stays, and nothing waits for its end any more.
pub(super) const RECEIVER_CHECKED: &str = "receiver-checked";
/// The most held runs that one sweep ends. The next sweep takes the rest.
const HELD_RUNS_PER_SWEEP: usize = 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HeldEnd {
    Cancel,
    Limit,
    /// A person looked at the receiver of the command in doubt.
    Checked,
}

/// An attempt whose lease still runs. One whose lease lapsed sends nothing new,
/// because it checks its lease before it sends. What it sent may still arrive.
const IN_FLIGHT: &str = "(j.state='leased' AND j.lease_expires_at>clock_timestamp())";

/// The current step of a run, locked before the run as Dispatch does.
struct Current {
    step: String,
    snapshot: Option<Value>,
    outputs: Option<Value>,
    command: Option<Value>,
    uncertain: bool,
    failure_code: Option<String>,
    overdue: bool,
    /// The history after the backup is missing, so nothing is certain.
    restored: bool,
}

impl Store {
    /// End a run without its definition. The caller holds no lock, or the locks
    /// of the current step and the run. Returns `None` and changes nothing when
    /// the run has ended already, when an attempt is still in flight, or when
    /// `still_held` is asked for and another service lifted the hold. The lines
    /// about messages that ended unsent are for the log after the commit.
    ///
    /// A mark that an effect may have happened stays, and the run ends all the
    /// same. It ends as `cancelled` only when no command that writes can have
    /// been sent.
    pub(super) async fn end_held_run(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        why: HeldEnd,
        still_held: bool,
    ) -> Result<Option<(RunOutcome, Vec<StoppedRun>)>> {
        let ns = &self.namespace;
        let Some(row) = tx
            .query_opt(
                &format!(
                    "SELECT r.step,r.snapshot,r.outputs,j.command,r.deadline_at<=clock_timestamp(),r.restore_review_required,j.uncertain,j.failure_code
                     FROM {ns}.jobs j JOIN {ns}.runs r ON r.run_id=j.run_id AND r.step=j.step
                     WHERE j.run_id=$1 AND NOT {IN_FLIGHT} AND r.state NOT IN ({ENDED_STATES})
                       AND (r.hold_code IS NOT NULL OR NOT $2) FOR UPDATE OF j,r"
                ),
                &[&run, &still_held],
            )
            .await
            .map_err(unavailable)?
        else {
            return Ok(None);
        };
        let current = Current {
            step: row.get(0),
            snapshot: row.get(1),
            outputs: row.get(2),
            command: row.get(3),
            overdue: row.get(4),
            restored: row.get(5),
            uncertain: row.get(6),
            failure_code: row.get(7),
        };
        if why == HeldEnd::Checked {
            tx.execute(
                &format!(
                    "UPDATE {ns}.jobs SET state='expired',expired_at=transaction_timestamp(),failure_code='{RECEIVER_CHECKED}',
                       failure_path=NULL,hold_detail=NULL,next_attempt_at=NULL,attempt_started_at=NULL,lease_expires_at=NULL,
                       lease_token=NULL,delivered_at=NULL,dead_lettered_at=NULL,updated_at=transaction_timestamp()
                     WHERE run_id=$1 AND step=$2"
                ),
                &[&run, &current.step],
            )
            .await
            .map_err(unavailable)?;
        }
        let snapshot = current
            .snapshot
            .as_ref()
            .map(|sealed| self.open_value::<RunSnapshot>(run, "snapshot", "", sealed))
            .transpose()?;
        let facts = snapshot
            .as_deref()
            .map(FrozenFacts::read)
            .unwrap_or_default();
        // A linked disposition belongs to the open work of another run.
        let work = facts
            .deadline_follow_up
            .as_ref()
            .filter(|_| !matches!(snapshot, Some(RunSnapshot::Continuation { .. })));

        // Nobody learns more about a withdrawal after the end, whether the
        // definition can be read or not. The code of the run then says that the
        // request may still be open, so the call no longer has to. A result that
        // Casework no longer keeps proves that the request has ended.
        // Somebody who looked at the receiver knows more, so their word stands.
        let withdrawal = why != HeldEnd::Checked
            && self.saved_operation(run, &current.step, current.command.as_ref())
                == Some(Operation::CancelReviewRequest);
        let why = if why == HeldEnd::Cancel && current.overdue && withdrawal {
            HeldEnd::Limit
        } else {
            why
        };
        let proven = withdrawal && current.failure_code.as_deref() == Some(RESULT_EXPIRED);
        let unconfirmed = withdrawal && !proven && (why == HeldEnd::Limit || current.uncertain);
        if proven || unconfirmed {
            tx.execute(
                &format!(
                    "UPDATE {ns}.jobs SET uncertain=false,failure_code=COALESCE($3,failure_code),
                       failure_path=CASE WHEN $3::text IS NULL THEN failure_path END,
                       hold_detail=CASE WHEN $3::text IS NULL THEN hold_detail END
                     WHERE run_id=$1 AND step=$2"
                ),
                &[
                    &run,
                    &current.step,
                    &unconfirmed.then_some(WITHDRAWAL_UNCONFIRMED),
                ],
            )
            .await
            .map_err(unavailable)?;
        }
        let outcome = match why {
            HeldEnd::Limit => RunOutcome::Expired,
            HeldEnd::Cancel if !current.restored && self.wrote_nothing(tx, run).await? => {
                RunOutcome::Cancelled
            }
            HeldEnd::Cancel | HeldEnd::Checked => RunOutcome::CancelledAfterEffect,
        };
        // The withdrawal of the workflow does not run at the limit either, and
        // no link leads the office to the request.
        let code = if unconfirmed {
            WITHDRAWAL_UNCONFIRMED
        } else if self.review_may_be_open(tx, run, &facts, &current).await? {
            REVIEW_LEFT_OPEN
        } else {
            match why {
                HeldEnd::Limit => "deadline-reached",
                HeldEnd::Cancel => "cancelled",
                HeldEnd::Checked => RECEIVER_CHECKED,
            }
        };
        // `cancelled` says that a step was never sent. One that may have been
        // sent and waits for another attempt expires instead.
        tx.execute(
            &format!(
                "UPDATE {ns}.jobs SET state=CASE WHEN uncertain THEN 'expired' ELSE 'cancelled' END,
                   expired_at=CASE WHEN uncertain THEN transaction_timestamp() END,
                   next_attempt_at=NULL,attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL,
                   updated_at=transaction_timestamp()
                 WHERE run_id=$1 AND state IN ('pending','leased')"
            ),
            &[&run],
        )
        .await
        .map_err(unavailable)?;
        self.settle_unsent(tx, run).await.map_err(unavailable)?;
        tx.execute(
            &format!(
                "UPDATE {ns}.runs SET state=$2,failure_code=$3,failure_path=NULL,completed_at=clock_timestamp(),
                   state_since=transaction_timestamp(),hold_code=NULL,held_at=NULL,cancel_requested=cancel_requested OR $4,
                   authored_cancel_requested=authored_cancel_requested AND authored_cancel_pending_step IS NULL,
                   authored_cancel_pending_step=NULL
                 WHERE run_id=$1"
            ),
            &[&run, &outcome.as_str(), &code, &(why != HeldEnd::Limit)],
        )
        .await
        .map_err(unavailable)?;
        self.record_handover(tx, run, &current.step, work)
            .await
            .map_err(unavailable)?;
        let untold = self
            .end_waits(tx, run, &current.step, None)
            .await
            .map_err(unavailable)?;
        self.note_state(tx, run).await.map_err(unavailable)?;
        Ok(Some((outcome, untold)))
    }

    /// The operation of a saved command, if this version knows it.
    fn saved_operation(&self, run: Uuid, step: &str, command: Option<&Value>) -> Option<Operation> {
        self.open_value::<FrozenCommand>(run, "command", step, command?)
            .ok()
            .map(|command| command.request().operation)
    }

    /// The effects of a run whose definition cannot be read, from its saved
    /// commands. A command that this version does not know is not listed.
    pub(super) async fn saved_effects(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        facts: &FrozenFacts,
        outputs: Option<&BTreeMap<String, Value>>,
    ) -> Result<Vec<EffectStatus>> {
        let rows = tx
            .query(
                &format!(
                    "SELECT step,command,uncertain OR failure_code IS NOT DISTINCT FROM '{WITHDRAWAL_UNCONFIRMED}',state='delivered'
                     FROM {}.jobs WHERE run_id=$1 AND command IS NOT NULL ORDER BY updated_at,step",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .map_err(unavailable)?;
        Ok(rows
            .iter()
            .filter_map(|row| {
                let step: String = row.get(0);
                let command: FrozenCommand = self
                    .open_value(run, "command", &step, &row.get::<_, Value>(1))
                    .ok()?;
                let request = command.request();
                let state = match (row.get(2), row.get(3)) {
                    _ if !request.operation.has_dispatch_risk() => return None,
                    (true, _) => EffectState::Unknown,
                    // Casework answered instead, so it withdrew nothing.
                    (false, true)
                        if request.operation == Operation::CancelReviewRequest
                            && outputs.is_some_and(|saved| !saved.contains_key(&step)) =>
                    {
                        return None
                    }
                    (false, true) => EffectState::Accepted,
                    (false, false) if command.left_a_draft() => EffectState::Accepted,
                    (false, false) => return None,
                };
                Some(EffectStatus {
                    operation_revision: facts.revisions.get(&step).cloned().unwrap_or_default(),
                    step,
                    operation: request.operation.identity(),
                    connection: request.connection.clone(),
                    state,
                })
            })
            .collect())
    }

    /// Whether it is certain that the run changed nothing and told nobody
    /// anything. The command is saved before it is sent and stays until the
    /// run is erased. Only a new visit removes it, and raises the generation.
    async fn wrote_nothing(&self, tx: &Transaction<'_>, run: Uuid) -> Result<bool> {
        let ns = &self.namespace;
        let reminded = tx
            .query_opt(
                &format!("SELECT 1 FROM {ns}.run_work WHERE run_id=$1 AND visit>0 AND state IN ('unknown','accepted','resolved') LIMIT 1"),
                &[&run],
            )
            .await
            .map_err(unavailable)?;
        let steps = tx
            .query(
                &format!("SELECT step,command,generation,uncertain FROM {ns}.jobs WHERE run_id=$1"),
                &[&run],
            )
            .await
            .map_err(unavailable)?;
        Ok(reminded.is_none()
            && steps.iter().all(|row| {
                let command: Option<Value> = row.get(1);
                let harmless = match &command {
                    None => row.get::<_, i64>(2) == 1,
                    // A command that this version cannot read may write.
                    Some(_) => self
                        .saved_operation(run, row.get(0), command.as_ref())
                        .is_some_and(|operation| !operation.is_mutating()),
                };
                harmless && !row.get::<_, bool>(3)
            }))
    }

    /// Whether an office may still have a review that this run asked for. A
    /// command that this version cannot read may be such a request, and outputs
    /// that it cannot read do not show that the review was answered.
    async fn review_may_be_open(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        facts: &FrozenFacts,
        current: &Current,
    ) -> Result<bool> {
        let steps = tx
            .query(
                &format!(
                    "SELECT step,command,state='delivered',uncertain,failure_code FROM {}.jobs WHERE run_id=$1 AND command IS NOT NULL",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .map_err(unavailable)?;
        let calls: Option<Vec<ReviewCall>> = steps
            .iter()
            .map(|row| {
                let step: String = row.get(0);
                let command = self
                    .open_value::<FrozenCommand>(run, "command", &step, &row.get(1))
                    .ok()?;
                // Casework ended the request and no longer keeps the result.
                let result_expired = row.get::<_, Option<&str>>(4) == Some(RESULT_EXPIRED);
                // Somebody looked in Casework and closed what they found.
                let checked = row.get::<_, Option<&str>>(4) == Some(RECEIVER_CHECKED);
                let withdrawal = command.request().operation == Operation::CancelReviewRequest;
                Some(ReviewCall {
                    request: command.request().clone(),
                    delivered: row.get::<_, bool>(2) || withdrawal && (result_expired || checked),
                    uncertain: row.get::<_, bool>(3) && !checked,
                    answered: current.failure_code.as_deref() == Some(RESULT_EXPIRED)
                        && facts.waits.get(&current.step) == Some(&step),
                    step,
                })
            })
            .collect();
        let Some(calls) = calls else {
            return Ok(true);
        };
        let stored: StoredOutputs = match &current.outputs {
            None => StoredOutputs::default(),
            Some(sealed) => match self.open_value(run, "outputs", "", sealed) {
                Ok(stored) => stored,
                Err(_) => return Ok(true),
            },
        };
        Ok(leaves_review_open(&calls, &stored, facts))
    }

    /// End the held runs that a cancel or their limit reached. Returns whether
    /// one of them could not be ended, so that the next sweep waits longer. One
    /// failure is logged and does not keep the others from ending.
    pub async fn sweep_held_runs(&self) -> bool {
        let found = match self.ending_held_runs().await {
            Ok(found) => found,
            Err(error) => {
                tracing::warn!(code = %error.code, "the held runs that ran out of time could not be read");
                return true;
            }
        };
        let mut refused = false;
        for (run, step, why) in found {
            if let Err(error) = self.end_swept_run(run, &step, why).await {
                refused = true;
                tracing::warn!(run = %run, code = %error.code, "a held run could not be ended");
            }
        }
        refused
    }

    /// A run under restore review waits for that review first. A failure that
    /// nobody can recover has ended, so it keeps its state and its reason.
    async fn ending_held_runs(&self) -> Result<Vec<(Uuid, String, HeldEnd)>> {
        let client = self.client().await.map_err(unavailable)?;
        let rows = client
            .query(
                &format!(
                    "SELECT r.run_id,r.step,r.cancel_requested OR r.authored_cancel_pending_step IS NOT NULL
                     FROM {0}.runs r JOIN {0}.jobs j ON j.run_id=r.run_id AND j.step=r.step JOIN {0}.control c ON c.id
                     WHERE r.hold_code IS NOT NULL AND r.state NOT IN ({ENDED_STATES}) AND r.payload_erased_at IS NULL
                       AND NOT r.restore_review_required AND NOT c.restore_hold AND NOT {IN_FLIGHT} AND NOT ({1})
                       AND (r.deadline_at<=transaction_timestamp() OR r.cancel_requested OR r.authored_cancel_pending_step IS NOT NULL)
                     ORDER BY random() LIMIT $1",
                    self.namespace,
                    self.settled_jobs_predicate()
                ),
                &[&(HELD_RUNS_PER_SWEEP as i64)],
            )
            .await
            .map_err(unavailable)?;
        Ok(rows
            .iter()
            .map(|row| {
                let why = if row.get(2) {
                    HeldEnd::Cancel
                } else {
                    HeldEnd::Limit
                };
                (row.get(0), row.get(1), why)
            })
            .collect())
    }

    async fn end_swept_run(&self, run: Uuid, step: &str, why: HeldEnd) -> Result<()> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        self.require_unheld(&tx).await?;
        let context = Uuid::new_v4();
        let audit = |request, outcome| {
            self.dispatch_audit(context, "held-run-ended", run, step, request, outcome)
        };
        audit(true, "intent").await.map_err(unavailable)?;
        let ended = async {
            let ended = self.end_held_run(&tx, run, why, true).await?;
            tx.commit().await.map_err(unavailable)?;
            Ok(ended)
        }
        .await;
        let outcome = match &ended {
            Ok(Some((outcome, _))) => outcome.as_str(),
            Ok(None) => "unchanged",
            Err(_) => "unknown",
        };
        audit(false, outcome).await.map_err(unavailable)?;
        if let Some((outcome, untold)) = ended? {
            self.metrics.record_run_finished(outcome);
            for line in &untold {
                self.stops.write(line);
            }
        }
        Ok(())
    }

    /// Cancel a run whose definition this version refuses. An attempt in flight
    /// comes first: the cancel is kept, and the sweep ends the run after it.
    /// The caller holds the locks of the step and the run.
    pub(super) async fn cancel_unreadable(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        actor: &Actor,
        reason: &CoordinatorReason,
    ) -> Result<Option<(RunOutcome, Vec<StoppedRun>)>> {
        let waits: bool = tx
            .query_one(
                &format!(
                    "SELECT {IN_FLIGHT} FROM {}.jobs j WHERE j.run_id=$1 AND j.step=$2",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await
            .map_err(unavailable)?
            .get(0);
        let kept = tx
            .execute(
                &format!(
                    "UPDATE {}.runs SET cancel_requested=true WHERE run_id=$1 AND NOT cancel_requested",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .map_err(unavailable)?;
        if kept > 0 || !waits {
            self.note_action(tx, run, step, "cancel", Some(actor), Some(reason))
                .await
                .map_err(unavailable)?;
        }
        if waits {
            return Ok(None);
        }
        self.end_held_run(tx, run, HeldEnd::Cancel, false).await
    }

    /// End a run whose command stays in doubt, because a person looked at its
    /// receiver. Nothing goes out again and the doubt stays, but it holds back
    /// neither a restore, nor an upgrade, nor the erasure any more.
    ///
    /// Where the service can answer for the original command, it is asked first.
    /// A receipt settles the step, so the run goes on and is not cancelled.
    /// Without an answer the word of the person counts. A payout costs money, so
    /// it also needs an answer of its Adapter. `binding` is missing when nothing
    /// says any more whom to ask.
    pub async fn cancel_checked(
        &self,
        run: Uuid,
        binding: Option<&str>,
        actor: &Actor,
        reason: &CoordinatorReason,
        expected: &ExpectedCancel,
        adapters: &dyn AdapterSet,
    ) -> Result<RunStatus> {
        let Some(checked) = expected.checked else {
            return self
                .cancel_owned_if(run, actor, reason, Some(expected))
                .await;
        };
        Self::operator(actor)?;
        validate_reason(reason, true)?;
        let named = Named {
            before: vec![
                ("checked", json!(checked.as_str())),
                ("stepRef", json!(self.reference("step-v1", &expected.step))),
                ("generation", json!(expected.generation)),
                ("attempt", json!(expected.attempt)),
            ],
            ..Named::default()
        };
        let work = async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            let doubt = self
                .doubt_to_close(&tx, run, actor, expected, checked)
                .await?;
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            let Some(command) = doubt else {
                return self.status(run).await;
            };
            let operation = command.request().operation;
            // The names of the reviewed workflow. The caller only gave the step.
            named.learned.get_or_init(|| {
                vec![
                    ("step", json!(expected.step)),
                    ("operation", json!(operation.as_str())),
                    ("connection", json!(command.request().connection)),
                ]
            });
            if operation.supports_read_receipt() {
                let answer = self
                    .ask_before_closing(run, binding, expected.held, actor, reason, adapters)
                    .await;
                match answer {
                    Some(ReceiptCheckResult::Confirmed) if expected.held => {
                        return Err(refused(
                            "cancel-refused",
                            "the receipt was found; cancel without `checked`, then reconcile the ended run",
                        ))
                    }
                    Some(ReceiptCheckResult::Confirmed) => {
                        return Err(refused(
                            "cancel-refused",
                            "the receipt was found and settled the step; inspect the run",
                        ))
                    }
                    Some(ReceiptCheckResult::NotConfirmed | ReceiptCheckResult::StillUnknown) => {}
                    Some(ReceiptCheckResult::Unavailable) | None
                        if operation == Operation::RequestDisbursement =>
                    {
                        return Err(refused(
                            "cancel-refused",
                            "the Adapter gave no usable answer; check its address and the rights of this connection, or whether the saved connections of this run can be read",
                        ))
                    }
                    Some(ReceiptCheckResult::Unavailable) | None => {}
                }
            }
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            // The run was free while the service was asked, so it is read again.
            let mut ended = None;
            if self
                .doubt_to_close(&tx, run, actor, expected, checked)
                .await?
                .is_some()
            {
                let action = history::Entry {
                    cause: Some(checked.as_str()),
                    ..history::Entry::of_action(&expected.step, "cancel", Some(actor), Some(reason))
                };
                self.note(&tx, run, action).await.map_err(unavailable)?;
                self.lift_restore_review(&tx, run)
                    .await
                    .map_err(unavailable)?;
                ended = self.end_held_run(&tx, run, HeldEnd::Checked, false).await?;
            }
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            if let Some((outcome, untold)) = ended {
                self.metrics.record_run_finished(outcome);
                for line in &untold {
                    self.stops.write(line);
                }
            }
            self.status(run).await
        };
        self.audited_naming("cancel", actor, Some(run), Some(reason), &named, work)
            .await
    }

    /// What the service says about the command, or nothing when it could not be
    /// asked, for example because its address changed. The question is an action
    /// of its own in the journal and the history. For a held run nothing knows
    /// the next step, so a receipt does not settle it here.
    async fn ask_before_closing(
        &self,
        run: Uuid,
        binding: Option<&str>,
        held: bool,
        actor: &Actor,
        reason: &CoordinatorReason,
        adapters: &dyn AdapterSet,
    ) -> Option<ReceiptCheckResult> {
        let asked = if held {
            let work = self.check_held_receipt(run, actor, reason, adapters);
            self.audited("reconcile", actor, Some(run), Some(reason), work)
                .await
                .map(Some)
        } else {
            self.reconcile_owned(run, binding?, actor, reason, adapters)
                .await
                .map(|inspection| inspection.receipt_check)
        };
        match asked {
            Ok(check) => check.map(|check| check.result),
            Err(error) => {
                tracing::warn!(code = %error.code, "a receipt could not be read before a cancel");
                None
            }
        }
    }

    /// The command in doubt that a person may close, or nothing when they
    /// closed it before with the same word. Locks the step and then the run, as
    /// Dispatch does.
    async fn doubt_to_close(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        actor: &Actor,
        expected: &ExpectedCancel,
        checked: Checked,
    ) -> Result<Option<FrozenCommand>> {
        self.authorize_run(tx, run, actor).await?;
        let row = tx
            .query_one(
                &format!(
                    "SELECT j.step=$2 AND j.generation=$3 AND j.attempt IS NOT DISTINCT FROM $4::smallint,r.state IN ({ENDED_STATES}),j.uncertain,
                       j.failure_code IS NOT DISTINCT FROM '{RECEIVER_CHECKED}',r.hold_code IS NOT NULL,{IN_FLIGHT},j.command,r.snapshot
                     FROM {0}.jobs j JOIN {0}.runs r ON r.run_id=j.run_id AND r.step=j.step
                     WHERE j.run_id=$1 FOR UPDATE OF j,r",
                    self.namespace
                ),
                &[&run, &expected.step, &expected.generation, &expected.attempt],
            )
            .await
            .map_err(unavailable)?;
        let refuse = |message| Err(refused("cancel-refused", message));
        let (same, ended, uncertain): (bool, bool, bool) = (row.get(0), row.get(1), row.get(2));
        let closed = same && ended && uncertain && row.get::<_, bool>(3);
        if !same || ended != closed || !closed && expected.held != row.get::<_, bool>(4) {
            return refuse("inspect the current step, its generation, its attempt and whether the run is held; if the command went out again, look at the receiver again");
        }
        if !uncertain {
            return refuse("no command of this step is in doubt; cancel without `checked`");
        }
        if row.get(5) {
            return refuse("an attempt is still running; when it ended, inspect the run and look at the receiver again");
        }
        let (Some(command), Some(snapshot)): (Option<Value>, Option<Value>) =
            (row.get(6), row.get(7))
        else {
            if closed {
                return Ok(None);
            }
            return refuse("the saved command is missing; keep the run for investigation");
        };
        // Its receipt also closes the work of another run.
        let snapshot: RunSnapshot = self.open_value(run, "snapshot", "", &snapshot)?;
        if matches!(snapshot, RunSnapshot::Continuation { .. }) {
            return refuse("a late decision ends only with its receipt; use reconcile");
        }
        let command: FrozenCommand = self.open_value(run, "command", &expected.step, &command)?;
        let operation = command.request().operation;
        match (checked, operation == Operation::RequestDisbursement) {
            (Checked::Receiver, true) => {
                refuse("a payout is checked at the payment provider; look at the provider's statement and use `payment-provider`")
            }
            (Checked::PaymentProvider, false) => {
                refuse("only a payout is checked at the payment provider; look at the receiver")
            }
            _ => Ok((!closed).then_some(command)),
        }
    }

    /// Check the receipt of an ended run for a call that may have taken effect.
    /// The saved command says what to ask and whom. A confirmed receipt settles
    /// the step and clears the doubt. It stores no output and starts nothing.
    /// `refusal` answers for a run that is still held: its next step is unknown.
    pub async fn reconcile_ended(
        &self,
        run: Uuid,
        actor: &Actor,
        reason: &CoordinatorReason,
        adapters: &dyn AdapterSet,
        refusal: CoordinatorError,
    ) -> Result<RunInspection> {
        validate_reason(reason, false)?;
        self.audited(
            "reconcile",
            actor,
            Some(run),
            Some(reason),
            self.check_ended_receipt(run, actor, reason, adapters, refusal),
        )
        .await
    }

    /// `reconcile_ended` inside an audit that its caller began.
    pub(super) async fn check_ended_receipt(
        &self,
        run: Uuid,
        actor: &Actor,
        reason: &CoordinatorReason,
        adapters: &dyn AdapterSet,
        refusal: CoordinatorError,
    ) -> Result<RunInspection> {
        let ns = &self.namespace;
        let ended = format!("r.state IN ({ENDED_STATES})");
        let SavedReceipt {
            step,
            binding,
            sealed,
            generation,
            check,
        } = self
            .ask_with_saved_command(run, actor, adapters, &ended, refusal)
            .await?;
        if check.result == ReceiptCheckResult::Confirmed {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            self.authorize_run(&tx, run, actor).await?;
            let settled = tx
                    .execute(
                        &format!(
                            "UPDATE {ns}.jobs SET state='delivered',attempt=GREATEST(attempt,1),uncertain=false,next_attempt_at=NULL,
                               attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL,delivered_at=transaction_timestamp(),
                               dead_lettered_at=NULL,expired_at=NULL,failure_code=NULL,failure_path=NULL,hold_detail=NULL,
                               updated_at=transaction_timestamp()
                             WHERE run_id=$1 AND step=$2 AND generation=$3 AND command=$4 AND uncertain AND state<>'leased'"
                        ),
                        &[&run, &step, &generation, &sealed],
                    )
                    .await
                    .map_err(unavailable)?;
            if settled != 1 {
                return Err(refused(
                    "reconcile-raced",
                    "run progress changed; inspect its current state",
                ));
            }
            self.note_receipt_check(&tx, run, &step, None, check.result, reason)
                .await
                .map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)?;
        } else {
            self.keep_receipt_check(run, &step, None, check.result, reason)
                .await?;
        }
        let mut inspection = self.inspect(run, &binding).await?;
        inspection.run = Self::visible_to(actor, inspection.run);
        inspection.receipt_check = Some(check);
        Ok(inspection)
    }

    /// Ask about the command in doubt of a run whose definition is refused, and
    /// keep the answer in the history. It settles nothing.
    async fn check_held_receipt(
        &self,
        run: Uuid,
        actor: &Actor,
        reason: &CoordinatorReason,
        adapters: &dyn AdapterSet,
    ) -> Result<ReceiptCheck> {
        let held = format!("r.hold_code IS NOT NULL AND r.state NOT IN ({ENDED_STATES})");
        let refusal = refused(
            "reconcile-raced",
            "run progress changed; inspect its current state",
        );
        let found = self
            .ask_with_saved_command(run, actor, adapters, &held, refusal)
            .await?;
        self.keep_receipt_check(run, &found.step, None, found.check.result, reason)
            .await?;
        Ok(found.check)
    }

    /// Ask the service about the command in doubt of a run in one of `states`.
    /// The saved command says what to ask and whom, so this takes no definition.
    async fn ask_with_saved_command(
        &self,
        run: Uuid,
        actor: &Actor,
        adapters: &dyn AdapterSet,
        states: &str,
        refusal: CoordinatorError,
    ) -> Result<SavedReceipt> {
        let ns = &self.namespace;
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.authorize_run(&tx, run, actor).await?;
        let row = tx
            .query_opt(
                &format!(
                    "SELECT r.step,r.snapshot,r.binding_digest,r.outputs,j.command,j.generation
                         FROM {ns}.runs r JOIN {ns}.jobs j ON j.run_id=r.run_id AND j.step=r.step
                         WHERE r.run_id=$1 AND {states} AND j.uncertain AND j.command IS NOT NULL"
                ),
                &[&run],
            )
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        drop(client);
        let Some(row) = row else {
            return Err(refusal);
        };
        let (step, binding): (String, String) = (row.get(0), row.get(2));
        let (sealed, generation): (Value, i64) = (row.get(4), row.get(5));
        let snapshot: Option<Value> = row.get(1);
        let command: FrozenCommand = self.open_value(run, "command", &step, &sealed)?;
        let request = command.request();
        self.require_original_connection(run, snapshot.as_ref(), &binding, request, adapters)?;
        if !request.operation.supports_read_receipt() {
            return Err(refused(
                    "reconciliation-unavailable",
                    "this operation has no authoritative original-result lookup; ask the owning service what happened",
                ));
        }
        let accepted = row
            .get::<_, Option<Value>>(3)
            .map(|sealed| self.open_value::<StoredOutputs>(run, "outputs", "", &sealed))
            .transpose()?
            .and_then(|mut stored| stored.outputs.remove(&step));
        let observation = tokio::time::timeout(
            Duration::from_secs(10),
            adapters.reconcile(request, accepted.as_ref()),
        )
        .await;
        let check = observation.as_ref().map_or(
            ReceiptCheck::UNANSWERED,
            ReconciliationOutcome::receipt_check,
        );
        if let Ok(ReconciliationOutcome::Confirmed(value)) = &observation {
            check_saved_answer(request, value)?;
        }
        Ok(SavedReceipt {
            step,
            binding,
            sealed,
            generation,
            check,
        })
    }

    /// The saved request may be asked about only where the run sent it. A name
    /// that now leads to another service would clear the doubt for nothing.
    pub(super) fn require_original_connection(
        &self,
        run: Uuid,
        snapshot: Option<&Value>,
        binding: &str,
        request: &CallRequest,
        adapters: &dyn AdapterSet,
    ) -> Result<()> {
        let snapshot: RunSnapshot = self.open_value(
            run,
            "snapshot",
            "",
            snapshot.ok_or_else(|| {
                refused("payload-erased", "only the spent-key tombstone is retained")
            })?,
        )?;
        // Its receipt must match the reviewed record, and that comparison takes
        // the definition.
        if snapshot.receipt_only(request.operation) {
            return Err(refused(
                "reconcile-refused",
                "this run records a late decision, and its receipt can be compared with the reviewed record only by a version that reads its definition",
            ));
        }
        let connections = FrozenFacts::read(&snapshot).connections.unwrap_or_default();
        if !connections.contains_key(&request.connection)
            || adapters.binding_digest_of(&connections) != binding
        {
            return Err(refused(
                "binding-conflict",
                "restore the original connections of this run before you check its receipt",
            ));
        }
        Ok(())
    }
}

/// What a service said about the saved command of a step in doubt.
struct SavedReceipt {
    step: String,
    binding: String,
    /// The command as it is stored, and the generation that it belongs to.
    sealed: Value,
    generation: i64,
    check: ReceiptCheck,
}

/// A saved command of a run, and what became of it.
struct ReviewCall {
    step: String,
    request: CallRequest,
    delivered: bool,
    uncertain: bool,
    /// The wait for this request learned that it has ended.
    answered: bool,
}

/// Whether one of these calls asked for a review that has neither an answer nor
/// a confirmed withdrawal. A withdrawal ends the one request that it names.
fn leaves_review_open(calls: &[ReviewCall], stored: &StoredOutputs, facts: &FrozenFacts) -> bool {
    let of = |operation| {
        calls
            .iter()
            .filter(move |call| call.request.operation == operation)
    };
    let withdrawn: Vec<&Value> = of(Operation::CancelReviewRequest)
        .filter(|call| call.delivered)
        .map(|call| &call.request.input["request"]["requestId"])
        .filter(|id| id.is_string())
        .collect();
    of(Operation::SubmitReviewRequest).any(|call| {
        if call.uncertain {
            return true;
        }
        if !call.delivered || call.answered {
            return false;
        }
        // Only a workflow with a correction keeps the identities.
        if let Some(latest) = stored.review_ids.latest.get(&call.step) {
            return !latest.answered;
        }
        let answered = facts
            .waits
            .iter()
            .any(|(wait, submit)| *submit == call.step && stored.outputs.contains_key(wait));
        let request = stored.outputs.get(&call.step).map(|of| &of["requestId"]);
        !answered && !request.is_some_and(|id| withdrawn.contains(&id))
    })
}

/// A receipt that does not have the shape of its operation settles nothing.
pub(super) fn check_saved_answer(request: &CallRequest, value: &Value) -> Result<()> {
    crate::contracts::contract(request.operation)
        .check_output(value)
        .map_err(|_| {
            refused(
                "reconcile-refused",
                "the original receipt does not match its operation; verify it with the owning product",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(step: &str, operation: Operation, input: Value) -> ReviewCall {
        ReviewCall {
            step: step.into(),
            request: CallRequest {
                connection: "offices".into(),
                operation,
                input,
                idempotency_key: Some("key".into()),
                operation_contract: None,
            },
            delivered: true,
            uncertain: false,
            answered: false,
        }
    }

    /// Two offices are asked. The run withdraws the first request.
    #[test]
    fn a_withdrawal_ends_only_the_request_that_it_names() {
        let mut calls = vec![
            call("ask-site", Operation::SubmitReviewRequest, json!({})),
            call(
                "withdraw-site",
                Operation::CancelReviewRequest,
                json!({"request":{"requestId":"site"}}),
            ),
        ];
        let mut stored = StoredOutputs::default();
        let accepted = |id: &str| json!({"requestId":id});
        stored.outputs.insert("ask-site".into(), accepted("site"));
        let mut facts = FrozenFacts::default();
        for (wait, submit) in [("await-site", "ask-site"), ("await-fire", "ask-fire")] {
            facts.waits.insert(wait.into(), submit.into());
        }
        assert!(!leaves_review_open(&calls, &stored, &facts));

        calls.push(call("ask-fire", Operation::SubmitReviewRequest, json!({})));
        stored.outputs.insert("ask-fire".into(), accepted("fire"));
        assert!(leaves_review_open(&calls, &stored, &facts));
        stored.outputs.insert("await-fire".into(), json!({}));
        assert!(!leaves_review_open(&calls, &stored, &facts));

        // Without its confirmation, the withdrawal says nothing.
        calls[1].delivered = false;
        assert!(leaves_review_open(&calls, &stored, &facts));
        // The wait learned that the request has ended, and not how.
        calls[0].answered = true;
        assert!(!leaves_review_open(&calls, &stored, &facts));
    }
}
