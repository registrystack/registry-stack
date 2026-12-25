// SPDX-License-Identifier: Apache-2.0
//! An operator asks the service that issued a receipt whether the handover's
//! work is done. Only its answer about that exact receipt closes the handover.
//! Nothing here decides the case, advances the run or repeats a call.
use super::*;
use crate::{
    completion::FUTURE_COMPLETION_MINUTES,
    definition::{parse_timestamp, Confirmation, WorkResolution, Workflow},
    protocol::{AdapterSet, CallOutcome, FunctionAttempt, Operation},
    reason::{validate_reason, CoordinatorReason},
};
use serde_json::json;

fn unconfirmed() -> CoordinatorError {
    refused(
        "handover-refused",
        "The owning service has not confirmed this work for the original receipt. Keep the handover open and check with the responsible office.",
    )
}

/// The receipt of a delivered call, with the call that produced it.
struct Issued {
    step: String,
    confirmation: Confirmation,
    request: CallRequest,
    /// The delivery attempt of the issuing call.
    attempt: i16,
    receipt: [String; 3],
    /// The sealed handover as read, to notice a concurrent change.
    body: Value,
}

enum Selected {
    Open(Box<Issued>, String),
    Closed(String),
}

impl Confirmation {
    /// Whether `answer` reports the closing state for exactly this receipt.
    fn holds(&self, receipt: &[String; 3], answer: &Value) -> bool {
        let Some(members) = answer.as_object() else {
            return false;
        };
        let (Ok(observed), Ok(reached)) = (
            parse_timestamp(&answer["observedAt"]),
            parse_timestamp(&answer[self.at.as_str()]),
        ) else {
            return false;
        };
        members.len() == Self::MEMBERS.len() + 1
            && Self::RECEIPT
                .iter()
                .zip(receipt)
                .all(|(name, value)| answer[*name].as_str() == Some(value.as_str()))
            && answer["state"].as_str() == Some(self.state.as_str())
            && reached <= observed
    }
}

impl Store {
    /// Close a handover on the issuing service's own answer. The caller supplies
    /// a reason code only, never evidence or a reference.
    pub async fn confirm_follow_up_owned(
        &self,
        run: Uuid,
        actor: &Actor,
        reason: &CoordinatorReason,
        adapters: &dyn AdapterSet,
    ) -> Result<RunInspection> {
        Self::operator(actor)?;
        validate_reason(reason, false)?;
        let confirm = async {
            if reason.operator_reference.is_some() {
                return Err(refused(
                    "handover-refused",
                    "Source confirmation takes no operator reference.",
                ));
            }
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            let issued = self.issued_receipt(&tx, run, actor, adapters).await?;
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            let (issued, binding) = match issued {
                Selected::Closed(binding) => return self.inspect(run, &binding).await,
                Selected::Open(issued, binding) => (issued, binding),
            };
            let query = [0, 1, 2].map(|i| (Confirmation::RECEIPT[i], issued.receipt[i].as_str()));
            let attempt = FunctionAttempt {
                run_id: run,
                step: &issued.confirmation.receipt,
                number: issued.attempt,
                deadline: tokio::time::Instant::now() + Duration::from_secs(10),
            };
            let answer = match tokio::time::timeout_at(
                attempt.deadline,
                adapters.read_function_receipt(&issued.request, &attempt, &query),
            )
            .await
            {
                Ok(CallOutcome::Success(answer)) => answer,
                Ok(CallOutcome::Refused { .. }) => return Err(unconfirmed()),
                _ => {
                    return Err(refused(
                        "observation-unavailable",
                        "The owning service's receipt lookup is unavailable.",
                    ))
                }
            };
            if !issued.confirmation.holds(&issued.receipt, &answer) {
                return Err(unconfirmed());
            }

            // Authority, holds and the handover may have changed during the read.
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            let selected = self.issued_receipt(&tx, run, actor, adapters).await?;
            let current = match selected {
                Selected::Closed(_) => {
                    drop(tx);
                    drop(client);
                    return self.inspect(run, &binding).await;
                }
                Selected::Open(current, _) => current,
            };
            // The service stamps its answer during the read, so its clock may be
            // slightly ahead. A later time proves nothing yet.
            let now: DateTime<Utc> = tx
                .query_one("SELECT clock_timestamp()", &[])
                .await
                .map_err(unavailable)?
                .get(0);
            if current.body != issued.body
                || current.receipt != issued.receipt
                || !parse_timestamp(&answer["observedAt"]).is_ok_and(|observed| {
                    observed <= now + chrono::Duration::minutes(FUTURE_COMPLETION_MINUTES)
                })
            {
                return Err(unconfirmed());
            }
            let mut evidence = json!({
                "actorRef": self.reference("actor-v1", &self.owner(actor)?),
                "source": answer,
            });
            reason.name_in(&mut evidence);
            self.note_action(
                &tx,
                run,
                &issued.step,
                "confirm-follow-up",
                Some(actor),
                Some(reason),
            )
            .await
            .map_err(unavailable)?;
            self.close_handover(&tx, run, &issued.step, ResolvedBy::Service, &evidence)
                .await
                .map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            self.inspect(run, &binding).await
        };
        self.audited("confirm-follow-up", actor, Some(run), Some(reason), confirm)
            .await
    }

    /// Check the handover, the pinned definition and binding, and the frozen
    /// call and its receipt, locking the run and its handover.
    async fn issued_receipt(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        actor: &Actor,
        adapters: &dyn AdapterSet,
    ) -> Result<Selected> {
        self.authorize_run(tx, run, actor).await?;
        self.require_unheld(tx).await?;
        self.require_known_effects(tx, run).await?;
        let row = tx.query_opt(&format!(
            "SELECT r.binding_digest,w.step,w.body,r.snapshot,r.state,r.outputs,w.state FROM {0}.runs r JOIN {0}.run_work w USING(run_id)
             WHERE r.run_id=$1 AND w.visit=0 AND r.state IN ('finished','expired','failed','cancelled','cancelled-after-effect')
               AND r.payload_erased_at IS NULL
               AND NOT {1}
               AND NOT r.restore_review_required
               AND NOT EXISTS(SELECT 1 FROM {0}.jobs j WHERE j.run_id=r.run_id AND j.state IN ('pending','leased','unknown'))
             FOR UPDATE OF r,w",self.namespace,Self::held("r.")),&[&run]).await.map_err(unavailable)?
            .ok_or_else(|| refused("handover-refused", "This run has no work to confirm. Inspect it, then retry or cancel it first."))?;
        let binding: String = row.get(0);
        let end: String = row.get(1);
        let body: Value = row.get(2);
        let (work, _, _) = self.handover(run, &end, &body)?;
        let snapshot: RunSnapshot =
            self.open_value(run, "snapshot", "", &row.get::<_, Value>(3))?;
        let definition = self.definition(&snapshot)?;
        let flow: &Workflow = &definition.workflow;
        let pinned = if row.get::<_, &str>(4) == "finished" {
            flow.follow_up.get(&end)
        } else {
            flow.deadline_follow_up.as_ref()
        };
        let Some(confirmation) = work.confirmation.clone().filter(|_| {
            pinned == Some(&work) && work.resolution == WorkResolution::SourceConfirmationRequired
        }) else {
            return Err(refused(
                "handover-refused",
                "This handover declares no source confirmation.",
            ));
        };
        if row.get::<_, &str>(6) != "open" {
            return Ok(Selected::Closed(binding));
        }
        if adapters.binding_digest_for(flow) != binding {
            return Err(refused(
                "binding-conflict",
                "restore the original function binding",
            ));
        }
        let step = confirmation.receipt.as_str();
        let command = tx
            .query_opt(
                &format!(
                    "SELECT command,attempt FROM {}.jobs WHERE run_id=$1 AND step=$2 AND state='delivered' AND command IS NOT NULL",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await
            .map_err(unavailable)?
            .ok_or_else(unconfirmed)?;
        let attempt: i16 = command.get(1);
        let command: FrozenCommand =
            self.open_value(run, "command", step, &command.get::<_, Value>(0))?;
        let Some(Step::Call { call, .. }) = flow.steps.get(step) else {
            return Err(unconfirmed());
        };
        let outputs: StoredOutputs =
            self.open_value(run, "outputs", "", &row.get::<_, Value>(5))?;
        let accepted = outputs.outputs.get(step).ok_or_else(unconfirmed)?;
        let request = command.request();
        if call.operation != Operation::InvokeServiceFunction
            || !command.matches_call(&definition, call)
            || {
                let contract = definition.operation_contract(call)?;
                in_lane(|| contract.check_output(accepted)).is_err()
            }
            // The receipt stays within the record and revision it was asked for.
            || Confirmation::RECEIPT[1..]
                .iter()
                .any(|name| request.input[*name] != accepted[*name])
        {
            return Err(unconfirmed());
        }
        let values = Confirmation::RECEIPT.map(|name| {
            accepted[name]
                .as_str()
                .filter(|value| !value.is_empty() && value.len() <= 256)
        });
        let [Some(receipt_id), Some(record), Some(revision)] = values else {
            return Err(unconfirmed());
        };
        Ok(Selected::Open(
            Box::new(Issued {
                step: end,
                receipt: [receipt_id.into(), record.into(), revision.into()],
                request: request.clone(),
                attempt,
                confirmation,
                body,
            }),
            binding,
        ))
    }
}
