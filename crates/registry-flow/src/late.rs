// SPDX-License-Identifier: Apache-2.0
//! A cancelled, unaccounted notification retains the exact operation.
// Replay only reconstructs the checked call for owner lookup. It never
// reopens the run, starts a new attempt window or sends another notification.

use crate::{
    admission, db::audit, inactive_receipt, model::digest, Acceptance, Advance, Binding, Error,
    Flow, Invocation, Kind, Mode, Observation, Result, INACTIVE_DELIVERY,
};
use serde_json::{json, Value};
use tokio_postgres::Transaction;
use uuid::Uuid;

pub(crate) struct Lookup {
    request: Invocation,
    accepted: Option<Acceptance>,
    binding: Binding,
    hash: String,
}

impl Lookup {
    pub(crate) async fn read(
        flow: &Flow,
        tx: &Transaction<'_>,
        run: Uuid,
        actor: &str,
    ) -> Result<Self> {
        let row=tx.query_opt("SELECT e.request,e.request_digest,e.operation_key,e.acceptance,
            r.activation_id,r.input,r.producer,r.input_digest,
            r.trigger_id,p.binding_revision,p.bindings->(e.request->>'operation') AS binding
            FROM flow_effects e JOIN flow_runs r USING(run_id) JOIN flow_packages p USING(activation_id)
            WHERE e.run_id=$1 AND e.kind='notification' AND e.phase='unknown'
            AND r.state='cancelled' AND r.stopping='cancel' AND r.reason='delivery-unknown'",
            &[&run]).await?.ok_or(Error::Incompatible)?;
        let bytes: Value = row.get("request");
        let hash: String = row.get("request_digest");
        if digest(&bytes)? != hash {
            return Err(Error::Incompatible);
        }
        let request: Invocation = serde_json::from_value(bytes)?;
        let binding: Binding = serde_json::from_value(
            row.get::<_, Option<Value>>("binding")
                .ok_or(Error::Incompatible)?,
        )?;
        if request.run != run
            || request.operation_key != row.get::<_, String>("operation_key")
            || request.binding_revision != row.get::<_, String>("binding_revision")
            || binding.kind != Kind::Notification
            || request.service_role != binding.role
            || request.audience != binding.audience
            || request.destination != binding.destination
        {
            return Err(Error::Incompatible);
        }
        // The original request covers the confirmed outputs, including earlier
        // questions that are outside the final owner's selected evidence.
        let plan = flow
            .plans
            .get(&row.get::<_, Uuid>("activation_id"))
            .ok_or(Error::Incompatible)?;
        let trigger: &str = row.get("trigger_id");
        let input: Value = row.get("input");
        admission::restore(&input, row.get("producer"), row.get("input_digest"))?;
        let replies = request.protected["steps"]
            .as_object()
            .ok_or(Error::Incompatible)?
            .iter()
            .map(|(step, proof)| (step.clone(), proof["output"].clone()))
            .collect();
        let Advance::Call(call) = plan.advance(trigger, &input, &replies)? else {
            return Err(Error::Incompatible);
        };
        if request.step != call.step
            || request.operation != call.operation
            || request.call != call.call
        {
            return Err(Error::Incompatible);
        }
        let request = request.for_owner(trigger, call.protected.get("repeated").cloned());
        let accepted = row
            .get::<_, Option<Value>>("acceptance")
            .map(serde_json::from_value)
            .transpose()?;
        audit(
            tx,
            run,
            "lookup-cancelled-notification",
            actor,
            json!({"step":request.step}),
        )
        .await?;
        Ok(Self {
            request,
            accepted,
            binding,
            hash,
        })
    }

    pub(crate) async fn observe(self, flow: &Flow) -> Result<LateEvidence> {
        let timeout = self.binding.policy()?.attempt_timeout;
        let permitted = async {
            flow.owner.fits(&self.request, Mode::Lookup).await?;
            flow.owner.access(&self.request).await
        };
        tokio::time::timeout(timeout * 2, permitted)
            .await
            .map_err(|_owner_access_timed_out| Error::Unavailable)??;
        let result = tokio::time::timeout(
            timeout,
            flow.owner
                .observe(&self.request, Mode::Lookup, self.accepted.as_ref()),
        )
        .await
        .unwrap_or(Observation::Unknown);
        let outcome = match result {
            Observation::Accepted(ack)
                if ack.binding.is_object()
                    && ack.due_at.is_none()
                    && ack.created_at < ack.available_until =>
            {
                match &self.accepted {
                    None => Some(Receipt::Accepted(ack)),
                    Some(prior) if *prior == ack => None,
                    Some(_) => return Err(Error::Incompatible),
                }
            }
            Observation::Confirmed {
                evidence, output, ..
            } if evidence.is_object() && output.is_object() => {
                Some(Receipt::Confirmed(evidence, output))
            }
            Observation::NotDispatched if self.accepted.is_none() => Some(Receipt::NotDispatched),
            Observation::DeliveredAccessInactive { evidence } => Some(Receipt::Inactive(
                inactive_receipt(evidence).ok_or(Error::Incompatible)?,
            )),
            Observation::Unknown
            | Observation::Pending
            | Observation::NoReceipt
            | Observation::Busy { .. }
            | Observation::OtherAccount
            | Observation::Refused => None,
            Observation::Denied => return Err(Error::Denied),
            _ => return Err(Error::Incompatible),
        };
        Ok(LateEvidence {
            run: self.request.run,
            hash: self.hash,
            outcome,
        })
    }
}

enum Receipt {
    Accepted(Acceptance),
    Confirmed(Value, Value),
    Inactive(Value),
    NotDispatched,
}

pub(crate) struct LateEvidence {
    run: Uuid,
    hash: String,
    outcome: Option<Receipt>,
}

impl LateEvidence {
    pub(crate) async fn attach(self, tx: &Transaction<'_>, actor: &str) -> Result<()> {
        let Some(receipt) = self.outcome else {
            return Ok(());
        };
        let (phase, evidence, output, reason, acceptance) = match receipt {
            // The first status read may succeed only after cancellation.
            // Pin the acceptance without treating it as terminal evidence.
            Receipt::Accepted(ack) => (
                "unknown",
                None,
                None,
                "delivery-unknown",
                Some(serde_json::to_value(ack)?),
            ),
            Receipt::Confirmed(evidence, output) => (
                "confirmed",
                Some(evidence),
                Some(output),
                "delivery-accounted",
                None,
            ),
            Receipt::Inactive(proof) => ("closed", Some(proof), None, INACTIVE_DELIVERY, None),
            Receipt::NotDispatched => (
                "closed",
                Some(json!({"dispatched":false})),
                Some(json!({})),
                "delivery-accounted",
                None,
            ),
        };
        if tx
            .execute(
                "UPDATE flow_effects SET phase=$3,evidence=$4,output=$5,
            confirmed_at=CASE WHEN $5::jsonb IS NOT NULL THEN clock_timestamp() END,
            acceptance=COALESCE(acceptance,$6)
            WHERE run_id=$1 AND request_digest=$2 AND kind='notification' AND phase='unknown'
            AND ($6::jsonb IS NULL OR acceptance IS NULL)",
                &[
                    &self.run,
                    &self.hash,
                    &phase,
                    &evidence,
                    &output,
                    &acceptance,
                ],
            )
            .await?
            != 1
        {
            return Err(Error::Conflict);
        }
        if tx.execute("UPDATE flow_runs SET reason=$2,revision=revision+1,
            checked_at=clock_timestamp() WHERE run_id=$1 AND state='cancelled' AND reason='delivery-unknown'",
            &[&self.run,&reason]).await?!=1 {
            return Err(Error::Conflict);
        }
        audit(
            tx,
            self.run,
            "late-notification-evidence",
            actor,
            json!({"result":if acceptance.is_some() { "accepted" } else { phase },"reason":reason}),
        )
        .await
    }
}
