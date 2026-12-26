// SPDX-License-Identifier: Apache-2.0
//! A cancelled, unaccounted notification retains the exact operation.
// A later operator command can only consult the owner. No plan execution,
// new attempt window or new outbound notification is involved.

use crate::{
    db::audit, inactive_receipt, model::digest, Acceptance, Binding, Error, Flow, Invocation, Kind,
    Mode, Observation, Result, INACTIVE_DELIVERY,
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
    pub(crate) async fn read(tx: &Transaction<'_>, run: Uuid, actor: &str) -> Result<Self> {
        let row=tx.query_opt("SELECT e.request,e.request_digest,e.operation_key,e.acceptance,
            p.binding_revision,p.bindings->(e.request->>'operation') AS binding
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
        if !tokio::time::timeout(timeout, flow.owner.permits(&self.request))
            .await
            .unwrap_or(false)
        {
            return Err(Error::Denied);
        }
        let result = tokio::time::timeout(
            timeout,
            flow.owner
                .observe(&self.request, Mode::Lookup, self.accepted.as_ref()),
        )
        .await
        .unwrap_or(Observation::Unknown);
        let outcome = match result {
            Observation::Confirmed {
                evidence, output, ..
            } if evidence.is_object() && output.is_object() => {
                Some(Receipt::Confirmed(evidence, output))
            }
            Observation::NotDispatched if self.accepted.is_none() => Some(Receipt::NotDispatched),
            Observation::DeliveredAccessInactive { evidence } => Some(Receipt::Inactive(
                inactive_receipt(evidence).ok_or(Error::Incompatible)?,
            )),
            Observation::Unknown | Observation::Pending => None,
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
        let (phase, evidence, output, reason) = match receipt {
            Receipt::Confirmed(evidence, output) => {
                ("confirmed", evidence, Some(output), "delivery-accounted")
            }
            Receipt::Inactive(proof) => ("closed", proof, None, INACTIVE_DELIVERY),
            Receipt::NotDispatched => (
                "closed",
                json!({"dispatched":false}),
                Some(json!({})),
                "delivery-accounted",
            ),
        };
        if tx
            .execute(
                "UPDATE flow_effects SET phase=$3,evidence=$4,output=$5,
            confirmed_at=CASE WHEN $5::jsonb IS NOT NULL THEN clock_timestamp() END
            WHERE run_id=$1 AND request_digest=$2 AND kind='notification' AND phase='unknown'",
                &[&self.run, &self.hash, &phase, &evidence, &output],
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
            json!({"result":phase,"reason":reason}),
        )
        .await
    }
}
