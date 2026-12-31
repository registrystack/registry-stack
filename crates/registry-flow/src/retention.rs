// SPDX-License-Identifier: Apache-2.0
//! Maintenance of terminal data only, during the normal recovery sweep.
//! A request key and its receipt remain bound even after content expires.

use crate::{db::audit, engine::Ticket, model::digest, Database, Error, Result};
use duroxide::{Client, ClientError, OrchestrationStatus};
use serde_json::{json, Value};
use std::collections::HashSet;
use uuid::Uuid;

const DUE_HISTORIES: &str = "flow_runs r JOIN flow_retention p USING(activation_id)
     WHERE r.ended_at IS NOT NULL AND r.history_erased_at IS NULL
       AND r.reason IS DISTINCT FROM 'delivery-unknown'
       AND greatest(r.ended_at,r.checked_at)+p.history_seconds*interval '1 second'<=clock_timestamp()";

/// Return whether the engine holds nothing of this execution any more. A
/// running one stays.
async fn erase_instance(engine: &Client, run: Uuid, generation: i64) -> Result<bool> {
    let instance = Ticket {
        run,
        generation,
        invocation: 1,
    }
    .instance();
    match engine.delete_instance(&instance, false).await {
        Ok(_) => Ok(true),
        // The client says so for every fault whose text has "not found" in it,
        // also for a connection that was refused. Only an empty history
        // confirms it.
        Err(ClientError::InstanceNotFound { .. }) => {
            let status = engine
                .get_orchestration_status(&instance)
                .await
                .map_err(crate::engine::provider_unavailable)?;
            if matches!(status, OrchestrationStatus::NotFound) {
                Ok(true)
            } else {
                Err(Error::Unavailable)
            }
        }
        Err(ClientError::InstanceStillRunning { .. }) => Ok(false),
        // The PostgreSQL provider says so only in the text of its error.
        Err(ClientError::Provider(error))
            if error
                .message
                .contains(&format!("Instance {instance} is Running")) =>
        {
            Ok(false)
        }
        Err(error) => Err(crate::engine::provider_unavailable(error)),
    }
}

impl Database {
    pub(crate) async fn expire(&self) -> Result<()> {
        self.expire_payloads().await?;
        self.client().await?.execute(
            "DELETE FROM flow_audit_intents WHERE event_id IN (
                SELECT a.event_id FROM flow_audit_intents a
                JOIN flow_runs r ON r.run_id=a.run_id JOIN flow_retention p USING(activation_id)
                WHERE r.ended_at IS NOT NULL AND r.reason IS DISTINCT FROM 'delivery-unknown'
                  AND a.exported_at IS NOT NULL AND a.recorded_at+p.audit_seconds*interval '1 second'<=clock_timestamp()
                ORDER BY a.recorded_at LIMIT 128)", &[]
        ).await?;
        self.expire_contexts().await
    }

    /// An expired context no longer verifies, so its row has no more use. The
    /// hour covers a difference between the worker's and the database's clock.
    pub(crate) async fn expire_contexts(&self) -> Result<()> {
        self.client()
            .await?
            .execute(
                "DELETE FROM flow_used_contexts WHERE expires_at<clock_timestamp()-interval '1 hour'",
                &[],
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn expire_payloads(&self) -> Result<()> {
        let mut conn = self.client().await?;
        let tx = conn.transaction().await?;
        // Admission and cleanup lock the same link. A claimed link passes
        // to the successor until its request is frozen in that transaction.
        // Casework's own eligibility deadline always takes precedence.
        tx.execute(
            "UPDATE flow_review_returns SET proof=NULL WHERE (run_id,step) IN (
                SELECT o.run_id,o.step FROM flow_review_returns o
                JOIN flow_runs prior ON prior.run_id=o.run_id
                JOIN flow_retention p ON p.activation_id=prior.activation_id
                LEFT JOIN flow_runs next ON next.run_id=o.successor
                WHERE o.proof IS NOT NULL AND (
                    o.available_until<=clock_timestamp() OR o.successor_step IS NOT NULL
                    OR next.ended_at IS NOT NULL OR (o.successor IS NULL AND prior.ended_at IS NOT NULL
                    AND greatest(prior.ended_at,prior.checked_at)+p.history_seconds*interval '1 second'<=clock_timestamp()))
                ORDER BY o.available_until LIMIT 128 FOR UPDATE OF o SKIP LOCKED)",
            &[],
        ).await?;
        let due=tx.query(
            "SELECT r.run_id FROM flow_runs r JOIN flow_retention p USING(activation_id)
             WHERE r.ended_at IS NOT NULL AND r.payload_erased_at IS NULL
               AND r.reason IS DISTINCT FROM 'delivery-unknown'
               AND greatest(r.ended_at,r.checked_at)+p.payload_seconds*interval '1 second'<=clock_timestamp()
             ORDER BY r.ended_at LIMIT 16 FOR UPDATE OF r SKIP LOCKED", &[]
        ).await?;
        for row in due {
            let run: Uuid = row.get(0);
            tx.execute("DELETE FROM flow_execution WHERE run_id=$1", &[&run])
                .await?;
            tx.execute(
                "UPDATE flow_effect_conflicts SET evidence=NULL WHERE run_id=$1",
                &[&run],
            )
            .await?;
            let effects = tx
                .query(
                    "SELECT step,acceptance,evidence,output FROM flow_effects WHERE run_id=$1",
                    &[&run],
                )
                .await?;
            for effect in effects {
                let evidence = effect.get::<_, Option<Value>>("evidence");
                let proof = match evidence {
                    Some(value) => Some(json!({"digest":digest(&json!({
                        "evidence":value,"acceptance":effect.get::<_,Option<Value>>("acceptance"),
                        "output":effect.get::<_,Option<Value>>("output")
                    }))?})),
                    None => None,
                };
                tx.execute(
                    "UPDATE flow_effects SET request='{}',request_digest='',acceptance=NULL,
                    evidence=$3,output=NULL WHERE run_id=$1 AND step=$2",
                    &[&run, &effect.get::<_, String>("step"), &proof],
                )
                .await?;
            }
            // These digests cover the person who applied. They only check the
            // erased content, so nothing reads them again.
            tx.execute(
                "UPDATE flow_proposal_submissions SET proof_digest='' WHERE run_id=$1",
                &[&run],
            )
            .await?;
            tx.execute(
                "UPDATE flow_runs SET payload_erased_at=clock_timestamp(),input='{}',producer=NULL,
                input_digest='',reference_key=NULL,output=NULL WHERE run_id=$1",
                &[&run],
            )
            .await?;
            audit(&tx, run, "payload-expired", "maintenance", json!({})).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Keep the receipts that a redelivered activity can still ask for.
    pub(crate) async fn trim_receipts(&self, ticket: Ticket, kept: i64) -> Result<()> {
        self.client()
            .await?
            .execute(
                "DELETE FROM flow_activity_receipts
                WHERE run_id=$1 AND generation=$2 AND invocation<$3",
                &[&ticket.run, &ticket.generation, &(ticket.invocation - kept)],
            )
            .await?;
        Ok(())
    }

    /// Remove what the executions before this one left behind. The last ended
    /// one stays as a trace. A delivered intent tells which still exist.
    pub(crate) async fn erase_replaced(&self, engine: &Client, ticket: Ticket) -> Result<()> {
        let mut conn = self.client().await?;
        let left = conn
            .query(
                "SELECT DISTINCT split_part(intent,':',2)::bigint FROM flow_outbox
                WHERE run_id=$1 AND state='delivered' AND split_part(intent,':',2)::bigint<$2",
                &[&ticket.run, &ticket.generation],
            )
            .await?;
        for row in left {
            let generation: i64 = row.get(0);
            if !erase_instance(engine, ticket.run, generation).await? {
                continue;
            }
            let tx = conn.transaction().await?;
            for table in [
                "DELETE FROM flow_activity_receipts WHERE run_id=$1 AND generation=$2",
                "DELETE FROM flow_outbox WHERE run_id=$1 AND state='delivered'
                   AND split_part(intent,':',2)::bigint=$2",
            ] {
                tx.execute(table, &[&ticket.run, &generation]).await?;
            }
            tx.commit().await?;
        }
        Ok(())
    }

    /// The next ended runs with a history to erase, and their generations.
    /// `kept` lists those where that failed, the one tried last at the end.
    /// They come after all others, so they keep no other run from its turn,
    /// and each of them gets its own turn again. A run leaves the list when
    /// its history is no longer due.
    pub(crate) async fn due_histories(
        &self,
        kept: &mut Vec<(Uuid, bool)>,
    ) -> Result<Vec<(Uuid, i64)>> {
        let tried: Vec<Uuid> = kept.iter().map(|(run, _)| *run).collect();
        let client = self.client().await?;
        let due: HashSet<Uuid> = client
            .query(
                &format!("SELECT r.run_id FROM {DUE_HISTORIES} AND r.run_id=ANY($1)"),
                &[&tried],
            )
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
        kept.retain(|(run, _)| due.contains(run));
        let next = client
            .query(
                &format!(
                    "SELECT r.run_id,r.generation FROM {DUE_HISTORIES}
                     ORDER BY array_position($1::uuid[],r.run_id) NULLS FIRST,r.ended_at LIMIT 16"
                ),
                &[&tried],
            )
            .await?;
        Ok(next.iter().map(|row| (row.get(0), row.get(1))).collect())
    }

    /// Return the first generation that the engine still calls running. The
    /// history of the run then stays.
    pub(crate) async fn erase_history(
        &self,
        engine: &Client,
        run: Uuid,
        generations: i64,
    ) -> Result<Option<i64>> {
        // Never force deletion of an active engine execution. Its activity
        // can hold a late answer of an owner that contradicts the outcome of
        // the run. Such an answer is stored before the fence, and a forced
        // deletion would cancel the activity and lose it. No Flow
        // transaction spans a provider call. Retrying a partial purge
        // treats a previously erased generation as already accounted for.
        let mut running = None;
        for generation in 1..=generations {
            if !erase_instance(engine, run, generation).await? {
                running.get_or_insert(generation);
            }
        }
        if running.is_some() {
            return Ok(running);
        }
        let mut conn = self.client().await?;
        let tx = conn.transaction().await?;
        if tx
            .execute(
                "UPDATE flow_runs SET history_erased_at=clock_timestamp()
                WHERE run_id=$1 AND ended_at IS NOT NULL AND history_erased_at IS NULL",
                &[&run],
            )
            .await?
            == 1
        {
            tx.execute(
                "DELETE FROM flow_activity_receipts WHERE run_id=$1",
                &[&run],
            )
            .await?;
            tx.execute("DELETE FROM flow_signals WHERE run_id=$1", &[&run])
                .await?;
            audit(&tx, run, "history-expired", "maintenance", json!({})).await?;
        }
        tx.commit().await?;
        Ok(None)
    }
}
