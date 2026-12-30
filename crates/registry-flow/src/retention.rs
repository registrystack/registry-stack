// SPDX-License-Identifier: Apache-2.0
//! Maintenance of terminal data only, during the normal recovery sweep.
//! A request key and its receipt remain bound even after content expires.

use crate::{db::audit, engine::Ticket, model::digest, Database, Result};
use duroxide::{Client, ClientError};
use serde_json::{json, Value};
use uuid::Uuid;

impl Database {
    pub(crate) async fn expire(&self, engine: &Client) -> Result<()> {
        self.expire_payloads().await?;
        self.expire_history(engine).await?;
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

    async fn expire_history(&self, engine: &Client) -> Result<()> {
        let due=self.client().await?.query(
            "SELECT r.run_id,r.generation FROM flow_runs r JOIN flow_retention p USING(activation_id)
             WHERE r.ended_at IS NOT NULL AND r.history_erased_at IS NULL
               AND r.reason IS DISTINCT FROM 'delivery-unknown'
               AND greatest(r.ended_at,r.checked_at)+p.history_seconds*interval '1 second'<=clock_timestamp()
             ORDER BY r.ended_at LIMIT 16", &[]
        ).await?;
        'runs: for row in due {
            let run: Uuid = row.get(0);
            // Never force deletion of an active engine execution. No Flow
            // transaction spans a provider call. Retrying a partial purge
            // treats a previously erased generation as already accounted for.
            for generation in 1..=row.get::<_, i64>(1) {
                let instance = Ticket {
                    run,
                    generation,
                    invocation: 1,
                }
                .instance();
                match engine.delete_instance(&instance, false).await {
                    Ok(_) | Err(ClientError::InstanceNotFound { .. }) => {}
                    Err(ClientError::InstanceStillRunning { .. }) => continue 'runs,
                    Err(error) => return Err(crate::engine::provider_unavailable(error)),
                }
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
        }
        Ok(())
    }
}
