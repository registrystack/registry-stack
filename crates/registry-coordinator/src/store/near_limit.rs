// SPDX-License-Identifier: Apache-2.0
//! A command in doubt that waits until its run reaches the limit can only be
//! ended then. So it is held before the limit, while a person who looked at the
//! receiver can still send it again.
use super::*;

/// The failure code of a step in doubt that was held before the limit of its
/// run.
pub(super) const HELD_BEFORE_LIMIT: &str = "held-before-limit";
/// The most steps that one sweep holds. The next sweep takes the rest.
const DOUBTS_PER_SWEEP: i64 = 20;

impl Store {
    /// Hold the steps that [`DOUBT_NEAR_LIMIT`] selects. Returns whether one of
    /// them could not be held, so that the next sweep waits longer. One failure
    /// is logged and does not keep the others from being held.
    pub(crate) async fn hold_doubts_near_limit(&self) -> bool {
        let found = match self.doubts_near_limit().await {
            Ok(found) => found,
            Err(error) => {
                tracing::warn!(code = %error.code, "the steps in doubt near their limit could not be read");
                return true;
            }
        };
        let mut refused = false;
        for (run, step) in found {
            if let Err(error) = self.hold_doubt(run, &step).await {
                refused = true;
                tracing::warn!(run = %run, code = %error.code, "a step in doubt could not be held before its limit");
            }
        }
        refused
    }

    async fn doubts_near_limit(&self) -> Result<Vec<(Uuid, String)>> {
        let client = self.client().await.map_err(unavailable)?;
        let rows = client
            .query(
                &format!(
                    "SELECT state.run_id,state.step FROM {}.jobs AS state {} WHERE {DOUBT_NEAR_LIMIT} ORDER BY random() LIMIT $1",
                    self.namespace,
                    self.job_joins()
                ),
                &[&DOUBTS_PER_SWEEP],
            )
            .await
            .map_err(unavailable)?;
        Ok(rows.iter().map(|row| (row.get(0), row.get(1))).collect())
    }

    /// Hold one step, unless a worker or a person was faster.
    async fn hold_doubt(&self, run: Uuid, step: &str) -> Result<()> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        self.require_unheld(&tx).await?;
        let Some(row) = tx
            .query_opt(
                &format!(
                    "SELECT state.generation,state.attempt,{JOB_COLUMNS} FROM {}.jobs AS state {} WHERE state.run_id=$1 AND state.step=$2 AND {DOUBT_NEAR_LIMIT} FOR UPDATE OF state",
                    self.namespace,
                    self.job_joins()
                ),
                &[&run, &step],
            )
            .await
            .map_err(unavailable)?
        else {
            return Ok(());
        };
        let record = self.decode_job(&row, 2).map_err(unavailable)?;
        if !self.a_person_can_send_again(run, step, &record) {
            return Ok(());
        }
        let held = TransitionAudit {
            key: JobKey::new(run, step).map_err(unavailable)?,
            generation: row.get(0),
            attempt: row.get(1),
            record,
            transition: Transition::Expired {
                from: JobState::Pending,
                disposition: Disposition::Unknown,
            },
        };
        let context = Uuid::new_v4();
        let audit = |request, outcome| {
            self.dispatch_audit(context, "doubt-held", run, step, request, outcome)
        };
        audit(true, "intent").await.map_err(unavailable)?;
        let written = async {
            self.write_transition(&tx, &held)
                .await
                .map_err(unavailable)?;
            tx.execute(
                &format!(
                    "UPDATE {}.jobs SET state='unknown',next_attempt_at=NULL,attempt_started_at=NULL,lease_expires_at=NULL,
                       lease_token=NULL,updated_at=transaction_timestamp()
                     WHERE run_id=$1 AND step=$2",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await
            .map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)
        }
        .await;
        self.settle(run, step, None, written.is_ok());
        let outcome = if written.is_ok() {
            "attention"
        } else {
            "unknown"
        };
        audit(false, outcome).await.map_err(unavailable)?;
        written
    }

    /// A withdrawal is not held: it repeats until the limit, and the run then
    /// says that the request may still be open. A command that nobody may send
    /// again gains nothing from a hold.
    fn a_person_can_send_again(&self, run: Uuid, step: &str, job: &Job) -> bool {
        let Ok(definition) = self.job_definition(run, job) else {
            return false;
        };
        matches!(definition.workflow.steps.get(step), Some(Step::Call { call, .. })
            if unknown_retry_refusal(call.operation).is_none())
            && definition.workflow.withdraws(step).is_none()
    }

    fn job_joins(&self) -> String {
        SELECT.joins.replace("{schema}", &self.namespace)
    }
}
