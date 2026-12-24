// SPDX-License-Identifier: Apache-2.0
//! The run retains its own office handover and one reminder receipt per visit.
//! Neither a receipt read nor an office acknowledgment can advance the run.
use super::{
    held::{self, REVIEW_LEFT_OPEN},
    *,
};
use crate::{
    definition::{FollowUp, WorkResolution},
    protocol::{AdapterSet, ReceiptCheckResult, ReconciliationOutcome},
    reason::{validate_reason, CoordinatorReason, CoordinatorReasonCode},
};
use serde_json::json;

/// `visit=0` is the handover to an office, every other visit is a message.
/// `retry` is for a message that certainly was not sent and may be sent again.
pub(super) fn office_work_schema(ns: &str) -> String {
    format!(
        "CREATE TABLE {ns}.run_work (
          run_id uuid NOT NULL, workflow_id text NOT NULL, step text NOT NULL, visit integer NOT NULL,
          state text NOT NULL, office_key text, body jsonb NOT NULL, receipt jsonb,
          recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(), resolved_at timestamptz,
          resolved_by text CHECK(resolved_by IN ('service','person')),
          PRIMARY KEY(run_id,step,visit),
          CHECK((visit=0 AND office_key IS NOT NULL AND state IN ('open','resolved')) OR
                (visit BETWEEN 1 AND 256 AND office_key IS NULL AND state IN ('unknown','retry','accepted','rejected'))),
          CHECK((state IN ('accepted','resolved'))=(receipt IS NOT NULL)),
          CHECK((state='resolved')=(resolved_at IS NOT NULL)),
          CHECK((state='resolved')=(resolved_by IS NOT NULL)));
         CREATE UNIQUE INDEX run_handover ON {ns}.run_work(run_id) WHERE visit=0;
         CREATE INDEX pending_work ON {ns}.run_work(workflow_id,office_key,run_id) WHERE state='open';
         CREATE INDEX unconfirmed_reminders ON {ns}.run_work(workflow_id,run_id) WHERE state='unknown'"
    )
}

/// Who closed a handover. A person's statement never stands for a service's.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ResolvedBy {
    /// The owning service reported the outcome for the original receipt.
    Service,
    /// An authorized person recorded a reference. No service confirmed it.
    Person,
}

impl ResolvedBy {
    fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Person => "person",
        }
    }

    pub(super) fn parse(stored: &str) -> Result<Self> {
        [Self::Service, Self::Person]
            .into_iter()
            .find(|by| by.as_str() == stored)
            .ok_or_else(|| unavailable("a closed handover does not say who closed it"))
    }
}

/// What closes this work. No service can confirm the duty of a stopped case,
/// so a person may. An ending keeps the rule that its workflow declares. A
/// confirmation takes the definition, so without it a person closes the work of
/// a stopped case that would have one.
fn closing_rule(work: &FollowUp, finished: bool, readable: bool) -> WorkResolution {
    if finished || readable && work.confirmation.is_some() {
        work.resolution
    } else {
        WorkResolution::RecordedReference
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FollowUpStatus {
    pub office: String,
    pub work: String,
    pub resolution: WorkResolution,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_link: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<Uuid>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub notice_required: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub request_may_be_open: bool,
    pub recorded_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<ResolvedBy>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReminderStatus {
    pub step: String,
    pub visit: i32,
    pub state: String,
    pub recorded_at: DateTime<Utc>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RevisionStatus {
    pub workflow: String,
    pub workflow_revision: String,
    pub dependent_runs: i64,
    pub waiting: i64,
    pub uncertain: i64,
    pub held: i64,
    pub outstanding: i64,
    pub oldest_admission: DateTime<Utc>,
    pub latest_deadline: DateTime<Utc>,
    pub observed_at: DateTime<Utc>,
}

impl Store {
    pub(super) async fn revisions(&self, tx: &Transaction<'_>) -> Result<Vec<RevisionStatus>> {
        let rows=tx.query(&format!(
            "SELECT r.workflow_id,r.definition_digest,count(*),
               count(*) FILTER(WHERE EXISTS(SELECT 1 FROM {0}.completion_waits w WHERE w.run_id=r.run_id)),
               count(*) FILTER(WHERE EXISTS(SELECT 1 FROM {0}.jobs j WHERE j.run_id=r.run_id AND j.uncertain)
                      OR EXISTS(SELECT 1 FROM {0}.run_work w WHERE w.run_id=r.run_id AND state='unknown')),
               count(*) FILTER(WHERE r.state='attention' OR r.restore_review_required OR {2}),
               count(*) FILTER(WHERE EXISTS(SELECT 1 FROM {0}.run_work w WHERE w.run_id=r.run_id AND state='open')),
               min(r.admitted_at),max(r.deadline_at),transaction_timestamp()
             FROM {0}.runs r WHERE r.payload_erased_at IS NULL AND ({1})
             GROUP BY r.workflow_id,r.definition_digest ORDER BY 1,2",
            self.namespace,self.live_runs_predicate(),Self::held("r.")),&[]).await.map_err(unavailable)?;
        Ok(rows
            .iter()
            .map(|row| RevisionStatus {
                workflow: row.get(0),
                workflow_revision: row.get(1),
                dependent_runs: row.get(2),
                waiting: row.get(3),
                uncertain: row.get(4),
                held: row.get(5),
                outstanding: row.get(6),
                oldest_admission: row.get(7),
                latest_deadline: row.get(8),
                observed_at: row.get(9),
            })
            .collect())
    }

    pub(super) fn office_key(&self, office: &str) -> String {
        self.security.keys.commitment(
            "follow-up-office",
            &[self.security.database_id.as_bytes(), office.as_bytes()],
        )
    }

    /// A run that waits for recovery, over `status_select`'s aliases. Its owner
    /// is derived, so resuming it leaves nothing to clear. A failure with a
    /// recorded handover has ended, and that row alone names its office.
    pub(super) fn stopped_predicate(&self) -> String {
        format!(
            "({state} IN ('attention','failed') AND r.payload_erased_at IS NULL
              AND NOT EXISTS(SELECT 1 FROM {}.run_work h WHERE h.run_id=r.run_id AND h.visit=0
                  AND (h.state='open' OR {state}='failed')))",
            self.namespace,
            state = Self::status_state(),
        )
    }

    /// Hand a run that ended without an ending of its own, through the run
    /// limit, a failure or a cancel, to the office of the run limit.
    pub(super) async fn deadline_handover(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        snapshot: &Value,
    ) -> std::result::Result<(), DispatchError> {
        let snapshot: RunSnapshot = self
            .open_value(run, "snapshot", "", snapshot)
            .map_err(|_| DispatchError::Unavailable)?;
        // A continuation belongs to an existing obligation. Its expiry
        // cannot create a second handover or authorize another attempt.
        if matches!(snapshot, RunSnapshot::Continuation { .. }) {
            return Ok(());
        }
        let Ok(definition) = self.definition(&snapshot) else {
            // The work of the limit does not depend on the rest of a
            // definition that this version refuses.
            let facts = crate::definition::FrozenFacts::read(&snapshot);
            return self
                .record_handover(tx, run, step, facts.deadline_follow_up.as_ref())
                .await;
        };
        self.record_handover(
            tx,
            run,
            step,
            definition.workflow.deadline_follow_up.as_ref(),
        )
        .await
    }

    pub(super) async fn record_handover(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        work: Option<&FollowUp>,
    ) -> std::result::Result<(), DispatchError> {
        let Some(work) = work else { return Ok(()) };
        let sealed = self
            .seal(run, "follow-up", step, work)
            .map_err(|_| DispatchError::Unavailable)?;
        // Checking the receipt of an ended run again must not repeat its duty.
        let opened = tx.execute(&format!("INSERT INTO {0}.run_work(run_id,workflow_id,step,visit,state,office_key,body) SELECT r.run_id,r.workflow_id,$2,0,'open',$3,$4 FROM {0}.runs r WHERE r.run_id=$1 ON CONFLICT(run_id) WHERE visit=0 DO NOTHING",self.namespace),
            &[&run,&step,&self.office_key(&work.office),&sealed]).await?;
        if opened == 1 {
            self.note(
                tx,
                run,
                history::Entry::at(history::kind::WORK_OPENED, step),
            )
            .await?;
        }
        Ok(())
    }

    pub(super) async fn inspect_work(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        readable: bool,
    ) -> Result<(Option<FollowUpStatus>, Vec<ReminderStatus>)> {
        let rows=tx.query(&format!("SELECT w.step,w.visit,w.state,w.recorded_at,w.resolved_at,CASE WHEN w.visit=0 THEN w.body END,w.resolved_by,r.state='finished',COALESCE(r.failure_code IN ('{WITHDRAWAL_UNCONFIRMED}','{REVIEW_LEFT_OPEN}'),false) FROM {0}.run_work w JOIN {0}.runs r USING(run_id) WHERE w.run_id=$1 ORDER BY w.step,w.visit",self.namespace),&[&run]).await.map_err(unavailable)?;
        let mut follow_up = None;
        let mut reminders = vec![];
        for row in rows {
            let step: String = row.get(0);
            let visit: i32 = row.get(1);
            if visit == 0 {
                let (work, continuation, confirmed) =
                    self.handover(run, &step, &row.get::<_, Value>(5))?;
                let resolution = closing_rule(&work, row.get(7), readable);
                let open = row.get::<_, &str>(2) == "open";
                follow_up = Some(FollowUpStatus {
                    notice_required: confirmed && open,
                    request_may_be_open: open && row.get(8),
                    continuation,
                    office: work.office,
                    work: work.work,
                    resolution,
                    request_link: None,
                    recorded_at: row.get(3),
                    resolved_at: row.get(4),
                    resolved_by: row
                        .get::<_, Option<&str>>(6)
                        .map(ResolvedBy::parse)
                        .transpose()?,
                });
            } else {
                reminders.push(ReminderStatus {
                    step,
                    visit,
                    state: row.get(2),
                    recorded_at: row.get(3),
                });
            }
        }
        Ok((follow_up, reminders))
    }

    /// Close the open handover of a run, with who closed it and on what.
    pub(super) async fn close_handover(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        by: ResolvedBy,
        evidence: &Value,
    ) -> std::result::Result<(), DispatchError> {
        let receipt = self
            .seal(run, "resolution", step, evidence)
            .map_err(|_| DispatchError::Unavailable)?;
        let closed = tx.execute(&format!("UPDATE {}.run_work SET state='resolved',receipt=$2,resolved_at=clock_timestamp(),resolved_by=$3 WHERE run_id=$1 AND visit=0 AND state='open'",self.namespace),
            &[&run,&receipt,&by.as_str()]).await?;
        if closed != 1 {
            return Err(DispatchError::Unavailable);
        }
        let entry = history::Entry {
            result: Some(by.as_str()),
            ..history::Entry::at(history::kind::WORK_CLOSED, step)
        };
        self.note(tx, run, entry).await
    }

    /// Lock the run and refuse to close its work while one of its effects is
    /// uncertain, naming that effect. Dispatch takes the same lock before it
    /// records an intent, so none can appear until this transaction ends.
    pub(super) async fn require_known_effects(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
    ) -> Result<()> {
        tx.query_opt(
            &format!(
                "SELECT 1 FROM {}.runs WHERE run_id=$1 FOR UPDATE",
                self.namespace
            ),
            &[&run],
        )
        .await
        .map_err(unavailable)?;
        let call = tx
            .query_opt(
                &format!(
                    "SELECT step FROM {}.jobs WHERE run_id=$1 AND uncertain ORDER BY step LIMIT 1",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .map_err(unavailable)?;
        if let Some(row) = call {
            let step: &str = row.get(0);
            return Err(CoordinatorError::new("handover-call-uncertain", format!("the call at step {step} may have taken effect. Look up its receipt with reconcile. If its operation has no receipt lookup, check with the owning service. The work stays open.")));
        }
        let reminder = tx.query_opt(&format!("SELECT step,visit FROM {}.run_work WHERE run_id=$1 AND state='unknown' ORDER BY step,visit LIMIT 1",self.namespace),&[&run]).await.map_err(unavailable)?;
        if let Some(row) = reminder {
            let (step, visit): (&str, i32) = (row.get(0), row.get(1));
            return Err(CoordinatorError::new("handover-reminder-uncertain", format!("the reminder at step {step}, visit {visit}, may have been sent. Look up its receipt with reconcile-reminder. Do not send it again.")));
        }
        Ok(())
    }

    /// Close follow-up work on an authorized person's word, with a reference
    /// to the office's own record. This action neither decides the case nor
    /// accepts an unknown product effect.
    pub async fn resolve_follow_up_owned(
        &self,
        run: Uuid,
        actor: &Actor,
        reason: &CoordinatorReason,
    ) -> Result<RunInspection> {
        Self::operator(actor)?;
        validate_reason(reason, true)?;
        if reason.reason_code != CoordinatorReasonCode::SettledOutOfBand {
            return Err(refused("handover-refused","confirm settlement by the responsible office and supply its external evidence reference"));
        }
        let settlement = async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            self.authorize_run(&tx, run, actor).await?;
            self.require_unheld(&tx).await?;
            self.require_known_effects(&tx, run).await?;
            let row=tx.query_opt(&format!(
                "SELECT r.binding_digest,w.step,w.body,r.snapshot,r.state,w.state,w.receipt FROM {0}.runs r JOIN {0}.run_work w USING(run_id)
                 WHERE r.run_id=$1 AND w.visit=0 AND r.state IN ('finished','expired','failed','cancelled','cancelled-after-effect')
                   AND NOT r.restore_review_required
                   AND NOT EXISTS(SELECT 1 FROM {0}.jobs j WHERE j.run_id=r.run_id AND j.state IN ('pending','leased','unknown'))
                 FOR UPDATE OF r,w",self.namespace),&[&run]).await.map_err(unavailable)?
                .ok_or_else(||refused("handover-refused","this run has no work to close. Inspect it, then retry or cancel it first."))?;
            let step: &str = row.get(1);
            let mut evidence = json!({"actorRef":self.reference("actor-v1",&self.owner(actor)?)});
            reason.name_in(&mut evidence);
            if row.get::<_, &str>(5) != "open" {
                let recorded: Value =
                    self.open_value(run, "resolution", step, &row.get::<_, Value>(6))?;
                if recorded != evidence {
                    return Err(refused("handover-closed","this work is already closed. Inspect the run to see who closed it. Nothing was recorded for this request."));
                }
                // The same person repeats the same statement after a lost reply.
                tx.commit().await.map_err(unavailable)?;
                drop(client);
                return self.inspect(run, row.get(0)).await;
            }
            let (work, _, _) = self.handover(run, step, &row.get::<_, Value>(2))?;
            let snapshot: RunSnapshot =
                self.open_value(run, "snapshot", "", &row.get::<_, Value>(3))?;
            // The work saved its own rule when it opened. The definition proves
            // that rule again as long as this version reads it.
            let definition = self.definition(&snapshot).ok();
            let finished = row.get::<_, &str>(4) == "finished";
            let pinned = definition.as_ref().is_none_or(|definition| {
                let pinned = if finished {
                    definition.workflow.follow_up.get(step)
                } else {
                    definition.workflow.deadline_follow_up.as_ref()
                };
                pinned == Some(&work)
            });
            if !pinned
                || closing_rule(&work, finished, definition.is_some())
                    != WorkResolution::RecordedReference
            {
                return Err(refused("handover-refused","this work needs source confirmation and must remain open. Check the owning service with the responsible office."));
            }
            self.note_action(
                &tx,
                run,
                step,
                "resolve-follow-up",
                Some(actor),
                Some(reason),
            )
            .await
            .map_err(unavailable)?;
            self.close_handover(&tx, run, step, ResolvedBy::Person, &evidence)
                .await
                .map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            self.inspect(run, row.get(0)).await
        };
        self.audited(
            "resolve-follow-up",
            actor,
            Some(run),
            Some(reason),
            settlement,
        )
        .await
    }

    /// Commit the exact command as uncertain before any I/O. Wait reads and
    /// their generations may repeat. The visit changes only on a fresh request.
    pub(crate) async fn reserve_reminder(
        &self,
        job: &LeasedJob<Job>,
        visit: i32,
        after_seconds: u32,
        request: Option<&CallRequest>,
    ) -> std::result::Result<bool, DispatchError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        self.verify_transaction(&tx).await?;
        self.require_unheld(&tx)
            .await
            .map_err(|_| DispatchError::Unavailable)?;
        let f = job.fence();
        let body = self
            .seal(f.id, "reminder", &format!("{}/{}", f.part, visit), &request)
            .map_err(|_| DispatchError::Unavailable)?;
        let state = if request.is_some() {
            "unknown"
        } else {
            "rejected"
        };
        let count=tx.execute(&format!(
             "INSERT INTO {0}.run_work(run_id,workflow_id,step,visit,state,body)
              SELECT j.run_id,r.workflow_id,j.step,$6,$7,$8 FROM {0}.jobs j JOIN {0}.runs r USING (run_id,step)
              JOIN {0}.completion_waits w USING (run_id,step)
              WHERE j.run_id=$1 AND j.step=$2 AND j.generation=$3 AND j.attempt=$4 AND j.lease_token=$5
                AND j.state='leased' AND j.lease_expires_at>clock_timestamp()
                AND w.read_at>=w.started_at+$9::integer*interval '1 second'
                AND w.timeout_at>clock_timestamp() AND r.deadline_at>clock_timestamp()
                AND r.state='running' AND NOT r.cancel_requested AND NOT r.authored_cancel_requested
                AND NOT r.restore_review_required AND (w.woken_at IS NULL OR w.woken_at<w.read_at)
              FOR UPDATE OF j,r,w ON CONFLICT DO NOTHING",self.namespace),
             &[&f.id,&f.part,&f.generation,&f.attempt,&f.lease_token,&visit,&state,&body,&(after_seconds as i32)]).await?;
        if count == 1 {
            let (kind, result) = if request.is_some() {
                (history::kind::REMINDER_SENT, None)
            } else {
                (history::kind::REMINDER_SETTLED, Some(state))
            };
            let entry = history::Entry {
                visit: Some(visit),
                result,
                ..history::Entry::at(kind, f.part)
            };
            self.note(&tx, f.id, entry).await?;
            self.dispatch_audit(f.lease_token, "reminder", f.id, f.part, true, state)
                .await?;
        }
        tx.commit().await?;
        Ok(count == 1)
    }

    async fn record_reminder(
        &self,
        run: Uuid,
        step: &str,
        visit: i32,
        receipt: Option<&Value>,
        state: &str,
        attempt: Option<Uuid>,
    ) -> std::result::Result<(), DispatchError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        self.verify_transaction(&tx).await?;
        let receipt = receipt
            .map(|v| self.seal(run, "reminder-receipt", &format!("{step}/{visit}"), v))
            .transpose()
            .map_err(|_| DispatchError::Unavailable)?;
        let changed = tx.execute(&format!("UPDATE {}.run_work SET state=$4,receipt=$5 WHERE run_id=$1 AND step=$2 AND visit=$3 AND state='unknown'",self.namespace),
            &[&run,&step,&visit,&state,&receipt]).await?;
        if changed == 1 && state != "unknown" {
            let entry = history::Entry {
                visit: Some(visit),
                result: Some(state),
                ..history::Entry::at(history::kind::REMINDER_SETTLED, step)
            };
            self.note(&tx, run, entry).await?;
        }
        if let Some(id) = attempt {
            self.dispatch_audit(id, "reminder", run, step, false, state)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn settle_reminder(
        &self,
        job: &LeasedJob<Job>,
        visit: i32,
        receipt: Option<&Value>,
        state: &str,
    ) -> std::result::Result<(), DispatchError> {
        self.record_reminder(
            job.key.id(),
            job.key.part(),
            visit,
            receipt,
            state,
            Some(job.fence().lease_token),
        )
        .await
    }

    /// Look up the original submission only. Never submit a new notification.
    pub async fn reconcile_reminder_owned(
        &self,
        run: Uuid,
        step: &str,
        visit: i32,
        actor: &Actor,
        reason: &CoordinatorReason,
        adapters: &dyn AdapterSet,
    ) -> Result<RunInspection> {
        Self::operator(actor)?;
        validate_reason(reason, false)?;
        let lookup = async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            self.authorize_run(&tx, run, actor).await?;
            self.require_unheld(&tx).await?;
            let row=tx.query_opt(&format!(
                "SELECT r.snapshot,r.binding_digest,w.body,(r.state IN ({ENDED_STATES}) OR ({1})) FROM {0}.runs r JOIN {0}.run_work w USING(run_id)
                 WHERE r.run_id=$1 AND w.step=$2 AND w.visit=$3 AND w.state='unknown'",self.namespace,self.settled_jobs_predicate()),
                &[&run,&step,&visit]).await.map_err(unavailable)?
                .ok_or_else(||refused("reminder-refused","select an uncertain reminder by step and visit"))?;
            let snapshot: RunSnapshot =
                self.open_value(run, "snapshot", "", &row.get::<_, Value>(0))?;
            let binding: String = row.get(1);
            let request: CallRequest = self.open_value(
                run,
                "reminder",
                &format!("{step}/{visit}"),
                &row.get::<_, Value>(2),
            )?;
            let definition = match self.definition(&snapshot) {
                Ok(definition) => Some(definition),
                // The saved request says enough about a run that has ended, also
                // by a failure that nobody can recover.
                Err(_) if row.get(3) => {
                    self.require_original_connection(
                        run,
                        Some(&row.get(0)),
                        &binding,
                        &request,
                        adapters,
                    )?;
                    None
                }
                Err(refusal) => return Err(refusal),
            };
            let reminder = definition
                .as_ref()
                .map(|definition| {
                    definition
                        .workflow
                        .reminders
                        .get(step)
                        .map(|reminder| (definition, reminder))
                        .ok_or_else(|| {
                            refused(
                                "reconcile-refused",
                                "restore the original reminder definition",
                            )
                        })
                })
                .transpose()?;
            if let Some((definition, reminder)) = reminder {
                if adapters.binding_digest_for(&definition.workflow) != binding
                    || request.connection != reminder.call.connection
                    || request.operation != reminder.call.operation
                {
                    return Err(refused(
                        "binding-conflict",
                        "restore the original reminder binding",
                    ));
                }
            }
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            let observation =
                tokio::time::timeout(Duration::from_secs(10), adapters.reconcile(&request, None))
                    .await;
            let check = observation.as_ref().map_or(
                ReceiptCheck::UNANSWERED,
                ReconciliationOutcome::receipt_check,
            );
            let keep = || self.keep_receipt_check(run, step, Some(visit), check.result, reason);
            if check.result != ReceiptCheckResult::Confirmed {
                keep().await?;
            }
            let value = match observation {
                Ok(ReconciliationOutcome::Confirmed(value)) => value,
                Ok(ReconciliationOutcome::Unresolved { code })
                    if !matches!(
                        code.as_str(),
                        "observation-unavailable" | "observation-refused"
                    ) =>
                {
                    return Err(refused(
                        "reminder-uncertain",
                        "Messaging could not confirm the original reminder. Do not send it again.",
                    ));
                }
                _ => {
                    return Err(refused(
                        "observation-unavailable",
                        "The Messaging reminder receipt lookup is unavailable.",
                    ));
                }
            };
            match reminder {
                Some((definition, reminder)) => definition
                    .operation_contract(&reminder.call)?
                    .check_output(&value)
                    .map_err(|_| {
                        refused("reconcile-refused", "verify the original Messaging receipt")
                    })?,
                None => held::check_saved_answer(&request, &value)?,
            }
            keep().await?;
            self.record_reminder(run, step, visit, Some(&value), "accepted", None)
                .await
                .map_err(unavailable)?;
            // A concurrent confirmer can win the update and make a closed run
            // eligible for retention. Report only what the caller can verify.
            let inspected = self.inspect(run, &binding).await?;
            if !inspected.reminders.iter().any(|reminder| {
                reminder.step == step && reminder.visit == visit && reminder.state == "accepted"
            }) {
                return Err(refused(
                    "reconcile-raced",
                    "the reminder changed during receipt lookup. Inspect the run again.",
                ));
            }
            Ok(inspected)
        };
        self.audited("reconcile-reminder", actor, Some(run), Some(reason), lookup)
            .await
    }
}

#[cfg(all(test, feature = "postgres-test"))]
mod tests {
    use super::*;
    use crate::protocol::{CallOutcome, CompletionObservation, Operation};
    use crate::worker::Worker;

    struct AcceptedReview(Value);
    #[async_trait]
    impl AdapterSet for AcceptedReview {
        fn binding_digest(&self) -> &str {
            "original"
        }
        async fn call(&self, _: &CallRequest) -> CallOutcome {
            panic!("an accepted request must never be resubmitted")
        }
        async fn observe_completion(
            &self,
            request: &CallRequest,
            accepted: &Value,
            _: &crate::definition::CompletionDefinition,
        ) -> CompletionObservation {
            assert_eq!(request.input, self.0["input"]);
            assert_eq!(accepted, &self.0["replies"]["submit"][0]["value"]);
            CompletionObservation::Settled(self.0["waits"]["await-result"]["value"].clone())
        }
    }

    #[tokio::test]
    async fn restarted_poll_keeps_its_original_timeout_without_an_extra_read() {
        restarted_poll(false).await;
    }

    #[tokio::test]
    async fn restarted_poll_straddling_timeout_does_not_extend_the_wait() {
        restarted_poll(true).await;
    }

    async fn restarted_poll(straddling: bool) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Pending {
            calls: AtomicUsize,
            cross_timeout: Option<Arc<Store>>,
        }
        #[async_trait]
        impl AdapterSet for Pending {
            fn binding_digest(&self) -> &str {
                "original"
            }
            async fn call(&self, request: &CallRequest) -> CallOutcome {
                assert_eq!(request.operation, Operation::ExternalGet);
                let call = self.calls.fetch_add(1, Ordering::SeqCst);
                assert!(call < 2, "unexpected read after the original timeout");
                if let (1, Some(store)) = (call, &self.cross_timeout) {
                    // The wait reserved this read before cutoff. Move the cutoff
                    // inside the request, before the pending response arrives.
                    let changed = store
                        .client()
                        .await
                        .unwrap()
                        .execute(
                            &format!(
                                "UPDATE {}.completion_waits SET timeout_at=clock_timestamp(),
                                 started_at=clock_timestamp()-interval '600 seconds'
                                 WHERE read_at<clock_timestamp() AND timeout_at>clock_timestamp()
                                 AND not_before>clock_timestamp()",
                                store.namespace
                            ),
                            &[],
                        )
                        .await
                        .unwrap();
                    assert_eq!(changed, 1);
                }
                CallOutcome::Success(
                    json!({"status":200,"body":{"jobId":"job-001","state":"running"}}),
                )
            }
        }
        let url =
            std::env::var("COORDINATOR_TEST_DATABASE_URL").expect("disposable PostgreSQL required");
        let ns = format!("coordinator_{}", Uuid::new_v4().simple());
        let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples/external-job");
        let definition = Definition::load(&project).unwrap();
        assert!(definition.workflow.observation_checks.is_empty());
        let original = Store::connect(&url, &ns).await.unwrap();
        let mut client = original.client().await.unwrap();
        let tx = client.transaction().await.unwrap();
        original.create_schema(&tx).await.unwrap();
        let (run, _) = original
            .admit_bound_locked(
                &tx,
                &definition,
                json!({"jobId":"job-001"}),
                "producer",
                None,
                "first",
                "original",
                None,
                &definition.digest,
                None,
                Utc::now(),
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let reopened = Arc::new(Store::connect(&url, &ns).await.unwrap());
        reopened.migrate().await.unwrap();
        let adapter = Arc::new(Pending {
            calls: AtomicUsize::new(0),
            cross_timeout: straddling.then(|| reopened.clone()),
        });
        let worker = Worker::new(reopened.clone(), adapter.clone());
        assert!(worker.tick().await.unwrap());
        assert!(worker.tick().await.unwrap());
        assert_eq!(adapter.calls.load(Ordering::SeqCst), 1);
        if straddling {
            // Let the first scheduled recheck start. Its provider moves the
            // timeout into that read so the next wake must be the cutoff.
            client
                .batch_execute(
                    &format!(
                "UPDATE {ns}.completion_waits SET not_before=clock_timestamp()-interval '1 second';
                 UPDATE {ns}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'"),
                )
                .await
                .unwrap();
            assert!(worker.tick().await.unwrap());
            let due = client
                .query_one(
                    &format!(
                        "SELECT j.next_attempt_at=w.timeout_at AND w.read_at<w.timeout_at
                         FROM {ns}.jobs j JOIN {ns}.completion_waits w USING (run_id,step)
                         WHERE j.run_id=$1 AND j.state='pending'"
                    ),
                    &[&run],
                )
                .await
                .unwrap();
            assert!(
                due.get::<_, bool>(0),
                "the original timeout must cap the recheck"
            );
        } else {
            client.batch_execute(&format!(
                "UPDATE {ns}.completion_waits SET started_at=clock_timestamp()-interval '601 seconds',timeout_at=clock_timestamp()-interval '1 second',not_before=clock_timestamp()+interval '30 seconds';
                 UPDATE {ns}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'")).await.unwrap();
        }
        assert!(worker.tick().await.unwrap());
        assert_eq!(reopened.status(run).await.unwrap().step, "stopped-waiting");
        assert!(worker.tick().await.unwrap());
        let finished = reopened.status(run).await.unwrap();
        assert_eq!(finished.outcome.as_deref(), Some("job-wait-expired"));
        assert_eq!(
            adapter.calls.load(Ordering::SeqCst),
            if straddling { 2 } else { 1 }
        );
        assert_eq!(finished.workflow_revision, definition.digest);
    }

    #[tokio::test]
    async fn a_restarted_worker_finishes_an_accepted_review_under_the_original_policy() {
        let url =
            std::env::var("COORDINATOR_TEST_DATABASE_URL").expect("disposable PostgreSQL required");
        let ns = format!("coordinator_{}", Uuid::new_v4().simple());
        let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples/standalone-review");
        let definition = Definition::load(&project).unwrap();
        let fixture = registry_platform_yaml::Reader::new("approved-exact-result.yaml")
            .scan(&std::fs::read(project.join("fixtures/approved-exact-result.yaml")).unwrap())
            .unwrap()
            .unwrap()
            .to_json_value();
        let store = Store::connect(&url, &ns).await.unwrap();
        let mut client = store.client().await.unwrap();
        let tx = client.transaction().await.unwrap();
        store.create_schema(&tx).await.unwrap();
        let (run, _) = store
            .admit_bound_locked(
                &tx,
                &definition,
                fixture["input"].clone(),
                "producer",
                None,
                "original-admission",
                "original",
                None,
                &definition.digest,
                None,
                Utc::now(),
            )
            .await
            .unwrap();
        let accepted = fixture["replies"]["submit"][0]["value"].clone();
        let input = fixture["input"].clone();
        let command = CallRequest {
            connection: "review".into(),
            operation: Operation::SubmitReviewRequest,
            input: input.clone(),
            idempotency_key: Some("original-command".into()),
            operation_contract: None,
        };
        let frozen = store.seal(run, "command", "submit", &command).unwrap();
        tx.execute(&format!("UPDATE {ns}.jobs SET state='delivered',attempt=1,next_attempt_at=NULL,delivered_at=clock_timestamp(),command=$2 WHERE run_id=$1 AND step='submit'"),&[&run,&frozen]).await.unwrap();
        let payload = Payload {
            snapshot: RunSnapshot::new(definition.snapshot().unwrap(), None),
            input,
            outputs: Default::default(),
            review_ids: Default::default(),
            review_history: Default::default(),
            command: Some(FrozenCommand::Unprepared(command)),
        };
        let detail = Detail {
            next: Some("await-result".into()),
            output: Some(accepted),
            failure_code: None,
            ..Detail::failure("unused", false)
        };
        store
            .apply_success(&tx, run, "submit", payload, &detail, StepCancelIntent::None)
            .await
            .unwrap();
        let progress=format!("SELECT to_jsonb(r),to_jsonb(w),to_jsonb(j) FROM {ns}.runs r JOIN {ns}.completion_waits w USING(run_id) JOIN {ns}.jobs j ON j.run_id=r.run_id AND j.step='submit'");
        let before = tx.query_one(&progress, &[]).await.unwrap();
        tx.commit().await.unwrap();
        let reopened = Arc::new(Store::connect(&url, &ns).await.unwrap());
        reopened.doctor().await.unwrap();
        reopened.migrate().await.unwrap();
        reopened.migrate().await.unwrap();
        let after = client.query_one(&progress, &[]).await.unwrap();
        for i in 0..3 {
            assert_eq!(before.get::<_, Value>(i), after.get::<_, Value>(i));
        }
        let expected = fixture["expect"]["output"].clone();
        let worker = Worker::new(reopened.clone(), Arc::new(AcceptedReview(fixture)));
        assert!(worker.tick().await.unwrap());
        assert!(worker.tick().await.unwrap());
        let finished = reopened.status(run).await.unwrap();
        assert_eq!(finished.state, "finished");
        assert_eq!(finished.output, Some(expected));
        assert_eq!(finished.workflow_revision, definition.digest);
    }
}
