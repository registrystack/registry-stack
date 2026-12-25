// SPDX-License-Identifier: Apache-2.0
//! The run retains its own office handover and one receipt per visit for each
//! message of a wait: the reminder of a review or the notice of a correction.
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
/// `resolved` for a message says that a person closed it after Messaging had no
/// receipt. It needs who, when and a sealed reference, as for a handover, and
/// never says whether the message was sent.
/// `log_code` is the last code that the service log named for a message.
pub(super) fn office_work_schema(ns: &str) -> String {
    format!(
        "CREATE TABLE {ns}.run_work (
          run_id uuid NOT NULL, workflow_id text NOT NULL, step text NOT NULL, visit integer NOT NULL,
          state text NOT NULL, office_key text, body jsonb NOT NULL, receipt jsonb,
          recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(), resolved_at timestamptz,
          resolved_by text CHECK(resolved_by IN ('service','person')),
          receipt_expired boolean NOT NULL DEFAULT false, log_code text,
          PRIMARY KEY(run_id,step,visit),
          CHECK((visit=0 AND office_key IS NOT NULL AND state IN ('open','resolved')) OR
                (visit BETWEEN 1 AND 256 AND office_key IS NULL AND state IN ('unknown','retry','accepted','rejected','resolved'))),
          CHECK((state IN ('accepted','resolved'))=(receipt IS NOT NULL)),
          CHECK((state='resolved')=(resolved_at IS NOT NULL)),
          CHECK((state='resolved')=(resolved_by IS NOT NULL)));
         CREATE UNIQUE INDEX run_handover ON {ns}.run_work(run_id) WHERE visit=0;
         CREATE INDEX pending_work ON {ns}.run_work(workflow_id,office_key,run_id) WHERE state='open';
         CREATE INDEX unconfirmed_reminders ON {ns}.run_work(workflow_id,run_id) WHERE state='unknown';
         CREATE INDEX rejected_reminders ON {ns}.run_work(workflow_id,run_id) WHERE state='rejected';
         CREATE INDEX retry_reminders ON {ns}.run_work(workflow_id,run_id) WHERE state='retry'"
    )
}

/// The log code of a notice whose receipt Messaging no longer holds.
pub(crate) const NOTICE_UNCONFIRMED: &str = "notice-unconfirmed";

/// The attempt that reports the result of a message.
struct Attempt {
    lease: Uuid,
    /// A later attempt sends the same message again, as for a notice. A
    /// reminder to an office has one attempt.
    repeated: bool,
    /// Why a person must act, if one must.
    code: Option<&'static str>,
}
/// The log code of a reminder whose worker stopped before it knew the answer.
const REMINDER_UNCONFIRMED: &str = "reminder-unconfirmed";

/// The log code of a notice whose wait ended before it went out.
pub(super) const NOTICE_NOT_SENT: &str = "notice-not-sent";

/// A notice of a correction that is about to go out.
pub(crate) struct ReservedNotice {
    workflow: String,
    /// `None` when its message could not be built. Nothing is sent then.
    pub request: Option<CallRequest>,
    /// An earlier attempt may have reached Messaging, so only its receipt
    /// settles this notice.
    pub in_doubt: bool,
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
    /// Set when a person closed a message without a receipt. The state stays
    /// `unknown`, because nobody knows whether the message arrived. Clients that
    /// do not know these two members still read the state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<ResolvedBy>,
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
            let resolved_by = row
                .get::<_, Option<&str>>(6)
                .map(ResolvedBy::parse)
                .transpose()?;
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
                    resolved_by,
                });
            } else {
                let state: String = row.get(2);
                reminders.push(ReminderStatus {
                    step,
                    visit,
                    state: if state == "resolved" {
                        "unknown".into()
                    } else {
                        state
                    },
                    recorded_at: row.get(3),
                    resolved_at: row.get(4),
                    resolved_by,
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
    /// records an intent, so none can appear until this transaction ends. A
    /// doubt that a person closed no longer counts, or its work never ends.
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
                    "SELECT j.step FROM {}.jobs j WHERE j.run_id=$1 AND {} ORDER BY j.step LIMIT 1",
                    self.namespace,
                    Self::open_doubt()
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
            return Err(CoordinatorError::new(
                "reason-code-not-settled",
                "reasonCode must be settled-out-of-band for resolve-follow-up",
            ));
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

    /// The reminders that the lapsed attempt of a wait reserved without
    /// saving an answer. A reminder is never sent again, so the service log
    /// names the run, whether its wait goes on or needs a person.
    pub(super) async fn reminders_in_doubt(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        state: &'static str,
    ) -> std::result::Result<Vec<StoppedRun>, DispatchError> {
        let rows = tx
            .query(
                &format!(
                    "SELECT work.workflow_id FROM {0}.run_work work JOIN {0}.jobs job USING (run_id,step)
                     WHERE work.run_id=$1 AND work.step=$2 AND work.visit>0 AND work.state='unknown'
                       AND work.recorded_at>=job.attempt_started_at",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| StoppedRun {
                run,
                workflow: row.get(0),
                step: step.to_owned(),
                state,
                code: REMINDER_UNCONFIRMED.to_owned(),
            })
            .collect())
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

    /// Reserve the notice of the correction that this lease waits for. The
    /// first reservation saves the message that `first` builds. A later one
    /// returns that same message while no receipt settles it, so its key never
    /// goes out with another text. `None` when there is nothing to send: the
    /// notice is settled, the time for the correction is over, or the case is
    /// being cancelled.
    pub(crate) async fn reserve_notice(
        &self,
        job: &LeasedJob<Job>,
        wait: &str,
        visit: i32,
        first: impl FnOnce() -> Option<CallRequest> + Send,
    ) -> std::result::Result<Option<ReservedNotice>, DispatchError> {
        // The message is built before the case is locked. The lease keeps a
        // second attempt away, so a message that is not saved yet is new.
        let unsaved = self
            .client()
            .await?
            .query_opt(
                &format!(
                    "SELECT 1 FROM {}.run_work WHERE run_id=$1 AND step=$2 AND visit=$3",
                    self.namespace
                ),
                &[&job.key.id(), &wait, &visit],
            )
            .await?
            .is_none();
        let built = unsaved.then(first);
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        self.verify_transaction(&tx).await?;
        self.require_unheld(&tx)
            .await
            .map_err(|_| DispatchError::Unavailable)?;
        let f = job.fence();
        let part = format!("{wait}/{visit}");
        let open = tx
            .query_opt(
                &format!(
                    "SELECT r.workflow_id FROM {0}.jobs j JOIN {0}.runs r USING (run_id,step)
                     JOIN {0}.completion_waits w USING (run_id,step)
                     WHERE j.run_id=$1 AND j.step=$2 AND j.generation=$3 AND j.attempt=$4 AND j.lease_token=$5
                       AND j.state='leased' AND j.lease_expires_at>clock_timestamp()
                       AND w.timeout_at>clock_timestamp() AND r.deadline_at>clock_timestamp()
                       AND r.state='running' AND NOT r.cancel_requested AND NOT r.authored_cancel_requested
                       AND NOT r.restore_review_required
                     FOR UPDATE OF j,r,w",
                    self.namespace
                ),
                &[&f.id, &f.part, &f.generation, &f.attempt, &f.lease_token],
            )
            .await?;
        let Some(open) = open else {
            return Ok(None);
        };
        let workflow: String = open.get(0);
        let saved = tx
            .query_opt(
                &format!(
                    "SELECT state,body,receipt_expired FROM {}.run_work WHERE run_id=$1 AND step=$2 AND visit=$3 FOR UPDATE",
                    self.namespace
                ),
                &[&f.id, &wait, &visit],
            )
            .await?;
        let (request, in_doubt) = if let Some(saved) = saved {
            let state: &str = saved.get(0);
            if !matches!(state, "unknown" | "retry") || saved.get(2) {
                return Ok(None);
            }
            let request = self
                .open_value(f.id, "reminder", &part, &saved.get::<_, Value>(1))
                .map_err(|_| DispatchError::Unavailable)?;
            tx.execute(
                &format!(
                    "UPDATE {}.run_work SET state='unknown' WHERE run_id=$1 AND step=$2 AND visit=$3",
                    self.namespace
                ),
                &[&f.id, &wait, &visit],
            )
            .await?;
            (Some(request), state == "unknown")
        } else {
            let request = built.ok_or(DispatchError::Unavailable)?;
            let body = self
                .seal(f.id, "reminder", &part, &request)
                .map_err(|_| DispatchError::Unavailable)?;
            let (state, kind, result) = if request.is_some() {
                ("unknown", history::kind::REMINDER_SENT, None)
            } else {
                (
                    "rejected",
                    history::kind::REMINDER_SETTLED,
                    Some("rejected"),
                )
            };
            tx.execute(
                &format!(
                    "INSERT INTO {}.run_work(run_id,workflow_id,step,visit,state,body) VALUES($1,$2,$3,$4,$5,$6)",
                    self.namespace
                ),
                &[&f.id, &workflow, &wait, &visit, &state, &body],
            )
            .await?;
            let entry = history::Entry {
                visit: Some(visit),
                result,
                ..history::Entry::at(kind, wait)
            };
            self.note(&tx, f.id, entry).await?;
            (request, false)
        };
        let state = if request.is_some() {
            "unknown"
        } else {
            "rejected"
        };
        self.dispatch_audit(f.lease_token, "reminder", f.id, wait, true, state)
            .await?;
        tx.commit().await?;
        Ok(Some(ReservedNotice {
            workflow,
            request,
            in_doubt,
        }))
    }

    /// Record what became of the notice `wait` and tell the service log about
    /// one that needs a person: `code` names why it was not accepted. Each
    /// check of the register sends such a message again, so the log names a
    /// code only when it is another one than before, also after a restart.
    pub(crate) async fn settle_notice(
        &self,
        job: &LeasedJob<Job>,
        (wait, visit): (&str, i32),
        notice: &ReservedNotice,
        receipt: Option<&Value>,
        state: &str,
        code: Option<&'static str>,
    ) -> std::result::Result<(), DispatchError> {
        // A notice without a request was refused when it was reserved.
        if notice.request.is_some() {
            if code == Some(NOTICE_UNCONFIRMED) {
                self.stop_repeating(job.key.id(), wait, visit).await?;
            }
            // A restart may already have been prepared while the message went
            // out. Its reservation passed the full check before the send.
            let news = self
                .recording()
                .record_reminder(
                    job.key.id(),
                    wait,
                    visit,
                    receipt,
                    state,
                    Some(Attempt {
                        lease: job.fence().lease_token,
                        repeated: true,
                        code,
                    }),
                )
                .await?;
            if !news {
                return Ok(());
            }
        }
        if let Some(code) = code {
            self.stops.write(&StoppedRun {
                run: job.key.id(),
                workflow: notice.workflow.clone(),
                step: wait.to_owned(),
                state: "running",
                code: code.to_owned(),
            });
        }
        Ok(())
    }

    /// Messaging used the key before and no longer holds the receipt. Another
    /// attempt would get the same answer, so the notice stays unconfirmed.
    async fn stop_repeating(
        &self,
        run: Uuid,
        wait: &str,
        visit: i32,
    ) -> std::result::Result<(), DispatchError> {
        let client = self.client().await?;
        client
            .execute(
                &format!(
                    "UPDATE {}.run_work SET receipt_expired=true WHERE run_id=$1 AND step=$2 AND visit=$3",
                    self.namespace
                ),
                &[&run, &wait, &visit],
            )
            .await?;
        Ok(())
    }

    /// Keep a notice that no attempt reserved before its wait ended, so that it
    /// can be found. It has no message, and `give_up_unsent` settles it.
    pub(super) async fn keep_unreserved(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        workflow: &str,
        wait: &str,
        visit: i32,
    ) -> std::result::Result<(), DispatchError> {
        let body = self
            .seal(
                run,
                "reminder",
                &format!("{wait}/{visit}"),
                &None::<CallRequest>,
            )
            .map_err(|_| DispatchError::Unavailable)?;
        tx.execute(
            &format!(
                "INSERT INTO {}.run_work(run_id,workflow_id,step,visit,state,body) VALUES($1,$2,$3,$4,'retry',$5)
                 ON CONFLICT(run_id,step,visit) DO NOTHING",
                self.namespace
            ),
            &[&run, &workflow, &wait, &visit, &body],
        )
        .await?;
        Ok(())
    }

    /// A message that never went out ends with its wait. Nothing sends it any
    /// more, so it must not keep the closed run. The answer names its step.
    pub(super) async fn give_up_unsent(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
    ) -> std::result::Result<Vec<String>, DispatchError> {
        let unsent = tx
            .query(
                &format!(
                    "UPDATE {0}.run_work w SET state='rejected' WHERE w.run_id=$1 AND w.state='retry'
                       AND NOT EXISTS(SELECT 1 FROM {0}.completion_waits o WHERE o.run_id=w.run_id)
                     RETURNING w.step,w.visit",
                    self.namespace
                ),
                &[&run],
            )
            .await?;
        for message in &unsent {
            let entry = history::Entry {
                visit: Some(message.get(1)),
                result: Some("rejected"),
                ..history::Entry::at(history::kind::REMINDER_SETTLED, message.get(0))
            };
            self.note(tx, run, entry).await?;
        }
        Ok(unsent.iter().map(|message| message.get(0)).collect())
    }

    /// Record the result of a message. A receipt always counts, also after a
    /// person closed the message without one. Any other result
    /// of an attempt that lost its lease does not if a later attempt may have
    /// sent the message since then. The answer says whether the attempt names a
    /// code that the log does not have yet.
    async fn record_reminder(
        &self,
        run: Uuid,
        step: &str,
        visit: i32,
        receipt: Option<&Value>,
        state: &str,
        attempt: Option<Attempt>,
    ) -> std::result::Result<bool, DispatchError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        self.verify_transaction(&tx).await?;
        let repeated = attempt.as_ref().filter(|attempt| attempt.repeated);
        if let Some(Attempt { lease, .. }) = repeated.filter(|_| receipt.is_none()) {
            let current = tx
                .query_opt(
                    &format!(
                        "SELECT 1 FROM {}.jobs WHERE run_id=$1 AND state='leased' AND lease_token=$2 FOR UPDATE",
                        self.namespace
                    ),
                    &[&run, lease],
                )
                .await?;
            if current.is_none() {
                self.dispatch_audit(*lease, "reminder", run, step, false, "unknown")
                    .await?;
                return Ok(false);
            }
        }
        let receipt = receipt
            .map(|v| self.seal(run, "reminder-receipt", &format!("{step}/{visit}"), v))
            .transpose()
            .map_err(|_| DispatchError::Unavailable)?;
        // The end of the wait gives up what was not sent. Holding the row of
        // the wait orders the two, so one of them sees the other's change.
        if state == "retry" {
            tx.query(
                &format!(
                    "SELECT 1 FROM {}.completion_waits WHERE run_id=$1 FOR UPDATE",
                    self.namespace
                ),
                &[&run],
            )
            .await?;
        }
        let changed = tx.execute(&format!("UPDATE {}.run_work SET state=$4,receipt=$5,resolved_at=NULL,resolved_by=NULL WHERE run_id=$1 AND step=$2 AND visit=$3 AND (state='unknown' OR state='resolved' AND $4='accepted')",self.namespace),
            &[&run,&step,&visit,&state,&receipt]).await?;
        let code = attempt.as_ref().and_then(|attempt| attempt.code);
        let news = changed == 1
            && code.is_some()
            && tx
                .execute(
                    &format!(
                        "UPDATE {}.run_work SET log_code=$4 WHERE run_id=$1 AND step=$2 AND visit=$3 AND log_code IS DISTINCT FROM $4",
                        self.namespace
                    ),
                    &[&run, &step, &visit, &code],
                )
                .await?
                == 1;
        if changed == 1 && state == "retry" {
            self.give_up_unsent(&tx, run).await?;
        } else if changed == 1 && state != "unknown" {
            let entry = history::Entry {
                visit: Some(visit),
                result: Some(state),
                ..history::Entry::at(history::kind::REMINDER_SETTLED, step)
            };
            self.note(&tx, run, entry).await?;
        }
        if let Some(Attempt { lease, .. }) = attempt {
            self.dispatch_audit(lease, "reminder", run, step, false, state)
                .await?;
        }
        tx.commit().await?;
        Ok(news)
    }

    pub(crate) async fn settle_reminder(
        &self,
        job: &LeasedJob<Job>,
        visit: i32,
        receipt: Option<&Value>,
        state: &str,
    ) -> std::result::Result<(), DispatchError> {
        // As for a notice, the reservation passed the full check.
        self.recording()
            .record_reminder(
                job.key.id(),
                job.key.part(),
                visit,
                receipt,
                state,
                Some(Attempt {
                    lease: job.fence().lease_token,
                    repeated: false,
                    code: None,
                }),
            )
            .await?;
        Ok(())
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
        validate_reason(reason, false)?;
        self.look_up_reminder(run, (step, visit), actor, reason, adapters, false)
            .await
    }

    /// Close a message that nobody can confirm, on an authorized person's word.
    /// Messaging is asked first. A receipt settles the message instead, and
    /// only the answer that no receipt exists lets the person close it.
    pub async fn settle_reminder_owned(
        &self,
        run: Uuid,
        step: &str,
        visit: i32,
        actor: &Actor,
        reason: &CoordinatorReason,
        adapters: &dyn AdapterSet,
    ) -> Result<RunInspection> {
        validate_reason(reason, true)?;
        if reason.reason_code != CoordinatorReasonCode::SettledOutOfBand {
            return Err(CoordinatorError::new(
                "reason-code-not-settled",
                "reasonCode must be settled-out-of-band for settle-reminder",
            ));
        }
        self.look_up_reminder(run, (step, visit), actor, reason, adapters, true)
            .await
    }

    async fn look_up_reminder(
        &self,
        run: Uuid,
        (step, visit): (&str, i32),
        actor: &Actor,
        reason: &CoordinatorReason,
        adapters: &dyn AdapterSet,
        settle: bool,
    ) -> Result<RunInspection> {
        Self::operator(actor)?;
        let lookup = async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            self.authorize_run(&tx, run, actor).await?;
            self.require_unheld(&tx).await?;
            if settle
                && self
                    .settled_before(&tx, run, (step, visit), actor, reason)
                    .await?
            {
                tx.commit().await.map_err(unavailable)?;
                drop(client);
                return self.inspect(run, adapters.binding_digest()).await;
            }
            let row=tx.query_opt(&format!(
                "SELECT r.snapshot,r.binding_digest,w.body,(r.state IN ({ENDED_STATES}) OR ({1})) FROM {0}.runs r JOIN {0}.run_work w USING(run_id)
                 WHERE r.run_id=$1 AND w.step=$2 AND w.visit=$3 AND (w.state='unknown' OR w.state='resolved' AND NOT $4)",self.namespace,self.settled_jobs_predicate()),
                &[&run,&step,&visit,&settle]).await.map_err(unavailable)?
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
            let message = definition
                .as_ref()
                .map(|definition| {
                    definition
                        .workflow
                        .message_of(step)
                        .map(|call| (definition, call))
                        .ok_or_else(|| {
                            refused(
                                "reconcile-refused",
                                "restore the original reminder definition",
                            )
                        })
                })
                .transpose()?;
            if let Some((definition, call)) = message {
                if adapters.binding_digest_for(&definition.workflow) != binding
                    || request.connection != call.connection
                    || request.operation != call.operation
                {
                    return Err(refused(
                        "binding-conflict",
                        "restore the original reminder binding",
                    ));
                }
            }
            if settle {
                self.require_ended(&tx, run).await?;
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
                Ok(ReconciliationOutcome::Unresolved { .. })
                    if settle && check.result == ReceiptCheckResult::NotConfirmed =>
                {
                    self.close_reminder(run, (step, visit), actor, reason)
                        .await?;
                    return self.inspect(run, &binding).await;
                }
                _ if settle => {
                    return Err(refused(
                        "reminder-unanswered",
                        "Messaging did not say whether it holds a receipt, so nothing was closed.",
                    ));
                }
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
            match message {
                Some((definition, call)) => definition
                    .operation_contract(call)?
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
        let action = if settle {
            "settle-reminder"
        } else {
            "reconcile-reminder"
        };
        self.audited(action, actor, Some(run), Some(reason), lookup)
            .await
    }

    fn settlement(&self, actor: &Actor, reason: &CoordinatorReason) -> Result<Value> {
        let mut evidence = json!({"actorRef":self.reference("actor-v1",&self.owner(actor)?)});
        reason.name_in(&mut evidence);
        Ok(evidence)
    }

    /// Whether the same person already closed this message with the same
    /// statement, as after a lost reply.
    async fn settled_before(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        (step, visit): (&str, i32),
        actor: &Actor,
        reason: &CoordinatorReason,
    ) -> Result<bool> {
        let Some(row) = tx
            .query_opt(
                &format!(
                    "SELECT receipt FROM {}.run_work WHERE run_id=$1 AND step=$2 AND visit=$3 AND visit>0 AND state='resolved'",
                    self.namespace
                ),
                &[&run, &step, &visit],
            )
            .await
            .map_err(unavailable)?
        else {
            return Ok(false);
        };
        let recorded: Value =
            self.open_value(run, "resolution", &format!("{step}/{visit}"), &row.get(0))?;
        if recorded == self.settlement(actor, reason)? {
            return Ok(true);
        }
        Err(refused(
            "reminder-refused",
            "a person already closed this message. Inspect the run",
        ))
    }

    /// Nothing sends a message after its run has ended. Before that, a later
    /// attempt can still bring the receipt.
    async fn require_ended(&self, tx: &Transaction<'_>, run: Uuid) -> Result<()> {
        let ended: bool = tx
            .query_one(
                &format!(
                    "SELECT (r.state IN ({ENDED_STATES}) OR ({})) AND NOT r.restore_review_required FROM {}.runs r WHERE r.run_id=$1",
                    self.settled_jobs_predicate(),
                    self.namespace
                ),
                &[&run],
            )
            .await
            .map_err(unavailable)?
            .get(0);
        if ended {
            return Ok(());
        }
        Err(refused(
            "reminder-open",
            "the run has not ended, or it waits for its review after a restore",
        ))
    }

    /// Close an unconfirmed message. A receipt that arrived meanwhile wins.
    async fn close_reminder(
        &self,
        run: Uuid,
        (step, visit): (&str, i32),
        actor: &Actor,
        reason: &CoordinatorReason,
    ) -> Result<()> {
        let evidence = self.settlement(actor, reason)?;
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        self.require_unheld(&tx).await?;
        tx.query_opt(
            &format!(
                "SELECT 1 FROM {}.runs WHERE run_id=$1 FOR UPDATE",
                self.namespace
            ),
            &[&run],
        )
        .await
        .map_err(unavailable)?;
        self.require_ended(&tx, run).await?;
        let sealed = self.seal(run, "resolution", &format!("{step}/{visit}"), &evidence)?;
        let closed = tx
            .execute(
                &format!(
                    "UPDATE {}.run_work SET state='resolved',receipt=$4,resolved_at=clock_timestamp(),resolved_by='person'
                     WHERE run_id=$1 AND step=$2 AND visit=$3 AND state='unknown'",
                    self.namespace
                ),
                &[&run, &step, &visit, &sealed],
            )
            .await
            .map_err(unavailable)?;
        if closed != 1 {
            return Err(refused(
                "reconcile-raced",
                "the reminder changed during receipt lookup. Inspect the run again.",
            ));
        }
        self.note_action(&tx, run, step, "settle-reminder", Some(actor), Some(reason))
            .await
            .map_err(unavailable)?;
        let entry = history::Entry {
            visit: Some(visit),
            result: Some("resolved-by-person"),
            ..history::Entry::at(history::kind::REMINDER_SETTLED, step)
        };
        self.note(&tx, run, entry).await.map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)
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
        let input = json!({"jobId":"job-001"});
        let (run, _) = original
            .admit_bound_locked(
                &tx,
                &definition,
                &input,
                "producer",
                None,
                "first",
                "original",
                None,
                &definition.digest,
                None,
                Some(CheckedStart::check(&definition, &input, None)),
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
                &fixture["input"],
                "producer",
                None,
                "original-admission",
                "original",
                None,
                &definition.digest,
                None,
                Some(CheckedStart::check(&definition, &fixture["input"], None)),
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
