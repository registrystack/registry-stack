// SPDX-License-Identifier: Apache-2.0
//! What happened to a run, for a person who reads it later. Each entry is
//! written in the transaction of the change that it describes. Only this module
//! names the table, and nothing that moves a run reads it.
use super::*;
use crate::{
    definition::{step_label, MANDATE_NOT_HELD},
    protocol::ReceiptCheckResult,
    reason::CoordinatorReason,
};
use tokio_postgres::types::ToSql;

/// The table. Its name stands only here.
pub(crate) const HISTORY_TABLE: &str = "run_history";

/// What an entry says. An answer may hold kinds that a reader does not know.
pub(super) mod kind {
    pub const STARTED: &str = "started";
    pub const CALL_SENT: &str = "call-sent";
    /// The attempt that wrote `CALL_SENT` ended before it sent anything.
    pub const CALL_NOT_SENT: &str = "call-not-sent";
    pub const CALL_ACCEPTED: &str = "call-accepted";
    pub const CALL_REFUSED: &str = "call-refused";
    pub const CALL_UNCERTAIN: &str = "call-uncertain";
    pub const CALL_FAILED: &str = "call-failed";
    pub const ROUTE_CHOSEN: &str = "route-chosen";
    pub const TIMER_PASSED: &str = "timer-passed";
    pub const WAIT_STARTED: &str = "wait-started";
    pub const WAIT_ENDED: &str = "wait-ended";
    pub const CORRECTION_ASKED: &str = "correction-asked";
    pub const CORRECTION_RECEIVED: &str = "correction-received";
    pub const OPERATOR_ACTION: &str = "operator-action";
    pub const RECEIPT_CHECK: &str = "receipt-check";
    pub const WORK_OPENED: &str = "work-opened";
    pub const WORK_CLOSED: &str = "work-closed";
    pub const REMINDER_SENT: &str = "reminder-sent";
    pub const REMINDER_SETTLED: &str = "reminder-settled";
    pub const HELD: &str = "held";
    pub const HOLD_LIFTED: &str = "hold-lifted";
    /// The requester used an action on the own run.
    pub const REQUESTER_ACTION: &str = "requester-action";
    /// The case limit passed before the run had ended.
    pub const LIMIT_REACHED: &str = "limit-reached";
    /// The run needs a person before it goes on.
    pub const STOPPED: &str = "stopped";
    pub const ENDED: &str = "ended";
}

/// Every kind, for the check of the documented answer.
#[cfg(test)]
pub(crate) const HISTORY_KINDS: [&str; 25] = [
    kind::STARTED,
    kind::CALL_SENT,
    kind::CALL_NOT_SENT,
    kind::CALL_ACCEPTED,
    kind::CALL_REFUSED,
    kind::CALL_UNCERTAIN,
    kind::CALL_FAILED,
    kind::ROUTE_CHOSEN,
    kind::TIMER_PASSED,
    kind::WAIT_STARTED,
    kind::WAIT_ENDED,
    kind::CORRECTION_ASKED,
    kind::CORRECTION_RECEIVED,
    kind::OPERATOR_ACTION,
    kind::RECEIPT_CHECK,
    kind::WORK_OPENED,
    kind::WORK_CLOSED,
    kind::REMINDER_SENT,
    kind::REMINDER_SETTLED,
    kind::HELD,
    kind::HOLD_LIFTED,
    kind::REQUESTER_ACTION,
    kind::LIMIT_REACHED,
    kind::STOPPED,
    kind::ENDED,
];

/// Causes that no failure code names.
pub(super) mod cause {
    pub const REQUEST: &str = "request";
    pub const EVENT: &str = "event";
    pub const CALENDAR: &str = "calendar";
    pub const LATE_DECISION: &str = "late-decision";
    /// The wait has its answer.
    pub const ANSWER: &str = "answer";
    /// The wait's own time limit.
    pub const TIME_LIMIT: &str = "time-limit";
    pub const SERVICE_DEADLINE: &str = "service-deadline";
    pub const CASE_LIMIT: &str = "case-limit";
    pub const CANCELLED: &str = "cancelled";
    pub const READ_FAILED: &str = "read-failed";
    pub const RESTORE_REVIEW: &str = "restore-review";
}

/// The size of a cursor that is worth opening.
const MAXIMUM_CURSOR_BYTES: usize = 1024;

/// The latest call of the step is not at this point already. A command that is
/// sent again after a definite refusal, or a lease that lapses after the reply
/// was lost, adds nothing.
const FIRST_OF_CALL: &str = "$2 IS DISTINCT FROM (SELECT h.kind FROM {ns}.run_history h
    WHERE h.run_id=$1 AND h.step=$3 AND h.kind LIKE 'call-%' ORDER BY h.seq DESC LIMIT 1)";
/// The latest call of the step was told by this same attempt. After an earlier
/// attempt that did send, "not sent" would say too much.
const TOLD_BY_THIS_ATTEMPT: &str = "(SELECT h.kind='call-sent' AND h.attempts=j.attempt
    FROM {ns}.run_history h JOIN {ns}.jobs j ON j.run_id=h.run_id AND j.step=h.step
    WHERE h.run_id=$1 AND h.step=$3 AND h.kind LIKE 'call-%' ORDER BY h.seq DESC LIMIT 1)";
/// The last check of this call or reminder found something else.
const OTHER_CHECK_RESULT: &str = "$5 IS DISTINCT FROM (SELECT CASE WHEN h.kind='receipt-check' THEN h.result END FROM {ns}.run_history h
    WHERE h.run_id=$1 AND h.step=$3 AND h.visit IS NOT DISTINCT FROM $4
      AND (h.kind IN ('receipt-check','reminder-sent') OR h.kind LIKE 'call-%') ORDER BY h.seq DESC LIMIT 1)";
/// Waking the wait of the step changes when it reads next.
const WAKES_A_READ: &str = "EXISTS(SELECT 1 FROM {ns}.completion_waits w JOIN {ns}.jobs j ON j.run_id=w.run_id AND j.step=w.step
    WHERE w.run_id=$1 AND w.step=$3 AND (
      j.state='pending' AND LEAST(w.timeout_at,GREATEST(transaction_timestamp(),w.not_before))<j.next_attempt_at
      OR j.state='leased' AND (w.woken_at IS NULL OR w.woken_at<j.attempt_started_at)))";
/// The step reads for no open wait. The end of the wait tells its story.
const NO_WAIT: &str =
    "NOT EXISTS(SELECT 1 FROM {ns}.completion_waits w WHERE w.run_id=$1 AND w.step=$3)";

/// The entries that say that a run ran out of time: of its own limit, of the
/// limit of a wait, or without `which` of either. `alias` ends with a dot, or
/// is empty in the index on these entries. A query uses that index only with
/// these same words.
fn ran_out(which: Option<RanOut>, alias: &str) -> String {
    let case = format!("{alias}kind='{}'", kind::LIMIT_REACHED);
    let wait = format!(
        "{alias}kind='{}' AND {alias}cause='{}'",
        kind::WAIT_ENDED,
        cause::TIME_LIMIT
    );
    match which {
        Some(RanOut::Case) => case,
        Some(RanOut::Wait) => wait,
        None => format!("{case} OR {wait}"),
    }
}

pub(super) fn history_schema(ns: &str) -> String {
    // No check beyond NOT NULL and no foreign key. An entry that the database
    // refuses would take the change with it, and with an accepted answer the
    // effect of the call would become unknown.
    format!(
        "CREATE TABLE {ns}.run_history (
           seq bigint GENERATED ALWAYS AS IDENTITY, run_id uuid NOT NULL, workflow_id text NOT NULL,
           recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
           kind text NOT NULL, step text NOT NULL, visit integer, attempts integer,
           result text, cause text, detail jsonb, PRIMARY KEY(run_id,seq));
         CREATE INDEX run_history_ran_out_idx ON {ns}.run_history (workflow_id,recorded_at) WHERE {ran_out}",
        ran_out = ran_out(None, "")
    )
}

/// One entry before it is written. `result` and `cause` hold only names of the
/// pinned definition and Coordinator's own codes, never text from a service.
#[derive(Clone, Copy, Default)]
pub(super) struct Entry<'a> {
    pub kind: &'static str,
    pub step: &'a str,
    /// Only for a reminder, which can be settled in a later visit.
    pub visit: Option<i32>,
    pub result: Option<&'a str>,
    pub cause: Option<&'a str>,
    /// How often a wait read its product. A call takes the attempts of its job.
    pub attempts: Option<i32>,
    /// Sealed, because its reference is free text.
    pub reason: Option<&'a CoordinatorReason>,
}

impl<'a> Entry<'a> {
    pub fn at(kind: &'static str, step: &'a str) -> Self {
        Self {
            kind,
            step,
            ..Self::default()
        }
    }

    /// Somebody acted. Without an actor it is an operator.
    pub fn of_action(
        step: &'a str,
        action: &'a str,
        actor: Option<&Actor>,
        reason: Option<&'a CoordinatorReason>,
    ) -> Self {
        let kind = if actor.is_none_or(|actor| actor.operator) {
            kind::OPERATOR_ACTION
        } else {
            kind::REQUESTER_ACTION
        };
        Self {
            result: Some(action),
            reason,
            ..Self::at(kind, step)
        }
    }
}

/// One page of what happened to a run, oldest first.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunHistory {
    pub run_id: Uuid,
    pub workflow: String,
    /// The revision that the run was admitted with, and keeps.
    pub workflow_revision: String,
    /// Whether the history begins with the start of the run.
    pub complete: bool,
    pub items: Vec<HistoryEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// One thing that happened to a run.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub recorded_at: DateTime<Utc>,
    pub kind: String,
    pub step: String,
    /// The label of the step in the snapshot that the run was admitted with.
    pub step_label: Option<String>,
    /// Counts repeated calls, waits and corrections of the same step, from 1.
    /// `None` for an entry about the run.
    pub visit: Option<i32>,
    /// The attempts of a call, or how often a wait read its product.
    pub attempts: Option<i32>,
    pub result: Option<String>,
    /// The label of the step in `result`, for an entry that says where the run
    /// went on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_label: Option<String>,
    pub cause: Option<String>,
    pub reason_code: Option<String>,
    pub operator_reference: Option<String>,
}

#[cfg(test)]
impl RunHistory {
    /// One entry, for the check of the documented answer.
    pub(crate) fn example() -> Self {
        Self {
            run_id: Uuid::nil(),
            workflow: "permit".into(),
            workflow_revision: "sha256:revision".into(),
            complete: true,
            items: vec![HistoryEntry {
                recorded_at: DateTime::<Utc>::UNIX_EPOCH,
                kind: kind::ROUTE_CHOSEN.into(),
                step: "review".into(),
                step_label: None,
                visit: Some(1),
                attempts: None,
                result: Some("send".into()),
                result_label: Some("Send the letter".into()),
                cause: None,
                reason_code: None,
                operator_reference: None,
            }],
            next_cursor: Some("cursor".into()),
        }
    }
}

/// Whether the `result` of an entry of this kind is the step that the run went
/// on to.
fn result_is_a_step(kind: &str) -> bool {
    matches!(
        kind,
        kind::ROUTE_CHOSEN
            | kind::TIMER_PASSED
            | kind::CALL_ACCEPTED
            | kind::CALL_REFUSED
            | kind::CALL_FAILED
            | kind::CORRECTION_RECEIVED
    )
}

/// Why the named wait ended, from what its last read came to.
pub(super) fn wait_end(written: &str, detail: &Detail) -> &'static str {
    if written == "expired" {
        cause::CASE_LIMIT
    } else if detail.output.is_some() {
        cause::ANSWER
    } else if written.starts_with("cancelled") {
        cause::CANCELLED
    } else if detail.service_deadline_routed {
        cause::SERVICE_DEADLINE
    } else if detail.routed_failure {
        cause::READ_FAILED
    } else {
        cause::TIME_LIMIT
    }
}

/// The runs of the workflow `flow.id` that ran out of time in the period from
/// `after` until `before`, as a query of their identifiers. `step` is the step
/// where the run was then. All three are placeholders.
pub(super) fn ran_out_runs(
    ns: &str,
    which: RanOut,
    step: Option<&str>,
    after: &str,
    before: &str,
) -> String {
    let at_step = step.map_or_else(String::new, |step| format!(" AND h.step={step}"));
    format!(
        "SELECT h.run_id FROM {ns}.run_history h
         WHERE h.workflow_id=flow.id AND h.recorded_at>={after} AND h.recorded_at<{before}{at_step} AND {entries}",
        entries = ran_out(Some(which), "h.")
    )
}

/// The runs of the workflows `$1` that ran out of time from `$2` until `$3`, by
/// the step where they were then, the steps with the most runs first. A run
/// that came back to a step counts once.
pub(super) fn ran_out_counts(ns: &str) -> String {
    format!(
        "SELECT h.workflow_id,r.definition_digest,h.step,
           count(DISTINCT h.run_id) FILTER (WHERE {case}),count(DISTINCT h.run_id) FILTER (WHERE {wait}),
           max(r.admitted_at),(array_agg(h.run_id ORDER BY r.admitted_at DESC,h.run_id DESC))[1]
         FROM {ns}.run_history h JOIN {ns}.runs r ON r.run_id=h.run_id
         WHERE h.workflow_id=ANY($1) AND h.recorded_at>=$2 AND h.recorded_at<$3 AND ({either})
         GROUP BY h.workflow_id,r.definition_digest,h.step
         ORDER BY count(DISTINCT h.run_id) DESC,h.workflow_id,r.definition_digest,h.step LIMIT $4",
        case = ran_out(Some(RanOut::Case), "h."),
        wait = ran_out(Some(RanOut::Wait), "h."),
        either = ran_out(None, "h.")
    )
}

impl Store {
    /// Write one entry in the transaction of the change that it describes.
    pub(super) async fn note(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        entry: Entry<'_>,
    ) -> std::result::Result<(), DispatchError> {
        self.note_when(tx, run, entry, "true").await
    }

    /// Write one entry if `condition` holds over the placeholders below. A run
    /// that was erased takes no entry.
    async fn note_when(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        entry: Entry<'_>,
        condition: &str,
    ) -> std::result::Result<(), DispatchError> {
        let detail = entry
            .reason
            .map(|reason| self.seal(run, "history", entry.step, reason))
            .transpose()
            .map_err(|_| DispatchError::Unavailable)?;
        tx.execute(
            &format!(
                "INSERT INTO {ns}.run_history(run_id,workflow_id,kind,step,visit,result,cause,attempts,detail)
                 SELECT r.run_id,r.workflow_id,$2::text,$3::text,$4::integer,$5::text,$6::text,
                   CASE WHEN $2::text LIKE 'call-%' THEN
                     (SELECT j.attempt::integer FROM {ns}.jobs j WHERE j.run_id=r.run_id AND j.step=$3::text)
                     ELSE $7::integer END,$8::jsonb
                 FROM {ns}.runs r WHERE r.run_id=$1::uuid AND r.payload_erased_at IS NULL AND ({condition})",
                ns = self.namespace,
                condition = condition.replace("{ns}", &self.namespace)
            ),
            &[
                &run,
                &entry.kind,
                &entry.step,
                &entry.visit,
                &entry.result,
                &entry.cause,
                &entry.attempts,
                &detail,
            ],
        )
        .await?;
        Ok(())
    }

    pub(super) async fn note_start(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        cause: &'static str,
    ) -> Result<()> {
        let entry = Entry {
            cause: Some(cause),
            ..Entry::at(kind::STARTED, step)
        };
        self.note(tx, run, entry).await.map_err(unavailable)
    }

    /// Somebody did something that changed the run. Who it was stands only in the audit journal, as a keyed value.
    pub(super) async fn note_action(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        action: &str,
        actor: Option<&Actor>,
        reason: Option<&CoordinatorReason>,
    ) -> std::result::Result<(), DispatchError> {
        self.note(tx, run, Entry::of_action(step, action, actor, reason))
            .await
    }

    /// The command goes out now. Written with the mark that its result is
    /// unknown until an answer is stored.
    pub(super) async fn note_sent(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
    ) -> std::result::Result<(), DispatchError> {
        self.note_when(tx, run, Entry::at(kind::CALL_SENT, step), FIRST_OF_CALL)
            .await
    }

    /// The mark of this attempt was saved, but the command never left. The entry
    /// of the mark stays, and this one after it says what became of it.
    pub(super) async fn note_not_sent(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        cause: Option<&str>,
    ) -> std::result::Result<(), DispatchError> {
        let entry = Entry {
            cause,
            ..Entry::at(kind::CALL_NOT_SENT, step)
        };
        self.note_when(tx, run, entry, TOLD_BY_THIS_ATTEMPT).await
    }

    /// An operator asked for an early read. Written before the wait is woken,
    /// and only if that changes something: the next read comes earlier, or the
    /// one in flight is followed by another.
    pub(super) async fn note_check_now(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
    ) -> std::result::Result<(), DispatchError> {
        let entry = Entry {
            result: Some("check-now"),
            ..Entry::at(kind::OPERATOR_ACTION, step)
        };
        self.note_when(tx, run, entry, WAKES_A_READ).await
    }

    /// The result of a call that no attempt will report any more.
    pub(super) async fn note_lost(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        cause: &str,
    ) -> std::result::Result<(), DispatchError> {
        let entry = Entry {
            cause: Some(cause),
            ..Entry::at(kind::CALL_UNCERTAIN, step)
        };
        self.note_when(tx, run, entry, FIRST_OF_CALL).await
    }

    /// A step delivered its result and the run went on to `next`, or stands
    /// still without one. `corrected` says that the step read a correction.
    pub(super) async fn note_delivered(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: (&str, Option<&Step>),
        detail: &Detail,
        next: Option<&str>,
        corrected: bool,
    ) -> std::result::Result<(), DispatchError> {
        let (name, step) = step;
        let (kind, cause) = match step {
            _ if detail.service_deadline_routed && next.is_some() => {
                (kind::ROUTE_CHOSEN, Some(cause::SERVICE_DEADLINE))
            }
            Some(Step::Choose { .. }) if next.is_some() => (kind::ROUTE_CHOSEN, None),
            Some(Step::WaitUntil { .. }) => (kind::TIMER_PASSED, None),
            Some(Step::Call { .. }) if detail.routed_failure => {
                (kind::CALL_FAILED, detail.failure_code)
            }
            Some(Step::Call { .. }) if detail.completed_without_effect || detail.draft_accepted => {
                (kind::CALL_REFUSED, Some("product-refused"))
            }
            Some(Step::Call { .. }) if corrected => match detail.output {
                Some(_) => (kind::CORRECTION_RECEIVED, None),
                None => return Ok(()),
            },
            Some(Step::Call { .. }) => (kind::CALL_ACCEPTED, None),
            // The end of the wait, or of the run, says the rest.
            _ => return Ok(()),
        };
        let entry = Entry {
            result: next,
            cause,
            ..Entry::at(kind, name)
        };
        self.note(tx, run, entry).await
    }

    /// A call ended without a result that its workflow can use.
    pub(super) async fn note_undelivered(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        job: &Job,
        detail: &Detail,
    ) -> std::result::Result<(), DispatchError> {
        // The hold of a definition that cannot be read has its own entry.
        let Ok(definition) = self.job_definition(run, job) else {
            return Ok(());
        };
        if !matches!(definition.workflow.steps.get(step), Some(Step::Call { .. })) {
            return Ok(());
        }
        let kind = match detail.failure_code {
            _ if detail.uncertain => kind::CALL_UNCERTAIN,
            Some("product-refused" | MANDATE_NOT_HELD) => kind::CALL_REFUSED,
            _ => kind::CALL_FAILED,
        };
        let entry = Entry {
            cause: detail.failure_code,
            ..Entry::at(kind, step)
        };
        self.note_when(tx, run, entry, NO_WAIT).await
    }

    /// The run is stored as stopped or ended. Every place that writes such a
    /// state calls this last, so the newest of these entries and the state of
    /// the run say the same. A run that goes on adds nothing.
    pub(super) async fn note_state(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
    ) -> std::result::Result<(), DispatchError> {
        let ns = &self.namespace;
        // Without the time, a refused call before the limit would count too.
        tx.execute(
            &format!(
                "INSERT INTO {ns}.run_history(run_id,workflow_id,kind,step)
                 SELECT r.run_id,r.workflow_id,'{reached}',r.step FROM {ns}.runs r
                 WHERE r.run_id=$1 AND r.payload_erased_at IS NULL
                   AND (r.state='expired' OR r.state IN ('attention','failed')
                        AND r.failure_code='deadline-reached' AND r.deadline_at<=clock_timestamp())
                   AND NOT EXISTS(SELECT 1 FROM {ns}.run_history h WHERE h.run_id=r.run_id AND h.kind='{reached}')",
                reached = kind::LIMIT_REACHED
            ),
            &[&run],
        )
        .await?;
        tx.execute(
            &format!(
                "INSERT INTO {ns}.run_history(run_id,workflow_id,kind,step,result,cause)
                 SELECT r.run_id,r.workflow_id,CASE WHEN r.state IN ({ENDED_STATES}) THEN '{ended}' ELSE '{stopped}' END,r.step,
                   r.state,CASE WHEN r.state='finished' THEN r.outcome ELSE r.failure_code END
                 FROM {ns}.runs r
                 WHERE r.run_id=$1 AND r.payload_erased_at IS NULL AND r.state IN ({STOP_STATES})",
                ended = kind::ENDED,
                stopped = kind::STOPPED
            ),
            &[&run],
        )
        .await?;
        Ok(())
    }

    /// Run an update of `runs r` and write one entry for each run that it
    /// changed. Returns how many it changed.
    pub(super) async fn note_changed(
        &self,
        tx: &Transaction<'_>,
        update: &str,
        values: &[&(dyn ToSql + Sync)],
        kind: &'static str,
        cause: &'static str,
    ) -> std::result::Result<u64, DispatchError> {
        let changed: i64 = tx
            .query_one(
                &format!(
                    "WITH changed AS ({update} RETURNING r.run_id,r.workflow_id,r.step,r.payload_erased_at),
                     noted AS (INSERT INTO {ns}.run_history(run_id,workflow_id,kind,step,cause)
                       SELECT run_id,workflow_id,'{kind}',step,'{cause}' FROM changed WHERE payload_erased_at IS NULL)
                     SELECT count(*) FROM changed",
                    ns = self.namespace
                ),
                values,
            )
            .await?
            .get(0);
        u64::try_from(changed).map_err(|_| DispatchError::Unavailable)
    }

    /// What a receipt check found, unless the last check found the same.
    pub(super) async fn note_receipt_check(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        visit: Option<i32>,
        found: ReceiptCheckResult,
        reason: &CoordinatorReason,
    ) -> std::result::Result<(), DispatchError> {
        let entry = Entry {
            visit,
            result: Some(found.as_str()),
            reason: Some(reason),
            ..Entry::at(kind::RECEIPT_CHECK, step)
        };
        self.note_when(tx, run, entry, OTHER_CHECK_RESULT).await
    }

    /// `note_receipt_check` for a check that settled nothing, in a transaction
    /// of its own.
    pub(super) async fn keep_receipt_check(
        &self,
        run: Uuid,
        step: &str,
        visit: Option<i32>,
        found: ReceiptCheckResult,
        reason: &CoordinatorReason,
    ) -> Result<()> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        // Two checks at once, or an erasure, wait here for each other.
        tx.query_opt(
            &format!(
                "SELECT 1 FROM {}.runs WHERE run_id=$1 FOR UPDATE",
                self.namespace
            ),
            &[&run],
        )
        .await
        .map_err(unavailable)?;
        self.note_receipt_check(&tx, run, step, visit, found, reason)
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)
    }

    /// The history of a run is about one person, like its payload.
    pub(super) async fn erase_history(&self, tx: &Transaction<'_>, runs: &[Uuid]) -> Result<()> {
        tx.execute(
            &format!(
                "DELETE FROM {}.run_history WHERE run_id=ANY($1::uuid[])",
                self.namespace
            ),
            &[&runs],
        )
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    /// One page of what happened to a run, for an operator who may inspect it.
    /// The order is the order of writing. Entries are only added at the end, so
    /// the pages before a cursor stay the same.
    pub async fn history_owned(
        &self,
        run: Uuid,
        limit: u32,
        cursor: Option<&str>,
        actor: &Actor,
    ) -> Result<RunHistory> {
        self.audited("history", actor, Some(run), None, async {
            Self::operator(actor)?;
            if !(1..=100).contains(&limit) {
                return Err(refused(
                    "list-limit-invalid",
                    "choose a history limit between 1 and 100",
                ));
            }
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client
                .build_transaction()
                .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()
                .await
                .map_err(unavailable)?;
            self.authorize_run(&tx, run, actor).await?;
            let row = tx
                .query_one(
                    &format!(
                        "SELECT r.workflow_id,r.snapshot,r.payload_erased_at IS NOT NULL,
                           EXISTS(SELECT 1 FROM {0}.run_history h WHERE h.run_id=r.run_id AND h.kind='started'),
                           r.definition_digest
                         FROM {0}.runs r WHERE r.run_id=$1",
                        self.namespace
                    ),
                    &[&run],
                )
                .await
                .map_err(unavailable)?;
            if row.get(2) {
                return Err(refused(
                    "payload-erased",
                    "retention erased the history of this run",
                ));
            }
            let after = self.history_anchor(run, cursor)?;
            // A step begins another visit after an entry that left it. Calls,
            // waits and each other kind are counted by themselves, because one
            // change can add entries of several kinds for its step.
            let rows = tx
                .query(
                    &format!(
                        "SELECT seq,recorded_at,kind,step,
                           COALESCE(visit,CASE WHEN kind LIKE 'call-%' OR kind LIKE 'wait-%' OR kind LIKE 'correction-%'
                             OR kind IN ('route-chosen','timer-passed') THEN 1+earlier END)::integer,
                           attempts,result,cause,detail
                         FROM (SELECT h.*,count(*) FILTER (WHERE CASE
                               WHEN h.kind LIKE 'call-%' THEN h.result IS NOT NULL
                               ELSE h.kind<>'wait-started' END) OVER (
                             PARTITION BY h.step,CASE WHEN h.kind LIKE 'call-%' THEN 'call' WHEN h.kind LIKE 'wait-%' THEN 'wait' ELSE h.kind END
                             ORDER BY h.seq ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS earlier
                           FROM {}.run_history h WHERE h.run_id=$1) entry
                         WHERE seq>$2 ORDER BY seq LIMIT $3",
                        self.namespace
                    ),
                    &[&run, &after, &(i64::from(limit) + 1)],
                )
                .await
                .map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            let limit = limit as usize;
            let next_cursor = (rows.len() > limit)
                .then(|| self.history_cursor(run, rows[limit - 1].get(0)))
                .transpose()?;
            let names = self.snapshot_names(run, row.get::<_, Option<Value>>(1).as_ref());
            let items = rows
                .iter()
                .take(limit)
                .map(|row| self.history_entry(run, &names.steps, row))
                .collect::<Result<Vec<_>>>()?;
            Ok(RunHistory {
                run_id: run,
                workflow: row.get(0),
                workflow_revision: row.get(4),
                complete: row.get(3),
                items,
                next_cursor,
            })
        })
        .await
    }

    fn history_entry(
        &self,
        run: Uuid,
        steps: &BTreeMap<String, Value>,
        row: &Row,
    ) -> Result<HistoryEntry> {
        let step: String = row.get(3);
        let kind: String = row.get(2);
        let result: Option<String> = row.get(6);
        let result_label = result
            .as_deref()
            .filter(|_| result_is_a_step(&kind))
            .and_then(|next| step_label(steps, next));
        let reason: Option<CoordinatorReason> = row
            .get::<_, Option<Value>>(8)
            .map(|sealed| self.open_value(run, "history", &step, &sealed))
            .transpose()?;
        Ok(HistoryEntry {
            recorded_at: row.get(1),
            kind,
            step_label: step_label(steps, &step),
            step,
            visit: row.get(4),
            attempts: row.get(5),
            result,
            result_label,
            cause: row.get(7),
            reason_code: reason
                .as_ref()
                .map(|reason| reason.reason_code.as_str().to_owned()),
            operator_reference: reason
                .and_then(|reason| reason.operator_reference)
                .map(|reference| reference.as_str().to_owned()),
        })
    }

    /// The position after an entry, sealed for its run. The number itself
    /// counts the entries of every workflow, which the caller may not read.
    fn history_cursor(&self, run: Uuid, seq: i64) -> Result<String> {
        let sealed = self.seal(run, "history-cursor", "", &seq)?;
        Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&sealed).map_err(unavailable)?))
    }

    fn history_anchor(&self, run: Uuid, cursor: Option<&str>) -> Result<i64> {
        let Some(cursor) = cursor else { return Ok(0) };
        let invalid = || {
            refused(
                "request.invalid",
                "supply the cursor returned for the history of this run",
            )
        };
        if cursor.is_empty() || cursor.len() > MAXIMUM_CURSOR_BYTES {
            return Err(invalid());
        }
        let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| invalid())?;
        let sealed: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        self.open_value(run, "history-cursor", "", &sealed)
            .map_err(|_| invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_result_that_is_a_step_gets_the_label_of_a_step() {
        let steps: Vec<_> = HISTORY_KINDS
            .into_iter()
            .filter(|kind| result_is_a_step(kind))
            .collect();
        assert_eq!(
            steps,
            [
                "call-accepted",
                "call-refused",
                "call-failed",
                "route-chosen",
                "timer-passed",
                "correction-received",
            ]
        );
    }

    /// The history is a record for people. A run that went on because of what
    /// its history says would depend on a table that promises nothing.
    #[test]
    fn only_this_module_names_the_table() {
        fn sources(folder: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    sources(&path, found);
                } else if path.extension().is_some_and(|kind| kind == "rs") {
                    found.push(path);
                }
            }
        }
        let mut files = Vec::new();
        sources(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        let naming: Vec<_> = files
            .iter()
            .filter(|path| {
                std::fs::read_to_string(path)
                    .unwrap()
                    .contains("run_history")
            })
            .map(|path| path.file_name().unwrap().to_str().unwrap())
            .collect();
        assert_eq!(naming, ["history.rs"]);
    }

    #[test]
    fn a_wait_ends_for_the_reason_that_the_run_took() {
        let detail = |change: fn(&mut Detail)| {
            let mut detail = Detail::failure("observation-pending", false);
            change(&mut detail);
            detail
        };
        let answered = detail(|detail| detail.output = Some(Value::Null));
        let overdue = detail(|_| ());
        for (written, detail, expected) in [
            ("running", &answered, cause::ANSWER),
            ("cancelled", &answered, cause::ANSWER),
            ("expired", &answered, cause::CASE_LIMIT),
            ("running", &overdue, cause::TIME_LIMIT),
            ("failed", &overdue, cause::TIME_LIMIT),
            ("expired", &overdue, cause::CASE_LIMIT),
            ("cancelled-after-effect", &overdue, cause::CANCELLED),
            (
                "running",
                &detail(|detail| detail.service_deadline_routed = true),
                cause::SERVICE_DEADLINE,
            ),
            (
                "running",
                &detail(|detail| detail.routed_failure = true),
                cause::READ_FAILED,
            ),
        ] {
            assert_eq!(wait_end(written, detail), expected, "{written}");
        }
    }
}
