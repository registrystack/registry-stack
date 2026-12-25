// SPDX-License-Identifier: Apache-2.0
//! Which runs a caller finds. The run list and the run counts take their
//! conditions from here, so that a count and the list it opens are one set.
use super::{held::RECEIVER_CHECKED, *};
use crate::definition::SnapshotSummary;
use tokio_postgres::types::ToSql;

/// The most groups, and the most offices, that one answer counts.
const COUNTS_LISTED: usize = 1000;
/// The time that one read of the counts may take.
const COUNT_LIMIT: Duration = Duration::from_secs(5);
/// How far ahead a time limit, and the end of a wait, count as soon.
const DEADLINE_SOON: chrono::Duration = chrono::Duration::hours(24);
const WAIT_ENDS_SOON: chrono::Duration = chrono::Duration::days(2);
/// How far back the counts look for runs that ran out of time, and the longest
/// period that a caller may ask for.
const RAN_OUT_PERIOD: chrono::Duration = chrono::Duration::days(7);
const LONGEST_RAN_OUT_PERIOD: chrono::Duration = chrono::Duration::days(31);
/// The filter value for a run without a failure code.
const NO_FAILURE_CODE: &str = "none";

/// What the counts look at.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RunCountQuery {
    /// Count only this workflow.
    pub workflow: Option<String>,
    /// Limits before this time are soon. 24 hours ahead if absent.
    pub deadline_before: Option<DateTime<Utc>>,
    /// Waits that end before this time end soon. Two days ahead if absent.
    pub wait_ends_before: Option<DateTime<Utc>>,
    /// The period in which runs ran out of time. Both or none, and the last
    /// seven days if absent.
    pub ran_out_after: Option<DateTime<Utc>>,
    pub ran_out_before: Option<DateTime<Utc>>,
}

/// The period in which runs ran out of time, or none.
fn ran_out_period(
    after: Option<DateTime<Utc>>,
    before: Option<DateTime<Utc>>,
) -> Result<Option<(DateTime<Utc>, DateTime<Utc>)>> {
    match (after, before) {
        (None, None) => Ok(None),
        (Some(after), Some(before))
            if after < before && before.signed_duration_since(after) <= LONGEST_RAN_OUT_PERIOD =>
        {
            Ok(Some((after, before)))
        }
        _ => Err(refused(
            "request.invalid",
            "give the start and the end of a period of at most 31 days",
        )),
    }
}

/// Current runs, office work, unconfirmed reminders and runs that ran out of
/// time. These are separate numbers: one run can be in each of them.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunCounts {
    pub observed_at: DateTime<Utc>,
    pub scope: CountScope,
    /// More groups, offices or steps exist than the answer holds. It keeps the
    /// most urgent ones.
    pub truncated: bool,
    pub deadline_before: DateTime<Utc>,
    pub wait_ends_before: DateTime<Utc>,
    pub groups: Vec<RunGroup>,
    pub office_work: Vec<OfficeWorkCount>,
    pub runs_with_unconfirmed_reminder: i64,
    pub ran_out: RanOutCounts,
}

#[cfg(test)]
impl RunCounts {
    /// One entry of each kind, for the check of the documented answer.
    pub(crate) fn example() -> Self {
        let at = DateTime::<Utc>::UNIX_EPOCH;
        Self {
            observed_at: at,
            scope: CountScope {
                workflows: vec!["permit".into()],
            },
            truncated: false,
            deadline_before: at,
            wait_ends_before: at,
            groups: vec![RunGroup {
                workflow: "permit".into(),
                workflow_label: None,
                workflow_revision: "sha256:revision".into(),
                step: "review".into(),
                step_label: None,
                state: "running".into(),
                failure_code: None,
                uncertain: false,
                connection: None,
                count: 1,
                earliest_admitted_at: at,
                latest_admitted_at: at,
                earliest_stopped_at: None,
                latest_stopped_at: None,
                nearest_deadline_at: Some(at),
                deadline_soon: 0,
                waiting: WaitingCount {
                    count: 0,
                    oldest_started_at: None,
                    ending_soon: 0,
                },
                newest_run: Uuid::nil(),
            }],
            office_work: vec![OfficeWorkCount {
                workflow: "permit".into(),
                office: Some("permits".into()),
                office_label: None,
                count: 1,
                oldest_recorded_at: at,
            }],
            runs_with_unconfirmed_reminder: 0,
            ran_out: RanOutCounts {
                from: at,
                to: at,
                steps: vec![RanOutStep {
                    workflow: "permit".into(),
                    workflow_label: None,
                    workflow_revision: "sha256:revision".into(),
                    step: "review".into(),
                    step_label: None,
                    by_case_limit: 0,
                    by_wait_limit: 1,
                }],
            },
        }
    }
}

/// The caller's own workflows that the counts cover.
#[derive(Clone, Debug, Serialize)]
pub struct CountScope {
    pub workflows: Vec<String>,
}

/// Current runs that stand at one step for one reason.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunGroup {
    pub workflow: String,
    pub workflow_label: Option<String>,
    pub workflow_revision: String,
    pub step: String,
    pub step_label: Option<String>,
    pub state: String,
    pub failure_code: Option<String>,
    pub uncertain: bool,
    /// The configured name of the connection that the step calls. `None` for a
    /// step that calls nothing, and when the stored definition cannot be opened.
    pub connection: Option<String>,
    pub count: i64,
    pub earliest_admitted_at: DateTime<Utc>,
    pub latest_admitted_at: DateTime<Utc>,
    pub earliest_stopped_at: Option<DateTime<Utc>>,
    pub latest_stopped_at: Option<DateTime<Utc>>,
    /// `None` for runs that have ended.
    pub nearest_deadline_at: Option<DateTime<Utc>>,
    pub deadline_soon: i64,
    pub waiting: WaitingCount,
    #[serde(skip)]
    newest_run: Uuid,
}

/// The runs of a group that wait now for an answer at their step.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitingCount {
    pub count: i64,
    pub oldest_started_at: Option<DateTime<Utc>>,
    pub ending_soon: i64,
}

/// The open work of one office in one workflow.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OfficeWorkCount {
    pub workflow: String,
    /// `None` when the newest open work of the office cannot be read.
    pub office: Option<String>,
    pub office_label: Option<String>,
    pub count: i64,
    pub oldest_recorded_at: DateTime<Utc>,
}

/// The runs that ran out of time from `from` until `to`, by the step where they
/// were then. Both numbers come from the history, so a run that retention
/// erased is in neither.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RanOutCounts {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub steps: Vec<RanOutStep>,
}

/// Runs, not visits: a run whose wait ran out twice at one step counts once.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RanOutStep {
    pub workflow: String,
    pub workflow_label: Option<String>,
    pub workflow_revision: String,
    pub step: String,
    pub step_label: Option<String>,
    /// Includes a run that reached its limit with an unknown result and stands
    /// in `attention` for it.
    pub by_case_limit: i64,
    pub by_wait_limit: i64,
}

/// The SQL conditions of one read, with the values they use. A filter that is
/// not set adds no condition, because the planner cannot use an index for a
/// condition that a parameter switches off.
#[derive(Default)]
pub(super) struct Conditions {
    text: Vec<String>,
    values: Vec<Box<dyn ToSql + Sync + Send>>,
}

impl Conditions {
    /// Add a value and return its placeholder.
    fn bind(&mut self, value: impl ToSql + Sync + Send + 'static) -> String {
        self.values.push(Box::new(value));
        format!("${}", self.values.len())
    }

    fn require(&mut self, condition: impl Into<String>) {
        self.text.push(condition.into());
    }

    /// The conditions as they follow another one.
    fn text(&self) -> String {
        self.text
            .iter()
            .map(|condition| format!(" AND ({condition})"))
            .collect()
    }

    pub(super) fn values(&self) -> Vec<&(dyn ToSql + Sync)> {
        self.values
            .iter()
            .map(|value| &**value as &(dyn ToSql + Sync))
            .collect()
    }
}

/// The stored runs that have not ended. `alias` ends with a dot, or is empty in
/// the index on these runs. A query uses that index only with these same words.
/// Every run that is shown as not ended is one of them, because a run and its
/// step end in one transaction.
fn unended(alias: &str) -> String {
    format!("{alias}restore_review_required OR {alias}state NOT IN ({ENDED_STATES})")
}

/// The stored runs that ended while an office may still have their review
/// request: its withdrawal was not confirmed, or nobody withdrew it.
const UNCONFIRMED: &str =
    "failure_code IN ('withdrawal-unconfirmed','review-left-open') AND payload_erased_at IS NULL";

/// The indexes that find runs. Each starts with the workflow, so the time of an
/// answer does not depend on workflows that its caller may not read. A requester
/// has an index of their own runs.
pub(super) fn index_statements(ns: &str) -> String {
    format!(
        "CREATE INDEX runs_admitted_idx ON {ns}.runs (workflow_id,admitted_at DESC,run_id DESC);
         CREATE INDEX runs_owner_idx ON {ns}.runs (workflow_id,owner_hash,admitted_at DESC,run_id DESC);
         CREATE INDEX runs_revision_idx ON {ns}.runs (workflow_id,definition_digest,admitted_at DESC,run_id DESC);
         CREATE INDEX runs_reference_idx ON {ns}.runs (workflow_id,case_reference_key,admitted_at DESC,run_id DESC) WHERE case_reference_key IS NOT NULL;
         CREATE INDEX runs_unended_idx ON {ns}.runs (workflow_id,deadline_at,run_id) WHERE {unended};
         CREATE INDEX runs_unconfirmed_idx ON {ns}.runs (workflow_id,run_id) WHERE {UNCONFIRMED};
         CREATE INDEX runs_held_idx ON {ns}.runs (run_id) WHERE hold_code IS NOT NULL;
         CREATE INDEX jobs_uncertain_idx ON {ns}.jobs (workflow_id,run_id) WHERE uncertain",
        unended = unended("")
    )
}

impl RunListFilter {
    /// Whether a filter shows a fact that only an operator may read.
    #[must_use]
    pub fn reads_operator_facts(&self) -> bool {
        self.office.is_some()
            || self.case_reference.is_some()
            || self.open_work
            || self.unknown_reminders
            || self.retry_reminders
            || self.rejected_reminders
            || self.current
            || self.waiting
            || self.wait_ends_before.is_some()
            || self.ran_out.is_some()
    }

    /// Whether every run that matches is shown as not ended.
    fn selects_only_unended(&self) -> bool {
        self.order == RunListOrder::Deadline
            || self.attention == Some(true)
            || self.waiting
            || self.wait_ends_before.is_some()
            || self.deadline_before.is_some()
            || self.state.is_some_and(|state| {
                matches!(
                    state,
                    RunListState::Running | RunListState::Attention | RunListState::Failed
                )
            })
    }

    /// A step or a revision has a meaning only within its workflow, and running
    /// out of time only within a period.
    pub fn check(&self) -> Result<()> {
        if self.workflow.is_none()
            && (self.step.is_some()
                || self.workflow_revision.is_some()
                || self.ran_out_step.is_some())
        {
            return Err(refused(
                "request.invalid",
                "name the workflow together with its step or revision",
            ));
        }
        let period = ran_out_period(self.ran_out_after, self.ran_out_before)?;
        if self.ran_out.is_some() != period.is_some()
            || self.ran_out_step.is_some() && self.ran_out.is_none()
        {
            return Err(refused(
                "request.invalid",
                "say what the runs ran out of together with the period",
            ));
        }
        Ok(())
    }
}

/// The caller's workflows that a read covers. A workflow that the caller may
/// not read is left out, exactly like one that does not exist.
fn covered_flows(flows: &[String], workflow: Option<&str>) -> Vec<String> {
    flows
        .iter()
        .filter(|flow| workflow.is_none_or(|workflow| workflow == flow.as_str()))
        .cloned()
        .collect()
}

impl Store {
    /// Runs that can still need somebody: those that have not ended, and ended
    /// ones with an unknown result, an unconfirmed reminder or a review that an
    /// office may still have. The last ones stay until their office closes its
    /// duty, or without an office until the run is erased. An unknown result
    /// that a person closed counts only while its office has open work. `workflow` is the
    /// comparison that limits a workflow column to the caller's workflows.
    fn current_runs(&self, workflow: &str) -> String {
        format!(
            "r.payload_erased_at IS NULL AND r.run_id IN (
               SELECT live.run_id FROM {ns}.runs live WHERE live.workflow_id{workflow} AND ({unended})
               UNION ALL SELECT doubt.run_id FROM {ns}.jobs doubt WHERE doubt.workflow_id{workflow} AND doubt.uncertain
                 AND (doubt.failure_code IS DISTINCT FROM '{RECEIVER_CHECKED}'
                      OR EXISTS(SELECT 1 FROM {ns}.run_work duty WHERE duty.run_id=doubt.run_id AND duty.visit=0 AND duty.state='open'))
               UNION ALL SELECT sent.run_id FROM {ns}.run_work sent WHERE sent.workflow_id{workflow} AND sent.state='unknown'
               UNION ALL SELECT asked.run_id FROM {ns}.runs asked WHERE asked.workflow_id{workflow} AND {UNCONFIRMED}
                 AND NOT EXISTS(SELECT 1 FROM {ns}.run_work duty WHERE duty.run_id=asked.run_id AND duty.visit=0 AND duty.state<>'open'))",
            ns = self.namespace,
            unended = unended("live."),
        )
    }

    /// The query for one page of a run list, and the values it uses.
    pub(super) fn run_list_query(
        &self,
        limit: u32,
        filter: &RunListFilter,
        actor: &Actor,
        flows: &[String],
        after: Option<(DateTime<Utc>, Uuid)>,
    ) -> Result<(String, Conditions)> {
        let mut found = Conditions::default();
        let covered = covered_flows(flows, filter.workflow.as_deref());
        if let Some(value) = &filter.case_reference {
            // Each workflow has its own keyed value, so one read of its index
            // answers for it and tells nothing of the others.
            let keys: Vec<String> = covered
                .iter()
                .map(|flow| self.case_reference_key(flow, value))
                .collect();
            let keys = found.bind(keys);
            found.require(format!("r.case_reference_key=ANY({keys})"));
        }
        let covered = found.bind(covered);
        self.run_list_conditions(&mut found, filter, actor, after)?;
        let most = found.bind(i64::from(limit) + 1);
        let (key, direction, _) = filter.order.sql();
        // Each workflow gives its own first runs, so its index can return them
        // in order. The status of a run is read only for this page.
        let query = format!(
            "{status} WHERE r.run_id IN (
               SELECT page.run_id FROM unnest({covered}::text[]) flow(id) CROSS JOIN LATERAL (
                 SELECT r.run_id,r.{key} AS at FROM {ns}.runs r
                 JOIN {ns}.jobs j ON j.run_id=r.run_id AND j.step=r.step
                 WHERE r.workflow_id=flow.id{conditions}
                 ORDER BY r.{key} {direction},r.run_id {direction} LIMIT {most}) page
               ORDER BY page.at {direction},page.run_id {direction} LIMIT {most})
             ORDER BY r.{key} {direction},r.run_id {direction}",
            status = self.status_select(),
            conditions = found.text(),
            ns = self.namespace
        );
        Ok((query, found))
    }

    /// The measured plan of one page of a run list, for the workload test.
    #[cfg(feature = "postgres-test")]
    pub async fn explain_run_list(
        &self,
        limit: u32,
        filter: &RunListFilter,
        actor: &Actor,
        flows: &[String],
    ) -> Result<Value> {
        let (query, found) = self.run_list_query(limit, filter, actor, flows, None)?;
        self.explain(&query, &found.values()).await
    }

    /// The measured plan of a query with these values, then its plan for any
    /// values, which PostgreSQL may use for a prepared statement.
    #[cfg(feature = "postgres-test")]
    async fn explain(&self, query: &str, values: &[&(dyn ToSql + Sync)]) -> Result<Value> {
        let client = self.client().await.map_err(unavailable)?;
        let measured: Value = client
            .query_one(
                &format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {query}"),
                values,
            )
            .await
            .map_err(unavailable)?
            .get(0);
        let generic = client
            .simple_query(&format!("EXPLAIN (GENERIC_PLAN, FORMAT JSON) {query}"))
            .await
            .map_err(unavailable)?
            .into_iter()
            .find_map(|message| match message {
                tokio_postgres::SimpleQueryMessage::Row(row) => row.get(0).map(str::to_owned),
                _ => None,
            })
            .expect("a plan is one row");
        let generic: Value = serde_json::from_str(&generic).expect("a plan is JSON");
        Ok(serde_json::json!([measured[0], generic[0]]))
    }

    /// The conditions of a run list, over `status_select`'s aliases and the
    /// workflow `flow.id` that the caller may read.
    fn run_list_conditions(
        &self,
        found: &mut Conditions,
        filter: &RunListFilter,
        actor: &Actor,
        after: Option<(DateTime<Utc>, Uuid)>,
    ) -> Result<()> {
        let ns = &self.namespace;
        let shown = Self::status_state();
        let not_ended = format!("{shown} NOT IN ({ENDED_STATES})");
        if !actor.operator {
            let owner = found.bind(self.owner(actor)?);
            found.require(format!("r.owner_hash={owner}"));
        }
        if let Some(revision) = &filter.workflow_revision {
            let revision = found.bind(revision.clone());
            found.require(format!("r.definition_digest={revision}"));
        }
        if let Some(step) = &filter.step {
            let step = found.bind(step.clone());
            found.require(format!("r.step={step}"));
        }
        if let Some(state) = filter.state {
            let value = found.bind(state.as_str());
            found.require(format!("{shown}={value}"));
        }
        match filter.attention {
            Some(true) => found.require(format!("{shown} IN ('attention','failed')")),
            Some(false) => found.require(format!("{shown} NOT IN ('attention','failed')")),
            None => {}
        }
        match filter.failure_code.as_deref() {
            Some(NO_FAILURE_CODE) => found.require(format!("({}) IS NULL", Self::shown_failure())),
            Some(code) => {
                let code = found.bind(code.to_owned());
                found.require(format!("({})={code}", Self::shown_failure()));
            }
            None => {}
        }
        match filter.uncertain {
            Some(true) => found.require("j.uncertain"),
            Some(false) => found.require("NOT j.uncertain"),
            None => {}
        }
        if filter.current {
            found.require(self.current_runs("=flow.id"));
        }
        if filter.waiting || filter.wait_ends_before.is_some() {
            let ends = match filter.wait_ends_before {
                Some(before) => format!(" AND w.timeout_at<{}", found.bind(before)),
                None => String::new(),
            };
            found.require(format!(
                "{shown}='running' AND EXISTS(SELECT 1 FROM {ns}.completion_waits w
                 WHERE w.run_id=r.run_id AND w.step=r.step{ends})"
            ));
        }
        if let (Some(which), Some((after, before))) = (
            filter.ran_out,
            ran_out_period(filter.ran_out_after, filter.ran_out_before)?,
        ) {
            let (after, before) = (found.bind(after), found.bind(before));
            let step = filter
                .ran_out_step
                .as_ref()
                .map(|step| found.bind(step.clone()));
            found.require(format!(
                "r.run_id IN ({})",
                history::ran_out_runs(ns, which, step.as_deref(), &after, &before)
            ));
        }
        if let Some(before) = filter.deadline_before {
            let before = found.bind(before);
            found.require(format!("r.deadline_at<{before} AND {not_ended}"));
        }
        if let Some(proposal) = filter.proposal {
            let key = found.bind(self.proposal_wait_key(proposal));
            found.require(format!(
                "EXISTS(SELECT 1 FROM {ns}.completion_waits w
                 WHERE w.run_id=r.run_id AND w.follows_proposal AND w.wait_key={key})"
            ));
        }
        if let Some(turn) = filter.turn {
            let turn = found.bind(turn.as_str());
            found.require(format!(
                "EXISTS(SELECT 1 FROM {ns}.completion_waits w
                 WHERE w.run_id=r.run_id AND w.last_observation->>'turn'={turn})"
            ));
        }
        if let Some(outcome) = &filter.outcome {
            let outcome = found.bind(outcome.clone());
            found.require(format!("r.outcome={outcome}"));
        }
        let office = filter
            .office
            .as_deref()
            .map(|office| found.bind(self.office_key(office)));
        if office.is_some() || filter.open_work {
            let of_office = office
                .as_ref()
                .map_or_else(String::new, |office| format!(" AND w.office_key={office}"));
            let open = format!("w.workflow_id=flow.id AND w.state='open'{of_office}");
            found.require(match office.filter(|_| !filter.open_work) {
                // Two arms and no OR over an EXISTS. PostgreSQL shares the
                // hashed subplan of such an OR between two plan nodes and
                // renews it for only one of them at the next workflow, so
                // the list would lose open work.
                Some(office) => format!(
                    "r.run_id IN (
                       SELECT w.run_id FROM {ns}.run_work w WHERE {open}
                       UNION ALL SELECT r.run_id FROM {ns}.runs r
                         JOIN {ns}.jobs j ON j.run_id=r.run_id AND j.step=r.step
                         WHERE r.workflow_id=flow.id AND ({unended}) AND r.stop_office={office} AND {stopped})",
                    unended = unended("r."),
                    stopped = self.stopped_predicate(),
                ),
                None => {
                    format!("EXISTS(SELECT 1 FROM {ns}.run_work w WHERE w.run_id=r.run_id AND {open})")
                }
            });
        }
        for (asked, state) in [
            (filter.unknown_reminders, "unknown"),
            (filter.retry_reminders, "retry"),
            (filter.rejected_reminders, "rejected"),
        ] {
            if asked {
                // Several such messages of one run take one place.
                found.require(format!(
                    "EXISTS(SELECT 1 FROM {ns}.run_work w WHERE w.run_id=r.run_id
                     AND w.workflow_id=flow.id AND w.state='{state}')"
                ));
            }
        }
        if filter.order == RunListOrder::Deadline {
            found.require(not_ended);
        }
        if filter.selects_only_unended() {
            found.require(unended("r."));
        }
        if let Some((at, run)) = after {
            let (key, _, beyond) = filter.order.sql();
            let (at, run) = (found.bind(at), found.bind(run));
            found.require(format!("(r.{key},r.run_id){beyond}({at},{run})"));
        }
        Ok(())
    }

    /// Count the runs that an operator may inspect. Every number opens its own
    /// runs in the run list. `active` returns the active definition of a
    /// workflow, whose names come before those that a run was admitted with.
    pub async fn count_owned<'a>(
        &self,
        query: &RunCountQuery,
        actor: &Actor,
        allowed_flows: &[String],
        active: impl Fn(&str) -> Option<&'a Definition> + Send + Sync,
    ) -> Result<RunCounts> {
        self.audited("run-counts", actor, None, None, async {
            Self::operator(actor)?;
            let flows = Self::run_list_flows(allowed_flows)?;
            let flows = covered_flows(&flows, query.workflow.as_deref());
            // The server ends a statement that takes too long. This limit
            // holds for all of them together, and for a slow connection.
            tokio::time::timeout(COUNT_LIMIT, self.read_counts(query, flows, &active))
                .await
                .map_err(unavailable)?
        })
        .await
    }

    async fn read_counts<'a>(
        &self,
        query: &RunCountQuery,
        flows: Vec<String>,
        active: &(impl Fn(&str) -> Option<&'a Definition> + Send + Sync),
    ) -> Result<RunCounts> {
        let ns = &self.namespace;
        let ran_out_period = ran_out_period(query.ran_out_after, query.ran_out_before)?;
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(unavailable)?;
        tx.batch_execute(&format!(
            "SET LOCAL statement_timeout = {}",
            COUNT_LIMIT.as_millis()
        ))
        .await
        .map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        let observed_at: DateTime<Utc> = tx
            .query_one("SELECT transaction_timestamp()", &[])
            .await
            .map_err(unavailable)?
            .get(0);
        let deadline_before = query.deadline_before.unwrap_or(observed_at + DEADLINE_SOON);
        let wait_ends_before = query
            .wait_ends_before
            .unwrap_or(observed_at + WAIT_ENDS_SOON);
        let (ran_out_from, ran_out_to) =
            ran_out_period.unwrap_or((observed_at - RAN_OUT_PERIOD, observed_at));
        // One more than the answer holds shows that something is left out.
        let most = COUNTS_LISTED as i64 + 1;
        let rows = tx
            .query(
                &self.group_select(),
                &[&flows, &deadline_before, &wait_ends_before, &most],
            )
            .await
            .map_err(unavailable)?;
        let mut groups: Vec<RunGroup> = rows.iter().map(group_from_row).collect();
        let offices = tx
            .query(
                &format!(
                    "SELECT w.workflow_id,count(*),min(w.recorded_at),(array_agg(w.run_id ORDER BY w.recorded_at DESC,w.run_id))[1]
                     FROM {ns}.run_work w WHERE w.workflow_id=ANY($1) AND w.state='open'
                     GROUP BY w.workflow_id,w.office_key ORDER BY min(w.recorded_at),w.workflow_id,w.office_key LIMIT $2"
                ),
                &[&flows, &most],
            )
            .await
            .map_err(unavailable)?;
        let ran_out = tx
            .query(
                &history::ran_out_counts(ns),
                &[&flows, &ran_out_from, &ran_out_to, &most],
            )
            .await
            .map_err(unavailable)?;
        let truncated = [groups.len(), offices.len(), ran_out.len()]
            .into_iter()
            .any(|found| found > COUNTS_LISTED);
        groups.truncate(COUNTS_LISTED);
        let reminders: i64 = tx
            .query_one(
                &format!(
                    "SELECT count(DISTINCT w.run_id) FROM {ns}.run_work w WHERE w.workflow_id=ANY($1) AND w.state='unknown'"
                ),
                &[&flows],
            )
            .await
            .map_err(unavailable)?
            .get(0);

        // Names are not part of a revision. Without an active package of the
        // revision they come from its newest run in this answer.
        let is_active = |workflow: &str, revision: &str| {
            active(workflow).filter(|active| active.digest == revision)
        };
        let ran_out: Vec<(RanOutStep, (DateTime<Utc>, Uuid))> = ran_out
            .iter()
            .take(COUNTS_LISTED)
            .map(|row| {
                let step = RanOutStep {
                    workflow: row.get(0),
                    workflow_label: None,
                    workflow_revision: row.get(1),
                    step: row.get(2),
                    step_label: None,
                    by_case_limit: row.get(3),
                    by_wait_limit: row.get(4),
                };
                (step, (row.get(5), row.get(6)))
            })
            .collect();
        let mut newest = BTreeMap::<&str, (DateTime<Utc>, Uuid)>::new();
        let grouped = groups.iter().map(|group| {
            let run = (group.latest_admitted_at, group.newest_run);
            (&group.workflow, &group.workflow_revision, run)
        });
        let past = ran_out
            .iter()
            .map(|(step, run)| (&step.workflow, &step.workflow_revision, *run));
        for (_, revision, run) in grouped
            .chain(past)
            .filter(|(workflow, revision, _)| is_active(workflow, revision).is_none())
        {
            newest
                .entry(revision)
                .and_modify(|known| *known = run.max(*known))
                .or_insert(run);
        }
        let newest: Vec<Uuid> = newest.into_values().map(|(_, run)| run).collect();
        let retained = tx
            .query(
                &format!(
                    "SELECT r.definition_digest,r.run_id,r.snapshot FROM {ns}.runs r WHERE r.run_id=ANY($1)"
                ),
                &[&newest],
            )
            .await
            .map_err(unavailable)?;
        let samples: Vec<Uuid> = offices
            .iter()
            .take(COUNTS_LISTED)
            .map(|row| row.get(3))
            .collect();
        let handovers = tx
            .query(
                &format!(
                    "SELECT w.run_id,w.step,w.body,r.snapshot FROM {ns}.run_work w JOIN {ns}.runs r ON r.run_id=w.run_id
                     WHERE w.visit=0 AND w.run_id=ANY($1)"
                ),
                &[&samples],
            )
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        drop(client);

        // Read from the stored text. Compiling every retained revision could
        // take longer than the limit, and would push the definitions of the
        // worker out of their cache.
        let retained: BTreeMap<String, SnapshotSummary> = retained
            .iter()
            .map(|row| {
                let sealed: Option<Value> = row.get(2);
                (row.get(0), self.snapshot_names(row.get(1), sealed.as_ref()))
            })
            .collect();
        // The labels of a workflow and of its step, and the connection it calls.
        let names_of = |workflow: &str, revision: &str, step: &str| {
            let (label, steps, connection) = if let Some(active) = is_active(workflow, revision) {
                let names = &active.workflow.presentation;
                (
                    names.label.as_ref(),
                    &names.steps,
                    active.workflow.connection_of(step),
                )
            } else {
                let names = retained.get(revision)?;
                (
                    names.workflow_label.as_ref(),
                    &names.steps,
                    names.connections.get(step).map(String::as_str),
                )
            };
            Some((
                label.cloned(),
                crate::definition::step_label(steps, step),
                connection.map(str::to_owned),
            ))
        };
        for group in &mut groups {
            if let Some((workflow, step, connection)) =
                names_of(&group.workflow, &group.workflow_revision, &group.step)
            {
                group.workflow_label = workflow;
                group.step_label = step;
                group.connection = connection;
            }
        }
        let ran_out = ran_out
            .into_iter()
            .map(|(mut ran_out, _)| {
                if let Some((workflow, step, _)) =
                    names_of(&ran_out.workflow, &ran_out.workflow_revision, &ran_out.step)
                {
                    ran_out.workflow_label = workflow;
                    ran_out.step_label = step;
                }
                ran_out
            })
            .collect();

        let handovers: BTreeMap<Uuid, &Row> =
            handovers.iter().map(|row| (row.get(0), row)).collect();
        let office_work = offices
            .iter()
            .take(COUNTS_LISTED)
            .map(|row| {
                let (workflow, run): (String, Uuid) = (row.get(0), row.get(3));
                let handover = handovers.get(&run);
                // One record that cannot be read must not hide the other numbers.
                let office = handover.and_then(|handover| {
                    self.handover(run, handover.get(1), &handover.get::<_, Value>(2))
                        .ok()
                        .map(|(work, _, _)| work.office)
                });
                if office.is_none() {
                    tracing::warn!(
                        run = %run,
                        workflow = %workflow,
                        "the open office work of the run could not be read, so the counts name no office for it"
                    );
                }
                let office_label = office.as_deref().and_then(|office| {
                    active(&workflow)
                        .and_then(|active| {
                            active.workflow.presentation.offices.get(office).cloned()
                        })
                        .or_else(|| {
                            let sealed: Option<Value> = handover?.get(3);
                            self.snapshot_names(run, sealed.as_ref())
                                .offices
                                .remove(office)
                        })
                });
                OfficeWorkCount {
                    workflow,
                    office,
                    office_label,
                    count: row.get(1),
                    oldest_recorded_at: row.get(2),
                }
            })
            .collect();
        Ok(RunCounts {
            observed_at,
            scope: CountScope { workflows: flows },
            truncated,
            deadline_before,
            wait_ends_before,
            groups,
            office_work,
            runs_with_unconfirmed_reminder: reminders,
            ran_out: RanOutCounts {
                from: ran_out_from,
                to: ran_out_to,
                steps: ran_out,
            },
        })
    }

    /// The measured plan of the counts, for the workload test.
    #[cfg(feature = "postgres-test")]
    pub async fn explain_run_counts(&self, flows: &[String]) -> Result<Value> {
        let now = Utc::now();
        self.explain(
            &self.group_select(),
            &[
                &flows,
                &(now + DEADLINE_SOON),
                &(now + WAIT_ENDS_SOON),
                &(COUNTS_LISTED as i64 + 1),
            ],
        )
        .await
    }

    /// The measured plan of the counts of runs that ran out of time, for the
    /// workload test.
    #[cfg(feature = "postgres-test")]
    pub async fn explain_ran_out_counts(
        &self,
        flows: &[String],
        after: DateTime<Utc>,
        before: DateTime<Utc>,
    ) -> Result<Value> {
        self.explain(
            &history::ran_out_counts(&self.namespace),
            &[&flows, &after, &before, &(COUNTS_LISTED as i64 + 1)],
        )
        .await
    }

    /// Current runs of the workflows `$1` in groups, the most urgent first:
    /// stopped runs, then the nearest time limit.
    fn group_select(&self) -> String {
        format!(
            "WITH found AS (
               SELECT r.run_id,r.workflow_id,r.definition_digest,r.step,{shown} AS state,{failure} AS failure_code,j.uncertain,r.admitted_at,
                 {stop} AS stopped_at,
                 CASE WHEN {shown} NOT IN ({ENDED_STATES}) THEN r.deadline_at END AS deadline_at,
                 w.started_at,w.timeout_at
               FROM {ns}.runs r JOIN {ns}.jobs j ON j.run_id=r.run_id AND j.step=r.step
               LEFT JOIN {ns}.completion_waits w ON w.run_id=r.run_id AND w.step=r.step AND {shown}='running'
               WHERE r.workflow_id=ANY($1) AND {current})
             SELECT workflow_id,definition_digest,step,state,failure_code,uncertain,count(*),
               min(admitted_at),max(admitted_at),min(stopped_at),max(stopped_at),
               min(deadline_at),count(*) FILTER (WHERE deadline_at<$2),
               count(started_at),min(started_at),count(*) FILTER (WHERE timeout_at<$3),
               (array_agg(run_id ORDER BY admitted_at DESC,run_id DESC))[1]
             FROM found GROUP BY workflow_id,definition_digest,step,state,failure_code,uncertain
             ORDER BY state NOT IN ('attention','failed'),min(deadline_at) NULLS LAST,
               workflow_id,definition_digest,step,state,failure_code,uncertain LIMIT $4",
            shown = Self::status_state(),
            failure = Self::shown_failure(),
            stop = Self::shown_stop(),
            current = self.current_runs("=ANY($1)"),
            ns = self.namespace,
        )
    }
}

fn group_from_row(row: &Row) -> RunGroup {
    RunGroup {
        workflow: row.get(0),
        workflow_label: None,
        workflow_revision: row.get(1),
        step: row.get(2),
        step_label: None,
        state: row.get(3),
        failure_code: row.get(4),
        uncertain: row.get(5),
        connection: None,
        count: row.get(6),
        earliest_admitted_at: row.get(7),
        latest_admitted_at: row.get(8),
        earliest_stopped_at: row.get(9),
        latest_stopped_at: row.get(10),
        nearest_deadline_at: row.get(11),
        deadline_soon: row.get(12),
        waiting: WaitingCount {
            count: row.get(13),
            oldest_started_at: row.get(14),
            ending_soon: row.get(15),
        },
        newest_run: row.get(16),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The counts read the connection from the stored text, and the inspection
    /// from the compiled definition.
    #[test]
    fn the_stored_text_names_the_connection_of_the_compiled_definition() {
        let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples");
        for name in ["revise-application", "standalone-review", "external-job"] {
            let definition = Definition::load(&examples.join(name)).unwrap();
            let workflow = &definition.workflow;
            let stored =
                crate::definition::snapshot_summary(&definition.snapshot().unwrap(), None).unwrap();
            let compiled: BTreeMap<String, String> = workflow
                .steps
                .keys()
                .filter_map(|step| Some((step.clone(), workflow.connection_of(step)?.to_owned())))
                .collect();
            assert_eq!(stored.connections, compiled, "{name}");
            assert!(
                workflow.steps.iter().any(|(name, step)| {
                    matches!(step, Step::WaitFor { .. }) && compiled.contains_key(name)
                }),
                "{name} has a wait"
            );
        }
    }
}
