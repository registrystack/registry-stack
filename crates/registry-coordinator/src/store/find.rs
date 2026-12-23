// SPDX-License-Identifier: Apache-2.0
//! Which runs a caller finds.
use super::*;
use tokio_postgres::types::ToSql;

/// The filter value for a run without a failure code.
const NO_FAILURE_CODE: &str = "none";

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

/// The indexes that find runs. Each starts with the workflow, so the time of an
/// answer does not depend on workflows that its caller may not read. A requester
/// has an index of their own runs.
pub(super) fn index_statements(ns: &str) -> String {
    format!(
        "CREATE INDEX runs_admitted_idx ON {ns}.runs (workflow_id,admitted_at DESC,run_id DESC);
         CREATE INDEX runs_owner_idx ON {ns}.runs (workflow_id,owner_hash,admitted_at DESC,run_id DESC);
         CREATE INDEX runs_revision_idx ON {ns}.runs (workflow_id,definition_digest,admitted_at DESC,run_id DESC);
         CREATE INDEX runs_unended_idx ON {ns}.runs (workflow_id,deadline_at,run_id) WHERE {unended};
         CREATE INDEX jobs_uncertain_idx ON {ns}.jobs (workflow_id,run_id) WHERE uncertain",
        unended = unended("")
    )
}

impl RunListFilter {
    /// Whether a filter shows a fact that only an operator may read.
    #[must_use]
    pub fn reads_operator_facts(&self) -> bool {
        self.office.is_some()
            || self.open_work
            || self.unknown_reminders
            || self.current
            || self.waiting
            || self.wait_ends_before.is_some()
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

    /// A step or a revision has a meaning only within its workflow.
    pub fn check(&self) -> Result<()> {
        if self.workflow.is_none() && (self.step.is_some() || self.workflow_revision.is_some()) {
            return Err(refused(
                "request.invalid",
                "name the workflow together with its step or revision",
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
    /// ones with an unknown result or an unconfirmed reminder. `workflow` is
    /// the comparison that limits a workflow column to the caller's workflows.
    fn current_runs(&self, workflow: &str) -> String {
        format!(
            "r.payload_erased_at IS NULL AND r.run_id IN (
               SELECT live.run_id FROM {ns}.runs live WHERE live.workflow_id{workflow} AND ({unended})
               UNION ALL SELECT doubt.run_id FROM {ns}.jobs doubt WHERE doubt.workflow_id{workflow} AND doubt.uncertain
               UNION ALL SELECT sent.run_id FROM {ns}.run_work sent WHERE sent.workflow_id{workflow} AND sent.state='unknown')",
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
        let covered = found.bind(covered_flows(flows, filter.workflow.as_deref()));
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

    #[cfg(feature = "postgres-test")]
    async fn explain(&self, query: &str, values: &[&(dyn ToSql + Sync)]) -> Result<Value> {
        let client = self.client().await.map_err(unavailable)?;
        Ok(client
            .query_one(
                &format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {query}"),
                values,
            )
            .await
            .map_err(unavailable)?
            .get(0))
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
            Some(NO_FAILURE_CODE) => found.require("r.failure_code IS NULL"),
            Some(code) => {
                let code = found.bind(code.to_owned());
                found.require(format!("r.failure_code={code}"));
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
        if filter.unknown_reminders {
            // Several unconfirmed reminders of one run take one place.
            found.require(format!(
                "EXISTS(SELECT 1 FROM {ns}.run_work w WHERE w.run_id=r.run_id
                 AND w.workflow_id=flow.id AND w.state='unknown')"
            ));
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
}
