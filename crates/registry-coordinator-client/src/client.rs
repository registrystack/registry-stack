// SPDX-License-Identifier: Apache-2.0
use std::fmt;

use crate::PeerPolicy;
use chrono::{DateTime, SecondsFormat, Utc};
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_httpsec::{response_trace_id, ProblemDocument, TraceContext};
use registry_platform_httputil::client::{
    build_client, classify_keyed_attempt, read_failure_kind, retry_keyed_mutation,
    send_failure_kind, KeyedMutationAttempt, OutboundOptions, RetryAfter, ServiceBaseUrl,
};
use registry_platform_httputil::{read_bounded, validate_response_headers, ResponseHeaderError};
use reqwest::{
    header::{HeaderMap, ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    Method, RequestBuilder, Response, StatusCode,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::{
    BearerToken, CoordinatorClientConfig, CoordinatorClientError as Error,
    CoordinatorProtocolFailure as Failure, CoordinatorReason, CoordinatorReasonCode,
    ExpectedCancel, ExpectedRetry, OperatorReference, ReminderState, ResolvedBy, RetryScheduled,
    RunCountQuery, RunCounts, RunHistory, RunInspection, RunList, RunListOrder, RunListQuery,
    RunStatus, StartRunRequest, Uuid, WorkResolution, WorkflowContract,
};

const MAXIMUM_REQUEST_BYTES: usize = 65_536;
const MAXIMUM_PROBLEM_BYTES: u64 = 8192;
const MAXIMUM_LIST_LIMIT: u32 = 100;
const MAXIMUM_LIST_CURSOR_BYTES: usize = 4096;
const JSON_MEDIA_TYPE: &str = "application/json";
const PROBLEM_MEDIA_TYPE: &str = "application/problem+json";
/// The problem type namespace the runtime pins: a problem's `type` is its
/// code under this base, with each `.` read as a path separator.
const PROBLEM_TYPE_BASE: &str = "https://id.registrystack.org/problems/registry-coordinator/";

#[derive(Deserialize)]
struct ProblemWire {
    #[serde(flatten)]
    document: ProblemDocument,
    #[serde(
        default,
        rename = "pointer",
        deserialize_with = "deserialize_problem_pointer"
    )]
    _pointer: Option<String>,
}

fn deserialize_problem_pointer<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

/// A complete authenticated answer. This product does not define a trace field.
pub struct CoordinatorComplete<T> {
    pub value: T,
}

pub struct CoordinatorClient {
    trace: Option<TraceContext>,
    peer_policy: PeerPolicy,
    http: reqwest::Client,
    base_url: ServiceBaseUrl,
    maximum_response_bytes: u64,
    maximum_mutation_retries: u8,
}

impl fmt::Debug for CoordinatorClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoordinatorClient")
            .field("base_url", &"<validated service URL>")
            .field("maximum_response_bytes", &self.maximum_response_bytes)
            .field("maximum_mutation_retries", &self.maximum_mutation_retries)
            .finish_non_exhaustive()
    }
}

impl CoordinatorClient {
    /// Scope Coordinator calls and admission resends to one inbound request.
    /// Forward only the validated `traceparent`. Pass `None` to clear the context.
    /// The original client is unchanged.
    #[must_use]
    pub fn with_trace_context(&self, trace: Option<&TraceContext>) -> Self {
        Self {
            trace: trace.cloned(),
            peer_policy: self.peer_policy,
            http: self.http.clone(),
            base_url: self.base_url.clone(),
            maximum_response_bytes: self.maximum_response_bytes,
            maximum_mutation_retries: self.maximum_mutation_retries,
        }
    }

    pub fn new(config: CoordinatorClientConfig) -> Result<Self, Error> {
        let base_url = config.validate()?;
        let http = build_client(OutboundOptions {
            request_timeout: config.attempt_timeout,
            connect_timeout: config.connect_timeout,
            user_agent: config.user_agent.as_deref(),
            trusted_root_certificates: config.trusted_root_certificates.as_deref(),
        })
        .map_err(|_| Error::configuration("the HTTP client could not be built"))?;
        Ok(Self {
            trace: None,
            peer_policy: config.peer_policy,
            http,
            base_url,
            maximum_response_bytes: config.maximum_response_bytes,
            maximum_mutation_retries: config.maximum_mutation_retries,
        })
    }

    /// Admit `{workflow, workflowRevision, input}` under the caller's exact key. HTTP 200 confirms
    /// admission, not a completed workflow or delivery. The runtime answers
    /// the same run again for the same caller, workflow, key, revision and input, and
    /// refuses conflicting revision or input. Fresh starts must match the active revision.
    ///
    /// The caller chooses the key; the client never invents one. When the
    /// outcome is unknown, after a timeout or broken exchange or on a 5xx
    /// answer, the client resends the identical request under the same key,
    /// at most `CoordinatorClientConfig::with_maximum_mutation_retries` times (2
    /// by default; 0 disables it). An error for which
    /// `CoordinatorClientError::is_outcome_unknown` is true may still have
    /// admitted a run: recover with the same identity, key, workflow, revision and
    /// input even after activation changes, never a new key.
    pub async fn start(
        &self,
        token: &BearerToken,
        key: &str,
        request: &StartRunRequest,
    ) -> Result<CoordinatorComplete<RunStatus>, Error> {
        if request.workflow.is_empty()
            || request.workflow.len() > 64
            || !request
                .workflow
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Error::invalid_request("the workflow identifier is invalid"));
        }
        if key.is_empty() || key.len() > 256 || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::invalid_request(
                "Idempotency-Key must contain 1 to 256 visible ASCII characters",
            ));
        }
        if !valid_revision(&request.workflow_revision) {
            return Err(Error::invalid_request("the workflow revision is invalid"));
        }
        let body = request_bytes(request)?;
        let prepared = self.prepare(token, Method::POST, "v1/runs", Some(key), Some(body))?;
        let prepared = &prepared;
        let workflow = request.workflow.as_str();
        let revision = request.workflow_revision.as_str();
        let value = retry_keyed_mutation(self.maximum_mutation_retries, || async move {
            let Some(attempt) = prepared.try_clone() else {
                return KeyedMutationAttempt::Settled(Err(Error::invalid_request(
                    "the request could not be prepared for sending",
                )));
            };
            let response = match self.send(attempt).await {
                Ok(response) => response,
                Err(error) => return keyed_attempt(Err(error), None, RetryAfter::Absent),
            };
            let status = response.status();
            let retry_after = RetryAfter::from_headers(response.headers());
            let answer = self.answer::<RunStatus>(response).await.and_then(|value| {
                if value.workflow == workflow && value.workflow_revision == revision {
                    Ok(value)
                } else {
                    Err(protocol(status.as_u16(), Failure::Body))
                }
            });
            keyed_attempt(answer, Some(status), retry_after)
        })
        .await?;
        Ok(CoordinatorComplete { value })
    }

    /// Discover the active revision and resolved input/outcome contracts under
    /// current start authority. This performs one bounded read and starts no run.
    pub async fn workflow(
        &self,
        token: &BearerToken,
        workflow: &str,
    ) -> Result<CoordinatorComplete<WorkflowContract>, Error> {
        if !valid_identifier(workflow) {
            return Err(Error::invalid_request("the workflow identifier is invalid"));
        }
        let value: WorkflowContract = self
            .exchange(
                token,
                Method::GET,
                &format!("v1/workflows/{workflow}"),
                None,
                None,
            )
            .await?;
        if value.workflow != workflow
            || !valid_revision(&value.workflow_revision)
            || value.outcomes.is_empty()
            || value.outcomes.len() > 64
        {
            return Err(protocol(200, Failure::Body));
        }
        Ok(CoordinatorComplete { value })
    }

    /// Caller-owned progress. It does not grant authority to a source record.
    pub async fn status(
        &self,
        token: &BearerToken,
        run: Uuid,
    ) -> Result<CoordinatorComplete<RunStatus>, Error> {
        let value: RunStatus = self
            .exchange(token, Method::GET, &format!("v1/runs/{run}"), None, None)
            .await?;
        if value.run_id != run {
            return Err(protocol(200, Failure::Body));
        }
        Ok(CoordinatorComplete { value })
    }

    /// Count current runs, open office work and unconfirmed reminders in the
    /// workflows that the caller may inspect.
    pub async fn counts(
        &self,
        token: &BearerToken,
        query: &RunCountQuery,
    ) -> Result<CoordinatorComplete<RunCounts>, Error> {
        if query
            .workflow
            .as_deref()
            .is_some_and(|name| !valid_name(name))
            || !valid_ran_out_period(query.ran_out_after, query.ran_out_before)
        {
            return Err(Error::invalid_request("the run count query is invalid"));
        }
        let mut parameters: Vec<(&str, String)> = Vec::new();
        if let Some(workflow) = &query.workflow {
            parameters.push(("workflow", workflow.clone()));
        }
        for (name, time) in [
            ("deadlineBefore", query.deadline_before),
            ("waitEndsBefore", query.wait_ends_before),
            ("ranOutAfter", query.ran_out_after),
            ("ranOutBefore", query.ran_out_before),
        ] {
            if let Some(time) = time {
                parameters.push((name, query_time(time)));
            }
        }
        let mut request = self.prepare(token, Method::GET, "v1/run-counts", None, None)?;
        if !parameters.is_empty() {
            request = request.query(&parameters);
        }
        let value: RunCounts = self.answer(self.send(request).await?).await?;
        let covered = |workflow: &String| value.scope.workflows.contains(workflow);
        if query
            .workflow
            .as_ref()
            .is_some_and(|asked| value.scope.workflows.iter().any(|found| found != asked))
            || !value.groups.iter().all(|group| covered(&group.workflow))
            || !value.office_work.iter().all(|work| covered(&work.workflow))
            || !value
                .ran_out
                .steps
                .iter()
                .all(|step| covered(&step.workflow))
        {
            return Err(protocol(200, Failure::Body));
        }
        Ok(CoordinatorComplete { value })
    }

    /// The first page of runs the caller may read, newest admission first.
    /// `limit` is 1 to 100 and is checked before sending.
    pub async fn list(
        &self,
        token: &BearerToken,
        limit: u32,
    ) -> Result<CoordinatorComplete<RunList>, Error> {
        self.list_page(token, &RunListQuery::new(limit)).await
    }

    /// One stable page of caller-visible runs under the filters of the query,
    /// which all apply together. Pass `next_cursor` back unchanged with the
    /// same filters, order and caller.
    pub async fn list_page(
        &self,
        token: &BearerToken,
        query: &RunListQuery,
    ) -> Result<CoordinatorComplete<RunList>, Error> {
        if !(1..=MAXIMUM_LIST_LIMIT).contains(&query.limit)
            || query
                .cursor
                .as_deref()
                .is_some_and(|cursor| !valid_cursor(cursor))
            || [
                &query.outcome,
                &query.office,
                &query.workflow,
                &query.step,
                &query.ran_out_step,
                &query.failure_code,
            ]
            .into_iter()
            .flatten()
            .any(|name| !valid_name(name))
            || query
                .case_reference
                .as_ref()
                .is_some_and(|value| !valid_case_reference(value.as_str()))
            || query
                .workflow_revision
                .as_deref()
                .is_some_and(|revision| !valid_revision(revision))
            || query.workflow.is_none()
                && (query.workflow_revision.is_some()
                    || query.step.is_some()
                    || query.ran_out_step.is_some())
            || !valid_ran_out_period(query.ran_out_after, query.ran_out_before)
            || query.ran_out.is_some() != query.ran_out_after.is_some()
            || query.ran_out_step.is_some() && query.ran_out.is_none()
            || [
                query.unknown_reminders,
                query.retry_reminders,
                query.rejected_reminders,
            ]
            .into_iter()
            .filter(|asked| *asked)
            .count()
                > 1
        {
            return Err(Error::invalid_request("the run list query is invalid"));
        }
        let mut parameters = vec![("limit", query.limit.to_string())];
        if let Some(cursor) = &query.cursor {
            parameters.push(("cursor", cursor.clone()));
        }
        if let Some(state) = query.state {
            parameters.push(("state", state.as_str().to_owned()));
        }
        if let Some(attention) = query.attention {
            parameters.push(("attention", attention.to_string()));
        }
        if let Some(proposal) = query.proposal {
            parameters.push(("proposal", proposal.to_string()));
        }
        if let Some(turn) = query.turn {
            parameters.push(("turn", turn.as_str().to_owned()));
        }
        if let Some(outcome) = &query.outcome {
            parameters.push(("outcome", outcome.clone()));
        }
        if let Some(office) = &query.office {
            parameters.push(("office", office.clone()));
        }
        if query.unknown_reminders {
            parameters.push(("reminder", "unknown".to_owned()));
        }
        if query.retry_reminders {
            parameters.push(("reminder", "retry".to_owned()));
        }
        if query.rejected_reminders {
            parameters.push(("reminder", "rejected".to_owned()));
        }
        for (name, value) in [
            ("workflow", &query.workflow),
            ("workflowRevision", &query.workflow_revision),
            ("step", &query.step),
            ("failureCode", &query.failure_code),
            ("ranOutStep", &query.ran_out_step),
        ] {
            if let Some(value) = value {
                parameters.push((name, value.clone()));
            }
        }
        if let Some(which) = query.ran_out {
            parameters.push(("ranOut", which.as_str().to_owned()));
        }
        if let Some(uncertain) = query.uncertain {
            parameters.push(("uncertain", uncertain.to_string()));
        }
        for (name, selected) in [
            ("current", query.current),
            ("waiting", query.waiting),
            ("openWork", query.open_work),
        ] {
            if selected {
                parameters.push((name, "true".to_owned()));
            }
        }
        for (name, time) in [
            ("deadlineBefore", query.deadline_before),
            ("waitEndsBefore", query.wait_ends_before),
            ("ranOutAfter", query.ran_out_after),
            ("ranOutBefore", query.ran_out_before),
        ] {
            if let Some(time) = time {
                parameters.push((name, query_time(time)));
            }
        }
        if query.order == RunListOrder::Deadline {
            parameters.push(("order", "deadline".to_owned()));
        }
        let mut request = self
            .prepare(token, Method::GET, "v1/runs", None, None)?
            .query(&parameters);
        // Proxies write addresses to their logs, and a reference can lead to a
        // person.
        if let Some(reference) = &query.case_reference {
            request = request.header("registry-case-reference", reference.as_str());
        }
        let value: RunList = self.answer(self.send(request).await?).await?;
        // Without the header, for example after a proxy, the list is not filtered.
        if let Some(searched) = &query.case_reference {
            let shows = |run: &RunStatus| {
                let shown = run.case_reference.as_ref().and_then(|r| r.value.as_deref());
                shown == Some(searched.as_str())
            };
            if !value.runs.iter().all(shows) {
                return Err(protocol(200, Failure::CaseReferenceUnanswered));
            }
        }
        if value.runs.len() > query.limit as usize
            || !value.runs.iter().all(|run| selected(query, run))
            || value.runs.windows(2).any(|pair| {
                let [before, after] = pair else { return true };
                match query.order {
                    RunListOrder::Admitted => {
                        (before.admitted_at, before.run_id) <= (after.admitted_at, after.run_id)
                    }
                    RunListOrder::Deadline => {
                        (before.deadline_at, before.run_id) >= (after.deadline_at, after.run_id)
                    }
                }
            })
            || value.next_cursor.as_deref().is_some_and(|cursor| {
                !valid_cursor(cursor)
                    || value.runs.len() != query.limit as usize
                    || query.cursor.as_deref() == Some(cursor)
            })
        {
            return Err(protocol(200, Failure::Body));
        }
        Ok(CoordinatorComplete { value })
    }

    /// Authorized bounded inspection without prepared command bodies.
    pub async fn inspect(
        &self,
        token: &BearerToken,
        run: Uuid,
    ) -> Result<CoordinatorComplete<RunInspection>, Error> {
        let value: RunInspection = self
            .exchange(
                token,
                Method::GET,
                &format!("v1/runs/{run}/inspect"),
                None,
                None,
            )
            .await?;
        if value.run.run_id != run {
            return Err(protocol(200, Failure::Body));
        }
        Ok(CoordinatorComplete { value })
    }

    /// One page of what happened to a run, oldest entry first. Requires
    /// workflow inspection access. `limit` is 1 to 100. Pass `next_cursor` back
    /// unchanged for the same run. The history never permits an action.
    pub async fn history(
        &self,
        token: &BearerToken,
        run: Uuid,
        limit: u32,
        cursor: Option<&str>,
    ) -> Result<CoordinatorComplete<RunHistory>, Error> {
        if !(1..=MAXIMUM_LIST_LIMIT).contains(&limit)
            || cursor.is_some_and(|cursor| !valid_cursor(cursor))
        {
            return Err(Error::invalid_request("the run history query is invalid"));
        }
        let mut parameters = vec![("limit", limit.to_string())];
        if let Some(cursor) = cursor {
            parameters.push(("cursor", cursor.to_owned()));
        }
        let request = self
            .prepare(
                token,
                Method::GET,
                &format!("v1/runs/{run}/history"),
                None,
                None,
            )?
            .query(&parameters);
        let value: RunHistory = self.answer(self.send(request).await?).await?;
        if value.run_id != run
            || value.items.len() > limit as usize
            || value.next_cursor.as_deref().is_some_and(|next| {
                !valid_cursor(next) || value.items.len() != limit as usize || cursor == Some(next)
            })
        {
            return Err(protocol(200, Failure::Body));
        }
        Ok(CoordinatorComplete { value })
    }

    /// Observe the original receipt using the runtime's saved command. Requires
    /// independently authorized reconciliation and operator recovery access.
    /// This is never a command resubmission. Unknown receipts remain uncertain.
    /// `receipt_check` says what the lookup found. It never permits a retry.
    pub async fn reconcile(
        &self,
        token: &BearerToken,
        run: Uuid,
        reason: &CoordinatorReason,
    ) -> Result<CoordinatorComplete<RunInspection>, Error> {
        let value: RunInspection = self
            .exchange(
                token,
                Method::POST,
                &format!("v1/runs/{run}/reconcile"),
                None,
                Some(reason_body(reason)?),
            )
            .await?;
        if value.run.run_id != run {
            return Err(protocol(200, Failure::Body));
        }
        Ok(CoordinatorComplete { value })
    }

    /// Check one unknown reminder using its original Messaging receipt. This
    /// sends one lookup and never resubmits a reminder. Acceptance confirms
    /// the submission only. Inspect the run again if the answer is uncertain.
    pub async fn reconcile_reminder(
        &self,
        token: &BearerToken,
        run: Uuid,
        step: &str,
        visit: u16,
        reason: &CoordinatorReason,
    ) -> Result<CoordinatorComplete<RunInspection>, Error> {
        self.reminder_action(
            token,
            run,
            "reconcile-reminder",
            (step, visit),
            reason,
            false,
        )
        .await
    }

    /// Close one unconfirmed message of an ended run with a reference. The
    /// service asks Messaging first and closes the message only when it holds
    /// no receipt. With a receipt, the answer shows the message as accepted.
    pub async fn settle_reminder(
        &self,
        token: &BearerToken,
        run: Uuid,
        step: &str,
        visit: u16,
        reference: &OperatorReference,
    ) -> Result<CoordinatorComplete<RunInspection>, Error> {
        let reason = CoordinatorReason {
            reason_code: CoordinatorReasonCode::SettledOutOfBand,
            operator_reference: Some(reference.clone()),
        };
        self.reminder_action(token, run, "settle-reminder", (step, visit), &reason, true)
            .await
    }

    async fn reminder_action(
        &self,
        token: &BearerToken,
        run: Uuid,
        action: &'static str,
        (step, visit): (&str, u16),
        reason: &CoordinatorReason,
        may_be_closed: bool,
    ) -> Result<CoordinatorComplete<RunInspection>, Error> {
        #[derive(Serialize)]
        struct Lookup<'a> {
            step: &'a str,
            visit: u16,
            #[serde(flatten)]
            reason: &'a CoordinatorReason,
        }
        if !valid_name(step) || !(1..=256).contains(&visit) {
            return Err(Error::invalid_request(
                "the reminder step or visit is invalid",
            ));
        }
        check_reason(reason)?;
        let body = request_bytes(&Lookup {
            step,
            visit,
            reason,
        })?;
        let value: RunInspection = self.office_action(token, run, action, body).await?;
        if value.run.run_id != run
            || !value.reminders.iter().any(|receipt| {
                let closed = receipt.state == ReminderState::Unknown
                    && receipt.resolved_by == Some(ResolvedBy::Person);
                receipt.step == step
                    && receipt.visit == visit
                    && (receipt.state == ReminderState::Accepted || may_be_closed && closed)
            })
        {
            return Err(protocol(200, Failure::Body));
        }
        Ok(CoordinatorComplete { value })
    }

    /// Record the office's external settlement of a recorded-reference
    /// handover. This sends one request and leaves the run's outcome intact.
    pub async fn resolve_follow_up(
        &self,
        token: &BearerToken,
        run: Uuid,
        reference: &OperatorReference,
    ) -> Result<CoordinatorComplete<RunInspection>, Error> {
        let body = reason_body(&CoordinatorReason {
            reason_code: CoordinatorReasonCode::SettledOutOfBand,
            operator_reference: Some(reference.clone()),
        })?;
        let value = self
            .office_action(token, run, "resolve-follow-up", body)
            .await?;
        resolved_handover(run, value, WorkResolution::RecordedReference)
    }

    /// Ask the service that issued a handover's receipt to confirm the work.
    /// This sends one request with a reason code and no evidence, so `other`,
    /// which needs a reference, is refused before sending. A refusal leaves
    /// the handover open.
    pub async fn confirm_follow_up(
        &self,
        token: &BearerToken,
        run: Uuid,
        reason_code: CoordinatorReasonCode,
    ) -> Result<CoordinatorComplete<RunInspection>, Error> {
        let body = reason_body(&CoordinatorReason {
            reason_code,
            operator_reference: None,
        })?;
        let value = self
            .office_action(token, run, "confirm-follow-up", body)
            .await?;
        resolved_handover(run, value, WorkResolution::SourceConfirmationRequired)
    }

    /// Ask once for the linked run under the designated office's authority.
    /// Returns the child status. Inspect the original run for its continuation
    /// after an uncertain answer.
    pub async fn accept_late_decision(
        &self,
        token: &BearerToken,
        run: Uuid,
        reference: &OperatorReference,
    ) -> Result<CoordinatorComplete<RunStatus>, Error> {
        let body = reason_body(&CoordinatorReason {
            reason_code: CoordinatorReasonCode::Other,
            operator_reference: Some(reference.clone()),
        })?;
        let value: RunStatus = self
            .office_action(token, run, "accept-late-decision", body)
            .await?;
        if value.run_id == run {
            return Err(protocol(200, Failure::Body));
        }
        Ok(CoordinatorComplete { value })
    }

    /// Record distinct references to the office's outcome and notice receipt
    /// in one request. Returns the original run with the handover resolved.
    pub async fn resolve_late_decision(
        &self,
        token: &BearerToken,
        run: Uuid,
        outcome_reference: &OperatorReference,
        notice_reference: &OperatorReference,
    ) -> Result<CoordinatorComplete<RunInspection>, Error> {
        if outcome_reference == notice_reference {
            return Err(Error::invalid_request(
                "the outcome and notice references must differ",
            ));
        }
        let body = request_bytes(&serde_json::json!({
            "outcomeReference": outcome_reference,
            "noticeReference": notice_reference,
        }))?;
        let value = self
            .office_action(token, run, "resolve-late-decision", body)
            .await?;
        resolved_handover(run, value, WorkResolution::SourceConfirmationRequired)
    }

    async fn office_action<T: DeserializeOwned>(
        &self,
        token: &BearerToken,
        run: Uuid,
        action: &'static str,
        body: Vec<u8>,
    ) -> Result<T, Error> {
        if run.is_nil() {
            return Err(Error::invalid_request("the run identifier must be nonnil"));
        }
        self.exchange(
            token,
            Method::POST,
            &format!("v1/runs/{run}/{action}"),
            None,
            Some(body),
        )
        .await
    }

    /// Schedule the run's saved command again, unchanged, when its inspection
    /// allows a retry. The route takes no idempotency key, so the client sends
    /// it exactly once: after an error for which
    /// `CoordinatorClientError::is_outcome_unknown` is true, `inspect` the run
    /// before asking again.
    pub async fn retry_same(
        &self,
        token: &BearerToken,
        run: Uuid,
        reason: &CoordinatorReason,
    ) -> Result<CoordinatorComplete<RetryScheduled>, Error> {
        self.retry_same_request(token, run, reason_body(reason)?)
            .await
    }

    /// Schedule the run's saved command again only if its current step,
    /// generation and named code still match the caller's latest inspection. This route is
    /// sent exactly once, as [`Self::retry_same`] is.
    pub async fn retry_same_if(
        &self,
        token: &BearerToken,
        run: Uuid,
        reason: &CoordinatorReason,
        expected: &ExpectedRetry,
    ) -> Result<CoordinatorComplete<RetryScheduled>, Error> {
        let named = expected.code.as_deref();
        if !valid_identifier(&expected.step)
            || expected.generation <= 0
            || !named.is_none_or(valid_identifier)
        {
            return Err(Error::invalid_request("the retry expectation is invalid"));
        }
        reason.check().map_err(|_| {
            Error::invalid_request("the operator reason requires an operator reference")
        })?;
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct RetrySameRequest<'a> {
            #[serde(flatten)]
            reason: &'a CoordinatorReason,
            expected: &'a ExpectedRetry,
        }
        let body = request_bytes(&RetrySameRequest { reason, expected })?;
        self.retry_same_request(token, run, body).await
    }

    async fn retry_same_request(
        &self,
        token: &BearerToken,
        run: Uuid,
        body: Vec<u8>,
    ) -> Result<CoordinatorComplete<RetryScheduled>, Error> {
        let value: RetryScheduled = self
            .exchange(
                token,
                Method::POST,
                &format!("v1/runs/{run}/retry-same"),
                None,
                Some(body),
            )
            .await?;
        if value.run_id != run || value.status != "retry-scheduled" {
            return Err(protocol(200, Failure::Body));
        }
        Ok(CoordinatorComplete { value })
    }

    /// Stop further progression. Cancellation never undoes a product effect,
    /// and an effect in flight stays uncertain until a receipt is observed.
    /// The route takes no idempotency key, so the client sends it exactly
    /// once: after an error for which `CoordinatorClientError::is_outcome_unknown`
    /// is true, read `status` before asking again.
    pub async fn cancel(
        &self,
        token: &BearerToken,
        run: Uuid,
        reason: &CoordinatorReason,
    ) -> Result<CoordinatorComplete<RunStatus>, Error> {
        self.cancel_request(token, run, reason_body(reason)?).await
    }

    /// Cancel the run only if its current step, the generation of that step
    /// and its hold still match the caller's latest inspection. This route is
    /// sent exactly once, as [`Self::cancel`] is. With `checked`, a run whose
    /// command is in doubt ends on the word of the person who looked at the
    /// receiver, unless a receipt settles the step first. It takes the attempt
    /// of the inspection, because a repeat may have gone out since then.
    pub async fn cancel_if(
        &self,
        token: &BearerToken,
        run: Uuid,
        reason: &CoordinatorReason,
        expected: &ExpectedCancel,
    ) -> Result<CoordinatorComplete<RunStatus>, Error> {
        if !valid_identifier(&expected.step)
            || expected.generation <= 0
            || expected.attempt.is_some_and(|attempt| attempt < 0)
        {
            return Err(Error::invalid_request("the cancel expectation is invalid"));
        }
        if expected.attempt.is_some() != expected.checked.is_some() {
            return Err(Error::invalid_request(
                "the cancel expectation takes `checked` and `attempt` together",
            ));
        }
        let missing =
            |_| Error::invalid_request("the operator reason requires an operator reference");
        reason.check().map_err(missing)?;
        if expected.checked.is_some() {
            reason.require_reference().map_err(missing)?;
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct CancelRequest<'a> {
            #[serde(flatten)]
            reason: &'a CoordinatorReason,
            expected: &'a ExpectedCancel,
        }
        let body = request_bytes(&CancelRequest { reason, expected })?;
        self.cancel_request(token, run, body).await
    }

    async fn cancel_request(
        &self,
        token: &BearerToken,
        run: Uuid,
        body: Vec<u8>,
    ) -> Result<CoordinatorComplete<RunStatus>, Error> {
        let value: RunStatus = self
            .exchange(
                token,
                Method::POST,
                &format!("v1/runs/{run}/cancel"),
                None,
                Some(body),
            )
            .await?;
        if value.run_id != run || !records_cancellation(&value) {
            return Err(protocol(200, Failure::Body));
        }
        Ok(CoordinatorComplete { value })
    }

    /// One exchange, never resent.
    async fn exchange<T: DeserializeOwned>(
        &self,
        token: &BearerToken,
        method: Method,
        path: &str,
        key: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<T, Error> {
        let request = self.prepare(token, method, path, key, body)?;
        let response = self.send(request).await?;
        self.answer(response).await
    }

    fn prepare(
        &self,
        token: &BearerToken,
        method: Method,
        path: &str,
        key: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<RequestBuilder, Error> {
        let url = self
            .base_url
            .join(path)
            .map_err(|_| Error::invalid_request("the service path is invalid"))?;
        let mut request = self
            .http
            .request(method, url)
            .header(AUTHORIZATION, token.authorization_header_value())
            .header(ACCEPT, JSON_MEDIA_TYPE);
        if let Some(key) = key {
            request = request.header("idempotency-key", key);
        }
        if let Some(body) = body {
            request = request.header(CONTENT_TYPE, JSON_MEDIA_TYPE).body(body);
        }
        Ok(request)
    }

    async fn send(&self, mut request: RequestBuilder) -> Result<Response, Error> {
        if let Some(trace) = &self.trace {
            let mut headers = HeaderMap::new();
            trace.apply(&mut headers);
            request = request.headers(headers);
        }
        let response = request.send().await.map_err(|e| Error::Transport {
            kind: send_failure_kind(&e),
        })?;
        validate_response_headers(response.headers(), self.peer_policy).map_err(
            |error| match error {
                ResponseHeaderError::DevelopmentPeer => Error::DevelopmentPeer,
                _ => protocol(response.status().as_u16(), Failure::HeaderBounds),
            },
        )?;
        Ok(response)
    }

    async fn answer<T: DeserializeOwned>(&self, response: Response) -> Result<T, Error> {
        let status = response.status();
        if status != StatusCode::OK {
            return Err(self.problem(response).await);
        }
        if !exact_media_type(response.headers(), JSON_MEDIA_TYPE) {
            return Err(protocol(status.as_u16(), Failure::MediaType));
        }
        let bytes = read_bounded(response, self.maximum_response_bytes)
            .await
            .map_err(|e| Error::Transport {
                kind: read_failure_kind(&e),
            })?;
        decode_answer(&bytes).map_err(|()| protocol(status.as_u16(), Failure::Body))
    }

    /// A refusal is a product problem only when the answer is an exact
    /// RFC 9457 document under the problem media type whose status equals the
    /// answer's, whose `traceId` equals the answer's `traceparent` trace, and
    /// whose `type` is its well-formed code under the runtime's namespace.
    /// Anything else is the edge or a defect talking: a protocol failure.
    ///
    /// The client has no copy of the runtime's vocabulary, so it checks the
    /// code's grammar, not its membership, and carries the code as the
    /// runtime spelled it. The title and detail are read and discarded.
    async fn problem(&self, response: Response) -> Error {
        let status = response.status();
        if !status.is_client_error() && !status.is_server_error() {
            return protocol(status.as_u16(), Failure::Status);
        }
        if !exact_media_type(response.headers(), PROBLEM_MEDIA_TYPE) {
            return protocol(status.as_u16(), Failure::MediaType);
        }
        let trace = response_trace_id(response.headers()).ok();
        let bound = self.maximum_response_bytes.min(MAXIMUM_PROBLEM_BYTES);
        let bytes = match read_bounded(response, bound).await {
            Ok(bytes) => bytes,
            Err(error) => {
                return Error::Transport {
                    kind: read_failure_kind(&error),
                }
            }
        };
        let Ok(value) = parse_json_strict(&bytes) else {
            return protocol(status.as_u16(), Failure::Problem);
        };
        let Ok(ProblemWire { document, .. }) = serde_json::from_value(value) else {
            return protocol(status.as_u16(), Failure::Problem);
        };
        if document.status != status.as_u16()
            || trace.as_ref().map(|trace| trace.as_str()) != Some(document.trace_id.as_str())
            || !well_formed_code(&document.code)
            || document.type_uri
                != format!("{PROBLEM_TYPE_BASE}{}", document.code.replace('.', "/"))
        {
            return protocol(status.as_u16(), Failure::Problem);
        }
        Error::Problem {
            status: status.as_u16(),
            code: document.code,
        }
    }
}

/// The runtime's code grammar, `family.reason`: two lowercase kebab-case
/// words joined by one dot.
fn well_formed_code(code: &str) -> bool {
    let word = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
            && !part.starts_with('-')
            && !part.ends_with('-')
    };
    code.len() <= 128
        && code
            .split_once('.')
            .is_some_and(|(family, reason)| word(family) && word(reason))
}

fn exact_media_type(headers: &HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    matches!(
        (values.next(), values.next()),
        (Some(value), None) if value.as_bytes() == expected.as_bytes()
    )
}

/// The runtime answers a cancellation by marking the run cancel-requested,
/// by taking an authored `onCancel` path, or with a run that had already
/// settled. Restore review projects `attention` over a settled run without
/// marking it. Any other live status does not show the run was stopped.
fn records_cancellation(run: &RunStatus) -> bool {
    run.cancel_requested
        || run.authored_cancel_requested
        || run.state == "attention" && run.restore_review_required
        || !matches!(
            run.state.as_str(),
            "running" | "attention" | "cancel-requested"
        )
}

// The answer may hold a protected value, and the cause may quote it.
fn decode_answer<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ()> {
    let value = parse_json_strict(bytes).map_err(|_may_quote_input| ())?;
    serde_json::from_value(value).map_err(|_may_quote_input| ())
}

fn resolved_handover(
    run: Uuid,
    value: RunInspection,
    expected: WorkResolution,
) -> Result<CoordinatorComplete<RunInspection>, Error> {
    if value.run.run_id != run
        || !value.follow_up.as_ref().is_some_and(|work| {
            work.resolution == expected
                && work.resolved_at.is_some()
                && work.notice_required != Some(true)
        })
    {
        return Err(protocol(200, Failure::Body));
    }
    Ok(CoordinatorComplete { value })
}

/// Whether a returned run satisfies each filter that its status can show.
fn selected(query: &RunListQuery, run: &RunStatus) -> bool {
    let is = |filter: &Option<String>, value: &str| filter.as_deref().is_none_or(|f| f == value);
    query.state.is_none_or(|state| run.state == state.as_str())
        && query.attention.is_none_or(|attention| {
            attention == matches!(run.state.as_str(), "attention" | "failed")
        })
        && (query.outcome.is_none() || run.outcome == query.outcome)
        && is(&query.workflow, &run.workflow)
        && is(&query.workflow_revision, &run.workflow_revision)
        && is(&query.step, &run.step)
        && is(
            &query.failure_code,
            run.failure_code.as_deref().unwrap_or("none"),
        )
        && query.uncertain.is_none_or(|value| run.uncertain == value)
        && query
            .deadline_before
            .is_none_or(|before| run.deadline_at < before)
}

/// Both times or none, in order and at most 31 days apart.
fn valid_ran_out_period(after: Option<DateTime<Utc>>, before: Option<DateTime<Utc>>) -> bool {
    match (after, before) {
        (None, None) => true,
        (Some(after), Some(before)) => {
            after < before && before.signed_duration_since(after) <= chrono::Duration::days(31)
        }
        _ => false,
    }
}

fn query_time(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

/// A workflow's outcome, office and step share the same local name syntax.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_case_reference(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:/#-".contains(&byte))
}

fn valid_cursor(cursor: &str) -> bool {
    !cursor.is_empty()
        && cursor.len() <= MAXIMUM_LIST_CURSOR_BYTES
        && !cursor.chars().any(char::is_control)
}

fn request_bytes(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    let bytes = serde_json::to_vec(value)
        .map_err(|_| Error::invalid_request("the request cannot be encoded"))?;
    if bytes.len() > MAXIMUM_REQUEST_BYTES {
        return Err(Error::invalid_request(
            "the request body exceeds the accepted bound",
        ));
    }
    parse_json_strict(&bytes)
        .map_err(|_| Error::invalid_request("the request is not bounded unambiguous JSON"))?;
    Ok(bytes)
}

fn check_reason(reason: &CoordinatorReason) -> Result<(), Error> {
    reason
        .check()
        .map_err(|_| Error::invalid_request("the operator reason requires an operator reference"))
}

/// A `{reasonCode, operatorReference?}` body validated against the shared
/// operator reason rules before sending.
fn reason_body(reason: &CoordinatorReason) -> Result<Vec<u8>, Error> {
    check_reason(reason)?;
    request_bytes(reason)
}

fn protocol(status: u16, failure: Failure) -> Error {
    Error::Protocol { status, failure }
}

/// Classify one admission attempt for the same-key retry, with the shared
/// rule. `status` and `retry_after` describe the answer, when one arrived.
fn keyed_attempt<T>(
    result: Result<T, Error>,
    status: Option<StatusCode>,
    retry_after: RetryAfter,
) -> KeyedMutationAttempt<T, Error> {
    classify_keyed_attempt(
        result,
        status,
        retry_after,
        Error::is_outcome_unknown,
        Error::resend_may_settle,
    )
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn valid_revision(revision: &str) -> bool {
    revision.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    })
}

#[cfg(test)]
#[path = "openapi_tests.rs"]
mod openapi_tests;

#[cfg(test)]
mod peer_posture_tests {
    use super::*;
    use axum::http::header::{HeaderMap, HeaderValue};
    use axum::{routing::any, Router};

    #[tokio::test]
    async fn response_posture_follows_the_peer_policy() {
        for posture in [None, Some("production"), Some("development")] {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", HeaderValue::from_static("application/json"));
            headers.insert(
                "traceparent",
                HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            );
            if let Some(posture) = posture {
                headers.insert("registry-posture", HeaderValue::from_static(posture));
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url =
                url::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
            let server = tokio::spawn(async move {
                let router = Router::new().fallback(any(move || async move { (headers, r#"{}"#) }));
                axum::serve(listener, router).await.unwrap();
            });
            for policy in [
                PeerPolicy::RefuseDevelopmentPeer,
                PeerPolicy::AcceptDevelopmentPeer,
            ] {
                let client =
                    CoordinatorClient::new(CoordinatorClientConfig::new(url.clone(), policy))
                        .unwrap();
                let response = client.send(client.http.get(url.clone())).await;
                if posture == Some("development") && policy == PeerPolicy::RefuseDevelopmentPeer {
                    assert!(matches!(response, Err(Error::DevelopmentPeer)));
                } else {
                    response.expect("peer response accepted");
                }
            }
            server.abort();
        }
    }
}
