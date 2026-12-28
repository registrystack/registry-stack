// SPDX-License-Identifier: Apache-2.0
//! Node.js binding for the canonical Registry Coordinator client.

#![deny(unsafe_code)]

use std::time::Duration;

use napi::{Error as NapiError, Result};
use napi_derive::napi;
use registry_coordinator_client::{
    BearerToken, CoordinatorClient as CoreClient, CoordinatorClientConfig as CoreConfig,
    CoordinatorClientError, CoordinatorComplete, CoordinatorProtocolFailure, CoordinatorReason,
    DateTime, ExpectedCancel, ExpectedRetry, OperatorReference, ProposalTurn, RanOut,
    RunCountQuery, RunListOrder, RunListQuery, RunListState, StartRunRequest, Utc,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;

const MAXIMUM_JAVASCRIPT_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// The client settings. Unknown members are refused so a misspelled setting
/// cannot silently keep its default.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CoordinatorClientConfig {
    base_url: String,
    #[serde(default)]
    refuse_development_peer: bool,
    attempt_timeout_milliseconds: Option<f64>,
    connect_timeout_milliseconds: Option<f64>,
    maximum_response_bytes: Option<f64>,
    user_agent: Option<String>,
    trusted_root_certificates: Option<String>,
    maximum_mutation_retries: Option<f64>,
}

#[napi(object)]
pub struct CoordinatorOutcome {
    #[napi(ts_type = "'complete'")]
    pub kind: String,
    #[napi(ts_type = "unknown")]
    pub value: Value,
}

#[napi(js_name = "CoordinatorClient")]
pub struct CoordinatorClient {
    inner: CoreClient,
}

#[napi]
impl CoordinatorClient {
    #[napi(
        constructor,
        ts_args_type = "config: import('./client').CoordinatorClientConfig"
    )]
    pub fn new(config: Value) -> Result<Self> {
        reject_null_configuration_members(&config)?;
        let config: CoordinatorClientConfig = serde_json::from_value(config).map_err(|_| {
            binding_error(
                "configuration",
                "Coordinator client configuration is invalid",
            )
        })?;
        let base_url = Url::parse(&config.base_url).map_err(|_| {
            binding_error(
                "configuration",
                "Coordinator client configuration is invalid",
            )
        })?;
        let peer_policy = if config.refuse_development_peer {
            registry_coordinator_client::PeerPolicy::RefuseDevelopmentPeer
        } else {
            registry_coordinator_client::PeerPolicy::AcceptDevelopmentPeer
        };
        let mut core = CoreConfig::new(base_url, peer_policy);
        if let Some(value) = config.attempt_timeout_milliseconds {
            core = core.with_attempt_timeout(Duration::from_millis(whole_number(value)?));
        }
        if let Some(value) = config.connect_timeout_milliseconds {
            core = core.with_connect_timeout(Duration::from_millis(whole_number(value)?));
        }
        if let Some(value) = config.maximum_response_bytes {
            core = core.with_maximum_response_bytes(whole_number(value)?);
        }
        if let Some(value) = config.user_agent {
            core = core.with_user_agent(value);
        }
        if let Some(value) = config.trusted_root_certificates {
            core = core.with_trusted_root_certificates(value.into_bytes());
        }
        if let Some(value) = config.maximum_mutation_retries {
            core = core.with_maximum_mutation_retries(mutation_retries(value)?);
        }
        CoreClient::new(core)
            .map(|inner| Self { inner })
            .map_err(client_error)
    }

    #[napi(
        ts_args_type = "token: string, idempotencyKey: string, request: import('./client').StartRunRequest",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunStatus>>"
    )]
    pub async fn start(
        &self,
        token: String,
        idempotency_key: String,
        request: Value,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let request: StartRunRequest = input(request)?;
        outcome(self.inner.start(&token, &idempotency_key, &request).await)
    }

    #[napi(
        ts_args_type = "token: string, workflow: string",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').WorkflowContract>>"
    )]
    pub async fn workflow(&self, token: String, workflow: String) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        outcome(self.inner.workflow(&token, &workflow).await)
    }

    #[napi(
        ts_args_type = "token: string, runId: import('./client').RunId",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunStatus>>"
    )]
    pub async fn status(&self, token: String, run_id: String) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run_id = run_id_value(run_id)?;
        outcome(self.inner.status(&token, run_id).await)
    }

    #[napi(
        ts_args_type = "token: string, runId: import('./client').RunId",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunInspection>>"
    )]
    pub async fn inspect(&self, token: String, run_id: String) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run_id = run_id_value(run_id)?;
        outcome(self.inner.inspect(&token, run_id).await)
    }

    #[napi(
        ts_args_type = "token: string, runId: import('./client').RunId, limit: number, cursor?: string | null",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunHistory>>"
    )]
    pub async fn history(
        &self,
        token: String,
        run_id: String,
        limit: f64,
        cursor: Option<String>,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run_id = run_id_value(run_id)?;
        let limit = request_u32(limit)?;
        outcome(
            self.inner
                .history(&token, run_id, limit, cursor.as_deref())
                .await,
        )
    }

    #[napi(
        ts_args_type = "token: string, runId: import('./client').RunId, reason: import('./client').OperatorReason",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunInspection>>"
    )]
    pub async fn reconcile(
        &self,
        token: String,
        run_id: String,
        reason: Value,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run_id = run_id_value(run_id)?;
        let reason: CoordinatorReason = input(reason)?;
        outcome(self.inner.reconcile(&token, run_id, &reason).await)
    }

    #[napi(
        js_name = "reconcileReminder",
        ts_args_type = "token: string, runId: import('./client').RunId, step: string, visit: number, reason: import('./client').OperatorReason",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunInspection>>"
    )]
    pub async fn reconcile_reminder(
        &self,
        token: String,
        run_id: String,
        step: String,
        visit: f64,
        reason: Value,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run = run_id_value(run_id)?;
        let reason = input(reason)?;
        // N-API's integer conversion truncates fractions and wraps large numbers.
        // Only an exact integer may select a particular visit.
        let visit = u16::try_from(request_u32(visit)?).map_err(|_| invalid_argument())?;
        outcome(
            self.inner
                .reconcile_reminder(&token, run, &step, visit, &reason)
                .await,
        )
    }

    #[napi(
        js_name = "settleReminder",
        ts_args_type = "token: string, runId: import('./client').RunId, step: string, visit: number, operatorReference: string",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunInspection>>"
    )]
    pub async fn settle_reminder(
        &self,
        token: String,
        run_id: String,
        step: String,
        visit: f64,
        operator_reference: String,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run = run_id_value(run_id)?;
        let reference = reference_value(operator_reference)?;
        let visit = u16::try_from(request_u32(visit)?).map_err(|_| invalid_argument())?;
        outcome(
            self.inner
                .settle_reminder(&token, run, &step, visit, &reference)
                .await,
        )
    }

    #[napi(
        js_name = "resolveFollowUp",
        ts_args_type = "token: string, runId: import('./client').RunId, operatorReference: string",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunInspection>>"
    )]
    pub async fn resolve_follow_up(
        &self,
        token: String,
        run_id: String,
        operator_reference: String,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run = run_id_value(run_id)?;
        let reference = reference_value(operator_reference)?;
        outcome(self.inner.resolve_follow_up(&token, run, &reference).await)
    }

    #[napi(
        js_name = "confirmFollowUp",
        ts_args_type = "token: string, runId: import('./client').RunId, reasonCode: import('./client').SourceConfirmationReason",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunInspection>>"
    )]
    pub async fn confirm_follow_up(
        &self,
        token: String,
        run_id: String,
        reason_code: String,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run = run_id_value(run_id)?;
        let reason = reason_code.parse().map_err(|_| invalid_argument())?;
        outcome(self.inner.confirm_follow_up(&token, run, reason).await)
    }

    #[napi(
        js_name = "acceptLateDecision",
        ts_args_type = "token: string, runId: import('./client').RunId, operatorReference: string",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunStatus>>"
    )]
    pub async fn accept_late_decision(
        &self,
        token: String,
        run_id: String,
        operator_reference: String,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run = run_id_value(run_id)?;
        let reference = reference_value(operator_reference)?;
        outcome(
            self.inner
                .accept_late_decision(&token, run, &reference)
                .await,
        )
    }

    #[napi(
        js_name = "resolveLateDecision",
        ts_args_type = "token: string, runId: import('./client').RunId, outcomeReference: string, noticeReference: string",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunInspection>>"
    )]
    pub async fn resolve_late_decision(
        &self,
        token: String,
        run_id: String,
        outcome_reference: String,
        notice_reference: String,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run = run_id_value(run_id)?;
        let decision = reference_value(outcome_reference)?;
        let notice = reference_value(notice_reference)?;
        outcome(
            self.inner
                .resolve_late_decision(&token, run, &decision, &notice)
                .await,
        )
    }

    #[napi(
        ts_args_type = "token: string, query?: import('./client').RunCountFilters | null",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunCounts>>"
    )]
    pub async fn counts(&self, token: String, query: Option<Value>) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let mut counted = RunCountQuery::new();
        if let Some(query) = query {
            // An array or a misspelled filter must never widen what is counted.
            if !query.is_object() {
                return Err(invalid_argument());
            }
            let query: RunCountFilters = input(query)?;
            counted.workflow = query.workflow;
            counted.deadline_before = query.deadline_before;
            counted.wait_ends_before = query.wait_ends_before;
            counted.ran_out_after = query.ran_out_after;
            counted.ran_out_before = query.ran_out_before;
        }
        outcome(self.inner.counts(&token, &counted).await)
    }

    #[napi(
        ts_args_type = "token: string, limit: number, filters?: import('./client').RunListFilters | null",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunList>>"
    )]
    pub async fn list(
        &self,
        token: String,
        limit: f64,
        filters: Option<Value>,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let mut query = RunListQuery::new(request_u32(limit)?);
        if let Some(filters) = filters {
            // An array or a misspelled filter must never widen the requested page.
            if !filters.is_object() {
                return Err(invalid_argument());
            }
            let filters: RunListFilters = input(filters)?;
            query.cursor = filters.cursor;
            query.state = filters.state;
            query.attention = filters.attention;
            query.proposal = filters.proposal.map(run_id_value).transpose()?;
            query.turn = filters.turn.as_deref().map(list_turn).transpose()?;
            query.outcome = filters.outcome;
            query.office = filters.office;
            query.unknown_reminders = filters.unknown_reminders.unwrap_or_default();
            query.retry_reminders = filters.retry_reminders.unwrap_or_default();
            query.rejected_reminders = filters.rejected_reminders.unwrap_or_default();
            query.workflow = filters.workflow;
            query.case_reference = filters.case_reference.map(Into::into);
            query.workflow_revision = filters.workflow_revision;
            query.step = filters.step;
            query.failure_code = filters.failure_code;
            query.uncertain = filters.uncertain;
            query.current = filters.current.unwrap_or_default();
            query.waiting = filters.waiting.unwrap_or_default();
            query.deadline_before = filters.deadline_before;
            query.wait_ends_before = filters.wait_ends_before;
            query.ran_out = filters.ran_out;
            query.ran_out_step = filters.ran_out_step;
            query.ran_out_after = filters.ran_out_after;
            query.ran_out_before = filters.ran_out_before;
            query.open_work = filters.open_work.unwrap_or_default();
            query.order = filters.order.unwrap_or_default();
        }
        outcome(self.inner.list_page(&token, &query).await)
    }

    #[napi(
        js_name = "retrySame",
        ts_args_type = "token: string, runId: import('./client').RunId, reason: import('./client').OperatorReason",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RetryScheduled>>"
    )]
    pub async fn retry_same(
        &self,
        token: String,
        run_id: String,
        reason: Value,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run_id = run_id_value(run_id)?;
        let reason: CoordinatorReason = input(reason)?;
        outcome(self.inner.retry_same(&token, run_id, &reason).await)
    }

    #[napi(
        js_name = "retrySameIf",
        ts_args_type = "token: string, runId: import('./client').RunId, reason: import('./client').OperatorReason, expected: import('./client').ExpectedRetry",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RetryScheduled>>"
    )]
    pub async fn retry_same_if(
        &self,
        token: String,
        run_id: String,
        reason: Value,
        expected: Value,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run_id = run_id_value(run_id)?;
        let reason: CoordinatorReason = input(reason)?;
        let expected: ExpectedRetry = input(expected)?;
        outcome(
            self.inner
                .retry_same_if(&token, run_id, &reason, &expected)
                .await,
        )
    }

    #[napi(
        ts_args_type = "token: string, runId: import('./client').RunId, reason: import('./client').OperatorReason",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunStatus>>"
    )]
    pub async fn cancel(
        &self,
        token: String,
        run_id: String,
        reason: Value,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run_id = run_id_value(run_id)?;
        let reason: CoordinatorReason = input(reason)?;
        outcome(self.inner.cancel(&token, run_id, &reason).await)
    }

    #[napi(
        js_name = "cancelIf",
        ts_args_type = "token: string, runId: import('./client').RunId, reason: import('./client').OperatorReason, expected: import('./client').ExpectedCancel",
        ts_return_type = "Promise<import('./client').CoordinatorOutcome<import('./client').RunStatus>>"
    )]
    pub async fn cancel_if(
        &self,
        token: String,
        run_id: String,
        reason: Value,
        expected: Value,
    ) -> Result<CoordinatorOutcome> {
        let token = bearer(token)?;
        let run_id = run_id_value(run_id)?;
        let reason: CoordinatorReason = input(reason)?;
        let expected: ExpectedCancel = input(expected)?;
        outcome(
            self.inner
                .cancel_if(&token, run_id, &reason, &expected)
                .await,
        )
    }
}

fn bearer(value: String) -> Result<BearerToken> {
    BearerToken::new(value)
        .map_err(|_| binding_error("invalid-request", "the bearer token is invalid"))
}

fn run_id_value(value: String) -> Result<Uuid> {
    Uuid::parse_str(&value).map_err(|_| {
        binding_error(
            "invalid-request",
            "Coordinator client arguments are invalid",
        )
    })
}

fn input<T: serde::de::DeserializeOwned>(value: Value) -> Result<T> {
    if contains_unsafe_integer(&value) {
        return Err(binding_error(
            "invalid-request",
            "Coordinator client arguments are invalid",
        ));
    }
    serde_json::from_value(value).map_err(|_| {
        binding_error(
            "invalid-request",
            "Coordinator client arguments are invalid",
        )
    })
}

fn outcome<T: Serialize>(
    value: std::result::Result<CoordinatorComplete<T>, CoordinatorClientError>,
) -> Result<CoordinatorOutcome> {
    let value = value.map_err(client_error)?;
    let serialized = serde_json::to_value(value.value)
        .map_err(|_| binding_error("protocol", "Coordinator result is not representable"))?;
    ensure_safe_integers(&serialized)?;
    Ok(CoordinatorOutcome {
        kind: "complete".into(),
        value: serialized,
    })
}

fn ensure_safe_integers(value: &Value) -> Result<()> {
    if contains_unsafe_integer(value) {
        return Err(binding_error(
            "protocol",
            "Coordinator returned an integer outside the JavaScript safe range",
        ));
    }
    Ok(())
}

fn contains_unsafe_integer(value: &Value) -> bool {
    match value {
        Value::Number(number)
            if number.as_i64().is_some_and(|value| {
                value.unsigned_abs() > MAXIMUM_JAVASCRIPT_SAFE_INTEGER as u64
            }) || number
                .as_u64()
                .is_some_and(|value| value > MAXIMUM_JAVASCRIPT_SAFE_INTEGER as u64)
                || number.as_f64().is_some_and(|value| {
                    value.fract() == 0.0 && value.abs() > MAXIMUM_JAVASCRIPT_SAFE_INTEGER as f64
                }) =>
        {
            true
        }
        Value::Array(values) => values.iter().any(contains_unsafe_integer),
        Value::Object(values) => values.values().any(contains_unsafe_integer),
        _ => false,
    }
}

fn client_error(error: CoordinatorClientError) -> NapiError {
    NapiError::from_reason(
        serde_json::to_string(&error_envelope(error)).unwrap_or_else(|_| {
            r#"{"kind":"protocol","message":"the failure could not be described","outcomeUnknown":true}"#.into()
        }),
    )
}

fn error_envelope(error: CoordinatorClientError) -> Value {
    let outcome_unknown = error.is_outcome_unknown();
    let mut envelope = match error {
        CoordinatorClientError::Configuration { .. } => json!({
            "kind": "configuration",
            "message": "Coordinator client configuration is invalid",
        }),
        CoordinatorClientError::InvalidRequest { .. } => json!({
            "kind": "invalid-request",
            "message": "Coordinator client arguments are invalid",
        }),
        CoordinatorClientError::Transport { kind } => json!({
            "kind": "transport",
            "transportKind": kind.kind(),
            "message": "Registry Coordinator exchange did not complete",
        }),
        CoordinatorClientError::Problem { status, code } => json!({
            "kind": "problem",
            "status": status,
            "code": code,
            "message": "Registry Coordinator refused the request",
        }),
        CoordinatorClientError::DevelopmentPeer => json!({
            "kind": "development-peer",
            "message": CoordinatorClientError::DevelopmentPeer.to_string(),
        }),
        CoordinatorClientError::Protocol { status, failure } => json!({
            "kind": "protocol",
            "status": status,
            "protocolFailure": protocol_failure(failure),
            "message": failure.message(),
        }),
        _ => json!({
            "kind": "protocol",
            "message": "Registry Coordinator client failed",
        }),
    };
    envelope["outcomeUnknown"] = Value::Bool(outcome_unknown);
    envelope
}

fn protocol_failure(failure: CoordinatorProtocolFailure) -> &'static str {
    match failure {
        CoordinatorProtocolFailure::HeaderBounds => "header-bounds",
        CoordinatorProtocolFailure::MediaType => "media-type",
        CoordinatorProtocolFailure::Body => "body",
        CoordinatorProtocolFailure::Problem => "problem",
        CoordinatorProtocolFailure::Status => "status",
        CoordinatorProtocolFailure::CaseReferenceUnanswered => "case-reference-unanswered",
        _ => "protocol",
    }
}

/// A failure detected in the binding. Only a protocol failure follows a
/// possible exchange, so only that category leaves the outcome unknown.
fn binding_error(kind: &'static str, message: &'static str) -> NapiError {
    NapiError::from_reason(
        json!({ "kind": kind, "message": message, "outcomeUnknown": kind == "protocol" })
            .to_string(),
    )
}

/// JavaScript `null` is a value, not omission. Optional configuration is
/// omitted by leaving the member absent.
fn reject_null_configuration_members(config: &Value) -> Result<()> {
    if config
        .as_object()
        .is_some_and(|members| members.values().any(Value::is_null))
    {
        return Err(binding_error(
            "configuration",
            "Coordinator client configuration is invalid",
        ));
    }
    Ok(())
}

/// The retry ceiling as a JavaScript number. Only a whole number in the
/// `u8` range reaches the client, which refuses one above its own bound.
#[expect(
    clippy::cast_possible_truncation,
    reason = "only a whole number in range is converted"
)]
fn mutation_retries(value: f64) -> Result<u8> {
    if value.fract() == 0.0 && (0.0..=f64::from(u8::MAX)).contains(&value) {
        Ok(value as u8)
    } else {
        Err(binding_error(
            "configuration",
            "Coordinator client configuration is invalid",
        ))
    }
}

fn invalid_argument() -> NapiError {
    binding_error(
        "invalid-request",
        "Coordinator client arguments are invalid",
    )
}

fn reference_value(value: String) -> Result<OperatorReference> {
    OperatorReference::parse(value).map_err(|_| invalid_argument())
}

/// The client checks the narrower range for each argument.
#[expect(
    clippy::cast_possible_truncation,
    reason = "only a whole number in range is converted"
)]
fn request_u32(value: f64) -> Result<u32> {
    if value.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&value) {
        Ok(value as u32)
    } else {
        Err(invalid_argument())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunCountFilters {
    workflow: Option<String>,
    deadline_before: Option<DateTime<Utc>>,
    wait_ends_before: Option<DateTime<Utc>>,
    ran_out_after: Option<DateTime<Utc>>,
    ran_out_before: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunListFilters {
    cursor: Option<String>,
    state: Option<RunListState>,
    attention: Option<bool>,
    proposal: Option<String>,
    turn: Option<String>,
    outcome: Option<String>,
    office: Option<String>,
    unknown_reminders: Option<bool>,
    retry_reminders: Option<bool>,
    rejected_reminders: Option<bool>,
    workflow: Option<String>,
    case_reference: Option<String>,
    workflow_revision: Option<String>,
    step: Option<String>,
    failure_code: Option<String>,
    uncertain: Option<bool>,
    current: Option<bool>,
    waiting: Option<bool>,
    deadline_before: Option<DateTime<Utc>>,
    wait_ends_before: Option<DateTime<Utc>>,
    ran_out: Option<RanOut>,
    ran_out_step: Option<String>,
    ran_out_after: Option<DateTime<Utc>>,
    ran_out_before: Option<DateTime<Utc>>,
    open_work: Option<bool>,
    order: Option<RunListOrder>,
}

fn list_turn(value: &str) -> Result<ProposalTurn> {
    match value {
        "party" => Ok(ProposalTurn::Party),
        "official" => Ok(ProposalTurn::Official),
        "nobody" => Ok(ProposalTurn::Nobody),
        _ => Err(binding_error(
            "invalid-request",
            "Coordinator client arguments are invalid",
        )),
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "only a whole number in range is converted"
)]
fn whole_number(value: f64) -> Result<u64> {
    if value.fract() == 0.0 && (0.0..=MAXIMUM_JAVASCRIPT_SAFE_INTEGER as f64).contains(&value) {
        Ok(value as u64)
    } else {
        Err(binding_error(
            "configuration",
            "Coordinator client configuration is invalid",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_response_integer_is_refused() {
        assert!(ensure_safe_integers(&json!(9_007_199_254_740_992_u64)).is_err());
    }

    #[test]
    fn configuration_counts_are_whole_numbers_in_the_safe_range() {
        assert_eq!(whole_number(1500.0).ok(), Some(1500));
        assert_eq!(whole_number(4_294_967_296.0).ok(), Some(4_294_967_296));
        for value in [-1.0, 1.5, 9_007_199_254_740_992.0, f64::NAN, f64::INFINITY] {
            assert!(whole_number(value).is_err(), "{value}");
        }
    }

    #[test]
    fn limits_and_visits_are_whole_numbers_in_the_u32_range() {
        assert_eq!(request_u32(20.0).ok(), Some(20));
        assert_eq!(request_u32(4_294_967_295.0).ok(), Some(u32::MAX));
        for value in [-1.0, 1.5, 4_294_967_296.0, f64::NAN, f64::INFINITY] {
            assert!(request_u32(value).is_err(), "{value}");
        }
    }

    #[test]
    fn protocol_failures_use_the_public_kebab_case_vocabulary() {
        assert_eq!(
            protocol_failure(CoordinatorProtocolFailure::HeaderBounds),
            "header-bounds"
        );
        assert_eq!(
            protocol_failure(CoordinatorProtocolFailure::MediaType),
            "media-type"
        );
        assert_eq!(protocol_failure(CoordinatorProtocolFailure::Body), "body");
        assert_eq!(
            protocol_failure(CoordinatorProtocolFailure::Problem),
            "problem"
        );
        assert_eq!(
            protocol_failure(CoordinatorProtocolFailure::Status),
            "status"
        );
    }
}
