// SPDX-License-Identifier: Apache-2.0
//! Authenticated, bounded Coordinator service surface.
use crate::{
    access::{Action, Authenticator, Caller, REQUEST_CALL_CONTEXT},
    case_reference::CaseReferenceValue,
    definition::DEFINITION_REFUSED,
    deployment::{self, Workflows},
    metrics::AuthenticationRefusal,
    problem::{for_error, type_uri, ProblemCode},
    protocol::AdapterSet,
    reason::{parse_wire_reason, CoordinatorReasonCode, OPERATOR_REFERENCE_PATTERN},
    runtime::RuntimeConfig,
    store::{
        ExpectedCancel, ExpectedRetry, ProposalTurn, RanOut, RetryBlockReason, RunCountQuery,
        RunInspection, RunListFilter, RunListOrder, RunListState, RunStatus, Store,
    },
    CoordinatorError, Result,
};
use axum::{
    body::Bytes,
    extract::{
        rejection::{BytesRejection, JsonRejection, PathRejection, QueryRejection},
        DefaultBodyLimit, FromRequest, Path, Query, State,
    },
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE},
        HeaderMap, HeaderValue, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use registry_platform_authcommon::{
    record_refusal, BearerParseError, DeclaredScope, FailedCheck, RefusalNote, RefusalRecorder,
};
use registry_platform_httpsec::{
    normalize_framework_rejection, FrameworkRejection, ProblemBody, TraceContext,
};
use registry_platform_httputil::probe::{HEALTH_BODY, HEALTH_PATH, READY_BODY, READY_PATH};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{sync::Mutex, time::Instant};
use uuid::Uuid;

mod admission_contracts;

tokio::task_local! {
    static REQUEST_TRACE: TraceContext;
}

const BINDING_RECHECK_INTERVAL: Duration = Duration::from_secs(30);

// Only the deployment-wide live-binding scan is cached. Mutable activation,
// custody, audit and recovery gates remain fresh on every readiness request.
#[derive(Default)]
struct BindingReadiness(Mutex<Option<(Instant, bool)>>);

impl BindingReadiness {
    async fn check<F: Future<Output = Result<()>>>(&self, check: impl FnOnce() -> F) -> bool {
        // Coalesce concurrent probes into one inspection, including failures.
        let mut checked = self.0.lock().await;
        if let Some((until, ready)) = checked.as_ref() {
            if Instant::now() < *until {
                return *ready;
            }
        }
        let ready = check().await.is_ok();
        *checked = Some((Instant::now() + BINDING_RECHECK_INTERVAL, ready));
        ready
    }
}
#[derive(Clone)]
pub struct HttpState {
    pub store: Arc<Store>,
    pub recovery_only: bool,
    pub runtime: Arc<RuntimeConfig>,
    pub workflows: Arc<Workflows>,
    pub authenticator: Arc<Authenticator>,
    pub adapters: Arc<dyn AdapterSet>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Start {
    workflow: String,
    workflow_revision: String,
    input: Value,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Reason {
    reason_code: String,
    #[serde(default)]
    operator_reference: Option<String>,
}
/// A source confirmation takes no reference and no evidence from its caller.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SourceConfirmation {
    reason_code: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReminderLookup {
    reason_code: String,
    operator_reference: Option<String>,
    step: String,
    visit: i32,
}
#[derive(Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
struct RetrySame {
    reason_code: String,
    operator_reference: Option<String>,
    #[serde(default, deserialize_with = "expected_retry")]
    expected: Option<ExpectedRetry>,
}

impl<'de> Deserialize<'de> for RetrySame {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        // The derived decoder alone also accepts a positional array.
        let fields = serde_json::Map::deserialize(deserializer)?;
        RetrySame::deserialize(fields).map_err(serde::de::Error::custom)
    }
}

// Only omission selects the legacy request. A null or incomplete confirmation
// must never turn a conditional retry into an unconditional one.
fn expected_retry<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<ExpectedRetry>, D::Error> {
    let fields = serde_json::Map::deserialize(deserializer)?;
    let expected = ExpectedRetry::deserialize(fields).map_err(serde::de::Error::custom)?;
    let named = expected.code.as_deref();
    if expected.generation <= 0
        || !crate::definition::valid_name(&expected.step)
        || !named.is_none_or(crate::definition::valid_name)
    {
        return Err(serde::de::Error::custom("invalid retry confirmation"));
    }
    Ok(Some(expected))
}

#[derive(Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
struct CancelRun {
    reason_code: String,
    operator_reference: Option<String>,
    #[serde(default, deserialize_with = "expected_cancel")]
    expected: Option<ExpectedCancel>,
}

impl<'de> Deserialize<'de> for CancelRun {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        // The derived decoder alone also accepts a positional array.
        let fields = serde_json::Map::deserialize(deserializer)?;
        CancelRun::deserialize(fields).map_err(serde::de::Error::custom)
    }
}

/// `expected_retry` for a cancel: a present confirmation is a valid one.
fn expected_cancel<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<ExpectedCancel>, D::Error> {
    let fields = serde_json::Map::deserialize(deserializer)?;
    let expected = ExpectedCancel::deserialize(fields).map_err(serde::de::Error::custom)?;
    if expected.generation <= 0
        || !crate::definition::valid_name(&expected.step)
        || expected.attempt.is_some() != expected.checked.is_some()
        || expected.attempt.is_some_and(|attempt| attempt < 0)
    {
        return Err(serde::de::Error::custom("invalid cancel confirmation"));
    }
    Ok(Some(expected))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckNow {
    step: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ReminderFilter {
    Unknown,
    Retry,
    Rejected,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct List {
    #[serde(default, deserialize_with = "declared_name")]
    workflow: Option<String>,
    #[serde(default, deserialize_with = "revision")]
    workflow_revision: Option<String>,
    #[serde(default, deserialize_with = "declared_name")]
    step: Option<String>,
    #[serde(default, deserialize_with = "declared_name")]
    failure_code: Option<String>,
    uncertain: Option<bool>,
    #[serde(default, deserialize_with = "only_true")]
    current: bool,
    #[serde(default, deserialize_with = "only_true")]
    waiting: bool,
    deadline_before: Option<chrono::DateTime<chrono::Utc>>,
    wait_ends_before: Option<chrono::DateTime<chrono::Utc>>,
    ran_out: Option<RanOut>,
    #[serde(default, deserialize_with = "declared_name")]
    ran_out_step: Option<String>,
    ran_out_after: Option<chrono::DateTime<chrono::Utc>>,
    ran_out_before: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default, deserialize_with = "only_true")]
    open_work: bool,
    #[serde(default)]
    order: RunListOrder,
    #[serde(default, deserialize_with = "declared_name")]
    office: Option<String>,
    reminder: Option<ReminderFilter>,
    #[serde(default = "limit")]
    limit: u32,
    cursor: Option<String>,
    state: Option<RunListState>,
    attention: Option<bool>,
    proposal: Option<Uuid>,
    turn: Option<ProposalTurn>,
    #[serde(default, deserialize_with = "declared_name")]
    outcome: Option<String>,
}
fn limit() -> u32 {
    20
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct History {
    #[serde(default = "limit")]
    limit: u32,
    cursor: Option<String>,
}
/// A name as a definition declares one: a workflow, step, office or outcome.
/// Failure codes have the same form.
fn declared_name<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let name = String::deserialize(deserializer)?;
    if crate::definition::valid_name(&name) {
        Ok(Some(name))
    } else {
        Err(serde::de::Error::custom(
            "a name is 1 to 64 letters, digits, hyphens or underscores",
        ))
    }
}
/// A computed workflow revision.
fn revision<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if crate::definition::valid_revision(&value) {
        Ok(Some(value))
    } else {
        Err(serde::de::Error::custom("expected a computed revision"))
    }
}
/// A filter that only narrows. `false` is refused, because a caller could read
/// it as the opposite selection.
fn only_true<'de, D>(deserializer: D) -> std::result::Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    if bool::deserialize(deserializer)? {
        Ok(true)
    } else {
        Err(serde::de::Error::custom("leave the filter out instead"))
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Counts {
    #[serde(default, deserialize_with = "declared_name")]
    workflow: Option<String>,
    deadline_before: Option<chrono::DateTime<chrono::Utc>>,
    wait_ends_before: Option<chrono::DateTime<chrono::Utc>>,
    ran_out_after: Option<chrono::DateTime<chrono::Utc>>,
    ran_out_before: Option<chrono::DateTime<chrono::Utc>>,
}
impl List {
    fn filter(self) -> RunListFilter {
        RunListFilter {
            workflow: self.workflow,
            case_reference: None,
            workflow_revision: self.workflow_revision,
            step: self.step,
            failure_code: self.failure_code,
            uncertain: self.uncertain,
            current: self.current,
            waiting: self.waiting,
            deadline_before: self.deadline_before,
            wait_ends_before: self.wait_ends_before,
            ran_out: self.ran_out,
            ran_out_step: self.ran_out_step,
            ran_out_after: self.ran_out_after,
            ran_out_before: self.ran_out_before,
            open_work: self.open_work,
            order: self.order,
            office: self.office,
            unknown_reminders: matches!(self.reminder, Some(ReminderFilter::Unknown)),
            retry_reminders: matches!(self.reminder, Some(ReminderFilter::Retry)),
            rejected_reminders: matches!(self.reminder, Some(ReminderFilter::Rejected)),
            state: self.state,
            attention: self.attention,
            proposal: self.proposal,
            turn: self.turn,
            outcome: self.outcome,
        }
    }
}
pub(crate) const WEBHOOK_CHALLENGE: &str =
    "Registry-Signature scheme=\"standard-webhooks\", version=\"v1\"";

pub fn router(state: HttpState) -> Router {
    let refusals = state.store.metrics().refusal_recorder().clone();
    let posture = state.runtime.posture();
    let loopback_plaintext = state.runtime.deployment.as_ref().is_some_and(|deployment| {
        matches!(
            deployment.listener.tls_termination,
            registry_platform_config::TlsTermination::DevelopmentLoopback
                | registry_platform_config::TlsTermination::LoopbackPlaintext
        )
    });
    unbound_router(refusals, posture, loopback_plaintext).with_state(state)
}

/// The whole served router, waiting for its state, so a test can read its
/// routes without a store. Add every route here.
fn unbound_router(
    refusals: Arc<RefusalRecorder>,
    posture: registry_platform_config::Posture,
    loopback_plaintext: bool,
) -> Router<HttpState> {
    let ready_bindings = Arc::new(BindingReadiness::default());
    let routes = Router::new()
        .route(HEALTH_PATH, get(live))
        .route(
            READY_PATH,
            get(move |State(state)| ready(state, ready_bindings.clone())),
        )
        .route("/v1/workflows/{workflow}", get(workflow_contract))
        .route("/v1/runs", post(start).get(list))
        .route("/v1/run-counts", get(run_counts))
        .route("/v1/runs/{run}", get(status))
        .route(
            "/v1/runs/{run}/collection-checkout",
            post(collection_checkout),
        )
        .route("/v1/runs/{run}/inspect", get(inspect))
        .route("/v1/runs/{run}/history", get(history))
        .route("/v1/runs/{run}/retry-same", post(retry))
        .route("/v1/runs/{run}/cancel", post(cancel))
        .route("/v1/runs/{run}/reconcile", post(reconcile))
        .route(
            "/v1/runs/{run}/reconcile-reminder",
            post(reconcile_reminder),
        )
        .route("/v1/runs/{run}/settle-reminder", post(settle_reminder))
        .route("/v1/runs/{run}/resolve-follow-up", post(resolve_follow_up))
        .route("/v1/runs/{run}/confirm-follow-up", post(confirm_follow_up))
        .route(
            "/v1/runs/{run}/resolve-late-decision",
            post(resolve_late_decision),
        )
        .route(
            "/v1/runs/{run}/accept-late-decision",
            post(accept_late_decision),
        )
        .route("/v1/runs/{run}/check", post(check_now))
        .route("/v1/doctor", get(doctor))
        .route("/v1/restore-hold", post(hold))
        .route("/v1/release-restore-hold", post(release))
        .route("/v1/release-admission-hold", post(release_admission))
        .route("/v1/complete-execution-recovery", post(complete_execution))
        .route("/v1/retention", post(retain))
        .route(
            registry_review_protocol::REVIEW_COMPLETIONS_PATH,
            post(review_completion),
        );
    let signed_events = Router::new().route(
        "/v1/events/{workflow}/{trigger}",
        post(crate::event_trigger::receive),
    );
    http_edge(routes, signed_events, refusals, posture, loopback_plaintext)
}
/// Every route takes at most 128 KiB, except the signed event route, which
/// takes a body of up to 1 MiB.
fn http_edge<S>(
    router: Router<S>,
    signed_events: Router<S>,
    refusals: Arc<RefusalRecorder>,
    posture: registry_platform_config::Posture,
    loopback_plaintext: bool,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let headers = registry_platform_httpsec::security_headers(
        registry_platform_httpsec::CspBuilder::deny_by_default(),
        posture,
    );
    let headers = if posture == registry_platform_config::Posture::Development && loopback_plaintext
    {
        headers.without_hsts()
    } else {
        headers
    };
    let signable = crate::event_trigger::MAXIMUM_EVENT_BYTES;
    router
        .layer(DefaultBodyLimit::max(131_072))
        .layer(registry_platform_httpsec::request_body_limit(131_072))
        .merge(
            signed_events
                .layer(DefaultBodyLimit::max(signable))
                .layer(registry_platform_httpsec::request_body_limit(signable)),
        )
        .fallback(route_not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(middleware::from_fn_with_state(refusals, record_refusals))
        .layer(registry_platform_httpsec::refusal_detail::name_failed_check(posture))
        .layer(middleware::from_fn(http_boundary))
        .layer(headers)
}
async fn http_boundary(request: axum::http::Request<axum::body::Body>, next: Next) -> Response {
    let trace = TraceContext::from_headers(request.headers());
    let mut response = REQUEST_TRACE
        .scope(trace.clone(), async move {
            let response = REQUEST_CALL_CONTEXT
                .scope(Default::default(), next.run(request))
                .await;
            normalize_framework_rejection(response, framework_rejection_problem)
        })
        .await;
    trace.apply(response.headers_mut());
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
/// The one point where a refusal is counted and logged. A refusal answer
/// carries a `RefusalNote` in its response extensions, which is not part of
/// the serialized answer. The log line carries the fixed check and the request
/// trace, so it runs inside the request's trace scope and outside any span.
async fn record_refusals(
    State(refusals): State<Arc<RefusalRecorder>>,
    request: axum::http::Request<axum::body::Body>,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    if let Some(note) = response.extensions().get::<RefusalNote>() {
        let trace = current_trace();
        let declared = response.extensions().get::<DeclaredScope>();
        record_refusal!(
            refusals,
            *note,
            trace_id = trace.trace_id,
            declared = declared
        );
        // A bad call context names the failed check only in the operator log,
        // even when the development layer adds checks to bearer refusals.
        if response.status() == StatusCode::BAD_REQUEST {
            response.extensions_mut().remove::<RefusalNote>();
        }
    }
    response
}
/// Framework rejections carry axum's own bodies, which no Coordinator caller
/// was promised. The statuses are kept; the body becomes the vocabulary's
/// `request.*` problem for that status.
fn framework_rejection_problem(kind: FrameworkRejection) -> Response {
    problem_response(match kind {
        FrameworkRejection::Invalid => ProblemCode::RequestInvalid,
        FrameworkRejection::BodyTooLarge => ProblemCode::RequestBodyTooLarge,
        FrameworkRejection::UnsupportedMediaType => ProblemCode::RequestUnsupportedMediaType,
        FrameworkRejection::Unprocessable => ProblemCode::RequestUnprocessable,
    })
}
async fn route_not_found() -> Response {
    problem_response(ProblemCode::RequestNotFound)
}
async fn method_not_allowed() -> Response {
    problem_response(ProblemCode::RequestMethodNotAllowed)
}
/// Map any failed check to its HTTP refusal problem through the shared
/// [`RefusalClass`], so a new check cannot get a status without a class.
#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
const fn refusal_problem_for_check(check: FailedCheck) -> ProblemCode {
    use registry_platform_authcommon::RefusalClass;
    match check.class() {
        RefusalClass::Credential => ProblemCode::AuthenticationRefused,
        RefusalClass::Admission => ProblemCode::OperationNotAuthorized,
        RefusalClass::Unavailable => ProblemCode::ServiceUnavailable,
    }
}

/// Map an access refusal error to its public problem code through the shared
/// [`RefusalClass`], keeping production refusals of development-marked tokens
/// at 401 `authentication.refused`.
fn refusal_problem(error: &CoordinatorError) -> ProblemCode {
    if error.development_assertion {
        ProblemCode::AuthenticationRefused
    } else if let Some(check) = error.check {
        refusal_problem_for_check(check)
    } else {
        for_error(&error.code).unwrap_or(ProblemCode::RuntimeFailure)
    }
}

/// Map an access refusal error to its Prometheus `AuthenticationRefusal` label
/// from the same [`refusal_problem`] mapping that decides the HTTP status.
fn authentication_refusal_metric(error: &CoordinatorError) -> Option<AuthenticationRefusal> {
    // Context and party refusals follow successful bearer admission.
    if matches!(
        error.code.as_str(),
        crate::problem::CALL_CONTEXT_INVALID_PROBLEM
            | crate::problem::CALL_CONTEXT_REQUIRED_PROBLEM
            | crate::problem::ACTING_FOR_UNSUPPORTED_PROBLEM
    ) {
        return None;
    }
    Some(match refusal_problem(error) {
        ProblemCode::OperationNotAuthorized => AuthenticationRefusal::Policy,
        ProblemCode::ServiceUnavailable => AuthenticationRefusal::Unavailable,
        _ => AuthenticationRefusal::Refused,
    })
}

/// Answer an internal refusal as the public problem it maps to. A server-side
/// problem is logged by its internal code, a fixed category that carries no
/// request value, and by the trace its response carries; an internal code with
/// no problem is a defect and answers `runtime.failure`.
pub(crate) fn problem(error: CoordinatorError) -> Response {
    let trace = current_trace();
    let problem = if matches!(
        error.code.as_str(),
        "access.unauthenticated" | "access.denied" | "access.unavailable"
    ) {
        refusal_problem(&error)
    } else {
        for_error(&error.code).unwrap_or_else(|| {
            tracing::error!(
                code = %error.code,
                trace_id = %trace.trace_id,
                "an HTTP refusal has no problem code; answering runtime.failure"
            );
            ProblemCode::RuntimeFailure
        })
    };
    if problem.http_status() >= 500 {
        tracing::warn!(
            code = %error.code,
            problem = problem.code(),
            trace_id = %trace.trace_id,
            "the service answered a server problem"
        );
    }
    let check = refusal_check(&error, problem);
    let mut response = match error.code.as_str() {
        "handover-refused" => problem_response_detail(
            problem,
            "Inspect the handover and check the required evidence with the responsible office. Resolve any unconfirmed effects first.",
            None,
        ),
        "handover-closed" => problem_response_detail(
            problem,
            "This work is already closed. Inspect the run to see whether a service or a person closed it. Nothing was recorded for this request.",
            None,
        ),
        "handover-call-uncertain" => problem_response_detail(
            problem,
            "A call of this run may have taken effect, so its work stays open. Inspect the run and find the step with uncertain set to true. Look up its receipt with reconcile. If its operation has no receipt lookup, check with the owning service.",
            None,
        ),
        "handover-reminder-uncertain" => problem_response_detail(
            problem,
            "A reminder of this run may have been sent, so its work stays open. Inspect the run and find the reminder with state unknown. Look up its receipt with reconcile-reminder and do not send it again. If Messaging holds no receipt, settle-reminder closes it.",
            None,
        ),
        "reminder-open" => problem_response_detail(
            problem,
            "The run has not ended, or it waits for its review after a restore. Settle the message after that.",
            None,
        ),
        "reminder-refused" => problem_response_detail(
            problem,
            "Inspect the run again. Choose the step and visit of a reminder that still has an unknown submission.",
            None,
        ),
        "reminder-uncertain" => problem_response_detail(
            problem,
            "Messaging could not confirm the original reminder. Inspect the run and do not send the reminder again.",
            None,
        ),
        "reminder-unanswered" => problem_response_detail(
            problem,
            "Messaging did not say whether it holds a receipt for this message, so nothing was closed. Check Messaging, then settle the message again.",
            None,
        ),
        "observation-unavailable" => problem_response_detail(
            problem,
            "The owning service's receipt lookup is unavailable. Check that service, then look up the original receipt again.",
            None,
        ),
        "case-reference-invalid" => problem_response_detail(
            problem,
            "Send one Registry-Case-Reference header with the whole reference: 1 to 64 ASCII letters, digits, and . _ : / # -.",
            None,
        ),
        "reason-code-invalid" => problem_response_detail(
            problem,
            "reasonCode must be one of Coordinator's closed operator reason codes.",
            Some("/reasonCode"),
        ),
        "reason-code-not-settled" => problem_response_detail(
            problem,
            "reasonCode must be settled-out-of-band for this operation.",
            Some("/reasonCode"),
        ),
        "reason-code-not-other" => problem_response_detail(
            problem,
            "reasonCode must be other for this operation.",
            Some("/reasonCode"),
        ),
        "reason-outcome-reference-invalid" => problem_response_detail(
            problem,
            "outcomeReference must be 1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit.",
            Some("/outcomeReference"),
        ),
        "reason-notice-reference-invalid" => problem_response_detail(
            problem,
            "noticeReference must be 1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit.",
            Some("/noticeReference"),
        ),
        "reason-reference-invalid" => problem_response_detail(
            problem,
            "operatorReference must be 1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit.",
            Some("/operatorReference"),
        ),
        "reason-reference-required" => problem_response_detail(
            problem,
            "operatorReference is required for this reasonCode or recovery operation.",
            Some("/operatorReference"),
        ),
        _ => problem_response(problem),
    };
    if let Some(check) = check {
        use crate::error::RefusalDetail;
        let mut note = RefusalNote::new(check);
        match error.refusal_detail.map(|detail| *detail) {
            Some(RefusalDetail::Remedy(remedy)) => note = note.with_remedy(remedy),
            Some(RefusalDetail::Members(_) | RefusalDetail::AskedAgain { .. }) => {}
            Some(RefusalDetail::Scope(scope)) => {
                response.extensions_mut().insert(scope);
            }
            None => {}
        }
        response.extensions_mut().insert(note);
    }
    response
}
/// The check that refused the caller, for the answers that refuse one: a 401
/// or 403, a service outage of the token verifier, and a concealed run. A run
/// that is absent or not visible is one code in every store path, so the
/// member is set here. Any other refusal must carry its member from the
/// constructor; one that does not is a defect and is reported, not counted
/// under a guess.
fn refusal_check(error: &CoordinatorError, problem: ProblemCode) -> Option<FailedCheck> {
    if error.check.is_some() {
        return error.check;
    }
    match problem {
        ProblemCode::RunNotVisible => Some(FailedCheck::Visibility),
        ProblemCode::AuthenticationRefused
        | ProblemCode::OperationNotAuthorized
        | ProblemCode::EventUnauthenticated => {
            tracing::error!(
                code = %error.code,
                "a caller refusal carries no failed check and was not counted"
            );
            None
        }
        _ => None,
    }
}
pub(crate) fn current_trace() -> TraceContext {
    REQUEST_TRACE
        .try_with(Clone::clone)
        .unwrap_or_else(|_| TraceContext::server_created())
}

#[cfg(test)]
mod problem_log_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_logged_server_problem_names_the_trace_its_response_carries() {
        for internal in ["store-unavailable", "no-such-internal-code"] {
            let captured = Captured::default();
            let writer = captured.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .finish();
            let trace = TraceContext::server_created();
            let response = tracing::subscriber::with_default(subscriber, || {
                REQUEST_TRACE.sync_scope(trace.clone(), || {
                    problem(CoordinatorError::new(internal, "synthetic"))
                })
            });
            assert!(response.status().is_server_error(), "{internal}");
            let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
            assert!(
                logged.contains(&format!("trace_id={}", trace.trace_id)),
                "{internal}: {logged}"
            );
        }
    }
}
/// Render one problem: the pinned code, title, status and detail from the
/// closed vocabulary, under the answering request's trace.
fn problem_response(problem: ProblemCode) -> Response {
    problem_response_at(problem, None)
}

fn problem_response_at(problem: ProblemCode, pointer: Option<&str>) -> Response {
    problem_response_detail(problem, problem.detail(), pointer)
}

fn problem_response_detail(
    problem: ProblemCode,
    detail: &'static str,
    pointer: Option<&str>,
) -> Response {
    #[derive(serde::Serialize)]
    struct ResponseBody<'a> {
        #[serde(flatten)]
        problem: ProblemBody,
        #[serde(skip_serializing_if = "Option::is_none")]
        pointer: Option<&'a str>,
    }

    let trace = current_trace();
    let status = problem.http_status();
    let body = ProblemBody {
        type_uri: type_uri(problem.code()),
        title: problem.title(),
        status,
        detail,
        code: problem.code(),
        trace_id: trace.trace_id.clone(),
    };
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = (
        status,
        [(CONTENT_TYPE, "application/problem+json")],
        Json(ResponseBody {
            problem: body,
            pointer,
        }),
    )
        .into_response();
    trace.apply(response.headers_mut());
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    if status == StatusCode::SERVICE_UNAVAILABLE {
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("5"));
    }
    response
}
/// The verified caller, counting every bearer refusal by its closed reason.
pub(crate) async fn caller(s: &HttpState, headers: &HeaderMap) -> Result<Caller> {
    s.authenticator
        .authenticate_request(headers)
        .await
        .inspect(Caller::prepare_request_audit)
        .inspect_err(|error| {
            if let Some(reason) = authentication_refusal_metric(error) {
                s.store.metrics().record_authentication_refusal(reason);
            }
        })
}
/// The bearer credential an `Authorization` header carries, or the check that
/// refuses it: no header, or not the Bearer scheme, is a missing credential. A
/// repeated, unreadable or misshapen header is a malformed one.
pub(crate) fn bearer_token(headers: &HeaderMap) -> std::result::Result<&str, FailedCheck> {
    let mut values = headers.get_all(axum::http::header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Err(FailedCheck::CredentialMissing);
    };
    if values.next().is_some() {
        return Err(FailedCheck::CredentialMalformed);
    }
    let value = value
        .to_str()
        .map_err(|_| FailedCheck::CredentialMalformed)?;
    registry_platform_authcommon::parse_bearer_token(value).map_err(BearerParseError::failed_check)
}
/// The shared probe object with the member this service has always answered.
fn probe_body(shared: &str, member: &str) -> Value {
    let mut body: Value = serde_json::from_str(shared).expect("shared probe bodies are JSON");
    body[member] = json!(true);
    body
}
fn live_body() -> Value {
    probe_body(HEALTH_BODY, "live")
}
fn ready_body(posture: Option<&registry_platform_config::PostureReport>) -> Value {
    let default = registry_platform_config::PostureReport::new(crate::runtime::DEFAULT_POSTURE);
    let mut body = probe_body(READY_BODY, "ready");
    body.as_object_mut()
        .expect("readiness body is an object")
        .extend(posture.unwrap_or(&default).ready_member());
    body
}
async fn live() -> Json<Value> {
    Json(live_body())
}
async fn ready(s: HttpState, bindings: Arc<BindingReadiness>) -> Response {
    if !s.recovery_only
        && deployment::check(&s.store, &s.runtime, s.workflows.digest())
            .await
            .is_ok()
        && s.store.is_ready().await.unwrap_or(false)
        && bindings
            .check(|| s.store.check_runtime_bindings_for_readiness(&s.runtime))
            .await
    {
        (StatusCode::OK, Json(ready_body(s.runtime.posture.as_ref()))).into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"ready":false})),
        )
            .into_response()
    }
}

#[cfg(test)]
mod readiness_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    #[tokio::test]
    async fn the_health_route_answers_the_shared_status_member_and_its_own() {
        use tower::ServiceExt as _;
        let response = Router::new()
            .route(HEALTH_PATH, get(live))
            .oneshot(
                axum::http::Request::builder()
                    .uri(HEALTH_PATH)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], br#"{"live":true,"status":"ok"}"#);
    }

    #[tokio::test(start_paused = true)]
    async fn live_binding_readiness_refreshes_success_and_failure_at_the_fixed_deadline() {
        let cache = BindingReadiness::default();
        let calls = AtomicUsize::new(0);
        assert!(
            cache
                .check(|| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Ok(()))
                })
                .await
        );
        tokio::time::advance(BINDING_RECHECK_INTERVAL - Duration::from_millis(1)).await;
        assert!(
            cache
                .check(|| async { panic!("successful inspection still valid") })
                .await
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(
            !cache
                .check(|| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Err(CoordinatorError::new(
                        "live-binding-conflict",
                        "test refusal",
                    )))
                })
                .await
        );
        assert!(
            !cache
                .check(|| async { panic!("failed inspection still cached") })
                .await
        );
        tokio::time::advance(BINDING_RECHECK_INTERVAL).await;
        assert!(
            cache
                .check(|| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Ok(()))
                })
                .await
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn concurrent_readiness_probes_share_one_live_binding_inspection() {
        let cache = Arc::new(BindingReadiness::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let first = tokio::spawn({
            let (cache, calls, started, release) = (
                cache.clone(),
                calls.clone(),
                started.clone(),
                release.clone(),
            );
            async move {
                cache
                    .check(|| async {
                        calls.fetch_add(1, Ordering::SeqCst);
                        started.notify_one();
                        release.notified().await;
                        Ok(())
                    })
                    .await
            }
        });
        started.notified().await;
        let mut others = tokio::task::JoinSet::new();
        for _ in 0..7 {
            let (cache, calls) = (cache.clone(), calls.clone());
            others.spawn(async move {
                cache
                    .check(|| async {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    })
                    .await
            });
        }
        release.notify_one();
        assert!(first.await.unwrap());
        while let Some(result) = others.join_next().await {
            assert!(result.unwrap());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod problem_tests {
    use super::*;

    #[test]
    fn admission_keys_require_one_bounded_printable_header_value() {
        for key in [
            "stable-key".to_owned(),
            "key,with;punct=1".to_owned(),
            "k".repeat(256),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("idempotency-key", HeaderValue::from_str(&key).unwrap());
            assert_eq!(idempotency_key(&headers).unwrap(), key);
        }
        let long = "k".repeat(257);
        for keys in [
            vec![],
            vec![""],
            vec![long.as_str()],
            vec!["key with spaces,1"],
            vec!["tab\tkey"],
            vec!["same", "same"],
            vec!["first", "second"],
            vec!["second", "first"],
        ] {
            let mut headers = HeaderMap::new();
            for key in keys {
                headers.append("idempotency-key", HeaderValue::from_str(key).unwrap());
            }
            assert_eq!(
                idempotency_key(&headers).unwrap_err().code,
                "start-key-invalid"
            );
        }
    }

    #[test]
    fn only_credential_refusal_returns_a_bearer_challenge() {
        for (code, status, challenge) in [
            (
                "access.unauthenticated",
                StatusCode::UNAUTHORIZED,
                Some("Bearer"),
            ),
            ("access.denied", StatusCode::FORBIDDEN, None),
            ("acting-for.unsupported", StatusCode::FORBIDDEN, None),
            ("access.unavailable", StatusCode::SERVICE_UNAVAILABLE, None),
            ("call-context.invalid", StatusCode::BAD_REQUEST, None),
            ("store-unavailable", StatusCode::SERVICE_UNAVAILABLE, None),
            ("request.invalid", StatusCode::BAD_REQUEST, None),
        ] {
            let response = problem(CoordinatorError::new(code, "synthetic boundary refusal"));
            assert_eq!(response.status(), status);
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::WWW_AUTHENTICATE)
                    .map(|value| value.to_str().unwrap()),
                challenge
            );
            assert_eq!(response.headers()["cache-control"], "no-store");
        }
    }

    async fn document(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), 65_536)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn assert_problem(response: &Response, status: StatusCode) {
        assert_eq!(response.status(), status);
        assert_eq!(
            response.headers()[axum::http::header::CONTENT_TYPE],
            "application/problem+json"
        );
        assert_eq!(response.headers()["cache-control"], "no-store");
    }

    #[tokio::test]
    async fn a_refusal_answers_a_namespaced_problem_document_with_its_pinned_status() {
        let response = problem(CoordinatorError::new(
            "access.unauthenticated",
            "synthetic refusal canary",
        ));
        assert_problem(&response, StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[axum::http::header::WWW_AUTHENTICATE],
            "Bearer"
        );
        let traceparent = response.headers()["traceparent"]
            .to_str()
            .unwrap()
            .to_owned();
        let body = document(response).await;
        let members: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            members,
            ["code", "detail", "status", "title", "traceId", "type"]
        );
        assert_eq!(
            body["type"],
            "https://id.registrystack.org/problems/registry-coordinator/authentication/refused"
        );
        assert_eq!(body["code"], "authentication.refused");
        assert_eq!(body["status"], 401);
        let trace = body["traceId"].as_str().unwrap();
        assert_eq!(trace.len(), 32);
        assert!(traceparent.contains(trace));
        assert!(!body.to_string().contains("canary"));
    }

    #[test]
    fn authentication_refusal_metric_matches_mapped_http_problem() {
        let cases = [
            (
                CoordinatorError::new("access.unauthenticated", "c")
                    .failing(FailedCheck::TokenClient),
                StatusCode::FORBIDDEN,
                AuthenticationRefusal::Policy,
            ),
            (
                CoordinatorError::new("access.unauthenticated", "c")
                    .failing(FailedCheck::ActorKind),
                StatusCode::FORBIDDEN,
                AuthenticationRefusal::Policy,
            ),
            (
                CoordinatorError::new("access.denied", "c").failing(FailedCheck::Delegation),
                StatusCode::UNAUTHORIZED,
                AuthenticationRefusal::Refused,
            ),
            (
                CoordinatorError::new("access.unauthenticated", "c")
                    .failing(FailedCheck::KeySourceUnavailable),
                StatusCode::SERVICE_UNAVAILABLE,
                AuthenticationRefusal::Unavailable,
            ),
            (
                CoordinatorError::new("access.unauthenticated", "c")
                    .failing(FailedCheck::TaskGrantClaims)
                    .for_development_assertion(),
                StatusCode::UNAUTHORIZED,
                AuthenticationRefusal::Refused,
            ),
        ];
        for (error, expected_status, expected_metric) in cases {
            assert_eq!(authentication_refusal_metric(&error), Some(expected_metric));
            let response = problem(error);
            assert_eq!(response.status(), expected_status);
        }
        let context = CoordinatorError::new("call-context.invalid", "synthetic")
            .failing(FailedCheck::TokenAudience);
        assert_eq!(authentication_refusal_metric(&context), None);
        let required =
            CoordinatorError::new(crate::problem::CALL_CONTEXT_REQUIRED_PROBLEM, "synthetic")
                .failing(FailedCheck::CredentialMissing);
        assert_eq!(authentication_refusal_metric(&required), None);
        let party = CoordinatorError::new("acting-for.unsupported", "synthetic")
            .failing(FailedCheck::Operation);
        assert_eq!(authentication_refusal_metric(&party), None);
    }

    #[tokio::test]
    async fn admission_refusals_answer_403_while_anonymous_and_concealed_keep_their_status() {
        use crate::access::{AccessProfile, Authenticator};
        use base64::Engine as _;
        use jsonwebtoken::{Algorithm, EncodingKey, Header};
        use registry_platform_oidc::{
            access_token_typ_set, ActorKind, DeclaredKinds, IssuerEntry, JwksFetcher,
            JwksFetcherConfig, TokenVerifier, TokenVerifierConfig,
        };
        use std::collections::BTreeMap;

        const ISSUER: &str = "https://issuer.example.test";
        const AUDIENCE: &str = "urn:coordinator:test";
        const CLIENT: &str = "coordinator-client";
        const SUBJECT: &str = "coordinator-subject";
        const SECRET: &[u8] = b"01234567890123456789012345678901";

        let keys = Arc::new(JwksFetcher::new_static(
            serde_json::from_value(json!({"keys": [{
                "kty": "oct",
                "kid": "test",
                "alg": "HS256",
                "use": "sig",
                "k": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(SECRET),
            }]}))
            .unwrap(),
            JwksFetcherConfig::defaults(),
        ));
        let build = |declared: DeclaredKinds| {
            let verifier = TokenVerifierConfig::access_token_profile(
                ISSUER,
                vec![AUDIENCE.to_owned()],
                vec![Algorithm::HS256],
                access_token_typ_set("at+jwt"),
            )
            .with_allowed_clients(vec![CLIENT.to_owned()]);
            let entry = IssuerEntry::new(
                "main",
                TokenVerifier::new(verifier, Arc::clone(&keys)),
                declared,
            );
            let policy = AccessProfile {
                acts_as: crate::access::ActsAs::Requester,
                requester_clients: vec![CLIENT.to_owned()],
                subjects: vec![SUBJECT.to_owned()],
                required_scopes: vec!["coordinator:operate".to_owned()],
            };
            let caller_id = registry_platform_yaml::LocalId::new("caller").unwrap();
            Authenticator::new(
                vec![(entry, "scope".to_owned(), false)],
                BTreeMap::from([(caller_id.clone(), policy)]),
                BTreeMap::from([(caller_id, crate::access::ProfileGrants::default())]),
            )
            .expect("authenticator")
        };
        let sign = |overrides: Value| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut claims = json!({
                "iss": ISSUER,
                "aud": AUDIENCE,
                "sub": SUBJECT,
                "client_id": CLIENT,
                "scope": "coordinator:operate",
                "iat": now,
                "exp": now + 300,
            });
            claims
                .as_object_mut()
                .unwrap()
                .extend(overrides.as_object().unwrap().clone());
            let mut header = Header::new(Algorithm::HS256);
            header.kid = Some("test".to_owned());
            header.typ = Some("at+jwt".to_owned());
            jsonwebtoken::encode(&header, &claims, &EncodingKey::from_secret(SECRET)).unwrap()
        };

        let auth = build(DeclaredKinds::None);

        // Identity-only token -> 403 operation.not-authorized without Bearer challenge.
        let err = auth
            .authenticate(&sign(json!({"scope": "openid profile"})))
            .await
            .err()
            .unwrap();
        let response = problem(err);
        assert_problem(&response, StatusCode::FORBIDDEN);
        assert!(response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .is_none());
        assert_eq!(document(response).await["code"], "operation.not-authorized");

        // Unlisted client -> 403 operation.not-authorized without Bearer challenge.
        let err = auth
            .authenticate(&sign(json!({"client_id": "unlisted-client"})))
            .await
            .err()
            .unwrap();
        let response = problem(err);
        assert_problem(&response, StatusCode::FORBIDDEN);
        assert!(response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .is_none());
        assert_eq!(document(response).await["code"], "operation.not-authorized");

        // Kind conflict against declared issuer kind -> 403 operation.not-authorized.
        let declared_auth = build(DeclaredKinds::Issuer(ActorKind::Service));
        let err = declared_auth
            .authenticate(&sign(json!({"registry_actor_kind": "human"})))
            .await
            .err()
            .unwrap();
        let response = problem(err);
        assert_problem(&response, StatusCode::FORBIDDEN);
        assert!(response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .is_none());
        assert_eq!(document(response).await["code"], "operation.not-authorized");

        // Anonymous request still answers 401 with Bearer challenge.
        let err = bearer_token(&HeaderMap::new())
            .map_err(crate::access::unauthenticated)
            .unwrap_err();
        let response = problem(err);
        assert_problem(&response, StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[axum::http::header::WWW_AUTHENTICATE],
            "Bearer"
        );
        assert_eq!(document(response).await["code"], "authentication.refused");

        // Concealed run still answers 404 run.not-visible.
        let response = problem(CoordinatorError::new("run-absent", "synthetic"));
        assert_problem(&response, StatusCode::NOT_FOUND);
        assert!(response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .is_none());
        assert_eq!(document(response).await["code"], "run.not-visible");
    }

    #[test]
    fn every_failed_check_maps_through_refusal_class() {
        use registry_platform_authcommon::RefusalClass;
        for check in FailedCheck::ALL {
            let code = refusal_problem_for_check(check);
            let expected = match check.class() {
                RefusalClass::Credential => ProblemCode::AuthenticationRefused,
                RefusalClass::Admission => ProblemCode::OperationNotAuthorized,
                RefusalClass::Unavailable => ProblemCode::ServiceUnavailable,
            };
            assert_eq!(code, expected, "{check:?}");
        }
    }

    #[tokio::test]
    async fn internal_refusal_codes_answer_their_public_problem() {
        for (internal, status, public) in [
            ("access.denied", 403, "operation.not-authorized"),
            ("call-context.required", 400, "call-context.required"),
            ("run-absent", 404, "run.not-visible"),
            ("workflow-absent", 404, "workflow.not-served"),
            ("start-conflict", 409, "idempotency.key-reused"),
            ("store-unavailable", 503, "service.unavailable"),
            ("observation-unavailable", 503, "service.unavailable"),
            ("reminder-unanswered", 503, "service.unavailable"),
            ("reminder-uncertain", 409, "mutation.uncertain"),
            ("reminder-refused", 409, "reconcile.refused"),
            ("reminder-open", 409, "reconcile.refused"),
            ("handover-closed", 409, "reconcile.refused"),
            ("handover-call-uncertain", 409, "reconcile.refused"),
            ("handover-reminder-uncertain", 409, "reconcile.refused"),
            (
                "request.content-type-invalid",
                415,
                "request.unsupported-media-type",
            ),
            ("list-limit-invalid", 400, "request.limit-out-of-range"),
            ("definition.cycle", 409, "definition.refused"),
            ("status-unavailable", 500, "runtime.failure"),
        ] {
            let response = problem(CoordinatorError::new(internal, "synthetic"));
            assert_problem(&response, StatusCode::from_u16(status).unwrap());
            assert!(response
                .headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .is_none());
            let unavailable = status == 503;
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::RETRY_AFTER)
                    .is_some(),
                unavailable,
                "{internal}"
            );
            let body = document(response).await;
            assert_eq!(body["code"], public, "{internal}");
            assert_eq!(body["status"], status, "{internal}");
            assert!(!body.to_string().contains("synthetic"), "{internal}");
            if internal == "observation-unavailable" {
                // Reminder lookups and source confirmations share this answer.
                let detail = body["detail"].as_str().unwrap();
                assert!(detail.contains("owning service") && detail.contains("original receipt"));
                assert!(!detail.contains("Messaging") && !detail.contains("reminder"));
            }
            if internal == "reminder-uncertain" {
                let detail = body["detail"].as_str().unwrap();
                assert!(detail.contains("Messaging") && detail.contains("reminder"));
                assert!(!detail.contains("cancel"));
            }
            for (code, named) in [
                ("handover-call-uncertain", "uncertain set to true"),
                ("handover-reminder-uncertain", "reconcile-reminder"),
                ("handover-closed", "already closed"),
            ] {
                assert!(internal != code || body["detail"].as_str().unwrap().contains(named));
            }
            if internal == "reminder-refused" {
                let detail = body["detail"].as_str().unwrap();
                assert!(detail.contains("step") && detail.contains("visit"));
                assert!(!detail.contains("held mutation"));
            }
        }
    }

    #[tokio::test]
    async fn an_unmapped_internal_code_answers_a_runtime_failure() {
        // A binding, not a literal, so the source scan in `problem` does not
        // read this synthetic code as one the crate raises.
        let unmapped = "synthetic-unmapped";
        let response = problem(CoordinatorError::new(unmapped, "canary"));
        assert_problem(&response, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(document(response).await["code"], "runtime.failure");
    }

    #[tokio::test]
    async fn each_framework_rejection_class_answers_its_request_problem() {
        for (status, code) in [
            (StatusCode::BAD_REQUEST, "request.invalid"),
            (StatusCode::PAYLOAD_TOO_LARGE, "request.body-too-large"),
            (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "request.unsupported-media-type",
            ),
            (StatusCode::UNPROCESSABLE_ENTITY, "request.unprocessable"),
        ] {
            let rejected = (status, "axum's own text").into_response();
            let normalized = normalize_framework_rejection(rejected, framework_rejection_problem);
            assert_eq!(normalized.status(), status);
            assert_eq!(
                normalized.headers()[axum::http::header::CONTENT_TYPE],
                "application/problem+json"
            );
            let bytes = axum::body::to_bytes(normalized.into_body(), 65_536)
                .await
                .unwrap();
            let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(document["code"], code);
        }
        let kept = normalize_framework_rejection(
            (StatusCode::NOT_FOUND, "kept").into_response(),
            framework_rejection_problem,
        );
        assert_eq!(kept.status(), StatusCode::NOT_FOUND);
        assert_ne!(
            kept.headers()[axum::http::header::CONTENT_TYPE],
            "application/problem+json"
        );
    }

    #[tokio::test]
    async fn request_edge_rejections_answer_problem_documents_under_the_request_trace() {
        use tower::ServiceExt as _;
        let app = || {
            http_edge(
                Router::new().route(
                    "/v1/echo",
                    post(|body: BoundedBody| async move {
                        answer(request_body::<Value>(body).map(|_| json!({})))
                    }),
                ),
                Router::new(),
                Arc::new(RefusalRecorder::new("coordinator").unwrap()),
                registry_platform_config::Posture::Production,
                false,
            )
        };
        let traceparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        for (method, uri, length, status, code) in [
            ("GET", "/v1/absent", None, 404, "request.not-found"),
            ("GET", "/v1/echo", None, 405, "request.method-not-allowed"),
            (
                "POST",
                "/v1/echo",
                Some(65_537),
                413,
                "request.body-too-large",
            ),
        ] {
            let mut request = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header("traceparent", traceparent);
            let body = match length {
                Some(length) => {
                    request = request.header("content-type", "application/json");
                    axum::body::Body::from(vec![b' '; length])
                }
                None => axum::body::Body::empty(),
            };
            let response = app().oneshot(request.body(body).unwrap()).await.unwrap();
            assert_problem(&response, StatusCode::from_u16(status).unwrap());
            assert!(response.headers()["traceparent"]
                .to_str()
                .unwrap()
                .contains("0af7651916cd43dd8448eb211c80319c"));
            let body = document(response).await;
            assert_eq!(body["code"], code, "{method} {uri}");
            assert_eq!(body["status"], status);
            assert_eq!(body["traceId"], "0af7651916cd43dd8448eb211c80319c");
        }
    }

    #[tokio::test]
    async fn the_signed_event_route_alone_accepts_bodies_up_to_the_signable_bound() {
        use tower::ServiceExt as _;
        let app = || {
            http_edge(
                Router::new().route(
                    "/v1/echo",
                    post(|body: axum::body::Bytes| async move { body.len().to_string() }),
                ),
                Router::new().route(
                    "/v1/events/{workflow}/{trigger}",
                    post(|body: axum::body::Bytes| async move { body.len().to_string() }),
                ),
                Arc::new(RefusalRecorder::new("coordinator").unwrap()),
                registry_platform_config::Posture::Production,
                false,
            )
        };
        let signable = crate::event_trigger::MAXIMUM_EVENT_BYTES;
        for (uri, length, status) in [
            ("/v1/echo", 131_072, StatusCode::OK),
            ("/v1/echo", 131_073, StatusCode::PAYLOAD_TOO_LARGE),
            ("/v1/events/workflow/trigger", signable, StatusCode::OK),
            (
                "/v1/events/workflow/trigger",
                signable + 1,
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ] {
            let request = axum::http::Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(vec![b' '; length]))
                .unwrap();
            let response = app().oneshot(request).await.unwrap();
            assert_eq!(response.status(), status, "{uri} {length}");
            if status == StatusCode::PAYLOAD_TOO_LARGE {
                assert_eq!(document(response).await["code"], "request.body-too-large");
            }
        }
    }

    #[test]
    fn openapi_documents_challenges_only_on_authenticated_route_401s() {
        let document = openapi();
        for operation in document["paths"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|path| path.as_object().unwrap().values())
        {
            if operation.get("security").is_some() {
                let security = &operation["security"][0];
                let challenge = if security.get("eventSource").is_some()
                    || security.get("reviewCompletion").is_some()
                {
                    "Registry-Signature scheme=\"standard-webhooks\", version=\"v1\""
                } else {
                    "Bearer"
                };
                assert_eq!(
                    operation["responses"]["401"]["headers"]["WWW-Authenticate"]["schema"]["const"],
                    challenge
                );
                for status in ["400", "403", "404", "503"] {
                    assert!(operation["responses"][status]["headers"]
                        .get("WWW-Authenticate")
                        .is_none());
                }
            }
        }
    }

    fn operations(document: &Value) -> impl Iterator<Item = (&String, &Value)> {
        document["paths"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|path| path.as_object().unwrap().iter())
    }

    #[tokio::test]
    async fn development_marks_probe_and_fallback_without_loopback_hsts() {
        use tower::ServiceExt as _;
        let app = http_edge(
            Router::new().route(HEALTH_PATH, get(live)),
            Router::new(),
            Arc::new(RefusalRecorder::new("coordinator").unwrap()),
            registry_platform_config::Posture::Development,
            true,
        );
        for (path, status) in [
            (HEALTH_PATH, StatusCode::OK),
            ("/unknown", StatusCode::NOT_FOUND),
        ] {
            let response = app
                .clone()
                .oneshot(
                    axum::http::Request::get(path)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()["registry-posture"], "development");
            assert!(!response.headers().contains_key("strict-transport-security"));
        }
    }

    #[tokio::test]
    async fn hsts_is_omitted_only_in_development_on_loopback() {
        use registry_platform_config::Posture;
        use tower::ServiceExt as _;

        for (posture, loopback, expected) in [
            (Posture::Production, true, true),
            (Posture::Development, true, false),
            (Posture::Development, false, true),
        ] {
            let app = http_edge(
                Router::new().route(HEALTH_PATH, get(live)),
                Router::new(),
                Arc::new(RefusalRecorder::new("coordinator").unwrap()),
                posture,
                loopback,
            );
            let response = app
                .oneshot(
                    axum::http::Request::get(HEALTH_PATH)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.headers().contains_key("strict-transport-security"),
                expected,
                "{posture:?}, loopback={loopback}"
            );
        }
    }

    #[test]
    fn probe_bodies_keep_their_own_member_and_add_the_shared_status() {
        assert_eq!(live_body(), json!({"live":true,"status":"ok"}));
        assert_eq!(
            ready_body(None),
            json!({"ready":true,"status":"ready","posture":"production","developmentSettings":[]})
        );
    }

    #[test]
    fn probe_routes_use_the_shared_paths() {
        let document = openapi();
        for (path, key, word) in [
            (registry_platform_httputil::probe::HEALTH_PATH, "live", "ok"),
            (
                registry_platform_httputil::probe::READY_PATH,
                "ready",
                "ready",
            ),
        ] {
            let schema = &document["paths"][path]["get"]["responses"]["200"]["content"]
                ["application/json"]["schema"];
            let required = if path == READY_PATH {
                json!([key, "status", "posture", "developmentSettings"])
            } else {
                json!([key, "status"])
            };
            assert_eq!(schema["required"], required, "{path}");
            assert_eq!(schema["properties"][key]["type"], "boolean", "{path}");
            assert_eq!(schema["properties"]["status"]["const"], word, "{path}");
        }
    }

    #[test]
    fn openapi_uses_explicit_path_identifier_names() {
        let document = openapi();
        let operations: [(&str, &str, &str, &[&str]); 15] = [
            (
                "/v1/runs/{runId}/resolve-late-decision",
                "post",
                "resolveLateDecision",
                &["runId"],
            ),
            (
                "/v1/runs/{runId}/accept-late-decision",
                "post",
                "acceptLateDecision",
                &["runId"],
            ),
            (
                "/v1/runs/{runId}/resolve-follow-up",
                "post",
                "resolveFollowUp",
                &["runId"],
            ),
            (
                "/v1/runs/{runId}/confirm-follow-up",
                "post",
                "confirmFollowUp",
                &["runId"],
            ),
            (
                "/v1/runs/{runId}/reconcile-reminder",
                "post",
                "reconcileReminder",
                &["runId"],
            ),
            (
                "/v1/runs/{runId}/settle-reminder",
                "post",
                "settleReminder",
                &["runId"],
            ),
            (
                "/v1/workflows/{workflowId}",
                "get",
                "workflowContract",
                &["workflowId"],
            ),
            ("/v1/runs/{runId}", "get", "runStatus", &["runId"]),
            (
                "/v1/runs/{runId}/collection-checkout",
                "post",
                "collectionCheckout",
                &["runId"],
            ),
            ("/v1/runs/{runId}/inspect", "get", "inspectRun", &["runId"]),
            ("/v1/runs/{runId}/check", "post", "checkNow", &["runId"]),
            (
                "/v1/runs/{runId}/retry-same",
                "post",
                "retrySame",
                &["runId"],
            ),
            ("/v1/runs/{runId}/cancel", "post", "cancelRun", &["runId"]),
            (
                "/v1/runs/{runId}/reconcile",
                "post",
                "reconcileRun",
                &["runId"],
            ),
            (
                "/v1/events/{workflowId}/{triggerId}",
                "post",
                "admitEvent",
                &["workflowId", "triggerId"],
            ),
        ];
        for (path, method, id, expected_names) in operations {
            let operation = &document["paths"][path][method];
            assert_eq!(operation["operationId"], id, "{method} {path}");
            let parameters = operation["parameters"].as_array().unwrap();
            let names: Vec<_> = parameters
                .iter()
                .filter(|parameter| parameter["in"] == "path")
                .map(|parameter| {
                    assert_eq!(parameter["required"], true, "{method} {path}");
                    parameter["name"].as_str().unwrap()
                })
                .collect();
            assert_eq!(names.as_slice(), expected_names, "{method} {path}");
        }
    }

    #[test]
    fn openapi_summarizes_every_operation_once() {
        let document = openapi();
        let mut seen = std::collections::BTreeSet::new();
        for (_, operation) in operations(&document) {
            let id = operation["operationId"].as_str().unwrap();
            let summary = operation["summary"].as_str().unwrap_or_default();
            assert!(!summary.is_empty(), "{id} has no summary");
            assert!(seen.insert(summary.to_owned()), "{id} repeats {summary}");
        }
    }

    #[test]
    fn openapi_handover_and_reminder_include_the_execution_fences() {
        let document = openapi();
        for action in [
            "resolve-follow-up",
            "confirm-follow-up",
            "reconcile-reminder",
            "settle-reminder",
            "accept-late-decision",
            "resolve-late-decision",
        ] {
            let path = format!("/v1/runs/{{runId}}/{action}");
            let codes = document["paths"][path]["post"]["responses"]["409"]["content"]
                ["application/problem+json"]["schema"]["allOf"][1]["properties"]["code"]["enum"]
                .as_array()
                .unwrap();
            if matches!(action, "reconcile-reminder" | "settle-reminder") {
                assert!(codes
                    .iter()
                    .any(|code| code == ProblemCode::ReconcileRaced.code()));
                assert!(codes
                    .iter()
                    .any(|code| code == ProblemCode::MutationUncertain.code()));
            }
            for problem in [
                ProblemCode::ExecutionHeld,
                ProblemCode::DeploymentActivationChanged,
            ] {
                assert!(
                    codes.iter().any(|code| code == problem.code()),
                    "{action} omits {}",
                    problem.code()
                );
            }
        }
    }

    #[test]
    fn openapi_answers_every_refusal_with_problems_of_its_own_status() {
        let document = openapi();
        let mut acting_for_refusals = Vec::new();
        let mut context_required = Vec::new();
        for (_, operation) in operations(&document) {
            let id = operation["operationId"].as_str().unwrap();
            let bad_request = &operation["responses"]["400"]["content"]["application/problem+json"]
                ["schema"]["allOf"][1]["properties"]["code"]["enum"];
            assert_eq!(
                bad_request
                    .as_array()
                    .is_some_and(|codes| codes.iter().any(|code| code == "call-context.invalid")),
                operation["security"] == json!([{"bearer": []}]),
                "{id}"
            );
            let forbidden = &operation["responses"]["403"]["content"]["application/problem+json"]
                ["schema"]["allOf"][1]["properties"]["code"]["enum"];
            assert_eq!(
                forbidden
                    .as_array()
                    .is_some_and(|codes| codes.iter().any(|code| code == "acting-for.unsupported")),
                operation["security"] == json!([{"bearer": []}]),
                "{id}"
            );
            for (status, response) in operation["responses"].as_object().unwrap() {
                if status.starts_with('2') || ["live", "ready"].contains(&id) && status == "503" {
                    continue;
                }
                let schema = &response["content"]["application/problem+json"]["schema"];
                let expected = "#/components/schemas/Problem";
                assert_eq!(schema["allOf"][0]["$ref"], expected, "{id} {status}");
                let codes = schema["allOf"][1]["properties"]["code"]["enum"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{id} {status}"));
                assert!(!codes.is_empty(), "{id} {status}");
                for code in codes {
                    let problem = ProblemCode::from_code(code.as_str().unwrap()).unwrap();
                    assert_eq!(problem.http_status().to_string(), *status, "{id} {code}");
                    if code == "request.acting-for-invalid" {
                        acting_for_refusals.push((id, status.as_str()));
                    }
                    if code == "call-context.required" {
                        context_required.push((id, status.as_str()));
                    }
                }
                if status == "503" {
                    assert_eq!(
                        response["headers"]["Retry-After"]["schema"]["minimum"], 1,
                        "{id}"
                    );
                }
            }
        }
        assert_eq!(
            document["paths"]["/v1/runs"]["post"]["operationId"],
            "startRun"
        );
        assert_eq!(acting_for_refusals, [("startRun", "400")]);
        assert_eq!(context_required, [("startRun", "400")]);
    }

    #[test]
    fn retry_same_requires_named_request_fields() {
        let decode = |body: Value| request_body::<RetrySame>(Ok(Bytes::from(body.to_string())));
        let expected = json!({"step": "notify", "generation": 2});
        let body = json!({"reasonCode": "receiver-recovered", "operatorReference": "OPS-31"});
        let parsed = decode(body).unwrap();
        assert_eq!(parsed.operator_reference.as_deref(), Some("OPS-31"));
        assert!(parsed.expected.is_none());
        for reference in [Value::Null, json!("OPS-31")] {
            for positional in [
                json!(["receiver-recovered", reference]),
                json!(["receiver-recovered", reference, expected]),
            ] {
                assert!(decode(positional.clone()).is_err(), "{positional}");
            }
        }
    }

    #[test]
    fn retry_confirmation_requires_an_object_when_present() {
        let decode = |body: Value| request_body::<RetrySame>(Ok(Bytes::from(body.to_string())));
        let mut body = json!({"reasonCode": "receiver-recovered"});
        assert!(decode(body.clone()).unwrap().expected.is_none());
        body["expected"] = json!({"step": "notify", "generation": 2});
        let expected = decode(body.clone()).unwrap().expected.unwrap();
        assert_eq!(expected.step, "notify");
        assert_eq!(expected.generation, 2);
        assert_eq!(expected.code, None);
        body["expected"] = json!({"step": "notify", "generation": 2, "code": "caller-changed"});
        let expected = decode(body.clone()).unwrap().expected.unwrap();
        assert_eq!(expected.code.as_deref(), Some("caller-changed"));
        for invalid in [
            json!(["notify", 2]),
            Value::Null,
            json!({"step": "notify"}),
            json!({"generation": 2}),
            json!({"code": "caller-changed"}),
            json!({"step": "notify", "generation": 2, "code": null}),
            json!({"step": "notify", "generation": 2, "code": ""}),
            json!({"step": "notify", "generation": 2, "code": "has space"}),
        ] {
            body["expected"] = invalid;
            assert!(decode(body.clone()).is_err(), "{body}");
        }
    }

    #[test]
    fn a_cancel_confirmation_names_every_field() {
        let decode = |body: Value| request_body::<CancelRun>(Ok(Bytes::from(body.to_string())));
        let mut body = json!({"reasonCode": "request-withdrawn", "operatorReference": "OPS-31"});
        let parsed = decode(body.clone()).unwrap();
        assert_eq!(parsed.operator_reference.as_deref(), Some("OPS-31"));
        assert!(parsed.expected.is_none());
        body["expected"] = json!({"step": "notify", "generation": 2, "held": false});
        let expected = decode(body.clone()).unwrap().expected.unwrap();
        assert_eq!((expected.step.as_str(), expected.generation), ("notify", 2));
        assert!(!expected.held && expected.checked.is_none());
        body["expected"]["checked"] = json!("payment-provider");
        // `retry-same` sets the attempt to zero until the command goes out.
        body["expected"]["attempt"] = json!(0);
        let expected = decode(body.clone()).unwrap().expected.unwrap();
        assert_eq!(
            expected.checked,
            Some(crate::store::Checked::PaymentProvider)
        );
        assert_eq!(expected.attempt, Some(0));
        for invalid in [
            Value::Null,
            json!(["notify", 2, false]),
            json!({"step": "notify", "generation": 2}),
            json!({"step": "notify", "held": false}),
            json!({"generation": 2, "held": false}),
            json!({"step": "notify", "generation": 0, "held": false}),
            json!({"step": "has space", "generation": 2, "held": false}),
            json!({"step": "notify", "generation": 2, "held": false, "more": 1}),
            json!({"step": "notify", "generation": 2, "held": false, "attempt": 1, "checked": null}),
            json!({"step": "notify", "generation": 2, "held": false, "attempt": 1, "checked": "nobody"}),
            json!({"step": "notify", "generation": 2, "held": false, "checked": "receiver"}),
            json!({"step": "notify", "generation": 2, "held": false, "attempt": 1}),
            json!({"step": "notify", "generation": 2, "held": false, "attempt": null, "checked": "receiver"}),
            json!({"step": "notify", "generation": 2, "held": false, "attempt": -1, "checked": "receiver"}),
        ] {
            body["expected"] = invalid;
            assert!(decode(body.clone()).is_err(), "{body}");
        }
        assert!(decode(json!(["request-withdrawn", "OPS-31"])).is_err());
    }

    #[test]
    fn openapi_names_every_served_route() {
        let refusals = Arc::new(RefusalRecorder::new("coordinator").unwrap());
        registry_platform_testing::assert_routes_match_openapi(
            &unbound_router(
                refusals,
                registry_platform_config::Posture::Production,
                false,
            ),
            &openapi(),
        );
    }

    #[test]
    fn openapi_problem_schema_is_the_closed_vocabulary() {
        let document = openapi();
        let schema = &document["components"]["schemas"]["Problem"];
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["required"],
            json!(["type", "title", "status", "detail", "code", "traceId"])
        );
        let codes: Vec<&str> = ProblemCode::ALL.iter().map(|p| p.code()).collect();
        let types: Vec<String> = codes.iter().map(|code| type_uri(code)).collect();
        assert_eq!(schema["properties"]["code"]["enum"], json!(codes));
        assert_eq!(schema["properties"]["type"]["enum"], json!(types));
    }

    #[test]
    fn openapi_limits_the_optional_confirmation_to_retry_same_and_cancel() {
        let doc = openapi();
        let schemas = &doc["components"]["schemas"];
        let recovery = &schemas["RunInspection"]["properties"]["recovery"];
        assert_eq!(recovery["properties"]["retryAuthorized"]["type"], "boolean");
        // Clients can still inspect older servers without proof of retry authority.
        assert_eq!(recovery["required"], json!(["retryAllowed"]));
        let request = &doc["paths"]["/v1/runs/{runId}/retry-same"]["post"]["requestBody"];
        assert_eq!(
            request["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/RetrySame"
        );
        let retry = &schemas["RetrySame"];
        assert_eq!(retry["required"], json!(["reasonCode"]));
        assert_eq!(
            retry["properties"]["expected"]["required"],
            json!(["step", "generation"])
        );
        let request = &doc["paths"]["/v1/runs/{runId}/cancel"]["post"]["requestBody"];
        assert_eq!(
            request["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/CancelRun"
        );
        let cancel = &schemas["CancelRun"];
        assert_eq!(cancel["required"], json!(["reasonCode"]));
        assert_eq!(
            cancel["properties"]["expected"]["required"],
            json!(["step", "generation", "held"])
        );
        assert_eq!(
            cancel["properties"]["expected"]["properties"]["checked"]["enum"],
            json!([
                crate::store::Checked::Receiver.as_str(),
                crate::store::Checked::PaymentProvider.as_str()
            ])
        );
        assert_eq!(
            cancel["properties"]["expected"]["dependentRequired"],
            json!({"checked": ["attempt"], "attempt": ["checked"]})
        );
        assert!(schemas["Reason"]["properties"].get("expected").is_none());
    }

    #[test]
    fn openapi_run_states_match_the_runtime_filter() {
        let document = openapi();
        let response = &document["components"]["schemas"]["RunStatus"]["properties"]["state"];
        let filter = document["paths"]["/v1/runs"]["get"]["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .find(|parameter| parameter["name"] == "state")
            .unwrap();
        assert_eq!(response, &filter["schema"]);
        let states = response["enum"].as_array().unwrap();
        assert_eq!(states.len(), 8);
        for value in states {
            let state: RunListState = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(&serde_json::to_value(state).unwrap(), value);
        }
    }

    #[test]
    fn openapi_run_status_documents_every_member_the_runtime_serializes() {
        let document = openapi();
        let schema = &document["components"]["schemas"]["RunStatus"];
        let at = chrono::Utc::now();
        let status = serde_json::to_value(RunStatus {
            run_id: Uuid::nil(),
            workflow: "workflow".into(),
            workflow_label: Some("Permit application".into()),
            case_reference: Some(crate::case_reference::CaseReference {
                label: "Application number".into(),
                value: CaseReferenceValue::parse("AP-17"),
            }),
            workflow_revision: "sha256:revision".into(),
            binding_digest: "sha256:binding".into(),
            step: "review".into(),
            step_label: Some("Review the request".into()),
            state: "running".into(),
            outcome: None,
            output: None,
            failure_code: None,
            failure_path: None,
            admitted_at: at,
            deadline_at: at,
            next_due_at: None,
            uncertain: false,
            restore_review_required: false,
            cancel_requested: false,
            authored_cancel_requested: false,
            office: Some("permits".into()),
            office_label: Some("Permit office".into()),
            revision_finding: Some("revision-unrecognized".into()),
            follow_up_resolved_by: Some(crate::store::ResolvedBy::Person),
            follow_up_recorded_at: Some(at),
            stopped_at: Some(at),
        })
        .unwrap();
        let serialized: std::collections::BTreeSet<&String> =
            status.as_object().unwrap().keys().collect();
        let documented: std::collections::BTreeSet<&String> =
            schema["properties"].as_object().unwrap().keys().collect();
        assert_eq!(serialized, documented);
        assert_eq!(status["stepLabel"], "Review the request");
        assert_eq!(
            schema["properties"]["stepLabel"]["type"],
            json!(["string", "null"])
        );
        assert!(!schema["required"]
            .as_array()
            .unwrap()
            .contains(&json!("stepLabel")));
    }

    #[test]
    fn openapi_counts_and_history_document_every_member_the_runtime_serializes() {
        fn check(schemas: &Value, schema: &Value, answer: &Value) {
            if let Some(name) = schema["$ref"].as_str() {
                return check(schemas, &schemas[name.rsplit('/').next().unwrap()], answer);
            }
            if let Some(items) = answer.as_array() {
                for item in items {
                    check(schemas, &schema["items"], item);
                }
            }
            if let Some(members) = answer.as_object() {
                let documented = schema["properties"].as_object().unwrap();
                let required: std::collections::BTreeSet<&str> = schema["required"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|name| name.as_str().unwrap())
                    .collect();
                assert_eq!(
                    members.keys().collect::<Vec<_>>(),
                    documented.keys().collect::<Vec<_>>()
                );
                assert!(members.keys().all(|name| ["nextCursor", "resultLabel"]
                    .contains(&name.as_str())
                    || required.contains(name.as_str())));
                for (name, value) in members {
                    check(schemas, &documented[name], value);
                }
            }
        }
        let document = openapi();
        let schemas = &document["components"]["schemas"];
        let answer = serde_json::to_value(crate::store::RunCounts::example()).unwrap();
        assert_eq!(answer["groups"].as_array().unwrap().len(), 1);
        assert_eq!(answer["officeWork"].as_array().unwrap().len(), 1);
        assert_eq!(answer["ranOut"]["steps"].as_array().unwrap().len(), 1);
        check(schemas, &schemas["RunCounts"], &answer);
        assert_eq!(
            schemas["RunCounts"]["properties"]["groups"]["maxItems"],
            1000
        );
        let answer = serde_json::to_value(crate::store::RunHistory::example()).unwrap();
        assert_eq!(answer["items"].as_array().unwrap().len(), 1);
        check(schemas, &schemas["RunHistory"], &answer);
        for kind in crate::store::HISTORY_KINDS {
            let documented = &schemas["HistoryEntry"]["properties"]["kind"]["description"];
            assert!(documented.as_str().unwrap().contains(kind), "{kind}");
        }
    }

    #[test]
    fn openapi_lists_every_receipt_check_answer_and_says_that_it_permits_nothing() {
        use crate::protocol::ReceiptCheckResult::{
            Confirmed, NotConfirmed, StillUnknown, Unavailable,
        };
        let document = openapi();
        let check =
            &document["components"]["schemas"]["RunInspection"]["properties"]["receiptCheck"];
        assert_eq!(
            check["properties"]["result"]["enum"],
            json!([Confirmed, NotConfirmed, StillUnknown, Unavailable])
        );
        let rule = check["description"].as_str().unwrap();
        for word in ["never permits", "retryAllowed", "retryAuthorized"] {
            assert!(rule.contains(word), "{rule}");
        }
    }

    #[test]
    fn openapi_requires_coherent_terminal_and_recovery_evidence() {
        let document = openapi();
        let status = &document["components"]["schemas"]["RunStatus"];
        assert_eq!(
            status["allOf"],
            json!([
                {
                    "if": {"required": ["state"], "properties": {"state": {"const": "finished"}}},
                    "then": {"required": ["outcome"], "properties": {"outcome": {"type": "string"}}}
                },
                {
                    "if": {"required": ["output"], "properties": {"output": {"not": {"type": "null"}}}},
                    "then": {"required": ["outcome"], "properties": {"outcome": {"type": "string"}}}
                },
                {
                    "if": {"required": ["outcome"], "properties": {"outcome": {"type": "string"}}},
                    "then": {"anyOf": [
                        {"required": ["state"], "properties": {"state": {"const": "finished"}}},
                        {"required": ["state", "restoreReviewRequired"], "properties": {
                            "state": {"const": "attention"},
                            "restoreReviewRequired": {"const": true}
                        }}
                    ]}
                }
            ])
        );
        let recovery =
            &document["components"]["schemas"]["RunInspection"]["properties"]["recovery"];
        assert_eq!(
            recovery["properties"]["reason"]["enum"],
            json!([
                "not-recoverable",
                "deadline-reached",
                "receipt-expired",
                "binding-changed",
                "other-binding-live",
                "snapshot-incompatible",
                "cancelled",
                "restore-hold",
                "restore-review-required",
                "payload-erased",
                "evaluation-uncertain",
                "mutation-uncertain",
                null
            ])
        );
        assert_eq!(
            recovery["allOf"],
            json!([{
                "if": {"required": ["retryAllowed"], "properties": {"retryAllowed": {"const": true}}},
                "then": {"properties": {"reason": {"type": "null"}, "nextAction": false}},
                "else": {"required": ["reason"], "properties": {"reason": {"type": "string"}}}
            }])
        );
    }

    #[test]
    fn every_problem_an_operation_can_answer_is_documented_on_one() {
        let document = openapi();
        let documented: std::collections::BTreeSet<ProblemCode> = operations(&document)
            .flat_map(|(_, operation)| operation["responses"].as_object().unwrap().values())
            .filter_map(|response| {
                response["content"]["application/problem+json"]["schema"]["allOf"][1]["properties"]
                    ["code"]["enum"]
                    .as_array()
            })
            .flatten()
            .map(|code| ProblemCode::from_code(code.as_str().unwrap()).unwrap())
            .collect();
        // An unrouted path belongs to no operation, and every handler takes
        // its own extractor rejections, so neither edge problem is listed.
        let unlisted = [
            ProblemCode::RequestNotFound,
            ProblemCode::RequestUnprocessable,
        ];
        for problem in ProblemCode::ALL {
            assert_eq!(
                documented.contains(problem),
                !unlisted.contains(problem),
                "{}",
                problem.code()
            );
        }
    }

    #[test]
    fn openapi_documents_retention_dry_run_and_preview_response() {
        let document = openapi();
        let operation = &document["paths"]["/v1/retention"]["post"];
        assert_eq!(operation["operationId"], "retainTerminal");
        assert_eq!(operation["security"], json!([{"bearer": []}]));
        assert_eq!(
            operation["requestBody"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/Retention"
        );
        assert_eq!(
            operation["responses"]["400"]["content"]["application/problem+json"]["schema"]["allOf"]
                [1]["properties"]["code"]["enum"],
            json!([
                "call-context.invalid",
                "request.invalid",
                "request.retention-invalid"
            ])
        );

        let request_schema = &document["components"]["schemas"]["Retention"];
        assert_eq!(request_schema["additionalProperties"], false);
        assert_eq!(request_schema["required"], json!(["before", "limit"]));
        let dry_run = &request_schema["properties"]["dryRun"];
        assert_eq!(dry_run["type"], "boolean");
        assert_eq!(dry_run["default"], false);
        let dry_run_description = dry_run["description"]
            .as_str()
            .expect("Retention.dryRun has a description");
        assert!(
            dry_run_description
                .to_ascii_lowercase()
                .contains("snapshot"),
            "Retention.dryRun should describe snapshot count: {dry_run_description}"
        );
        assert!(
            dry_run_description.to_ascii_lowercase().contains("differ"),
            "Retention.dryRun should describe possible later difference: {dry_run_description}"
        );
        assert!(!dry_run_description.contains('\u{2014}'));
        assert!(!dry_run_description.contains(';'));

        let erased_schema = &document["components"]["schemas"]["Erased"];
        assert_eq!(erased_schema["type"], "object");
        assert_eq!(erased_schema["additionalProperties"], false);
        assert_eq!(erased_schema["required"], json!(["erased"]));
        assert_eq!(
            erased_schema["properties"]["erased"],
            json!({"type": "integer", "minimum": 0})
        );

        let preview_schema = &document["components"]["schemas"]["RetentionPreview"];
        assert_eq!(preview_schema["type"], "object");
        assert_eq!(preview_schema["additionalProperties"], false);
        assert_eq!(preview_schema["required"], json!(["dryRun", "eligible"]));
        assert_eq!(preview_schema["properties"]["dryRun"]["const"], true);
        assert_eq!(preview_schema["properties"]["eligible"]["type"], "integer");
        assert_eq!(preview_schema["properties"]["eligible"]["minimum"], 0);
        let preview_description = preview_schema["description"]
            .as_str()
            .expect("RetentionPreview has a description");
        assert!(
            preview_description
                .to_ascii_lowercase()
                .contains("snapshot"),
            "RetentionPreview should describe snapshot count: {preview_description}"
        );
        assert!(
            preview_description.to_ascii_lowercase().contains("differ"),
            "RetentionPreview should describe possible later difference: {preview_description}"
        );
        assert!(!preview_description.contains('\u{2014}'));
        assert!(!preview_description.contains(';'));

        let compile = |pointer: &str| {
            let mut root = document.clone();
            root.as_object_mut()
                .unwrap()
                .insert("$ref".to_owned(), json!(pointer));
            jsonschema::JSONSchema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .compile(&root)
                .unwrap_or_else(|error| panic!("compile {pointer}: {error}"))
        };

        let request_validator =
            compile("#/paths/~1v1~1retention/post/requestBody/content/application~1json/schema");
        for (case, payload) in [
            (
                "omitted-dry-run",
                json!({"before": "2026-07-01T00:00:00Z", "limit": 10}),
            ),
            (
                "dry-run-false",
                json!({"before": "2026-07-01T00:00:00Z", "limit": 10, "dryRun": false}),
            ),
            (
                "dry-run-true",
                json!({"before": "2026-07-01T00:00:00Z", "limit": 10, "dryRun": true}),
            ),
        ] {
            assert!(
                request_validator.is_valid(&payload),
                "{case} should satisfy Retention request schema: {payload}"
            );
        }
        for (case, payload) in [
            (
                "dry-run-null",
                json!({"before": "2026-07-01T00:00:00Z", "limit": 10, "dryRun": null}),
            ),
            (
                "dry-run-string",
                json!({"before": "2026-07-01T00:00:00Z", "limit": 10, "dryRun": "true"}),
            ),
            (
                "dry-run-int",
                json!({"before": "2026-07-01T00:00:00Z", "limit": 10, "dryRun": 1}),
            ),
            (
                "unknown-field",
                json!({"before": "2026-07-01T00:00:00Z", "limit": 10, "extra": true}),
            ),
        ] {
            assert!(
                !request_validator.is_valid(&payload),
                "{case} must be rejected by Retention request schema: {payload}"
            );
        }

        let response_validator =
            compile("#/paths/~1v1~1retention/post/responses/200/content/application~1json/schema");
        for (case, payload) in [
            ("erased-zero", json!({"erased": 0})),
            ("erased-positive", json!({"erased": 4})),
            ("preview-zero", json!({"dryRun": true, "eligible": 0})),
            ("preview-positive", json!({"dryRun": true, "eligible": 4})),
        ] {
            assert!(
                response_validator.is_valid(&payload),
                "{case} should satisfy retainTerminal 200 schema: {payload}"
            );
        }
        for (case, payload) in [
            (
                "mixed-both-positive",
                json!({"dryRun": true, "eligible": 2, "erased": 2}),
            ),
            (
                "mixed-both-zero",
                json!({"dryRun": true, "eligible": 0, "erased": 0}),
            ),
            (
                "mixed-preview-with-bad-erased",
                json!({"dryRun": true, "eligible": 2, "erased": "bad"}),
            ),
            (
                "mixed-dry-run-true-erased",
                json!({"dryRun": true, "erased": 2}),
            ),
            (
                "mixed-dry-run-false-erased",
                json!({"dryRun": false, "erased": 2}),
            ),
            ("mixed-eligible-erased", json!({"eligible": 2, "erased": 2})),
            (
                "preview-dry-run-false",
                json!({"dryRun": false, "eligible": 2}),
            ),
            (
                "preview-dry-run-string",
                json!({"dryRun": "true", "eligible": 2}),
            ),
            ("preview-missing-eligible", json!({"dryRun": true})),
            ("preview-missing-dry-run", json!({"eligible": 2})),
            (
                "preview-negative-eligible",
                json!({"dryRun": true, "eligible": -1}),
            ),
            (
                "preview-float-eligible",
                json!({"dryRun": true, "eligible": 1.5}),
            ),
            ("erased-negative", json!({"erased": -1})),
            ("erased-float", json!({"erased": 1.5})),
            ("erased-extra-field", json!({"erased": 2, "extra": true})),
            (
                "preview-extra-field",
                json!({"dryRun": true, "eligible": 2, "extra": true}),
            ),
            ("empty-object", json!({})),
        ] {
            assert!(
                !response_validator.is_valid(&payload),
                "{case} must be rejected by retainTerminal 200 schema: {payload}"
            );
        }
    }
}

#[cfg(test)]
mod list_query_tests {
    use super::*;

    #[test]
    fn the_run_list_query_defaults_to_twenty_and_accepts_cursor_and_closed_state() {
        let parse = |uri: &str| Query::<List>::try_from_uri(&uri.parse().unwrap());
        assert_eq!(parse("/v1/runs").unwrap().limit, 20);
        assert_eq!(parse("/v1/runs?limit=100").unwrap().limit, 100);
        let query = parse("/v1/runs?limit=20&cursor=next&state=attention&attention=true").unwrap();
        assert_eq!(query.cursor.as_deref(), Some("next"));
        assert_eq!(query.state, Some(RunListState::Attention));
        assert_eq!(query.attention, Some(true));
        let query =
            parse("/v1/runs?proposal=0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d&turn=nobody").unwrap();
        assert_eq!(
            query.proposal,
            Some(Uuid::parse_str("0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d").unwrap())
        );
        assert_eq!(query.turn, Some(ProposalTurn::Nobody));
        let query = parse("/v1/runs?outcome=needs_review-2").unwrap();
        assert_eq!(
            parse("/v1/runs?office=permits").unwrap().office.as_deref(),
            Some("permits")
        );
        assert!(parse("/v1/runs?office=").is_err());
        assert!(parse("/v1/runs?reminder=unknown").is_ok());
        assert!(parse("/v1/runs?reminder=retry").is_ok());
        assert!(parse("/v1/runs?reminder=rejected").is_ok());
        assert!(parse("/v1/runs?office=permits&reminder=unknown").is_ok());
        for query in [
            "reminder=",
            "reminder=accepted",
            "reminder=unknown&reminder=rejected",
            "reminder=unknown&reminder=unknown",
        ] {
            assert!(parse(&format!("/v1/runs?{query}")).is_err(), "{query}");
        }
        assert_eq!(query.outcome.as_deref(), Some("needs_review-2"));
        assert_eq!(parse("/v1/runs").unwrap().outcome, None);
        let longest = format!("/v1/runs?outcome={}", "a".repeat(64));
        assert!(parse(&longest).is_ok());
        let too_long = format!("/v1/runs?outcome={}", "a".repeat(65));
        for refused in [
            "/v1/runs?outcome=",
            "/v1/runs?outcome=has%20space",
            "/v1/runs?outcome=a.b",
            "/v1/runs?outcome=%C3%A9",
            too_long.as_str(),
        ] {
            assert!(parse(refused).is_err(), "{refused}");
        }
        let revision = format!("sha256:{}", "0a".repeat(32));
        let query = parse(&format!(
            "/v1/runs?workflow=permit&workflowRevision={revision}&step=await-review&failureCode=none\
             &uncertain=false&current=true&waiting=true&openWork=true&order=deadline\
             &deadlineBefore=2026-10-10T12:00:00Z&waitEndsBefore=2026-10-11T12:00:00Z\
             &ranOut=wait&ranOutStep=await-payment&ranOutAfter=2026-10-01T12:00:00Z&ranOutBefore=2026-10-08T12:00:00Z"
        ))
        .unwrap();
        let filter = query.0.filter();
        assert_eq!(filter.workflow.as_deref(), Some("permit"));
        assert_eq!(filter.workflow_revision, Some(revision));
        assert_eq!(filter.step.as_deref(), Some("await-review"));
        assert_eq!(filter.failure_code.as_deref(), Some("none"));
        assert_eq!(filter.uncertain, Some(false));
        assert!(filter.current && filter.waiting && filter.open_work);
        assert_eq!(filter.order, RunListOrder::Deadline);
        assert!(filter.deadline_before < filter.wait_ends_before);
        assert_eq!(filter.ran_out, Some(RanOut::Wait));
        assert_eq!(filter.ran_out_step.as_deref(), Some("await-payment"));
        assert!(filter.ran_out_after < filter.ran_out_before);
        assert!(filter.check().is_ok());
        let period = "ranOutAfter=2026-10-01T12:00:00Z&ranOutBefore=2026-11-01T12:00:00Z";
        for accepted in [
            format!("ranOut=case&{period}"),
            format!("ranOut=wait&workflow=permit&ranOutStep=await-review&{period}"),
        ] {
            let filter = parse(&format!("/v1/runs?{accepted}")).unwrap().0.filter();
            assert!(filter.check().is_ok(), "{accepted}");
            assert!(filter.reads_operator_facts());
        }
        for refused in [
            "step=await-review".to_owned(),
            format!("workflowRevision=sha256:{}", "0a".repeat(32)),
            period.to_owned(),
            "ranOut=wait".to_owned(),
            "ranOut=wait&ranOutAfter=2026-10-01T12:00:00Z".to_owned(),
            "ranOut=wait&ranOutBefore=2026-10-01T12:00:00Z".to_owned(),
            format!("ranOut=wait&ranOutStep=await-review&{period}"),
            "workflow=permit&ranOutStep=await-review".to_owned(),
            format!("workflow=permit&ranOutStep=await-review&{period}"),
            "ranOut=wait&ranOutAfter=2026-10-01T12:00:00Z&ranOutBefore=2026-10-01T12:00:00Z"
                .to_owned(),
            "ranOut=wait&ranOutAfter=2026-10-01T12:00:00Z&ranOutBefore=2026-11-01T12:00:01Z"
                .to_owned(),
        ] {
            let filter = parse(&format!("/v1/runs?{refused}")).unwrap().0.filter();
            assert_eq!(
                filter.check().unwrap_err().code,
                "request.invalid",
                "{refused}"
            );
        }
        let parse_counts = |uri: &str| {
            let uri: axum::http::Uri = uri.parse().unwrap();
            Query::<Counts>::try_from_uri(&uri).map(|query| query.0)
        };
        let counts = parse_counts(
            "/v1/run-counts?workflow=permit&deadlineBefore=2026-10-10T12:00:00Z&waitEndsBefore=2026-10-11T12:00:00Z",
        )
        .unwrap();
        assert_eq!(counts.workflow.as_deref(), Some("permit"));
        assert!(counts.deadline_before < counts.wait_ends_before);
        for refused in [
            "/v1/run-counts?workflow=a.b",
            "/v1/run-counts?deadlineBefore=tomorrow",
            "/v1/run-counts?step=await-review",
        ] {
            assert!(parse_counts(refused).is_err(), "{refused}");
        }
        for refused in [
            "/v1/runs?workflow=",
            "/v1/runs?workflow=a.b",
            "/v1/runs?step=has%20space",
            "/v1/runs?failureCode=",
            "/v1/runs?workflowRevision=sha256:00",
            "/v1/runs?current=false",
            "/v1/runs?waiting=false",
            "/v1/runs?openWork=false",
            "/v1/runs?ranOut=true",
            "/v1/runs?ranOutStep=a.b",
            "/v1/runs?ranOutAfter=2026-10-10",
            "/v1/runs?order=newest",
            "/v1/runs?deadlineBefore=tomorrow",
            "/v1/runs?waitEndsBefore=2026-10-10",
            "/v1/runs?workflowDescription=x",
            "/v1/runs?state=waiting",
            "/v1/runs?state=ATTENTION",
            "/v1/runs?attention=maybe",
            "/v1/runs?proposal=not-a-uuid",
            "/v1/runs?turn=anyone",
            "/v1/runs?turn=Party",
        ] {
            assert!(parse(refused).is_err(), "{refused}");
        }
    }
}
pub(crate) type BoundedBody = std::result::Result<Bytes, BytesRejection>;
/// A body the size limit cut short is too large; any other unreadable body is
/// an invalid request.
fn bounded_bytes(body: BoundedBody) -> Result<Bytes> {
    body.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            CoordinatorError::new(
                "request.body-too-large",
                "supply a JSON object of at most 65536 bytes",
            )
        } else {
            CoordinatorError::new("request.invalid", "supply a bounded JSON object")
        }
    })
    .and_then(|bytes| {
        if bytes.len() <= 65_536 {
            Ok(bytes)
        } else {
            Err(CoordinatorError::new(
                "request.body-too-large",
                "supply a JSON object of at most 65536 bytes",
            ))
        }
    })
}
fn request_body<T: DeserializeOwned>(body: BoundedBody) -> Result<T> {
    let bytes = bounded_bytes(body)?;
    let value = registry_platform_canonical_json::parse_json_strict(&bytes)
        .map_err(|_| CoordinatorError::new("request.invalid", "supply unambiguous bounded JSON"))?;
    serde_json::from_value(value).map_err(|_| {
        CoordinatorError::new("request.invalid", "supply the declared JSON object fields")
    })
}
// Preserve Axum's JSON media contract, but release its rejection only after
// caller authentication and action/ownership authorization have succeeded.
async fn json_body<T: DeserializeOwned>(headers: &HeaderMap, body: BoundedBody) -> Result<T> {
    let bytes = bounded_bytes(body)?;
    let mut request = axum::http::Request::new(axum::body::Body::from(bytes.clone()));
    *request.headers_mut() = headers.clone();
    if matches!(
        Json::<Value>::from_request(request, &()).await,
        Err(JsonRejection::MissingJsonContentType(_))
    ) {
        return Err(CoordinatorError::new(
            "request.content-type-invalid",
            "supply application/json or an application media type ending in +json",
        ));
    }
    request_body(Ok(bytes))
}
async fn workflow_contract(
    State(s): State<HttpState>,
    headers: HeaderMap,
    workflow: std::result::Result<Path<String>, PathRejection>,
) -> Response {
    answer(async {
        let c = caller(&s, &headers).await?;
        c.authorize(Action::Start, None)?;
        let Path(workflow) = workflow.map_err(|_| CoordinatorError::new("request.invalid", "supply one bounded workflow identifier"))?;
        c.authorize(Action::Start, Some(&workflow))?;
        let package = s.workflows.get(&workflow).ok_or_else(|| CoordinatorError::new("workflow-absent", "this deployment does not serve the named workflow"))?;
        deployment::check(&s.store, &s.runtime, s.workflows.digest()).await?;
        Ok(json!({"workflow":package.definition.workflow.id, "workflowRevision":package.definition.digest, "input":package.definition.workflow.input, "outcomes":package.definition.workflow.outcomes}))
    }.await)
}

/// The request header that carries the reference of a run-list search. It is
/// not a query parameter, because proxies write addresses to their logs.
pub(crate) const CASE_REFERENCE_HEADER: &str = "registry-case-reference";

/// The reference to search for. The refusal never repeats what was sent.
fn searched_case_reference(headers: &HeaderMap) -> Result<Option<CaseReferenceValue>> {
    if !headers.contains_key(CASE_REFERENCE_HEADER) {
        return Ok(None);
    }
    single_header(headers, CASE_REFERENCE_HEADER)
        .and_then(CaseReferenceValue::parse)
        .map(Some)
        .ok_or_else(|| {
            CoordinatorError::new(
                "case-reference-invalid",
                "supply one bounded Registry-Case-Reference header",
            )
        })
}

pub(crate) fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

pub(crate) fn idempotency_key(headers: &HeaderMap) -> Result<&str> {
    registry_platform_httpsec::extract_idempotency_key(headers).map_err(|_| {
        CoordinatorError::new("start-key-invalid", "supply one bounded Idempotency-Key")
    })
}

async fn start(State(s): State<HttpState>, headers: HeaderMap, body: BoundedBody) -> Response {
    let result = async {
        let c = caller(&s, &headers).await?;
        c.authorize(Action::Start, None)?;
        let body: Start = json_body(&headers, body).await?;
        c.authorize(Action::Start, Some(&body.workflow))?;
        if registry_platform_yaml::Digest::new(&body.workflow_revision).is_err() {
            return Err(CoordinatorError::new(
                "request.invalid",
                "supply the computed workflow revision",
            ));
        }
        if s.recovery_only {
            return Err(CoordinatorError::new(
                "recovery-only",
                "admissions are disabled in recovery-only service mode",
            )
            .suggest("establish persistent recovery hold before resuming an ordinary service"));
        }
        let package = s.workflows.get(&body.workflow).ok_or_else(|| {
            CoordinatorError::new(
                "workflow-absent",
                "this deployment does not serve the named workflow",
            )
            .suggest("name a workflow whose package this deployment lists")
        })?;
        let key = idempotency_key(&headers)?;
        let status = s
            .store
            .admit_owned_with_binding_status(
                &package.definition,
                body.input,
                &c.actor,
                c.call_context.as_ref(),
                key,
                async {
                    deployment::check(&s.store, &s.runtime, s.workflows.digest()).await?;
                    s.runtime.binding_digest_for(&package.definition.workflow)
                },
                Some(&s.runtime),
                &body.workflow_revision,
            )
            .await?;
        serde_json::to_value(status)
            .map_err(|_| CoordinatorError::new("status-unavailable", "cannot encode status"))
    }
    .await;
    answer(result)
}
type RunPath = std::result::Result<Path<String>, PathRejection>;
async fn run_caller(
    s: &HttpState,
    headers: &HeaderMap,
    run: RunPath,
    action: Action,
) -> Result<(Caller, RunStatus)> {
    let c = caller(s, headers).await?;
    let workflows = c.authorized_workflows(action)?;
    let Path(run) = run.map_err(|_| {
        CoordinatorError::new("request.invalid", "supply a bounded UUID run identifier")
    })?;
    // Business parsing follows authentication and action policy. Accept the
    // UUID text forms `Uuid::parse_str` reads (hyphenated, simple, braced and
    // URN), within their bound.
    let run = if run.len() <= 45 {
        Uuid::parse_str(&run).ok()
    } else {
        None
    }
    .ok_or_else(|| {
        CoordinatorError::new("request.invalid", "supply a bounded UUID run identifier")
    })?;
    let status = s
        .store
        .status_owned_for_workflows(run, &c.actor, workflows)
        .await?;
    Ok((c, status))
}
fn answer(result: Result<Value>) -> Response {
    match result {
        Ok(v) => {
            let mut r = Json(v).into_response();
            r.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
        Err(e) => problem(e),
    }
}
fn encode(value: impl serde::Serialize) -> Result<Value> {
    serde_json::to_value(value)
        .map_err(|_| CoordinatorError::new("status-unavailable", "cannot encode protected result"))
}
async fn status(State(s): State<HttpState>, headers: HeaderMap, run: RunPath) -> Response {
    answer(
        async {
            let (_, status) = run_caller(&s, &headers, run, Action::Status).await?;
            encode(status)
        }
        .await,
    )
}
async fn list(
    State(s): State<HttpState>,
    headers: HeaderMap,
    query: std::result::Result<Query<List>, QueryRejection>,
) -> Response {
    answer(
        async {
            let c = caller(&s, &headers).await?;
            let workflows = c.authorized_workflows(Action::Status)?;
            let Query(q) = query.map_err(|_| {
                CoordinatorError::new("request.invalid", "supply the declared bounded list query")
            })?;
            let (limit, cursor) = (q.limit, q.cursor.clone());
            let filter = RunListFilter {
                case_reference: searched_case_reference(&headers)?,
                ..q.filter()
            };
            if filter.case_reference.is_some() {
                // The store repeats every check below inside the journal, so a
                // refused search for a reference is recorded too.
                let page = s
                    .store
                    .list_owned_page(limit, cursor.as_deref(), filter, &c.actor, workflows)
                    .await?;
                return encode(page);
            }
            filter.check()?;
            let workflows = if filter.reads_operator_facts() {
                c.authorized_workflows(Action::Inspect)?
            } else {
                workflows
            };
            if !(1..=100).contains(&limit) {
                return Err(CoordinatorError::new(
                    "list-limit-invalid",
                    "limit must be between 1 and 100",
                ));
            }
            encode(
                s.store
                    .list_owned_page(limit, cursor.as_deref(), filter, &c.actor, workflows)
                    .await?,
            )
        }
        .await,
    )
}
async fn binding(s: &HttpState, run: Uuid, c: &Caller) -> Result<String> {
    let definition = s.store.definition_owned(run, &c.actor).await?;
    s.runtime.binding_digest_for(&definition.workflow)
}
async fn collection_checkout(
    State(s): State<HttpState>,
    headers: HeaderMap,
    run: RunPath,
    uri: axum::http::Uri,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            // Start authority limits this to a currently admitted requester.
            // Operator visibility over other people's runs never suffices.
            let (c, status) = run_caller(&s, &headers, run, Action::Start).await?;
            if s.recovery_only {
                return Err(CoordinatorError::new(
                    "recovery-only",
                    "checkout requires the ordinary service",
                ));
            }
            let input: Value = json_body(&headers, body).await?;
            let invalid = || {
                CoordinatorError::new(
                    "request.invalid",
                    "supply the application's bill ID and version",
                )
            };
            if uri.query().is_some() || !input.is_object() {
                return Err(invalid());
            }
            let bill: registry_payment_client::RequestCollection =
                serde_json::from_value(input).map_err(|_| invalid())?;
            bill.validate().map_err(|_| invalid())?;
            deployment::check(&s.store, &s.runtime, s.workflows.digest()).await?;
            encode(
                s.store
                    .collection_checkout(
                        &status,
                        &c.actor,
                        &bill,
                        &s.runtime,
                        s.adapters.as_ref(),
                        TraceContext::from_inbound(&headers).as_ref(),
                    )
                    .await?,
            )
        }
        .await,
    )
}

fn encode_inspection(caller: &Caller, mut inspection: RunInspection) -> Result<Value> {
    inspection.recovery.retry_authorized = Some(
        caller
            .authorize(Action::RetrySame, Some(&inspection.run.workflow))
            .is_ok(),
    );
    encode(inspection)
}

async fn inspect(State(s): State<HttpState>, headers: HeaderMap, run: RunPath) -> Response {
    answer(
        async {
            let (c, run) = run_caller(&s, &headers, run, Action::Inspect).await?;
            let run = run.run_id;
            encode_inspection(
                &c,
                s.store
                    .inspect_runtime_owned(run, &s.runtime, &c.actor)
                    .await?,
            )
        }
        .await,
    )
}
async fn history(
    State(s): State<HttpState>,
    headers: HeaderMap,
    run: RunPath,
    query: std::result::Result<Query<History>, QueryRejection>,
) -> Response {
    answer(
        async {
            let (c, run) = run_caller(&s, &headers, run, Action::Inspect).await?;
            let Query(q) = query.map_err(|_| {
                CoordinatorError::new("request.invalid", "supply the declared history query")
            })?;
            encode(
                s.store
                    .history_owned(run.run_id, q.limit, q.cursor.as_deref(), &c.actor)
                    .await?,
            )
        }
        .await,
    )
}
async fn check_now(
    State(s): State<HttpState>,
    headers: HeaderMap,
    run: RunPath,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            let (c, run) = run_caller(&s, &headers, run, Action::Inspect).await?;
            let CheckNow { step } = json_body(&headers, body).await?;
            if !crate::definition::valid_name(&step) {
                return Err(CoordinatorError::new(
                    "request.invalid",
                    "supply the name of one waiting step",
                ));
            }
            encode(s.store.check_now_owned(run.run_id, &step, &c.actor).await?)
        }
        .await,
    )
}
async fn run_recovery_caller(
    s: &HttpState,
    headers: &HeaderMap,
    run: RunPath,
    action: Action,
) -> Result<(Caller, RunStatus)> {
    // Look up the run under workflow operator visibility first so an operator
    // outside this workflow's `operatorProfiles` gets `run.not-visible`, then
    // check `recoveryProfiles` so a read-only operator gets 403.
    let (c, status) = run_caller(s, headers, run, Action::Inspect).await?;
    c.authorize(action, Some(&status.workflow))?;
    Ok((c, status))
}
async fn retry(
    State(s): State<HttpState>,
    headers: HeaderMap,
    run: RunPath,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            let (c, run) = run_recovery_caller(&s, &headers, run, Action::RetrySame).await?;
            let run = run.run_id;
            let body: RetrySame = json_body(&headers, body).await?;
            let reason =
                parse_wire_reason(&body.reason_code, body.operator_reference.as_deref(), false)?;
            s.store
                .retry_same_owned_if(
                    run,
                    &binding(&s, run, &c).await?,
                    &c.actor,
                    &reason,
                    body.expected.as_ref(),
                )
                .await?;
            Ok(json!({"runId":run,"status":"retry-scheduled"}))
        }
        .await,
    )
}
async fn cancel(
    State(s): State<HttpState>,
    headers: HeaderMap,
    run: RunPath,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            let (c, run) = run_recovery_caller(&s, &headers, run, Action::Cancel).await?;
            let run = run.run_id;
            let body: CancelRun = json_body(&headers, body).await?;
            let reason =
                parse_wire_reason(&body.reason_code, body.operator_reference.as_deref(), false)?;
            let status = match body.expected.as_ref() {
                Some(expected) if expected.checked.is_some() => {
                    // Without its definition or its connection nothing says
                    // whom to ask for a receipt. The cancel decides about that.
                    let binding = binding(&s, run, &c).await.ok();
                    let adapters = s.adapters.as_ref();
                    s.store
                        .cancel_checked(
                            run,
                            binding.as_deref(),
                            &c.actor,
                            &reason,
                            expected,
                            adapters,
                        )
                        .await?
                }
                expected => {
                    s.store
                        .cancel_owned_if(run, &c.actor, &reason, expected)
                        .await?
                }
            };
            encode(status)
        }
        .await,
    )
}
async fn reconcile(
    State(s): State<HttpState>,
    headers: HeaderMap,
    run: RunPath,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            let (c, run) = run_recovery_caller(&s, &headers, run, Action::Reconcile).await?;
            let run = run.run_id;
            let body: Reason = json_body(&headers, body).await?;
            let reason =
                parse_wire_reason(&body.reason_code, body.operator_reference.as_deref(), false)?;
            let adapters = s.adapters.as_ref();
            let inspection = match binding(&s, run, &c).await {
                Err(refusal) if refusal.code == DEFINITION_REFUSED => {
                    s.store
                        .reconcile_ended(run, &c.actor, &reason, adapters, refusal)
                        .await?
                }
                binding => {
                    s.store
                        .reconcile_owned(run, &binding?, &c.actor, &reason, adapters)
                        .await?
                }
            };
            encode_inspection(&c, inspection)
        }
        .await,
    )
}
async fn reconcile_reminder(
    State(s): State<HttpState>,
    headers: HeaderMap,
    run: RunPath,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            let (c, run) = run_recovery_caller(&s, &headers, run, Action::Reconcile).await?;
            let (body, reason) = reminder_lookup(&headers, body, false).await?;
            encode_inspection(
                &c,
                s.store
                    .reconcile_reminder_owned(
                        run.run_id,
                        &body.step,
                        body.visit,
                        &c.actor,
                        &reason,
                        s.adapters.as_ref(),
                    )
                    .await?,
            )
        }
        .await,
    )
}

/// Close a message without a receipt. The store asks Messaging first.
async fn settle_reminder(
    State(s): State<HttpState>,
    headers: HeaderMap,
    run: RunPath,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            let (c, run) = run_recovery_caller(&s, &headers, run, Action::Reconcile).await?;
            let (body, reason) = reminder_lookup(&headers, body, true).await?;
            encode_inspection(
                &c,
                s.store
                    .settle_reminder_owned(
                        run.run_id,
                        &body.step,
                        body.visit,
                        &c.actor,
                        &reason,
                        s.adapters.as_ref(),
                    )
                    .await?,
            )
        }
        .await,
    )
}

/// The message that a caller names, and why.
async fn reminder_lookup(
    headers: &HeaderMap,
    body: BoundedBody,
    reference: bool,
) -> Result<(ReminderLookup, crate::reason::CoordinatorReason)> {
    let body: ReminderLookup = json_body(headers, body).await?;
    if !(1..=256).contains(&body.visit) || !crate::definition::valid_name(&body.step) {
        return Err(CoordinatorError::new(
            "request.invalid",
            "supply the waiting step and visit from reminder inspection",
        ));
    }
    let reason = parse_wire_reason(
        &body.reason_code,
        body.operator_reference.as_deref(),
        reference,
    )?;
    Ok((body, reason))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OfficeException {
    outcome_reference: String,
    notice_reference: String,
}

async fn resolve_late_decision(
    State(s): State<HttpState>,
    headers: HeaderMap,
    run: RunPath,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            let (caller, run) = run_caller(&s, &headers, run, Action::Inspect).await?;
            if s.recovery_only {
                return Err(CoordinatorError::new(
                    "recovery-only",
                    "Use the serving deployment to record the office's resolution.",
                ));
            }
            let body: OfficeException = json_body(&headers, body).await?;
            let outcome = crate::reason::OperatorReference::parse(&body.outcome_reference)
                .map_err(|_| {
                    CoordinatorError::new(
                        "reason-outcome-reference-invalid",
                        "Supply a non-personal reference for the office's resolution.",
                    )
                })?;
            let reason = crate::reason::CoordinatorReason {
                reason_code: crate::reason::CoordinatorReasonCode::SettledOutOfBand,
                operator_reference: Some(outcome),
            };
            let notice =
                crate::reason::OperatorReference::parse(&body.notice_reference).map_err(|_| {
                    CoordinatorError::new(
                        "reason-notice-reference-invalid",
                        "Supply a non-personal reference for the notice receipt.",
                    )
                })?;
            deployment::check(&s.store, &s.runtime, s.workflows.digest()).await?;
            encode_inspection(
                &caller,
                s.store
                    .resolve_late_decision(
                        run.run_id,
                        &caller,
                        &reason,
                        &notice,
                        s.adapters.as_ref(),
                    )
                    .await?,
            )
        }
        .await,
    )
}

async fn accept_late_decision(
    State(s): State<HttpState>,
    headers: HeaderMap,
    run: RunPath,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            let (caller, run) = run_caller(&s, &headers, run, Action::Inspect).await?;
            if s.recovery_only {
                return Err(CoordinatorError::new(
                    "recovery-only",
                    "Use the serving deployment for a new disposition.",
                ));
            }
            let body: Reason = json_body(&headers, body).await?;
            let reason =
                parse_wire_reason(&body.reason_code, body.operator_reference.as_deref(), true)?;
            deployment::check(&s.store, &s.runtime, s.workflows.digest()).await?;
            let child = s
                .store
                .accept_late_decision(run.run_id, &caller, &reason, s.adapters.as_ref())
                .await?;
            encode(s.store.status(child).await?)
        }
        .await,
    )
}

async fn resolve_follow_up(
    State(s): State<HttpState>,
    headers: HeaderMap,
    run: RunPath,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            let (c, run) = run_recovery_caller(&s, &headers, run, Action::Reconcile).await?;
            let body: Reason = json_body(&headers, body).await?;
            let reason =
                parse_wire_reason(&body.reason_code, body.operator_reference.as_deref(), true)?;
            encode_inspection(
                &c,
                s.store
                    .resolve_follow_up_owned(run.run_id, &c.actor, &reason)
                    .await?,
            )
        }
        .await,
    )
}

async fn confirm_follow_up(
    State(s): State<HttpState>,
    headers: HeaderMap,
    run: RunPath,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            let (c, run) = run_recovery_caller(&s, &headers, run, Action::Reconcile).await?;
            let body: SourceConfirmation = json_body(&headers, body).await?;
            let reason = parse_wire_reason(&body.reason_code, None, false)?;
            encode_inspection(
                &c,
                s.store
                    .confirm_follow_up_owned(run.run_id, &c.actor, &reason, s.adapters.as_ref())
                    .await?,
            )
        }
        .await,
    )
}

async fn run_counts(
    State(s): State<HttpState>,
    headers: HeaderMap,
    query: std::result::Result<Query<Counts>, QueryRejection>,
) -> Response {
    answer(
        async {
            let c = caller(&s, &headers).await?;
            let workflows = c.authorized_workflows(Action::Inspect)?;
            let Query(q) = query.map_err(|_| {
                CoordinatorError::new("request.invalid", "supply the declared count query")
            })?;
            let query = RunCountQuery {
                workflow: q.workflow,
                deadline_before: q.deadline_before,
                wait_ends_before: q.wait_ends_before,
                ran_out_after: q.ran_out_after,
                ran_out_before: q.ran_out_before,
            };
            let counts = s
                .store
                .count_owned(&query, &c.actor, workflows, |workflow| {
                    s.workflows
                        .get(workflow)
                        .map(|package| &*package.definition)
                })
                .await?;
            encode(counts)
        }
        .await,
    )
}
async fn doctor(State(s): State<HttpState>, headers: HeaderMap) -> Response {
    answer(
        async {
            let c = caller(&s, &headers).await?;
            c.authorize_deployment(Action::Doctor)?;
            let active =
                deployment::check_serving(&s.store, &s.runtime, s.workflows.digest()).await;
            let status = s.store.doctor().await?;
            let findings: Vec<_> = active
                .as_ref()
                .err()
                .filter(|error| error.code == "platform.activation.posture-mismatch")
                .map(|error| {
                    json!({
                        "code": error.code,
                        "message": error.message,
                        "suggestedAction": error.suggested_action,
                    })
                })
                .into_iter()
                .collect();
            Ok(json!({
                "activationReady":active.is_ok(),
                "state":status,
                "findings":findings,
                "shutdownGraceSeconds":s.runtime.shutdown_grace().as_secs(),
                "connections":crate::lanes::limits(&s.runtime, s.store.metrics()),
            }))
        }
        .await,
    )
}
async fn hold(State(s): State<HttpState>, headers: HeaderMap, body: BoundedBody) -> Response {
    answer(
        async {
            let c = caller(&s, &headers).await?;
            c.authorize_deployment(Action::RestoreHold)?;
            let body: Reason = json_body(&headers, body).await?;
            let reason =
                parse_wire_reason(&body.reason_code, body.operator_reference.as_deref(), false)?;
            s.store.set_restore_hold(&c.actor, &reason).await?;
            Ok(json!({"restoreHold":true}))
        }
        .await,
    )
}
async fn release(State(s): State<HttpState>, headers: HeaderMap, body: BoundedBody) -> Response {
    answer(
        async {
            let c = caller(&s, &headers).await?;
            c.authorize_deployment(Action::ReleaseRestoreHold)?;
            let body: Reason = json_body(&headers, body).await?;
            let reason =
                parse_wire_reason(&body.reason_code, body.operator_reference.as_deref(), true)?;
            s.store.release_restore_hold(&c.actor, &reason).await?;
            Ok(json!({"restoreHold":false}))
        }
        .await,
    )
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdmissionRelease {
    reason_code: String,
    #[serde(default)]
    operator_reference: Option<String>,
    admission_history_complete: bool,
    prior_deployment_fenced: bool,
}
async fn release_admission(
    State(s): State<HttpState>,
    headers: HeaderMap,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            let c = caller(&s, &headers).await?;
            c.authorize_deployment(Action::ReleaseAdmissionHold)?;
            let body: AdmissionRelease = json_body(&headers, body).await?;
            let reason =
                parse_wire_reason(&body.reason_code, body.operator_reference.as_deref(), true)?;
            s.store
                .release_admission_hold(
                    &c.actor,
                    &reason,
                    body.admission_history_complete,
                    body.prior_deployment_fenced,
                )
                .await?;
            Ok(json!({"admissionsHold":false}))
        }
        .await,
    )
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExecutionRecovery {
    reason_code: String,
    #[serde(default)]
    operator_reference: Option<String>,
    execution_history_complete: bool,
    prior_deployment_fenced: bool,
}
async fn complete_execution(
    State(s): State<HttpState>,
    headers: HeaderMap,
    body: BoundedBody,
) -> Response {
    answer(
        async {
            let c = caller(&s, &headers).await?;
            c.authorize_deployment(Action::CompleteExecutionRecovery)?;
            let body: ExecutionRecovery = json_body(&headers, body).await?;
            let reason =
                parse_wire_reason(&body.reason_code, body.operator_reference.as_deref(), true)?;
            s.store
                .complete_execution_recovery(
                    &c.actor,
                    &reason,
                    body.execution_history_complete,
                    body.prior_deployment_fenced,
                )
                .await?;
            Ok(json!({"executionRecoveryReviewed":true}))
        }
        .await,
    )
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Retain {
    before: chrono::DateTime<chrono::Utc>,
    limit: u32,
    #[serde(default)]
    dry_run: bool,
}
async fn retain(State(s): State<HttpState>, headers: HeaderMap, body: BoundedBody) -> Response {
    answer(
        async {
            let c = caller(&s, &headers).await?;
            c.authorize_deployment(Action::Retain)?;
            let body: Retain = json_body(&headers, body).await?;
            if body.dry_run {
                let eligible = s
                    .store
                    .preview_terminal_retention(body.before, body.limit, &c.actor)
                    .await?;
                Ok(json!({"dryRun": true, "eligible": eligible}))
            } else {
                let count = s
                    .store
                    .retain_terminal(body.before, body.limit, &c.actor)
                    .await?;
                Ok(json!({"erased": count}))
            }
        }
        .await,
    )
}
/// Casework's completion destination authenticates with the connection's
/// Standard Webhooks keys selected by its recipient binding.
async fn review_completion(
    State(s): State<HttpState>,
    headers: HeaderMap,
    body: BoundedBody,
) -> Response {
    crate::completion::receive_review_completion(
        &s.store,
        s.adapters.as_ref(),
        &headers,
        body.as_deref().ok(),
    )
    .await
}
/// Every problem an authenticated operation can answer: its caller is
/// verified and authorized against durable, audited state.
const AUTHENTICATED_PROBLEMS: [ProblemCode; 8] = [
    ProblemCode::ActingForUnsupported,
    ProblemCode::AuthenticationRefused,
    ProblemCode::CallContextInvalid,
    ProblemCode::OperationNotAuthorized,
    ProblemCode::RequestMethodNotAllowed,
    ProblemCode::AuditResponseUnavailable,
    ProblemCode::ServiceUnavailable,
    ProblemCode::RuntimeFailure,
];
/// Every problem reading a JSON request body can answer.
const BODY_PROBLEMS: [ProblemCode; 3] = [
    ProblemCode::RequestInvalid,
    ProblemCode::RequestBodyTooLarge,
    ProblemCode::RequestUnsupportedMediaType,
];
/// Every problem resolving the `{runId}` path segment can answer.
const RUN_PROBLEMS: [ProblemCode; 2] = [ProblemCode::RequestInvalid, ProblemCode::RunNotVisible];
/// Every problem a review completion sender can be answered with.
const REVIEW_COMPLETION_PROBLEMS: [ProblemCode; 6] = [
    ProblemCode::AuthenticationRefused,
    ProblemCode::RequestInvalid,
    ProblemCode::RequestBodyTooLarge,
    ProblemCode::RequestUnsupportedMediaType,
    ProblemCode::RequestMethodNotAllowed,
    ProblemCode::ServiceUnavailable,
];
/// The problem responses of one operation, one per status, each naming the
/// codes it carries.
fn problem_responses(problems: &[ProblemCode]) -> serde_json::Map<String, Value> {
    let mut by_status: std::collections::BTreeMap<u16, Vec<&str>> = Default::default();
    for problem in problems {
        let codes = by_status.entry(problem.http_status()).or_default();
        if !codes.contains(&problem.code()) {
            codes.push(problem.code());
        }
    }
    by_status
        .into_iter()
        .map(|(status, mut codes)| {
            codes.sort_unstable();
            let mut response = json!({
                "description": format!("A problem: {}.", codes.join(", ")),
                "content": {"application/problem+json": {"schema": {"allOf": [
                    {"$ref": "#/components/schemas/Problem"},
                    {"properties": {"code": {"enum": codes}}}
                ]}}}
            });
            match status {
                401 => {
                    response["headers"] = json!({"WWW-Authenticate":{
                        "description":"Bearer authentication challenge for missing or refused credentials.",
                        "schema":{"type":"string","const":"Bearer"}
                    }})
                }
                503 => {
                    response["headers"] = json!({"Retry-After":{
                        "description":"Whole seconds to wait before trying again.",
                        "schema":{"type":"integer","minimum":1}
                    }})
                }
                _ => {}
            }
            (status.to_string(), response)
        })
        .collect()
}
/// One documented operation: its path, method, operation identifier, request
/// schema, response schema and the problems it can answer.
type DocumentedOperation = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    &'static str,
    Vec<ProblemCode>,
);
/// The one-line summary the API reference shows as each operation's title.
fn summary(operation_id: &str) -> &'static str {
    match operation_id {
        "live" => "Liveness",
        "ready" => "Readiness",
        "workflowContract" => "Discover the active workflow revision and typed contract",
        "startRun" => "Start a run of a served workflow",
        "listRuns" => "List a page of caller-visible runs",
        "runCounts" => "Count current runs, office work and unconfirmed reminders",
        "runStatus" => "Read one run's status",
        "collectionCheckout" => "Open checkout for the owner's waiting payment collection",
        "inspectRun" => "Inspect a run's steps and recovery options",
        "runHistory" => "Read a page of what happened to a run",
        "retrySame" => "Retry a held step with the same command",
        "cancelRun" => "Cancel a run",
        "reconcileRun" => "Reconcile an uncertain step against its receipt",
        "confirmFollowUp" => "Close a handover on the issuing service's own confirmation",
        "reconcileReminder" => "Check a specific reminder against its original Messaging receipt",
        "settleReminder" => "Close a message that Messaging holds no receipt for",
        "acceptLateDecision" => "Authorize one continuation using the original Casework decision",
        "resolveLateDecision" => {
            "Record the office outcome and notice after an exceptional decision"
        }
        "resolveFollowUp" => {
            "Record the office's external resolution reference without advancing the run"
        }
        "checkNow" => "Read a waiting step's product now",
        "doctor" => "Report deployment readiness and run state",
        "restoreHold" => "Place the restore hold",
        "releaseRestoreHold" => "Release the restore hold",
        "releaseAdmissionHold" => "Release the admission hold",
        "completeExecutionRecovery" => "Complete execution recovery after a restore",
        "retainTerminal" => "Erase the payloads of terminal runs",
        "receiveReviewCompletion" => "Receive a Casework review completion event",
        _ => "",
    }
}

pub fn openapi() -> Value {
    use ProblemCode as P;
    let run_state = json!({"type":"string","enum":["running","finished","failed","cancelled","cancelled-after-effect","expired","attention","cancel-requested"]});
    let run_param = json!({"name":"runId","in":"path","required":true,"schema":{"type":"string","format":"uuid"}});
    let mut paths = serde_json::Map::new();
    let operations: [DocumentedOperation; 24] = [
        (
            "/v1/runs/{runId}/resolve-late-decision",
            "post",
            "resolveLateDecision",
            Some("OfficeException"),
            "RunInspection",
            [
                &BODY_PROBLEMS[..],
                &RUN_PROBLEMS[..],
                &[
                    P::RequestReasonInvalid,
                    P::ReconcileRefused,
                    P::AdmissionRecoveryOnly,
                    P::ExecutionHeld,
                    P::DeploymentRefused,
                    P::DeploymentActivationChanged,
                ],
            ]
            .concat(),
        ),
        (
            "/v1/runs/{runId}/accept-late-decision",
            "post",
            "acceptLateDecision",
            Some("OfficeDisposition"),
            "RunStatus",
            [
                &BODY_PROBLEMS[..],
                &RUN_PROBLEMS[..],
                &[
                    P::RequestReasonInvalid,
                    P::ReconcileRefused,
                    P::AdmissionRecoveryOnly,
                    P::AdmissionHeld,
                    P::ExecutionHeld,
                    P::DeploymentRefused,
                    P::DeploymentActivationChanged,
                ],
            ]
            .concat(),
        ),
        (
            "/v1/runs/{runId}/reconcile-reminder",
            "post",
            "reconcileReminder",
            Some("ReminderLookup"),
            "RunInspection",
            [
                &BODY_PROBLEMS[..],
                &RUN_PROBLEMS[..],
                &[
                    P::RequestReasonInvalid,
                    P::MutationUncertain,
                    P::ReconcileRaced,
                    P::ReconcileRefused,
                    P::BindingConflict,
                    P::ExecutionHeld,
                    P::DeploymentActivationChanged,
                ],
            ]
            .concat(),
        ),
        (
            "/v1/runs/{runId}/settle-reminder",
            "post",
            "settleReminder",
            Some("ReminderSettlement"),
            "RunInspection",
            [
                &BODY_PROBLEMS[..],
                &RUN_PROBLEMS[..],
                &[
                    P::RequestReasonInvalid,
                    P::MutationUncertain,
                    P::ReconcileRaced,
                    P::ReconcileRefused,
                    P::BindingConflict,
                    P::ExecutionHeld,
                    P::DeploymentActivationChanged,
                ],
            ]
            .concat(),
        ),
        (
            "/v1/runs/{runId}/resolve-follow-up",
            "post",
            "resolveFollowUp",
            Some("OfficeResolution"),
            "RunInspection",
            [
                &BODY_PROBLEMS[..],
                &RUN_PROBLEMS[..],
                &[
                    P::RequestReasonInvalid,
                    P::ReconcileRefused,
                    P::ExecutionHeld,
                    P::DeploymentActivationChanged,
                ],
            ]
            .concat(),
        ),
        (
            "/v1/runs/{runId}/confirm-follow-up",
            "post",
            "confirmFollowUp",
            Some("SourceConfirmation"),
            "RunInspection",
            [
                &BODY_PROBLEMS[..],
                &RUN_PROBLEMS[..],
                &[
                    P::RequestReasonInvalid,
                    P::ReconcileRefused,
                    P::BindingConflict,
                    P::ExecutionHeld,
                    P::DeploymentActivationChanged,
                ],
            ]
            .concat(),
        ),
        (
            "/v1/workflows/{workflowId}",
            "get",
            "workflowContract",
            None,
            "WorkflowContract",
            vec![
                P::WorkflowNotServed,
                P::DeploymentRefused,
                P::DeploymentActivationChanged,
            ],
        ),
        (
            "/v1/runs",
            "get",
            "listRuns",
            None,
            "RunList",
            vec![P::RequestInvalid, P::RequestLimitOutOfRange],
        ),
        (
            "/v1/run-counts",
            "get",
            "runCounts",
            None,
            "RunCounts",
            vec![P::RequestInvalid],
        ),
        (
            "/v1/runs",
            "post",
            "startRun",
            Some("Start"),
            "RunStatus",
            [
                &BODY_PROBLEMS[..],
                &[
                    P::WorkflowNotServed,
                    P::AdmissionRecoveryOnly,
                    P::AdmissionHeld,
                    P::ExecutionHeld,
                    P::DeploymentRefused,
                    P::DeploymentActivationChanged,
                    P::DefinitionRefused,
                    P::BindingConflict,
                    P::BindingLiveConflict,
                    P::WorkflowRevisionMismatch,
                    P::IdempotencyKeyInvalid,
                    P::IdempotencyKeyReused,
                    P::InputInvalid,
                    P::CallContextRequired,
                    P::RequestActingForInvalid,
                ],
            ]
            .concat(),
        ),
        (
            "/v1/runs/{runId}",
            "get",
            "runStatus",
            None,
            "RunStatus",
            RUN_PROBLEMS.to_vec(),
        ),
        (
            "/v1/runs/{runId}/collection-checkout",
            "post",
            "collectionCheckout",
            Some("CheckoutBill"),
            "CollectionCheckout",
            [
                &BODY_PROBLEMS[..],
                &RUN_PROBLEMS[..],
                &[
                    P::AdmissionRecoveryOnly,
                    P::DeploymentRefused,
                    P::DeploymentActivationChanged,
                    P::RunPayloadErased,
                    P::DefinitionRefused,
                    P::BindingConflict,
                ],
            ]
            .concat(),
        ),
        (
            "/v1/runs/{runId}/inspect",
            "get",
            "inspectRun",
            None,
            "RunInspection",
            [
                &RUN_PROBLEMS[..],
                &[
                    P::RunPayloadErased,
                    P::BindingConflict,
                    P::DefinitionRefused,
                ],
            ]
            .concat(),
        ),
        (
            "/v1/runs/{runId}/history",
            "get",
            "runHistory",
            None,
            "RunHistory",
            [
                &RUN_PROBLEMS[..],
                &[P::RequestLimitOutOfRange, P::RunPayloadErased],
            ]
            .concat(),
        ),
        (
            "/v1/runs/{runId}/check",
            "post",
            "checkNow",
            Some("CheckNow"),
            "CheckNowResult",
            [&BODY_PROBLEMS[..], &RUN_PROBLEMS[..], &[P::CheckNotWaiting]].concat(),
        ),
        (
            "/v1/runs/{runId}/retry-same",
            "post",
            "retrySame",
            Some("RetrySame"),
            "RetryScheduled",
            [
                &BODY_PROBLEMS[..],
                &RUN_PROBLEMS[..],
                &[
                    P::RequestReasonInvalid,
                    P::RunPayloadErased,
                    P::BindingConflict,
                    P::DefinitionRefused,
                    P::RetryRefused,
                    P::RunDefinitionIncompatible,
                    P::ReceiptExpired,
                    P::EvaluationUncertain,
                    P::MutationUncertain,
                ],
            ]
            .concat(),
        ),
        (
            "/v1/runs/{runId}/cancel",
            "post",
            "cancelRun",
            Some("CancelRun"),
            "RunStatus",
            [
                &BODY_PROBLEMS[..],
                &RUN_PROBLEMS[..],
                &[
                    P::RequestReasonInvalid,
                    P::RunCancelRefused,
                    P::RunDefinitionIncompatible,
                ],
            ]
            .concat(),
        ),
        (
            "/v1/runs/{runId}/reconcile",
            "post",
            "reconcileRun",
            Some("Reason"),
            "RunInspection",
            [
                &BODY_PROBLEMS[..],
                &RUN_PROBLEMS[..],
                &[
                    P::RequestReasonInvalid,
                    P::RunPayloadErased,
                    P::BindingConflict,
                    P::DefinitionRefused,
                    P::RunDefinitionIncompatible,
                    P::ReconcileRefused,
                    P::ReconcileUnsupported,
                    P::ReconcileRaced,
                ],
            ]
            .concat(),
        ),
        ("/v1/doctor", "get", "doctor", None, "Doctor", vec![]),
        (
            "/v1/restore-hold",
            "post",
            "restoreHold",
            Some("Reason"),
            "Hold",
            [&BODY_PROBLEMS[..], &[P::RequestReasonInvalid]].concat(),
        ),
        (
            "/v1/release-restore-hold",
            "post",
            "releaseRestoreHold",
            Some("ReferencedReason"),
            "Hold",
            [
                &BODY_PROBLEMS[..],
                &[P::RequestReasonInvalid, P::RestoreUnresolved],
            ]
            .concat(),
        ),
        (
            "/v1/release-admission-hold",
            "post",
            "releaseAdmissionHold",
            Some("AdmissionRelease"),
            "AdmissionHold",
            [
                &BODY_PROBLEMS[..],
                &[P::RequestReasonInvalid, P::AdmissionHeld, P::ExecutionHeld],
            ]
            .concat(),
        ),
        (
            "/v1/complete-execution-recovery",
            "post",
            "completeExecutionRecovery",
            Some("ExecutionRecovery"),
            "ExecutionReviewed",
            [
                &BODY_PROBLEMS[..],
                &[
                    P::RequestReasonInvalid,
                    P::RestoreReviewRequired,
                    P::RestoreHoldRequired,
                    P::RestoreLeaseIncompatible,
                ],
            ]
            .concat(),
        ),
        (
            "/v1/retention",
            "post",
            "retainTerminal",
            Some("Retention"),
            "RetentionResult",
            [&BODY_PROBLEMS[..], &[P::RequestRetentionInvalid]].concat(),
        ),
    ];
    for (path, method, id, request, response, problems) in operations {
        let mut responses = problem_responses(&[&AUTHENTICATED_PROBLEMS[..], &problems].concat());
        responses.insert(
            "200".into(),
            json!({"description":"Authorized result","content":{"application/json":{"schema":{"$ref":format!("#/components/schemas/{response}")}}}}),
        );
        let mut op = json!({"operationId":id,"summary":summary(id),"security":[{"bearer":[]}],"responses":responses});
        if path.contains("{runId}") {
            op["parameters"] = json!([run_param.clone()]);
        }
        if path.contains("{workflowId}") {
            op["parameters"] = json!([{"name":"workflowId","in":"path","required":true,"schema":{"type":"string","minLength":1,"maxLength":64}}]);
        }
        if id == "runHistory" {
            op["description"] = json!("Requires inspection access. Returns the entries in the order in which they were written, oldest first. Entries written at almost the same time can stand in another order than their effects. The history says what happened and never permits an action: only recovery in the inspection does. Retention erases it with the payload.");
            op["parameters"] = json!([
                run_param.clone(),
                {"name":"limit","in":"query","schema":{"type":"integer","minimum":1,"maximum":100,"default":20}},
                {"name":"cursor","in":"query","description":"Opaque nextCursor from the previous page of this run. The entries before it never change.","schema":{"type":"string","minLength":1,"maxLength":1024}}
            ]);
        }
        if id == "runCounts" {
            op["description"] = json!("Requires inspection access, and covers only the workflows that the caller may inspect. Each number opens its own runs with listRuns. One run can be in a group, in officeWork, in runsWithUnconfirmedReminder and in ranOut, so do not add these numbers up. Answers 503 service.unavailable when counting takes longer than five seconds.");
            op["parameters"] = json!([
                {"name":"workflow","in":"query","description":"Counts only this workflow. A workflow that the caller may not inspect gives an empty scope, like one that does not exist.","schema":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$"}},
                {"name":"deadlineBefore","in":"query","description":"deadlineSoon counts limits before this time. Without it, 24 hours after observedAt.","schema":{"type":"string","format":"date-time"}},
                {"name":"waitEndsBefore","in":"query","description":"waiting.endingSoon counts waits that end before this time. Without it, two days after observedAt.","schema":{"type":"string","format":"date-time"}},
                {"name":"ranOutAfter","in":"query","description":"The start of the period of ranOut. Requires ranOutBefore, at most 31 days later. Without both, seven days before observedAt.","schema":{"type":"string","format":"date-time"}},
                {"name":"ranOutBefore","in":"query","description":"The end of the period of ranOut, which it does not include. Requires ranOutAfter. Without both, observedAt.","schema":{"type":"string","format":"date-time"}}
            ]);
        }
        if id == "listRuns" {
            op["parameters"] = json!([
                {"name":"limit","in":"query","schema":{"type":"integer","minimum":1,"maximum":100,"default":20}},
                {"name":"cursor","in":"query","description":"Opaque nextCursor from the previous page. Keep every filter and the order unchanged; a cursor from an earlier version is refused. The current caller is authorized again on each page.","schema":{"type":"string","minLength":1,"maxLength":4096}},
                {"name":"order","in":"query","description":"admitted returns the newest admission first. deadline returns the nearest time limit first, with limits that have passed before the others, and only runs that have not ended.","schema":{"type":"string","enum":["admitted","deadline"],"default":"admitted"}},
                {"name":"Registry-Case-Reference","in":"header","description":"Selects runs whose caseReference has exactly this value. It is a header and not a query parameter, because proxies write addresses to their logs. The value is compared whole: nothing says that a similar one exists. Each search of the right form is recorded in the audit journal, without the value. Requires inspection access.","schema":{"type":"string","pattern":"^[A-Za-z0-9._:/#-]{1,64}$"}},
                {"name":"workflow","in":"query","description":"Selects runs of this workflow. A workflow that the caller may not read gives an empty page, like one that does not exist.","schema":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$"}},
                {"name":"workflowRevision","in":"query","description":"Selects runs of this revision. Requires workflow.","schema":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"}},
                {"name":"step","in":"query","description":"Selects runs that are at this step now. Requires workflow.","schema":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$"}},
                {"name":"failureCode","in":"query","description":"Selects runs with this failureCode, matched exactly. none selects runs without one.","schema":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$"}},
                {"name":"uncertain","in":"query","description":"Selects runs by whether the result of the current step is unknown.","schema":{"type":"boolean"}},
                {"name":"current","in":"query","description":"Selects runs that can still need somebody: runs that have not ended, runs under restore review, and ended runs with an unknown result or an unconfirmed reminder. Leaves out runs whose payload retention erased. Requires inspection access.","schema":{"type":"boolean","const":true}},
                {"name":"waiting","in":"query","description":"Selects runs that wait now for an answer at their current step. A timer step is not such a wait. Requires inspection access.","schema":{"type":"boolean","const":true}},
                {"name":"deadlineBefore","in":"query","description":"Selects runs that have not ended and whose deadlineAt is before this time.","schema":{"type":"string","format":"date-time"}},
                {"name":"waitEndsBefore","in":"query","description":"Selects waiting runs whose wait ends before this time, as waiting does. Requires inspection access.","schema":{"type":"string","format":"date-time"}},
                {"name":"ranOut","in":"query","description":"Selects runs that ran out of time in the period from ranOutAfter until ranOutBefore, which it requires. wait selects runs that had a wait which reached its own time limit, also if they went on since. case selects runs that reached their deadlineAt before they had ended. A run that retention erased is not found. Requires inspection access.","schema":{"type":"string","enum":["wait","case"]}},
                {"name":"ranOutStep","in":"query","description":"Selects by the step where the run was when it ran out of time. The run can be at another step now. Requires ranOut and workflow.","schema":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$"}},
                {"name":"ranOutAfter","in":"query","description":"The start of the period of ranOut. Requires ranOut.","schema":{"type":"string","format":"date-time"}},
                {"name":"ranOutBefore","in":"query","description":"The end of the period of ranOut, which it does not include. At most 31 days after ranOutAfter. Requires ranOut.","schema":{"type":"string","format":"date-time"}},
                {"name":"openWork","in":"query","description":"Selects runs with an open handover. With office, only the open handovers of that office and not its stopped runs. Requires inspection access.","schema":{"type":"boolean","const":true}},
                {"name":"state","in":"query","schema":run_state},
                {"name":"office","in":"query","description":"Work this office must act on in this workflow operator list: open handovers, including those of closed runs, and stopped runs that name it for the run deadline. Requires inspection access.","schema":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$"}},
                {"name":"reminder","in":"query","description":"Select runs with a message of a wait in this state, including closed runs without a handover: a reminder of a review or the notice of a correction. unknown selects an unconfirmed submission, retry a notice that has not gone out yet and goes out later, rejected a message that was not sent. Requires workflow inspection access. Inspect the run for the step and visit.","schema":{"type":"string","enum":["unknown","retry","rejected"]}},
                {"name":"attention","in":"query","description":"True selects effective states attention and failed; false excludes both. Composes with state.","schema":{"type":"boolean"}},
                {"name":"proposal","in":"query","description":"Selects runs waiting on this BReg Proposal, matched through the keyed wait commitment.","schema":{"type":"string","format":"uuid"}},
                {"name":"turn","in":"query","description":"Selects runs whose Proposal wait last observed this turn.","schema":{"type":"string","enum":["party","official","nobody"]}},
                {"name":"outcome","in":"query","description":"Selects runs that finished with this workflow outcome, matched exactly. A name no run finished with selects none.","schema":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$"}}
            ]);
        }
        if id == "cancelRun" {
            op["description"] = json!("An authorized cancellation of a parked completion wait with onCancel records durable intent and takes that authored path, after any leased read settles or expires. On a live call whose direct next step is an observing wait-for with onCancel, cancellation before dispatch sends nothing: pending ends cancelled, while leased before the dispatch fence first answers attention with cancelRequested true and ends cancelled after settlement or lease expiry. After dispatch intent is recorded, cancellation records deferred intent (authoredCancelRequested true, cancelRequested false), and repeating cancellation preserves it. Accepted correlated settlement, through worker settlement or supported reconcile, takes onCancel in the same transaction without leaving a wait or reading its result. A definite first refusal, a definite retryable failure without prior uncertainty, or a route completed without effect ends ordinary cancelled with no cleanup. Any other non-wait or uncorrelatable settlement with dispatch risk ends cancelled-after-effect. While an automatic uncertain-busy retry is runnable, the run stays running with authoredCancelRequested true. Any other unknown outcome, or a refusal after an earlier unknown outcome, keeps attention, cleanup intent, and replay available for authorized retry-same with the frozen command and original idempotency key or supported reconcile, so a later accepted replay takes onCancel (withdrawing exactly once in the review example). If the receiver's idempotency receipt has expired, the run stays held unresolved. Other cancellation stops future calls where possible and never implicitly reverses an accepted product effect. With expected.checked, an operator ends a run whose command is in doubt. See the Coordinator operate guide for recovery details.");
        }
        if id == "retainTerminal" {
            op["description"] = json!("Erases retained payloads of terminal runs completed before the requested cutoff up to the requested limit, or returns a read-only snapshot count of eligible runs when dryRun is true without taking write locks. A preview count reflects eligibility at one moment, so a later erase can differ if runs settle in between.");
        }
        if id == "startRun" {
            op["parameters"] = json!([{"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string","minLength":1,"maxLength":256,"pattern":"^[!-~]+$"}}]);
        }
        if let Some(request) = request {
            op["requestBody"] = json!({"required":true,"content":{"application/json":{"schema":{"$ref":format!("#/components/schemas/{request}")}}}});
        }
        paths.entry(path.to_owned()).or_insert_with(|| json!({}))[method] = op;
    }
    let mut completion_parameters = vec![json!({
        "name":"Registry-Recipient-Binding","in":"header","required":true,
        "description":"Selects the connection that verifies the delivery.",
        "schema":{"type":"string","pattern":"^[!-~]{1,256}$","minLength":1,"maxLength":256}
    })];
    completion_parameters.extend(admission_contracts::webhook_parameters());
    paths.insert(
        registry_review_protocol::REVIEW_COMPLETIONS_PATH.into(),
        json!({"post":{
            "operationId":"receiveReviewCompletion",
            "summary":summary("receiveReviewCompletion"),
            "description":"Casework's completion destination for a review producer connection reports that a review result exists. The event only wakes the step waiting on that request, which then reads the result with the connection's producer credential. The connection key verifies the signed webhook ID, Unix timestamp and exact body within 300 seconds in either direction. Every authentic, well-formed event answers 204 whether or not a step waits on its request.",
            "security":[{"reviewCompletion":[]}],
            "parameters":completion_parameters,
            "requestBody":{"required":true,"content":{"application/json":{"schema":{"$ref":"#/components/schemas/ReviewCompletion"}}}},
            "responses":{}
        }}),
    );
    let mut responses = problem_responses(&REVIEW_COMPLETION_PROBLEMS);
    responses["401"]["headers"]["WWW-Authenticate"] = admission_contracts::webhook_challenge();
    responses.insert(
        "204".into(),
        json!({"description":"Authentic completion accepted"}),
    );
    paths[registry_review_protocol::REVIEW_COMPLETIONS_PATH]["post"]["responses"] =
        Value::Object(responses);
    for (path, key, word) in [(HEALTH_PATH, "live", "ok"), (READY_PATH, "ready", "ready")] {
        let mut responses = problem_responses(&[ProblemCode::RequestMethodNotAllowed]);
        let mut schema = json!({"type":"object","required":[key,"status"],"properties":{key:{"type":"boolean"},"status":{"const":word}}});
        if path == READY_PATH {
            schema["required"] = json!([key, "status", "posture", "developmentSettings"]);
            schema["properties"]["posture"] = json!({"enum": ["production", "development"]});
            schema["properties"]["developmentSettings"] = json!({"type": "array", "items": {
                "type": "object", "required": ["code", "pointer"],
                "properties": {"code": {"type": "string"}, "pointer": {"type": "string"}}
            }});
        }
        responses.insert(
            "200".into(),
            json!({"description":"Health result","content":{"application/json":{"schema":schema}}}),
        );
        responses.insert(
            "503".into(),
            json!({"description":"Deployment unavailable or in recovery hold"}),
        );
        paths.insert(
            path.into(),
            json!({"get":{"operationId":key,"summary":summary(key),"responses":responses}}),
        );
    }
    let problem_codes: Vec<&str> = ProblemCode::ALL.iter().map(|p| p.code()).collect();
    let problem_types: Vec<String> = problem_codes.iter().map(|code| type_uri(code)).collect();
    let nullable_text = json!({"type":["string","null"]});
    let date = json!({"type":"string","format":"date-time"});
    let operation_ids: Vec<_> = crate::operations::descriptors()
        .iter()
        .map(|operation| operation.id)
        .collect();
    let mut recovery_block_reasons = [
        RetryBlockReason::NotRecoverable,
        RetryBlockReason::DeadlineReached,
        RetryBlockReason::ReceiptExpired,
        RetryBlockReason::BindingChanged,
        RetryBlockReason::OtherBindingLive,
        RetryBlockReason::SnapshotIncompatible,
        RetryBlockReason::Cancelled,
        RetryBlockReason::RestoreHold,
        RetryBlockReason::RestoreReviewRequired,
        RetryBlockReason::PayloadErased,
        RetryBlockReason::EvaluationUncertain,
        RetryBlockReason::MutationUncertain,
    ]
    .into_iter()
    .map(|reason| serde_json::to_value(reason).expect("recovery reason serializes"))
    .collect::<Vec<_>>();
    recovery_block_reasons.push(Value::Null);
    let status = json!({"type":"object","required":["runId","workflow","workflowRevision","bindingDigest","step","state","admittedAt","deadlineAt","uncertain","cancelRequested","authoredCancelRequested","restoreReviewRequired"],"properties":{"runId":{"type":"string","format":"uuid"},"workflow":{"type":"string"},"workflowLabel":{"type":["string","null"],"description":"The authored title of the workflow, as packaged in the definition this run was admitted on. Null when the workflow has no title or retention erased the run payload."},"caseReference":{"type":["object","null"],"additionalProperties":false,"required":["label","value"],"properties":{"label":{"type":"string","description":"The name of the field, as packaged in the definition this run was admitted on."},"value":{"type":["string","null"],"pattern":"^[A-Za-z0-9._:/#-]{1,64}$","description":"Null when the start had no value in this field, or one that is not a reference: 1 to 64 ASCII letters, digits, and . _ : / # -."}},"description":"For operators only: the field of the start by which the workflow owner lets operators know a case. It was read once at the start and never changes. Null for every other caller, when the workflow names no field, and after retention erased the run payload."},"workflowRevision":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"bindingDigest":{"type":"string"},"step":{"type":"string"},"stepLabel":{"type":["string","null"],"description":"The authored label of the current step, as packaged in the workflow definition this run was admitted on; a later package that relabels the step does not change it. Null when the step has no label or retention erased the run payload."},"state":run_state,"outcome":nullable_text,"output":{},"failureCode":nullable_text,"failurePath":{"type":["string","null"],"pattern":"^(/([^~]|~[01])*)?$"},"admittedAt":date,"deadlineAt":date,"nextDueAt":{"type":["string","null"],"format":"date-time"},"uncertain":{"type":"boolean"},"cancelRequested":{"type":"boolean","description":"Ordinary cancellation is irreversible and prevents later workflow effects; an uncertain evaluation may still have run at its provider."},"authoredCancelRequested":{"type":"boolean","description":"An authorized cancellation took an adjacent completion wait's authored onCancel path, or recorded deferred intent on the directly preceding call after dispatch intent was recorded. Settlement of that call and dispatch of the cleanup path remain runnable, including automatic uncertain-busy retries, supported reconcile, and authorized retry-same with the original key while unknown or after a refusal following an unknown outcome (subject to receiver receipt expiry). Repeated cancellation preserves this intent, and the Coordinator operate guide covers full recovery details."},"restoreReviewRequired":{"type":"boolean"},"office":{"type":["string","null"],"description":"For operators only: the office that must act on this run now. An open handover names it, or the run deadline's follow-up while the run is stopped in attention or failed. It does not settle an uncertain call or make one safe to repeat."},"officeLabel":{"type":["string","null"],"description":"For operators only: the name of the office in the definition this run was admitted on. Null when there is no office, and for a package built before v0.62.0. Show the office identifier then."},"revisionFinding":{"type":["string","null"],"enum":["revision-unrecognized","revision-before-request",null],"description":"Why the newer revision that a correction last read does not answer the request for changes: its status or submission time cannot be read, or it was submitted before the request. The run keeps waiting, and the code remains after the correction is overdue."},"followUpResolvedBy":{"type":["string","null"],"enum":["service","person",null],"description":"For operators only: who closed this run's follow-up work. With service, the owning service confirmed the outcome. With person, an authorized operator recorded a reference and no service confirmed it. Null while the work is open, when there is none, and after erasure."},"followUpRecordedAt":{"type":["string","null"],"format":"date-time","description":"For operators only: when this run's follow-up work was handed to its office. Null when there is none. A stopped run that no office has taken over yet has only stoppedAt."},"stoppedAt":{"type":["string","null"],"format":"date-time","description":"When the run entered the stop that state shows: attention, failed or an end state. A run that stops again after a retry has the time of the last stop. A restore hold keeps the time of a run that had already stopped. Null while the run is running or cancel-requested."}},"allOf":[
        {"if":{"required":["state"],"properties":{"state":{"const":"finished"}}},"then":{"required":["outcome"],"properties":{"outcome":{"type":"string"}}}},
        {"if":{"required":["output"],"properties":{"output":{"not":{"type":"null"}}}},"then":{"required":["outcome"],"properties":{"outcome":{"type":"string"}}}},
        {"if":{"required":["outcome"],"properties":{"outcome":{"type":"string"}}},"then":{"anyOf":[
            {"required":["state"],"properties":{"state":{"const":"finished"}}},
            {"required":["state","restoreReviewRequired"],"properties":{"state":{"const":"attention"},"restoreReviewRequired":{"const":true}}}
        ]}}
    ]});
    let reason_codes: Vec<&str> = CoordinatorReasonCode::ALL
        .iter()
        .map(|code| code.as_str())
        .collect();
    let mut schemas = json!({
      "CheckoutBill":{"type":"object","additionalProperties":false,"required":["billId","billVersion"],"properties":{"billId":{"type":"string","format":"uuid"},"billVersion":{"type":"integer","minimum":1,"maximum":9007199254740991_u64}}},
      "CollectionCheckout":{"type":"object","additionalProperties":false,"required":["billId","billVersion","collectionId"],"properties":{"billId":{"type":"string","format":"uuid"},"billVersion":{"type":"integer","minimum":1,"maximum":9007199254740991_u64},"collectionId":{"type":"string","format":"uuid"},"destination":{"type":"string","format":"uri","maxLength":256,"description":"Present only for a payable interactive collection. Keep this URL out of logs and stored results."}}},
      "WorkflowContract":{"type":"object","additionalProperties":false,"required":["workflow","workflowRevision","input","outcomes"],"properties":{"workflow":{"type":"string"},"workflowRevision":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"input":{},"outcomes":{"type":"object","minProperties":1,"maxProperties":64}}},
      "Start":{"type":"object","additionalProperties":false,"required":["workflow","workflowRevision","input"],"properties":{"workflow":{"type":"string","minLength":1,"maxLength":64},"workflowRevision":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"input":{}}},
      "ExecutionReviewed":{"type":"object","required":["executionRecoveryReviewed"],"properties":{"executionRecoveryReviewed":{"type":"boolean"}}},
      "AdmissionHold":{"type":"object","required":["admissionsHold"],"properties":{"admissionsHold":{"type":"boolean"}}},
      "Retention":{"type":"object","additionalProperties":false,"required":["before","limit"],"properties":{"before":{"type":"string","format":"date-time"},"limit":{"type":"integer","minimum":1,"maximum":100},"dryRun":{"type":"boolean","default":false,"description":"When true, counts the terminal runs eligible under the same before and limit without erasing payloads or taking write locks. The returned eligible count is a snapshot taken at one moment, so a later erase can differ if runs settle in between."}}},
      "RunStatus":status,"RunList":{"type":"object","required":["runs"],"properties":{"runs":{"type":"array","maxItems":100,"items":{"$ref":"#/components/schemas/RunStatus"}},"nextCursor":{"type":"string","description":"Present when another page may exist; continue with the same filters."}}},
      "StepStatus":{"type":"object","required":["step","state","generation","attempt","commandPrepared","uncertain","receiptExpired"],"properties":{"step":{"type":"string"},"state":{"type":"string"},"generation":{"type":"integer"},"attempt":{"type":"integer"},"nextDueAt":{"type":["string","null"],"format":"date-time"},"leaseExpiresAt":{"type":["string","null"],"format":"date-time"},"commandPrepared":{"type":"boolean"},"uncertain":{"type":"boolean"},"receiptExpired":{"type":"boolean"},"failureCode":{"type":["string","null"]},"failurePath":{"type":["string","null"],"pattern":"^(/([^~]|~[01])*)?$"},"holdDetail":{"type":"object","additionalProperties":false,"required":["date","recordIds"],"properties":{"date":{"type":"string","format":"date"},"recordIds":{"type":"array","items":{"type":"string"}}}},"connection":{"type":"string","description":"The configured name of the connection this step calls. For a wait it is the connection of the step it observes. Absent for a step that calls nothing, and when the run's definition cannot be read. It never names an address, identity, scope or credential."}}},
      "OperationIdentity":{"type":"object","additionalProperties":false,"description":"Pinned public operation contract; does not establish current authority or receipt availability.","required":["id","version","product","effect","keyRequirement","requiresPreparation","recovery","readReceipt"],"properties":{"id":{"type":"string","enum":operation_ids},"version":{"type":"integer","minimum":1},"product":{"type":"string"},"effect":{"type":"string","enum":["read","mutation","evaluation"]},"keyRequirement":{"type":"string","enum":["none","required"]},"requiresPreparation":{"type":"boolean"},"recovery":{"type":"string","enum":["read-again","same-command-and-receipt","same-command","hold-after-dispatch"]},"readReceipt":{"type":"boolean"}}},
      "EffectStatus":{"type":"object","additionalProperties":false,"required":["step","operation","operationRevision","state"],"properties":{"step":{"type":"string"},"operation":{"$ref":"#/components/schemas/OperationIdentity"},"operationRevision":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"connection":{"type":"string","description":"The configured name of the connection this step calls."},"state":{"type":"string","enum":["accepted","unknown"]}}},
      "WaitStatus":{"type":"object","additionalProperties":false,"required":["step","acceptedStep","completion","completionRevision","timeoutAt","nextObservationAt","notBefore","minimumIntervalSeconds","observations","observationLimit"],"properties":{"step":{"type":"string"},"acceptedStep":{"type":"string"},"completion":{"type":"string"},"completionRevision":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"timeoutAt":date,"nextObservationAt":{"type":["string","null"],"format":"date-time"},"notBefore":date,"minimumIntervalSeconds":{"type":"integer","minimum":30,"maximum":86400},"observations":{"type":"integer","minimum":0},"observationLimit":{"type":"integer","minimum":1},"lastObservation":{"type":"object","additionalProperties":false,"required":["state","submissionVersion","observedAt","stateSince"],"properties":{"state":{"type":"string"},"turn":{"type":"string"},"submissionVersion":{"type":"integer","minimum":0},"handoffRefusal":{"type":"string"},"observedAt":date,"stateSince":date}},"requestLink":{"type":"string","format":"uri","description":"Operator-facing request link on inspection of an eligible retained BReg Proposal or Casework review wait when its connection configures a template."}}},
      "RunInspection":{"type":"object","required":["run","steps","effects","waits","recovery"],"properties":{"run":{"$ref":"#/components/schemas/RunStatus"},"steps":{"type":"array","items":{"$ref":"#/components/schemas/StepStatus"}},"effects":{"type":"array","items":{"$ref":"#/components/schemas/EffectStatus"}},"waits":{"type":"array","items":{"$ref":"#/components/schemas/WaitStatus"}},"recovery":{"type":"object","required":["retryAllowed"],"properties":{"retryAllowed":{"type":"boolean","description":"Whether the current run state permits retry, independently of the caller."},"retryAuthorized":{"type":"boolean","description":"Whether the caller has retry-same authority for this workflow. Older servers may omit this field. Require true before offering a retry. The request checks authority again."},"reason":{"type":["string","null"],"enum":recovery_block_reasons},"operation":{"$ref":"#/components/schemas/OperationIdentity"},"connection":{"type":"string","description":"The connection of the current step, as on its entry in steps."},"repeatableUntil":{"type":"string","format":"date-time","description":"The time limit for automatic repeats of a command in doubt. A BReg Action, Proposal start, submission or cancellation, or Casework review request has one hour from the first send with a known caller. A service with repeatedCommand has nine tenths of the shortest declared interval. Every send must have been covered. Omitted when failureCode rules out a repeat, for example caller-changed or repeat-too-late."}},"allOf":[{"if":{"required":["retryAllowed"],"properties":{"retryAllowed":{"const":true}}},"then":{"properties":{"reason":{"type":"null"},"nextAction":false}},"else":{"required":["reason"],"properties":{"reason":{"type":"string"}}}}]}}},
      "RetryScheduled":{"type":"object","required":["runId","status"],"properties":{"runId":{"type":"string","format":"uuid"},"status":{"const":"retry-scheduled"}}},
      "Hold":{"type":"object","required":["restoreHold"],"properties":{"restoreHold":{"type":"boolean"}}},
      "Erased":{"type":"object","additionalProperties":false,"required":["erased"],"properties":{"erased":{"type":"integer","minimum":0}}},
      "RetentionPreview":{"type":"object","additionalProperties":false,"description":"Read-only snapshot count of terminal runs eligible for payload erasure under the request cutoff and limit. A later erase can differ if runs settle in between.","required":["dryRun","eligible"],"properties":{"dryRun":{"const":true},"eligible":{"type":"integer","minimum":0,"description":"Snapshot count taken at one moment of eligible terminal runs up to the request limit. A later erase can differ if runs settle in between."}}},
      "RetentionResult":{"oneOf":[{"$ref":"#/components/schemas/Erased","not":{"anyOf":[{"required":["dryRun"]},{"required":["eligible"]}]}},{"$ref":"#/components/schemas/RetentionPreview","not":{"required":["erased"]}}]},
      "Problem":{"type":"object","additionalProperties":false,"required":["type","title","status","detail","code","traceId"],"properties":{"type":{"type":"string","enum":problem_types},"title":{"type":"string"},"status":{"type":"integer"},"detail":{"type":"string"},"code":{"type":"string","enum":problem_codes},"traceId":{"type":"string"},"pointer":{"type":"string"},"failedCheck":{"type":"string","description":"The check that refused the request, included only in development."}}}
    });
    schemas["Doctor"] = json!({"type":"object","required":["activationReady","state","findings","shutdownGraceSeconds","connections"],"properties":{"activationReady":{"type":"boolean"},"findings":{"type":"array","maxItems":1,"items":{"type":"object","required":["code","message","suggestedAction"],"properties":{"code":{"const":"platform.activation.posture-mismatch"},"message":{"type":"string"},"suggestedAction":{"type":"string"}}}},"state":{"type":"object","required":["databaseId","schemaVersion","restoreHold","auditReady","admissionsHold","restoreReviewRequired","states","uncertain","terminalPayloads","oldestTerminalPayloadAt","proposalWaitsByTurn","heldRunCount","heldRuns","lastSendFromAnotherDatabase"],"properties":{"databaseId":{"type":"string"},"schemaVersion":{"type":"integer"},"restoreHold":{"type":"boolean"},"auditReady":{"type":"boolean"},"admissionsHold":{"type":"boolean"},"restoreReviewRequired":{"type":"integer","minimum":0},"states":{"type":"object","additionalProperties":{"type":"integer"}},"uncertain":{"type":"integer"},"oldestDueAt":{"type":["string","null"],"format":"date-time"},"terminalPayloads":{"type":"integer","minimum":0},"oldestTerminalPayloadAt":{"type":["string","null"],"format":"date-time"},"proposalWaitsByTurn":{"$ref":"#/components/schemas/ProposalWaitsByTurn"},"heldRunCount":{"type":"integer","minimum":0},"heldRuns":{"$ref":"#/components/schemas/HeldRuns"},"lastSendFromAnotherDatabase":{"type":["boolean","null"],"description":"Whether the newest saved send came from another database than this one. Expected after a planned switch, until the next command is sent. After a restore, stop Coordinator and place the restore hold. False does not prove that no command is missing in this database. Null when it is not known."}}}}});
    schemas["OfficeResolution"] = json!({"type":"object","additionalProperties":false,"required":["reasonCode","operatorReference"],"properties":{"reasonCode":{"const":"settled-out-of-band"},"operatorReference":{"$ref":"#/components/schemas/OperatorReference"}}});
    schemas["SourceConfirmation"] = json!({"type":"object","additionalProperties":false,"required":["reasonCode"],"properties":{"reasonCode":{"$ref":"#/components/schemas/ReasonCode","not":{"const":"other"}}}});
    schemas["ReminderLookup"] = json!({"type":"object","additionalProperties":false,"required":["step","visit","reasonCode"],"properties":{"step":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$"},"visit":{"type":"integer","minimum":1,"maximum":256},"reasonCode":{"$ref":"#/components/schemas/ReasonCode"},"operatorReference":{"$ref":"#/components/schemas/OperatorReference"}},"allOf":[{"if":{"properties":{"reasonCode":{"const":"other"}}},"then":{"required":["operatorReference"]}}]});
    schemas["ReminderSettlement"] = json!({"type":"object","additionalProperties":false,"required":["step","visit","reasonCode","operatorReference"],"properties":{"step":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$"},"visit":{"type":"integer","minimum":1,"maximum":256},"reasonCode":{"const":"settled-out-of-band"},"operatorReference":{"$ref":"#/components/schemas/OperatorReference"}}});
    schemas["RunInspection"]["properties"]["followUp"] = json!({"type":"object","required":["office","work","resolution","recordedAt","resolvedAt"],"properties":{"office":{"type":"string"},"work":{"type":"string"},"resolution":{"enum":["source-confirmation-required","recorded-reference"]},"recordedAt":date,"resolvedAt":{"type":["string","null"],"format":"date-time"},"resolvedBy":{"type":"string","enum":["service","person"],"description":"Who closed the work, once it is closed. With service, the owning service confirmed the outcome. With person, an authorized operator recorded a reference and no service confirmed it."}}});
    schemas["RunInspection"]["properties"]["followUp"]["properties"]["requestLink"] = json!({"type":"string","format":"uri","description":"The original Casework request for this unresolved handover, when the pinned connection provides a staff link."});
    schemas["RunInspection"]["properties"]["reminders"] = json!({"type":"array","items":{"type":"object","required":["step","visit","state","recordedAt"],"properties":{"step":{"type":"string"},"visit":{"type":"integer","minimum":1,"maximum":256},"state":{"enum":["unknown","retry","accepted","rejected"],"description":"The message of the wait at step: the reminder of a review or the notice of a correction. retry is a notice that was not sent yet and goes out at a later check of the correction. rejected was not sent. With resolvedBy, a person closed an unknown message for which Messaging holds no receipt, and nobody knows whether it arrived."},"recordedAt":date,"resolvedAt":date,"resolvedBy":{"const":"person"}}}});
    schemas["RunInspection"]["properties"]["followUp"]["properties"]["continuation"] = json!({"type":"string","format":"uuid","description":"One linked continuation of the original review. The original run remains closed."});
    schemas["OfficeDisposition"] = json!({"type":"object","additionalProperties":false,"required":["reasonCode","operatorReference"],"properties":{"reasonCode":{"const":"other"},"operatorReference":{"$ref":"#/components/schemas/OperatorReference"}}});
    schemas["RunInspection"]["properties"]["followUp"]["properties"]["noticeRequired"] = json!({"type":"boolean","description":"The receipt arrived after the deadline. The office must record the outcome and notice."});
    schemas["RunInspection"]["properties"]["followUp"]["properties"]["requestMayBeOpen"] = json!({"type":"boolean","description":"The review request may still be open, because its withdrawal was never confirmed or because nobody withdrew it. Look in Casework before closing the work. Absent once the work is closed."});
    schemas["RunInspection"]["properties"]["recovery"]["properties"]["nextAction"] = json!({"const":"reconcile","description":"Check the original Action receipt without resending the command."});
    schemas["RunInspection"]["properties"]["receiptCheck"] = json!({"type":"object","additionalProperties":false,"required":["result","lasting"],"description":"Only in the answer of reconcile: what the lookup of the original receipt found. It never permits anything: offer a retry only when retryAllowed and retryAuthorized are true.","properties":{"result":{"type":"string","enum":["confirmed","not-confirmed","still-unknown","unavailable"],"description":"confirmed: the original receipt matched and the step is settled. not-confirmed: the service cannot match a receipt, or it expired. This does not show that the request never arrived. still-unknown: the payment service has this request and does not know how it ended. Money may have moved. unavailable: the lookup gave no usable answer, which says nothing about the request."},"lasting":{"type":"boolean","description":"True only with unavailable, when a later lookup meets the same cause. An administrator has to look at the connection or the service. False with unavailable means that a later lookup can succeed."}}});
    schemas["OfficeException"] = json!({"type":"object","additionalProperties":false,"required":["outcomeReference","noticeReference"],"properties":{"outcomeReference":{"$ref":"#/components/schemas/OperatorReference"},"noticeReference":{"$ref":"#/components/schemas/OperatorReference"}}});
    let count = json!({"type":"integer","minimum":0});
    schemas["Doctor"]["properties"]["state"]["properties"]["revisions"] = json!({"type":"array","description":"Dependencies grouped by admitted revision. Counts overlap and dependentRuns counts each run once.","items":{"type":"object","properties":{"workflow":{"type":"string"},"workflowRevision":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"dependentRuns":count,"waiting":count,"uncertain":count,"held":count,"outstanding":count,"oldestAdmission":date,"latestDeadline":date,"observedAt":date}}});
    schemas["Doctor"]["properties"]["state"]["required"]
        .as_array_mut()
        .expect("the doctor state lists its required members")
        .push(json!("processes"));
    schemas["Doctor"]["properties"]["state"]["properties"]["processes"] = json!({"type":["array","null"],"description":"The processes that have a database session of this deployment, read from PostgreSQL, or null when they are not known, for example behind a connection pooler or when the read failed. A process that was killed can stay in the list for a while.","items":{"type":"object","required":["version","mode","sameSettings","thisProcess","connectedSince","lastSeenSecondsAgo"],"properties":{"version":{"type":"string"},"mode":{"enum":["serve","recovery-only"]},"sameSettings":{"type":"boolean","description":"Whether it has the connection settings that were last applied."},"thisProcess":{"type":"boolean","description":"Whether it is the process that answers."},"connectedSince":{"type":["string","null"],"format":"date-time","description":"When its oldest open session began."},"lastSeenSecondsAgo":{"type":["integer","null"],"minimum":0,"description":"A healthy process is seen many times a second, and one for recovery at least every 30 seconds. More than 60 seconds means that it hangs or is gone."}}}});
    schemas["Doctor"]["properties"]["shutdownGraceSeconds"] = json!({"type":"integer","minimum":15,"maximum":131,"description":"How long a stop of this process can take. Let your supervisor wait ten seconds longer before it kills the process."});
    schemas["Doctor"]["properties"]["connections"] = json!({"type":"object","description":"The limits in use for each connection of the runtime file, by its name, and whether it is paused.","additionalProperties":{"$ref":"#/components/schemas/ConnectionLimits"}});
    schemas["ConnectionLimits"] = json!({"type":"object","required":["maximumConcurrentCalls","paused"],"properties":{"paused":{"type":"boolean","description":"Whether this process holds back the steps of the connection, because its service failed three times in a row. One step tries every 30 seconds to 5 minutes, and the first clear answer ends it. If only commands failed, reads go on."},"maximumConcurrentCalls":{"type":"integer","minimum":1,"maximum":7,"description":"How many steps this process lets call the connection at the same time. A small database pool can make it lower than the number in the runtime file."},"attemptTimeoutMilliseconds":{"type":"integer","minimum":1,"maximum":120000,"description":"Only for an outside service: the time of one call."},"maximumResponseBytes":{"type":"integer","minimum":1,"description":"Only for an outside service: the largest answer that is read."},"automaticRepeatSeconds":{"type":"integer","const":3600,"description":"Time from the first send for automatic repeats of a BReg Action, Proposal start, submission or cancellation, or a Casework review request."},"keyRecognizedHours":{"type":"integer","minimum":1,"maximum":8760,"description":"Only when the operator declared repeatedCommand: how long the service recognises the key of a command. Until nine tenths of it are over, a command in doubt goes again by itself."}}});
    schemas["ReasonCode"] = json!({"type":"string","enum":reason_codes,"description":"Closed operator reason code recorded in the audit journal in clear."});
    schemas["OperatorReference"] = json!({"type":"string","minLength":1,"maxLength":64,"pattern":OPERATOR_REFERENCE_PATTERN,"description":"The identifier of the operator's change or incident record in an external tracker: 1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit. Recorded in the audit journal in clear."});
    schemas["Reason"] = json!({"type":"object","additionalProperties":false,"required":["reasonCode"],"properties":{"reasonCode":{"$ref":"#/components/schemas/ReasonCode"},"operatorReference":{"$ref":"#/components/schemas/OperatorReference"}},"allOf":[{"if":{"required":["reasonCode"],"properties":{"reasonCode":{"const":"other"}}},"then":{"required":["operatorReference"]}}]});
    schemas["RetrySame"] = schemas["Reason"].clone();
    schemas["CancelRun"] = schemas["Reason"].clone();
    let optional_date = json!({"type":["string","null"],"format":"date-time"});
    schemas["RunCounts"] = json!({"type":"object","additionalProperties":false,"required":["observedAt","scope","truncated","deadlineBefore","waitEndsBefore","groups","officeWork","runsWithUnconfirmedReminder","ranOut"],"properties":{"observedAt":date,"scope":{"type":"object","additionalProperties":false,"required":["workflows"],"description":"The workflows that these numbers cover: those that the caller may inspect.","properties":{"workflows":{"type":"array","maxItems":64,"items":{"type":"string"}}}},"truncated":{"type":"boolean","description":"More than 1000 groups, 1000 entries of office work or 1000 steps of ranOut exist. The answer keeps stopped runs first and then the nearest time limit, the oldest office work, and the steps with the most runs."},"deadlineBefore":{"type":"string","format":"date-time","description":"The time that deadlineSoon used. Pass it to listRuns to open the same runs."},"waitEndsBefore":{"type":"string","format":"date-time","description":"The time that waiting.endingSoon used. Pass it to listRuns to open the same runs."},"groups":{"type":"array","maxItems":1000,"items":{"$ref":"#/components/schemas/RunGroup"}},"officeWork":{"type":"array","maxItems":1000,"items":{"$ref":"#/components/schemas/OfficeWorkCount"}},"runsWithUnconfirmedReminder":{"type":"integer","minimum":0,"description":"Runs, not reminders. listRuns with reminder=unknown returns them."},"ranOut":{"type":"object","additionalProperties":false,"required":["from","to","steps"],"description":"Runs that ran out of time in the period, among the runs still kept: retention erases this record with the run.","properties":{"from":date,"to":{"type":"string","format":"date-time","description":"The period does not include this time."},"steps":{"type":"array","maxItems":1000,"items":{"$ref":"#/components/schemas/RanOutStep"}}}}}});
    schemas["RanOutStep"] = json!({"type":"object","additionalProperties":false,"description":"Runs, not visits: a run whose wait ran out twice at one step counts once. listRuns with workflow, workflowRevision, ranOutStep, ranOut, ranOutAfter=from and ranOutBefore=to returns them.","required":["workflow","workflowLabel","workflowRevision","step","stepLabel","byCaseLimit","byWaitLimit"],"properties":{"workflow":{"type":"string"},"workflowLabel":{"type":["string","null"],"description":"From the active package if it has this revision, and otherwise from the newest run of this revision in the answer."},"workflowRevision":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"step":{"type":"string","description":"The step where the runs were then. They can be at another step now."},"stepLabel":{"type":["string","null"]},"byCaseLimit":{"type":"integer","minimum":0,"description":"Runs that reached their deadlineAt before they had ended. Includes a run in attention with the code deadline-reached, whose result is unknown. ranOut=case opens them."},"byWaitLimit":{"type":"integer","minimum":0,"description":"Runs with a wait that reached its own time limit. A wait that ended for the case limit or for a deadline that its service set is not one. ranOut=wait opens them."}}});
    schemas["RunGroup"] = json!({"type":"object","additionalProperties":false,"description":"Current runs with the same workflow, revision, step, state, failure code and doubt. listRuns with current=true and these values returns them. Use failureCode=none when it is null.","required":["workflow","workflowLabel","workflowRevision","step","stepLabel","state","failureCode","uncertain","connection","count","earliestAdmittedAt","latestAdmittedAt","earliestStoppedAt","latestStoppedAt","nearestDeadlineAt","deadlineSoon","waiting"],"properties":{"workflow":{"type":"string"},"workflowLabel":{"type":["string","null"],"description":"From the active package if it has this revision, and otherwise from the newest run of this revision in the answer."},"workflowRevision":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"step":{"type":"string"},"stepLabel":{"type":["string","null"]},"state":run_state,"failureCode":{"type":["string","null"]},"uncertain":{"type":"boolean"},"connection":{"type":["string","null"],"description":"The configured name of the connection that the step calls. For a wait it is the connection of the step it observes. Null for a step that calls nothing, and when the stored definition cannot be opened."},"count":{"type":"integer","minimum":1},"earliestAdmittedAt":date,"latestAdmittedAt":date,"earliestStoppedAt":optional_date,"latestStoppedAt":optional_date,"nearestDeadlineAt":{"type":["string","null"],"format":"date-time","description":"Null for runs that have ended."},"deadlineSoon":{"type":"integer","minimum":0,"description":"Runs of the group whose limit is before deadlineBefore, including limits that have passed. Add deadlineBefore to the group's list to open them."},"waiting":{"type":"object","additionalProperties":false,"required":["count","oldestStartedAt","endingSoon"],"properties":{"count":{"type":"integer","minimum":0,"description":"Runs of the group that wait now for an answer. Add waiting=true to the group's list to open them."},"oldestStartedAt":optional_date,"endingSoon":{"type":"integer","minimum":0,"description":"Waits that end before waitEndsBefore. Add waitEndsBefore to the group's list to open them."}}}}});
    schemas["RunHistory"] = json!({"type":"object","additionalProperties":false,"required":["runId","workflow","workflowRevision","complete","items"],"properties":{"runId":{"type":"string","format":"uuid"},"workflow":{"type":"string"},"workflowRevision":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$","description":"The revision that the run was admitted with. A run keeps it."},"complete":{"type":"boolean","description":"Whether the history begins with the start of the run."},"items":{"type":"array","maxItems":100,"items":{"$ref":"#/components/schemas/HistoryEntry"}},"nextCursor":{"type":"string","description":"Present when more entries follow."}}});
    schemas["HistoryEntry"] = json!({"type":"object","additionalProperties":false,"description":"One thing that happened to a run. It never holds an input, an output, a person or text from a service. Accept a kind and a cause that you do not know.","required":["recordedAt","kind","step","stepLabel","visit","attempts","result","cause","reasonCode","operatorReference"],"properties":{"recordedAt":date,"kind":{"type":"string","description":"started, call-sent, call-not-sent, call-accepted, call-refused, call-uncertain, call-failed, route-chosen, timer-passed, wait-started, wait-ended, correction-asked, correction-received, operator-action, requester-action, receipt-check, work-opened, work-closed, reminder-sent, reminder-settled, limit-reached, held, hold-lifted, stopped or ended. call-sent stands only for a call that changes something. call-not-sent after it says that this call never left Coordinator. call-failed can also mean that the call was not made."},"step":{"type":"string"},"stepLabel":{"type":["string","null"]},"visit":{"type":["integer","null"],"minimum":1,"description":"Counts repeated calls, waits and corrections of the same step, from 1."},"attempts":{"type":["integer","null"],"minimum":0,"description":"The attempts of a call, or how often a wait read its service."},"result":{"type":["string","null"],"description":"The next step, the action, the state, or what a check found."},"resultLabel":{"type":"string","description":"The label of the step in result, for every entry whose result is the next step. Absent when that step has no label, and when the stored definition cannot be opened."},"cause":{"type":["string","null"],"description":"A failure code, or for example answer, time-limit or case-limit when a wait ended. For the action retry-same it is the code that the operator named, if they named one that held a command. For the action cancel it is receiver or payment-provider, if the operator looked there."},"reasonCode":{"type":["string","null"],"description":"The reason that the operator or requester gave for an action."},"operatorReference":{"type":["string","null"],"description":"The external reference that came with the reason."}}});
    schemas["OfficeWorkCount"] = json!({"type":"object","additionalProperties":false,"description":"Open handovers of one office in one workflow. listRuns with workflow, office and openWork=true returns their runs.","required":["workflow","office","officeLabel","count","oldestRecordedAt"],"properties":{"workflow":{"type":"string"},"office":{"type":["string","null"],"description":"Null when the newest open work of the office cannot be read. The count is still right, and the service log names a run."},"officeLabel":{"type":["string","null"]},"count":{"type":"integer","minimum":1},"oldestRecordedAt":date}});
    schemas["RetrySame"]["properties"]["expected"] = json!({
        "type":"object","additionalProperties":false,"required":["step","generation"],
        "description":"Confirm the current step and its generation from inspection. A mismatch refuses the retry with 409 retry.refused.",
        "properties":{
            "step":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$"},
            "generation":{"type":"integer","minimum":1,"format":"int64"},
            "code":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$","description":"The failureCode of the run from inspection. Required when the run waits with caller-changed, database-changed, repeat-too-late or send-record-missing, and optional otherwise. With one of these codes it says that somebody looked at the receiver and that the command may be sent again, although the receiver may take it for a new one."}
        }
    });
    schemas["CancelRun"]["properties"]["expected"] = json!({
        "type":"object","additionalProperties":false,"required":["step","generation","held"],
        "dependentRequired":{"checked":["attempt"],"attempt":["checked"]},
        "description":"Confirm what the inspection showed: the current step, its generation, and whether the run is held. A mismatch refuses the cancel with 409 run.cancel-refused and changes nothing. Each check of a wait raises the generation, so inspect directly before the cancel. A run that has ended answers with its status.",
        "properties":{
            "step":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$"},
            "generation":{"type":"integer","minimum":1,"format":"int64"},
            "held":{"type":"boolean","description":"Whether failureCode of the run is definition-refused. A held run ends without the cancel route of its workflow."},
            "checked":{"type":"string","enum":["receiver","payment-provider"],"description":"Ends a run whose command is in doubt, because somebody looked for its effect: at the service that received the command, or for payments.request-disbursement/v1 at the payment provider's own statement. Takes attempt and an operatorReference. Coordinator sends nothing again. Where the service can answer for the original command, Coordinator asks it first: a receipt settles the step, the run goes on, and the answer is 409 run.cancel-refused. A payout also needs an answer of its Adapter. Otherwise the run ends as cancelled-after-effect with the failureCode receiver-checked, and uncertain stays true. The same request again answers with the status."},
            "attempt":{"type":"integer","minimum":0,"maximum":32767,"description":"The attempt of the step from the inspection, always and only with checked. A repeat that Coordinator makes by itself raises the attempt and keeps the generation. If a command went out after the inspection, the cancel is refused: look at the receiver again."}
        }
    });
    schemas["ReferencedReason"] = json!({"type":"object","additionalProperties":false,"required":["reasonCode","operatorReference"],"properties":{"reasonCode":{"$ref":"#/components/schemas/ReasonCode"},"operatorReference":{"$ref":"#/components/schemas/OperatorReference"}}});
    schemas["ExecutionRecovery"] = json!({"type":"object","additionalProperties":false,"required":["reasonCode","operatorReference","executionHistoryComplete","priorDeploymentFenced"],"properties":{"reasonCode":{"$ref":"#/components/schemas/ReasonCode"},"operatorReference":{"$ref":"#/components/schemas/OperatorReference"},"executionHistoryComplete":{"type":"boolean"},"priorDeploymentFenced":{"type":"boolean"}}});
    schemas["AdmissionRelease"] = json!({"type":"object","additionalProperties":false,"required":["reasonCode","operatorReference","admissionHistoryComplete","priorDeploymentFenced"],"properties":{"reasonCode":{"$ref":"#/components/schemas/ReasonCode"},"operatorReference":{"$ref":"#/components/schemas/OperatorReference"},"admissionHistoryComplete":{"type":"boolean"},"priorDeploymentFenced":{"type":"boolean"}}});
    let count = json!({"type":"integer","minimum":0});
    schemas["HeldRuns"] = json!({"type":"array","maxItems":100,"description":"The first live runs by run id held because this Coordinator version does not restore their retained definition; heldRunCount counts them all.","items":{"$ref":"#/components/schemas/HeldRun"}});
    schemas["HeldRun"] = json!({"type":"object","description":"A live run held because this Coordinator version does not restore its retained definition. Nothing runs for it; every other run continues. It ends by a cancel or at its deadline, or goes on when a release that restores the definition starts.","required":["runId","workflow","workflowRevision","reason","findingCode","advice"],"additionalProperties":false,"properties":{"runId":{"type":"string","format":"uuid"},"workflow":{"type":"string"},"workflowRevision":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"reason":{"const":"definition-refused"},"findingCode":{"type":"string"},"advice":{"type":"string"}}});
    schemas["ProposalWaitsByTurn"] = json!({"type":"object","description":"BReg Proposal waits by the turn their last answered read showed, counted from stored rows.","required":["party","official","nobody","unobserved"],"additionalProperties":false,"properties":{"party":count,"official":count,"nobody":count,"unobserved":count}});
    schemas["CheckNow"] = json!({"type":"object","additionalProperties":false,"required":["step"],"properties":{"step":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[A-Za-z0-9_-]+$","description":"The waiting step to read now, as inspect lists it under waits."}}});
    schemas["CheckNowResult"] = json!({"type":"object","required":["runId","step","nextObservationAt","observations","observationLimit"],"properties":{"runId":{"type":"string","format":"uuid"},"step":{"type":"string"},"nextObservationAt":{"type":["string","null"],"format":"date-time","description":"When the early read is due, no sooner than the read floor after the last read; null while a read is already in flight."},"observations":{"type":"integer","minimum":0},"observationLimit":{"type":"integer","minimum":1}}});
    admission_contracts::extend(&mut paths, &mut schemas);
    json!({"openapi":"3.1.0","info":{"title":"Registry Coordinator","version":env!("CARGO_PKG_VERSION"),"description":"Registry Coordinator HTTP contract. Refusals use the closed problem vocabulary."},"components":{"securitySchemes":{"bearer":{"type":"http","scheme":"bearer","bearerFormat":"JWT"},"reviewCompletion":{"type":"apiKey","in":"header","name":"webhook-signature","description":"Standard Webhooks signature verified by the completion key of the connection selected by Registry-Recipient-Binding."},"eventSource":{"type":"apiKey","in":"header","name":"webhook-signature","description":"Standard Webhooks signature verified by the event key configured for the workflow and trigger in the URL."}},"schemas":schemas},"paths":paths})
}

#[cfg(test)]
pub(crate) mod refusal_recording_tests {
    use super::*;
    use registry_platform_metrics::Exposition;
    use registry_platform_testing::CapturedDiagnosticLogs;
    use std::sync::Mutex;
    use tracing::instrument::WithSubscriber;

    #[tokio::test]
    async fn development_marks_route_refusals_and_fallbacks() {
        use tower::ServiceExt as _;

        let app = http_edge(
            Router::new().route("/v1/doctor", get(|| async { StatusCode::UNAUTHORIZED })),
            Router::new(),
            Arc::new(RefusalRecorder::new("coordinator").unwrap()),
            registry_platform_config::Posture::Development,
            false,
        );
        for (path, status) in [
            ("/v1/doctor", StatusCode::UNAUTHORIZED),
            ("/v1/unknown", StatusCode::NOT_FOUND),
        ] {
            let response = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri(path)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()["registry-posture"], "development");
        }
    }

    /// A value no refusal may carry into the counter or the log.
    const CANARY: &str = "canary-subject-7f3a91";

    fn exposition(recorder: &RefusalRecorder) -> String {
        let mut out = Exposition::new();
        recorder.counter().write(&mut out).unwrap();
        out.finish()
    }

    /// Send one request through the edge. Returns the status, the body, the
    /// counter exposition and the captured log.
    async fn refused(error: CoordinatorError) -> (StatusCode, Value, String, String) {
        refused_in(error, registry_platform_config::Posture::Production).await
    }

    pub(crate) async fn refused_in(
        error: CoordinatorError,
        posture: registry_platform_config::Posture,
    ) -> (StatusCode, Value, String, String) {
        use tower::ServiceExt as _;
        let recorder = Arc::new(RefusalRecorder::new("coordinator").unwrap());
        let error = Arc::new(Mutex::new(Some(error)));
        let app = http_edge(
            Router::new().route(
                "/v1/refuse",
                get(move || async move { problem(error.lock().unwrap().take().unwrap()) }),
            ),
            Router::new(),
            recorder.clone(),
            posture,
            false,
        );
        let captured = CapturedDiagnosticLogs::default();
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/refuse")
                    .header(
                        "traceparent",
                        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
                    )
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .with_subscriber(captured.subscriber())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 65_536)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap();
        let log = captured.text();
        (status, body, exposition(&recorder), log)
    }

    #[tokio::test]
    async fn call_context_failure_stays_in_the_operator_log_even_in_development() {
        let error = CoordinatorError::new("call-context.invalid", CANARY)
            .failing(FailedCheck::TokenClaims)
            .with_remedy(Some("ath-mismatch"));
        let (status, body, counters, log) =
            refused_in(error, registry_platform_config::Posture::Development).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.get("failedCheck").is_none());
        assert!(!body.to_string().contains("ath-mismatch"));
        assert!(log.contains("ath-mismatch"));
        assert!(counters.contains("coordinator_request_refusals_total{check=\"token-claims\"} 1"));
    }

    #[tokio::test]
    async fn the_development_body_names_the_failed_check_and_production_does_not() {
        let error = || crate::access::unauthenticated(FailedCheck::TokenSignature);
        let (production_status, production, _, _) = refused(error()).await;
        let (development_status, mut development, _, _) =
            refused_in(error(), registry_platform_config::Posture::Development).await;
        assert_eq!(production_status, development_status);
        assert!(production.get("failedCheck").is_none());
        assert_eq!(
            development.as_object_mut().unwrap().remove("failedCheck"),
            Some(json!("token-signature")),
        );
        assert_eq!(development, production);
    }

    #[tokio::test]
    async fn every_refusal_the_service_answers_is_counted_and_logged_under_its_check() {
        for (error, status, code, check) in [
            (
                crate::access::unauthenticated(FailedCheck::CredentialMissing),
                401,
                "authentication.refused",
                "credential-missing",
            ),
            (
                crate::access::unauthenticated(FailedCheck::TokenSignature),
                401,
                "authentication.refused",
                "token-signature",
            ),
            (
                CoordinatorError::new("access.unavailable", CANARY)
                    .failing(FailedCheck::KeySourceUnavailable),
                503,
                "service.unavailable",
                "key-source-unavailable",
            ),
            (
                CoordinatorError::new("access.denied", CANARY).failing(FailedCheck::Operation),
                403,
                "operation.not-authorized",
                "operation",
            ),
            (
                CoordinatorError::new("access.denied", CANARY).failing(FailedCheck::Scope),
                403,
                "operation.not-authorized",
                "scope",
            ),
            (
                CoordinatorError::new("event-unauthenticated", CANARY)
                    .failing(FailedCheck::DeliverySignature),
                401,
                "event.unauthenticated",
                "delivery-signature",
            ),
            (
                // Every store path raises this one code for a run the caller
                // cannot see, so the member is set where the answer is made.
                CoordinatorError::new("run-absent", CANARY),
                404,
                "run.not-visible",
                "visibility",
            ),
        ] {
            let (answered, body, counters, log) = refused(error).await;
            assert_eq!(answered.as_u16(), status, "{check}");
            assert_eq!(body["code"], code, "{check}");
            assert_eq!(body["traceId"], "0af7651916cd43dd8448eb211c80319c");
            assert!(
                counters.lines().any(|line| line
                    == format!("coordinator_request_refusals_total{{check=\"{check}\"}} 1")),
                "{check}: {counters}"
            );
            assert_eq!(
                counters.lines().filter(|line| line.ends_with(" 1")).count(),
                1,
                "{check}: one series moved"
            );
            assert_eq!(
                log.lines()
                    .filter(|line| line.contains("request refused"))
                    .count(),
                1,
                "{check}: {log}"
            );
            let line = log
                .lines()
                .find(|line| line.contains("request refused"))
                .unwrap();
            let event: Value = serde_json::from_str(line).unwrap();
            let fields = &event["fields"];
            assert_eq!(fields["decision"], "refused");
            assert_eq!(fields["failed_check"], check);
            assert_eq!(fields["suppressed"], 0);
            assert_eq!(fields["trace_id"], "0af7651916cd43dd8448eb211c80319c");
            assert!(!log.contains(CANARY), "{check}: {log}");
            assert!(!body.to_string().contains(CANARY), "{check}");
        }
    }

    #[tokio::test]
    async fn a_scope_refusal_line_names_the_declared_values_and_nothing_else() {
        let (answered, body, _, log) = refused(
            CoordinatorError::new("access.denied", CANARY)
                .failing(FailedCheck::Scope)
                .declaring(DeclaredScope::new("scp").with_required_scope("coordinator:run")),
        )
        .await;
        assert_eq!(answered.as_u16(), 403);
        let event: Value = serde_json::from_str(&log).unwrap();
        assert_eq!(event["fields"]["scope_claim"], "scp");
        assert_eq!(event["fields"]["required_scope"], "coordinator:run");
        assert!(!log.contains("access_profile"), "{log}");
        assert!(!body.to_string().contains("coordinator:run"), "{body}");
        // A refusal that is not a scope refusal names no declared value.
        let (_, _, _, other) = refused(
            CoordinatorError::new("access.denied", CANARY)
                .failing(FailedCheck::Operation)
                .declaring(DeclaredScope::new("scp")),
        )
        .await;
        assert!(!other.contains("scope_claim"), "{other}");
    }

    #[tokio::test]
    async fn an_answer_that_is_not_a_caller_refusal_is_not_counted() {
        for error in [
            CoordinatorError::new("request.invalid", CANARY),
            CoordinatorError::new("store-unavailable", CANARY),
        ] {
            let (_, _, counters, log) = refused(error).await;
            assert!(
                counters
                    .lines()
                    .all(|line| line.starts_with('#') || line.ends_with(" 0")),
                "{counters}"
            );
            assert!(!log.contains("request refused"), "{log}");
        }
    }

    #[tokio::test]
    async fn a_caller_refusal_without_a_check_is_reported_and_not_counted_under_a_guess() {
        let (status, _, counters, log) =
            refused(CoordinatorError::new("access.denied", CANARY)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            counters
                .lines()
                .all(|line| line.starts_with('#') || line.ends_with(" 0")),
            "{counters}"
        );
        assert!(log.contains("carries no failed check"), "{log}");
        assert!(!log.contains(CANARY), "{log}");
    }

    #[tokio::test]
    async fn a_policy_denial_after_authentication_is_counted() {
        use tower::ServiceExt as _;
        // The gap the authentication counter left: `Caller::authorize` runs
        // after the caller is resolved, so its denial reached no counter.
        let recorder = Arc::new(RefusalRecorder::new("coordinator").unwrap());
        let app = http_edge(
            Router::new().route(
                "/v1/denied",
                get(|| async {
                    let caller = crate::access::synthetic_caller(
                        crate::access::ActsAs::Requester,
                        crate::access::ProfileGrants {
                            starting_workflows: vec!["workflow".into()],
                            ..crate::access::ProfileGrants::default()
                        },
                    );
                    answer(
                        caller
                            .authorize(Action::Start, Some("another-workflow"))
                            .map(|()| json!({})),
                    )
                }),
            ),
            Router::new(),
            recorder.clone(),
            registry_platform_config::Posture::Production,
            false,
        );
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/denied")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(exposition(&recorder)
            .contains("coordinator_request_refusals_total{check=\"operation\"} 1"));
    }

    #[test]
    fn the_authorization_header_names_a_missing_or_a_malformed_credential() {
        let headers = |values: &[&'static [u8]]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(
                    axum::http::header::AUTHORIZATION,
                    HeaderValue::from_bytes(value).unwrap(),
                );
            }
            headers
        };
        assert_eq!(
            bearer_token(&headers(&[])),
            Err(FailedCheck::CredentialMissing)
        );
        assert_eq!(
            bearer_token(&headers(&[b"Basic c3ludGhldGlj"])),
            Err(FailedCheck::CredentialMissing)
        );
        for malformed in [
            &[b"Bearer a-token" as &[u8], b"Bearer another-token"][..],
            &[b"Bearer"],
            &[b"Bearer  two-spaces"],
            &[b"Bearer "],
            &[b"Bearer has space"],
            &[b"Bearer \xff\xfe"],
        ] {
            assert_eq!(
                bearer_token(&headers(malformed)),
                Err(FailedCheck::CredentialMalformed),
                "{malformed:?}"
            );
        }
        assert_eq!(bearer_token(&headers(&[b"Bearer a-token"])), Ok("a-token"));
    }

    #[tokio::test]
    async fn in_process_refusals_preserve_actor_kind_development_assertion_and_concealed_visibility(
    ) {
        for (error_fn, expected_status, expected_code, check) in [
            (
                (|| {
                    crate::access::unauthenticated(FailedCheck::TaskGrantClaims)
                        .for_development_assertion()
                }) as fn() -> CoordinatorError,
                StatusCode::UNAUTHORIZED,
                "authentication.refused",
                "task-grant-claims",
            ),
            (
                || CoordinatorError::new("access.denied", CANARY).failing(FailedCheck::ActorKind),
                StatusCode::FORBIDDEN,
                "operation.not-authorized",
                "actor-kind",
            ),
            (
                || CoordinatorError::new("run-absent", CANARY),
                StatusCode::NOT_FOUND,
                "run.not-visible",
                "visibility",
            ),
        ] {
            let (prod_status, prod_body, prod_counters, _) =
                refused_in(error_fn(), registry_platform_config::Posture::Production).await;
            let (dev_status, mut dev_body, dev_counters, _) =
                refused_in(error_fn(), registry_platform_config::Posture::Development).await;
            assert_eq!(prod_status, expected_status, "{check}");
            assert_eq!(dev_status, expected_status, "{check}");
            assert_eq!(prod_body["code"], expected_code, "{check}");
            assert!(
                prod_body.get("failedCheck").is_none(),
                "production refusal must not gain failedCheck: {prod_body}"
            );
            assert_eq!(
                dev_body.as_object_mut().unwrap().remove("failedCheck"),
                Some(json!(check)),
                "development refusal must name failedCheck"
            );
            assert_eq!(dev_body, prod_body, "{check}");
            for counters in [prod_counters, dev_counters] {
                assert!(
                    counters.lines().any(|line| line
                        == format!("coordinator_request_refusals_total{{check=\"{check}\"}} 1")),
                    "{check}: {counters}"
                );
            }
        }
    }
}

#[cfg(test)]
mod retention_request_tests {
    use super::*;

    #[test]
    fn retain_request_body_parses_dry_run_strictly() {
        const PREFIX: &str = r#"{"before":"2026-07-01T00:00:00Z","limit":10"#;
        let body = |suffix: &str| Bytes::from(format!("{PREFIX}{suffix}}}"));
        let cutoff = chrono::DateTime::parse_from_rfc3339("2026-07-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);

        for (case, suffix, expected_dry_run) in [
            ("dry-run-true", r#","dryRun":true"#, true),
            ("dry-run-absent", "", false),
            ("dry-run-false", r#","dryRun":false"#, false),
        ] {
            let parsed: Retain = request_body(Ok(body(suffix))).unwrap_or_else(|error| {
                panic!("{case}: expected valid Retain body, got {}", error.code)
            });
            assert_eq!(parsed.before, cutoff, "{case}");
            assert_eq!(parsed.limit, 10, "{case}");
            assert_eq!(parsed.dry_run, expected_dry_run, "{case}");
        }

        for (case, suffix) in [
            (
                "duplicate-dry-run-true-false",
                r#","dryRun":true,"dryRun":false"#,
            ),
            (
                "duplicate-dry-run-false-true",
                r#","dryRun":false,"dryRun":true"#,
            ),
            ("nonbool-null", r#","dryRun":null"#),
            ("nonbool-string-true", r#","dryRun":"true""#),
            ("nonbool-string-false", r#","dryRun":"false""#),
            ("nonbool-int-one", r#","dryRun":1"#),
            ("nonbool-int-zero", r#","dryRun":0"#),
            ("nonbool-object", r#","dryRun":{}"#),
            ("nonbool-array", r#","dryRun":[]"#),
            ("unknown-field", r#","extra":true"#),
            (
                "unknown-field-with-dry-run",
                r#","dryRun":true,"extra":true"#,
            ),
            ("unknown-snake-case-dry-run", r#","dry_run":true"#),
        ] {
            let error = match request_body::<Retain>(Ok(body(suffix))) {
                Ok(_) => panic!("{case}: expected request.invalid refusal"),
                Err(error) => error,
            };
            assert_eq!(error.code, "request.invalid", "{case}");
        }
    }
}
