use registry_casework_core::DirectoryTeamUpdateRequest;
use std::sync::Arc;

use crate::auth::{IssuerFacts, CALLER_REMEDY, DECLARED_SCOPE};
use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use registry_casework_core::*;
use registry_platform_authcommon::{
    parse_bearer_token, record_refusal, BearerParseError, DeclaredScope, FailedCheck, RefusalClass,
    RefusalNote, RefusalRecorder,
};
use registry_platform_httpsec::refusal_detail::name_failed_check;
use registry_platform_httpsec::{
    normalize_framework_rejection, request_body_limit, security_headers, CspBuilder,
    FrameworkRejection, ProblemBody, TraceContext, DEFAULT_REQUEST_BODY_LIMIT_BYTES,
};
use registry_platform_httputil::probe::{HEALTH_BODY, HEALTH_PATH, READY_PATH};
use registry_platform_oidc::call_context::{
    refuse_unsupported_acting_for, ActingForUnsupported, CallContextVerificationError,
    VerifiedCallContext,
};
use registry_platform_oidc::VerifiedCaller;
use serde_json::error::Category;
use uuid::Uuid;

use crate::auth::RouteAuthError;
use crate::problem::ProblemCode;
use crate::{
    AuthenticationError, CaseworkAuthenticator, CaseworkService, ReviewResultRead,
    ReviewRuntimeError, ReviewTaskDecisionRequest, ServiceError, StoreError,
};

const PROJECT_ROLES: &[CaseworkActsAs] = &[
    CaseworkActsAs::Staff,
    CaseworkActsAs::Supervisor,
    CaseworkActsAs::Administrator,
    CaseworkActsAs::Requester,
];
const REVIEW_ROLES: &[CaseworkActsAs] = &[CaseworkActsAs::Requester];
const REVIEWER_ROLES: &[CaseworkActsAs] = &[CaseworkActsAs::Staff, CaseworkActsAs::Supervisor];
const REVIEWER_OR_REQUESTER_ROLES: &[CaseworkActsAs] = &[
    CaseworkActsAs::Staff,
    CaseworkActsAs::Supervisor,
    CaseworkActsAs::Requester,
];
const SUPERVISOR_ROLES: &[CaseworkActsAs] = &[CaseworkActsAs::Supervisor];
const STAFF_DIRECTORY_ROLES: &[CaseworkActsAs] = &[
    CaseworkActsAs::Staff,
    CaseworkActsAs::Supervisor,
    CaseworkActsAs::Administrator,
];
const ADMINISTRATOR_ROLES: &[CaseworkActsAs] = &[CaseworkActsAs::Administrator];
const OPERATOR_ROLES: &[CaseworkActsAs] = &[CaseworkActsAs::Operator, CaseworkActsAs::Recovery];
const RECOVERY_ROLES: &[CaseworkActsAs] = &[CaseworkActsAs::Recovery];

const RETIRED_PROFILE_HEADERS: [&str; 2] = ["registry-casework-profile", "registry-review-profile"];

fn reject_retired_profile_headers(headers: &HeaderMap) -> Result<(), HttpError> {
    if RETIRED_PROFILE_HEADERS
        .iter()
        .any(|name| headers.contains_key(*name))
    {
        return Err(HttpError::Invalid);
    }
    Ok(())
}

/// Extract at most one `accessProfile` query parameter and validate its syntax.
/// Returns the optional selector and the remaining query pairs (for routes that
/// also carry typed query parameters).
fn has_access_profile_query(uri: &axum::http::Uri) -> bool {
    let Some(raw) = uri.query() else {
        return false;
    };
    reqwest::Url::parse(&format!("http://casework.invalid/?{raw}"))
        .map(|parsed| {
            parsed
                .query_pairs()
                .any(|(key, _)| key == ACCESS_PROFILE_QUERY_PARAM)
        })
        .unwrap_or(false)
}

struct SplitQuery {
    access_profile: Option<String>,
    rest: Vec<(String, String)>,
}

fn split_access_profile_query(raw_query: Option<&str>) -> Result<SplitQuery, HttpError> {
    let Some(raw) = raw_query else {
        return Ok(SplitQuery {
            access_profile: None,
            rest: Vec::new(),
        });
    };
    let parsed = reqwest::Url::parse(&format!("http://casework.invalid/?{raw}"))
        .map_err(|_| HttpError::Invalid)?;
    let mut selected: Option<String> = None;
    let mut rest = Vec::new();
    for (key, value) in parsed.query_pairs() {
        if key == ACCESS_PROFILE_QUERY_PARAM {
            if selected.is_some() || !valid_profile_identifier(&value) {
                return Err(HttpError::Invalid);
            }
            selected = Some(value.into_owned());
        } else {
            rest.push((key.into_owned(), value.into_owned()));
        }
    }
    Ok(SplitQuery {
        access_profile: selected,
        rest,
    })
}

struct OptionalAccessProfile(Option<String>);

impl<S: Send + Sync> FromRequestParts<S> for OptionalAccessProfile {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let SplitQuery { access_profile, .. } =
            split_access_profile_query(parts.uri.query()).map_err(IntoResponse::into_response)?;
        Ok(Self(access_profile))
    }
}

struct RouteQuery<T> {
    access_profile: Option<String>,
    query: T,
}

impl<T, S> FromRequestParts<S> for RouteQuery<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let SplitQuery {
            access_profile,
            rest,
        } = split_access_profile_query(parts.uri.query()).map_err(IntoResponse::into_response)?;
        let query = if access_profile.is_none() {
            Query::<T>::try_from_uri(&parts.uri)
                .map_err(|_| HttpError::Invalid.into_response())?
                .0
        } else {
            let mut rebuilt =
                reqwest::Url::parse("http://casework.invalid/").expect("static base URL parses");
            {
                let mut pairs = rebuilt.query_pairs_mut();
                for (key, value) in &rest {
                    pairs.append_pair(key, value);
                }
            }
            let uri_str = match rebuilt.query() {
                Some(q) if !q.is_empty() => format!("/?{q}"),
                _ => "/".to_owned(),
            };
            let filtered_uri: axum::http::Uri = uri_str
                .parse()
                .map_err(|_| HttpError::Invalid.into_response())?;
            Query::<T>::try_from_uri(&filtered_uri)
                .map_err(|_| HttpError::Invalid.into_response())?
                .0
        };
        Ok(Self {
            access_profile,
            query,
        })
    }
}

tokio::task_local! {
    pub(crate) static REQUEST_TRACE: TraceContext;
    static REQUEST_CONTRACT: HttpContract;
    /// Only verified facts survive admission for the request audit.
    pub(crate) static REQUEST_CALL_CONTEXT: std::cell::OnceCell<VerifiedCallContext>;
}

/// Run `step` to its end even when the request that waits for it is dropped.
/// It keeps what its audit records and logs take from the request. `None` when
/// the step did not finish.
pub(crate) async fn detached<T: Send + 'static>(
    step: impl std::future::Future<Output = T> + Send + 'static,
) -> Option<T> {
    use tracing::instrument::WithSubscriber as _;
    let trace = REQUEST_TRACE.try_with(Clone::clone).ok();
    let call = REQUEST_CALL_CONTEXT.try_with(Clone::clone).ok();
    let step = async move {
        match call {
            Some(call) => REQUEST_CALL_CONTEXT.scope(call, step).await,
            None => step.await,
        }
    };
    let step = async move {
        match trace {
            Some(trace) => REQUEST_TRACE.scope(trace, step).await,
            None => step.await,
        }
    };
    tokio::spawn(step.with_current_subscriber())
        .await
        .inspect_err(|error| {
            tracing::error!(
                panicked = error.is_panic(),
                "a step that outlives its request did not finish"
            );
        })
        .ok()
}

#[derive(Clone, Copy, Default)]
enum HttpContract {
    #[default]
    Casework,
    Review,
}

impl HttpContract {
    fn current() -> Self {
        REQUEST_CONTRACT
            .try_with(|contract| *contract)
            .unwrap_or_default()
    }

    fn validation_headers(self) -> (&'static str, &'static str) {
        match self {
            Self::Casework => (VALIDATION_PATH_HEADER, VALIDATION_REASON_HEADER),
            Self::Review => (
                REVIEW_VALIDATION_PATH_HEADER,
                REVIEW_VALIDATION_REASON_HEADER,
            ),
        }
    }
}

mod files;
pub(crate) mod source_credentials;
use source_credentials::RequestState;

const MAXIMUM_PAGE_SIZE: usize = 100;
const MAXIMUM_ABSENCE_PAGE_SIZE: usize = 1_000;
const DELEGATED_READER_HEADER: &str = "registry-casework-delegated-reader";

#[derive(Clone)]
pub struct HttpState {
    pub posture: registry_platform_config::PostureReport,
    pub service: CaseworkService,
    pub authenticator: Arc<CaseworkAuthenticator>,
    pub project: Arc<CaseworkProject>,
}

pub fn router(state: HttpState) -> Router {
    router_with_recorder(state, crate::metrics::refusal_recorder())
}

/// The router, counting and logging every refusal through `recorder`. A test
/// passes its own recorder to read what a request counted. A service uses
/// [`router`], whose recorder feeds the metrics scrape.
///
/// In development a refusal body also names the check as `failedCheck`,
/// except for an invalid call context. Production bodies are unchanged.
pub fn router_with_recorder(state: HttpState, recorder: Arc<RefusalRecorder>) -> Router {
    let review = Router::new()
        .route("/v1/review-requests", post(create_review_request))
        .route(
            "/v1/review-requests/{request_id}/successors",
            post(create_review_successor),
        )
        .route(
            "/v1/review-requests/timed",
            post(create_timed_review_request),
        )
        .route(
            "/v1/review-requests/{request_id}/expire",
            post(settle_review_expiry),
        )
        .route(
            "/v1/review-submissions/acceptance",
            get(lookup_review_acceptance),
        )
        .route(
            "/v1/review-submissions/close",
            post(close_review_submission),
        )
        .route("/v1/review-submissions/work", post(create_review_work))
        .route("/v1/review-results", get(review_result_feed))
        .route("/v1/review-requests/{request_id}", get(get_review_request))
        .route(
            "/v1/review-requests/{request_id}/acceptance",
            get(get_review_acceptance),
        )
        .route(
            "/v1/review-requests/{request_id}/result",
            get(get_review_result),
        )
        .route(
            "/v1/review-requests/{request_id}/result/file",
            get(files::open_review_result_file),
        )
        .route(
            "/v1/review-requests/{request_id}/cancel",
            post(cancel_review_request),
        )
        .route("/v1/review-asks", get(review_ask_feed))
        .route(
            "/v1/review-requests/{request_id}/asks/{ask_id}",
            get(get_review_ask),
        )
        .route(
            "/v1/review-requests/{request_id}/asks/{ask_id}/answer",
            post(answer_review_ask),
        );
    let app = Router::new()
        .route(HEALTH_PATH, get(health))
        .route(READY_PATH, get(ready))
        .route("/v1/casework", get(description))
        .route(
            "/v1/operator/review-requests",
            get(operator_review_requests),
        )
        .route(
            "/v1/operator/review-requests/{request_id}",
            get(operator_review_request),
        )
        .route(
            "/v1/operator/completion-deliveries",
            get(completion_deliveries),
        )
        .route(
            "/v1/operator/completion-deliveries/{event_id}",
            get(completion_delivery),
        )
        .route(
            "/v1/operator/completion-deliveries/{event_id}/redeliver",
            post(redeliver_completion),
        )
        .route("/.well-known/jwks.json", get(task_jwks))
        .route("/v1/task-grants/{grant_id}/assertion", post(task_assertion))
        .route("/v1/task-grants/{grant_id}/status", get(task_status))
        .route("/v1/review-policies", get(review_policy_descriptions))
        .route(
            "/v1/review-policies/{policy_id}",
            get(review_policy_description),
        )
        .route("/v1/review-tasks", get(review_tasks))
        .route(
            "/v1/delegated-staff/review-tasks",
            get(delegated_review_tasks),
        )
        .route(
            "/v1/delegated-staff/review-tasks/{task_id}/context",
            get(delegated_review_task_context),
        )
        .route("/v1/review-tasks/next", get(next_review_task))
        .route("/v1/review-tasks/holdings", get(review_task_holdings))
        .route("/v1/review-tasks/own-decisions", get(own_review_decisions))
        .route(
            "/v1/review-tasks/supervision",
            get(supervisory_review_tasks),
        )
        .route("/v1/review-tasks/{task_id}", get(get_review_task))
        .route(
            "/v1/review-tasks/{task_id}/context",
            get(get_review_task_context),
        )
        .route(
            "/v1/review-tasks/{task_id}/task-templates",
            get(preview_review_task_templates),
        )
        .route(
            "/v1/review-tasks/{task_id}/task-grants",
            get(list_review_task_grants).post(approve_review_task_grant),
        )
        .route(
            "/v1/review-tasks/{task_id}/task-grants/{grant_id}/revoke",
            post(revoke_review_task_grant),
        )
        .route("/v1/review-tasks/{task_id}/claim", post(claim_review_task))
        .route(
            "/v1/review-tasks/{task_id}/assign",
            post(assign_review_task),
        )
        .route(
            "/v1/review-tasks/{task_id}/delegate",
            post(delegate_review_task),
        )
        .route(
            "/v1/review-tasks/{task_id}/release",
            post(release_review_task),
        )
        .route(
            "/v1/review-tasks/{task_id}/draft",
            get(get_review_task_draft)
                .put(save_review_task_draft)
                .delete(delete_review_task_draft),
        )
        .route(
            "/v1/review-tasks/{task_id}/decisions",
            post(decide_review_task),
        )
        .route(
            "/v1/review-tasks/{task_id}/follow-ups",
            get(task_followups).post(request_followup),
        )
        .route(
            "/v1/review-requests/{request_id}/follow-ups",
            get(applicant_followups),
        )
        .route(
            "/v1/review-requests/{request_id}/follow-ups/{followup_id}/reply",
            post(reply_followup),
        )
        .route("/v1/review-tasks/{task_id}/asks", post(ask_applicant))
        .route(
            "/v1/review-requests/{request_id}/history",
            get(review_history),
        )
        .route(
            "/v1/review-requests/{request_id}/clocks",
            get(review_clocks),
        )
        .route(
            "/v1/review-requests/{request_id}/notes",
            post(add_review_note),
        )
        .route(
            "/v1/review-accountability/{event_id}",
            get(review_accountability),
        )
        .route("/v1/directory", get(directory))
        .route("/v1/directory/targets", get(directory_targets))
        .route(
            "/v1/directory/teams/{team_id}",
            axum::routing::put(update_directory_team),
        )
        .route("/v1/directory/bootstrap", post(bootstrap))
        .route("/v1/directory/holidays", post(create_holiday_revision))
        .route(
            "/v1/directory/holidays/{id}/revisions/{revision}",
            get(holiday_revision),
        )
        .route(
            "/v1/directory/clocks/recompute/preview",
            post(preview_clock_recompute),
        )
        .route(
            "/v1/directory/clocks/recompute/apply",
            post(apply_clock_recompute),
        )
        .route("/v1/directory/absences", get(absences).post(create_absence))
        .route(
            "/v1/directory/absences/{absence_id}",
            axum::routing::put(update_absence).delete(delete_absence),
        )
        .route(
            "/v1/directory/caseload/preview",
            post(preview_caseload_move),
        )
        .route("/v1/directory/caseload/apply", post(apply_caseload_move));
    http_edge_recording(app, Some(state.clone()), Arc::clone(&recorder))
        .merge(contract_edge(
            review,
            HttpContract::Review,
            Some(state.clone()),
            Arc::clone(&recorder),
        ))
        .merge(files::upload_edge(state.clone(), recorder))
        .with_state(state)
}

#[cfg(test)]
fn http_edge<S>(router: Router<S>, source_state: Option<HttpState>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    http_edge_recording(router, source_state, crate::metrics::refusal_recorder())
}

fn http_edge_recording<S>(
    router: Router<S>,
    source_state: Option<HttpState>,
    recorder: Arc<RefusalRecorder>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    contract_edge(
        router.fallback(route_not_found),
        HttpContract::Casework,
        source_state,
        recorder,
    )
}

fn contract_edge<S>(
    router: Router<S>,
    contract: HttpContract,
    source_state: Option<HttpState>,
    recorder: Arc<RefusalRecorder>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    bounded_contract_edge(
        router,
        contract,
        source_state,
        recorder,
        DEFAULT_REQUEST_BODY_LIMIT_BYTES,
    )
}

fn bounded_contract_edge<S>(
    router: Router<S>,
    contract: HttpContract,
    source_state: Option<HttpState>,
    recorder: Arc<RefusalRecorder>,
    body_limit_bytes: usize,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let posture = source_state
        .as_ref()
        .map_or(registry_platform_config::Posture::Production, |state| {
            state.posture.posture()
        });
    let router = router.method_not_allowed_fallback(method_not_allowed);
    // Admission can refuse before a handler runs. Keep those refusals inside
    // the same contract, trace, cache and security boundary as handler errors.
    let router = if let Some(state) = source_state {
        router.layer(middleware::from_fn_with_state(
            state,
            source_credentials::boundary,
        ))
    } else {
        router
    };
    // The one recording point: it sits outside the admission layer, so a
    // refusal from either is counted once, inside the request's trace scope.
    // The development layer outside it reads only unwrapped refusal notes.
    router
        .layer(middleware::from_fn_with_state(recorder, record_refusals))
        .layer(name_failed_check(posture))
        .layer(request_body_limit(body_limit_bytes))
        .layer(middleware::from_fn(move |request, next| {
            http_boundary(contract, request, next)
        }))
        .layer(security_headers(CspBuilder::restrictive(), posture).without_hsts())
}

/// Keep the verifier's check and reason out of development responses.
#[derive(Clone, Copy)]
struct CallContextRefusal(RefusalNote);

/// Counts and logs the refusal a response carries in its extensions. The
/// extension is never serialized, so the answer's bytes are unchanged.
async fn record_refusals(
    State(recorder): State<Arc<RefusalRecorder>>,
    request: Request,
    next: Next,
) -> Response {
    let response = next.run(request).await;
    let extensions = response.extensions();
    let note = extensions
        .get::<RefusalNote>()
        .copied()
        .or_else(|| extensions.get::<CallContextRefusal>().map(|note| note.0));
    if let Some(note) = note {
        let declared = extensions.get::<DeclaredScope>();
        match REQUEST_TRACE.try_with(|trace| trace.trace_id.clone()) {
            Ok(trace_id) => {
                record_refusal!(recorder, note, trace_id = &trace_id, declared = declared)
            }
            Err(_) => record_refusal!(recorder, note, declared = declared),
        }
    }
    response
}

async fn http_boundary(
    contract: HttpContract,
    request: axum::http::Request<axum::body::Body>,
    next: Next,
) -> Response {
    let trace = TraceContext::from_headers(request.headers());
    let request = REQUEST_CALL_CONTEXT.scope(Default::default(), next.run(request));
    let mut response = REQUEST_TRACE
        .scope(trace.clone(), async move {
            REQUEST_CONTRACT
                .scope(contract, async move {
                    DECLARED_SCOPE
                        .scope(std::cell::RefCell::new(None), async move {
                            CALLER_REMEDY
                                .scope(std::cell::Cell::new(None), async move {
                                    normalize_framework_rejection(
                                        request.await,
                                        framework_rejection_problem,
                                    )
                                })
                                .await
                        })
                        .await
                })
                .await
        })
        .await;
    trace.apply(response.headers_mut());
    response.headers_mut().insert(
        CACHE_CONTROL,
        "no-store"
            .parse()
            .expect("the no-store policy is a valid header value"),
    );
    response
}

fn framework_rejection_problem(kind: FrameworkRejection) -> Response {
    problem_response(
        match kind {
            FrameworkRejection::Invalid => ProblemCode::RequestInvalid,
            FrameworkRejection::BodyTooLarge => ProblemCode::RequestBodyTooLarge,
            FrameworkRejection::UnsupportedMediaType => ProblemCode::RequestUnsupportedMediaType,
            FrameworkRejection::Unprocessable => ProblemCode::RequestUnprocessable,
        },
        None,
        None,
    )
}

/// A JSON request body parsed with the workspace's strict parser, so a
/// duplicate object member at any depth is refused instead of letting the
/// last occurrence win. The router's body limit bounds the bytes first.
///
/// The rejection classes match axum's `Json`: a missing or non-JSON content
/// type is 415, a body over the limit is 413, malformed JSON is 400
/// `request.invalid`, and a document that does not match the closed request
/// type is 422 `request.unprocessable`. A duplicate member falls in the
/// latter class, as serde already refused a duplicated typed field.
struct StrictJson<T>(T);

impl<T, S> FromRequest<S> for StrictJson<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        if !json_content_type(request.headers()) {
            return Err(problem_response(
                ProblemCode::RequestUnsupportedMediaType,
                None,
                None,
            ));
        }
        let bytes = Bytes::from_request(request, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let value = registry_platform_canonical_json::parse_json_strict(&bytes).map_err(|_| {
            // The strict parser can refuse an inexact integer before it
            // reaches a later syntax error, so malformedness is decided by a
            // plain syntax pass over the same bounded bytes.
            let malformed = serde_json::from_slice::<serde::de::IgnoredAny>(&bytes)
                .is_err_and(|error| matches!(error.classify(), Category::Syntax | Category::Eof));
            problem_response(
                if malformed {
                    ProblemCode::RequestInvalid
                } else {
                    ProblemCode::RequestUnprocessable
                },
                None,
                None,
            )
        })?;
        serde_path_to_error::deserialize(value)
            .map(Self)
            .map_err(|error| shape_rejection(&error))
    }
}

struct ReviewCreateJson<T = ReviewCreateRequest>(T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned> FromRequest<S> for ReviewCreateJson<T> {
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let StrictJson(body) =
            StrictJson::<serde_json::Value>::from_request(request, state).await?;
        if body
            .get("request")
            .unwrap_or(&body)
            .get("title")
            .is_some_and(|title| !title.is_string())
        {
            return Err(problem_response(ProblemCode::RequestInvalid, None, None));
        }
        serde_path_to_error::deserialize(body)
            .map(Self)
            .map_err(|error| shape_rejection(&error))
    }
}

/// The longest member name echoed back in a shape refusal.
const MAXIMUM_SHAPE_MEMBER_BYTES: usize = 64;

/// The 422 for a document that does not match the closed request type. It
/// names the failing JSON path and the closed `schema-mismatch` category in the
/// validation headers, never the submitted value. A member name is client text,
/// so the path stops at the last segment that is not a short identifier.
fn shape_rejection(error: &serde_path_to_error::Error<serde_json::Error>) -> Response {
    let mut path = String::from("$");
    let mut named = true;
    for segment in error.path().iter() {
        match segment {
            serde_path_to_error::Segment::Seq { index } => path.push_str(&format!(".{index}")),
            serde_path_to_error::Segment::Map { key } => named = push_member(&mut path, key),
            serde_path_to_error::Segment::Enum { .. } | serde_path_to_error::Segment::Unknown => {}
        }
        if !named {
            break;
        }
    }
    // The path tracker names an undeclared member of a plain object but stops
    // at the object holding one inside an internally tagged enum, so the member
    // is also read from the error text when the path does not already end in it.
    if named {
        if let Some(member) = unknown_member(&error.inner().to_string()) {
            if path.rsplit('.').next() != Some(member) {
                push_member(&mut path, member);
            }
        }
    }
    let validation = ReviewValidationError::new(path, ReviewValidationReason::SchemaMismatch);
    problem_response(ProblemCode::RequestUnprocessable, None, Some(&validation))
}

/// Appends `.name` when it is a short identifier; reports whether it was.
fn push_member(path: &mut String, name: &str) -> bool {
    let safe = !name.is_empty()
        && name.len() <= MAXIMUM_SHAPE_MEMBER_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
    if safe {
        path.push('.');
        path.push_str(name);
    }
    safe
}

/// The member serde names in an "unknown field `name`, expected ..." message.
fn unknown_member(message: &str) -> Option<&str> {
    let rest = message.strip_prefix("unknown field `")?;
    rest.split_once('`').map(|(name, _)| name)
}

/// `application/json` or an `application/*+json` media type with well-formed
/// parameters, as axum's `Json` extractor accepts. The whole value must parse
/// as a media type, so a malformed parameter or subtype is refused.
fn json_content_type(headers: &HeaderMap) -> bool {
    let Some(value) = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let mut segments = value.split(';');
    let essence = segments.next().unwrap_or_default().trim();
    let Some((kind, subtype)) = essence.split_once('/') else {
        return false;
    };
    let subtype = subtype.to_ascii_lowercase();
    media_token(kind)
        && media_token(&subtype)
        && kind.eq_ignore_ascii_case("application")
        && (subtype == "json" || subtype.ends_with("+json"))
        && segments.all(|parameter| {
            parameter
                .trim()
                .split_once('=')
                .is_some_and(|(name, value)| {
                    media_token(name) && (media_token(value) || quoted_string(value))
                })
        })
}

/// An RFC 9110 token.
fn media_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// An RFC 9110 quoted-string without control characters.
fn quoted_string(value: &str) -> bool {
    let Some(inner) = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
    else {
        return false;
    };
    let mut escaped = false;
    inner.chars().all(|character| {
        if escaped {
            escaped = false;
            return !character.is_control() || character == '\t';
        }
        match character {
            '\\' => {
                escaped = true;
                true
            }
            '"' => false,
            character => !character.is_control() || character == '\t',
        }
    }) && !escaped
}

async fn route_not_found() -> Response {
    problem_response(ProblemCode::RequestNotFound, None, None)
}

async fn method_not_allowed() -> Response {
    problem_response(ProblemCode::RequestMethodNotAllowed, None, None)
}

fn probe_response(body: &'static str) -> Response {
    ([(CONTENT_TYPE, "application/json")], body).into_response()
}

async fn health() -> Response {
    probe_response(HEALTH_BODY)
}

async fn ready(RequestState(state): RequestState) -> Result<Response, HttpError> {
    if state.service.ready().await.is_ok() {
        let mut body = state.posture.ready_member();
        body.insert("status".into(), serde_json::json!("ready"));
        Ok(Json(body).into_response())
    } else {
        Err(HttpError::ServiceUnavailable)
    }
}

async fn description(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
) -> Result<Json<Description>, HttpError> {
    let (actor, _) = authenticate_with_fit(
        &state,
        &headers,
        profile.as_deref(),
        PROJECT_ROLES,
        crate::auth::RequesterFit::Any,
    )
    .await?;
    Ok(Json(Description {
        project_id: state.project.project.id.to_string(),
        policy_version: state.project.project.version.clone(),
        queues: state
            .project
            .queues
            .iter()
            .map(|queue| QueueRecord {
                id: queue.id.clone(),
                label: queue.label.clone(),
            })
            .collect(),
        review_policies: state
            .project
            .review_policies
            .iter()
            .filter(|policy| {
                state
                    .service
                    .review_policy_description(&actor, &policy.id)
                    .is_ok()
            })
            .cloned()
            .collect(),
        context_providers: if actor.role == CaseworkActsAs::Requester {
            Vec::new()
        } else {
            state.project.context_providers.clone()
        },
        calendars: if actor.role == CaseworkActsAs::Requester {
            Vec::new()
        } else {
            state.project.calendars.clone()
        },
        clocks: if actor.role == CaseworkActsAs::Requester {
            Vec::new()
        } else {
            state.project.clocks.clone()
        },
    }))
}

async fn create_review_request(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    ReviewCreateJson(request): ReviewCreateJson,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    let outcome = state
        .service
        .create_review_request(&actor, request, idempotency_key(&headers)?)
        .await
        .map_err(HttpError::from)?;
    Ok(review_acceptance(outcome))
}

async fn create_review_successor(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(request_id): Path<Uuid>,
    ReviewCreateJson(correction): ReviewCreateJson<ReviewCorrection>,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    let outcome = state
        .service
        .correct_review(&actor, request_id, correction, idempotency_key(&headers)?)
        .await?;
    Ok(review_acceptance(outcome))
}

async fn create_timed_review_request(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    ReviewCreateJson(request): ReviewCreateJson<TimedReviewCreateRequest>,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    let outcome = state
        .service
        .create_timed_review_request(&actor, request, idempotency_key(&headers)?)
        .await?;
    Ok(review_acceptance(outcome))
}

async fn create_review_work(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    ReviewCreateJson(request): ReviewCreateJson<ReviewWorkSubmission>,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    let outcome = state
        .service
        .create_review_work(
            &actor,
            request,
            idempotency_key(&headers)?,
            &submission_digest_header(&headers)?,
        )
        .await?;
    Ok(review_acceptance(outcome))
}

fn review_acceptance(outcome: crate::ReviewCreateOutcome<impl serde::Serialize>) -> Response {
    let status = if outcome.recovered {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    (
        status,
        [(REVIEW_PRODUCER_HEADER, outcome.producer_id)],
        Json(outcome.accepted),
    )
        .into_response()
}

async fn review_policy_descriptions(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
) -> Result<Json<Vec<ReviewPolicyClosure>>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), PROJECT_ROLES).await?;
    Ok(Json(state.service.review_policy_descriptions(&actor)?))
}

async fn review_policy_description(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(policy_id): Path<String>,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), PROJECT_ROLES).await?;
    let policy = state
        .service
        .review_policy_description(&actor, &policy_id)?;
    let mut response = Json(&policy).into_response();
    let headers = response.headers_mut();
    headers.insert(
        REVIEW_EXPIRY_HEADER,
        HeaderValue::from_static(REVIEW_EXPIRY_CONTRACT),
    );
    headers.insert(
        REVIEW_CLOSE_HEADER,
        HeaderValue::from_static(REVIEW_CLOSE_CONTRACT),
    );
    let grouped = crate::review::group::supports(&state.service, &policy);
    if grouped {
        headers.insert(
            REVIEW_GROUP_HEADER,
            HeaderValue::from_static(REVIEW_GROUP_CONTRACT),
        );
    }
    let formal = crate::review::formal_return::supports(&state.service, &policy);
    if formal {
        headers.insert(
            REVIEW_RETURN_HEADER,
            HeaderValue::from_static(REVIEW_RETURN_CONTRACT),
        );
    }
    if crate::review::supports_review_work(&policy)
        && (policy.answer_roles.is_empty() || grouped)
        && (policy.formal_return().is_none() || formal)
    {
        headers.insert(
            REVIEW_WORK_HEADER,
            HeaderValue::from_static(REVIEW_WORK_CONTRACT),
        );
    }
    Ok(response)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorDetailQuery {}

async fn operator_review_requests(
    RequestState(state): RequestState,
    headers: HeaderMap,
    RouteQuery {
        access_profile,
        query,
    }: RouteQuery<crate::review::operator::RequestQuery>,
) -> Result<Json<OperatorReviewRequestPage>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) =
        authenticate(&state, &headers, access_profile.as_deref(), OPERATOR_ROLES).await?;
    let limit = page_limit(&state, query.limit)?;
    Ok(Json(
        state
            .service
            .operator_review_requests(&actor, query, limit)
            .await?,
    ))
}

async fn operator_review_request(
    RequestState(state): RequestState,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    RouteQuery { access_profile, .. }: RouteQuery<OperatorDetailQuery>,
) -> Result<Json<OperatorReviewRequest>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) =
        authenticate(&state, &headers, access_profile.as_deref(), OPERATOR_ROLES).await?;
    Ok(Json(
        state.service.operator_review_request(&actor, id).await?,
    ))
}

async fn completion_deliveries(
    RequestState(state): RequestState,
    headers: HeaderMap,
    RouteQuery {
        access_profile,
        query,
    }: RouteQuery<crate::review::operator::DeliveryQuery>,
) -> Result<Json<CompletionDeliveryPage>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) =
        authenticate(&state, &headers, access_profile.as_deref(), OPERATOR_ROLES).await?;
    let limit = page_limit(&state, query.limit)?;
    Ok(Json(
        state
            .service
            .completion_deliveries(&actor, query, limit)
            .await?,
    ))
}

async fn completion_delivery(
    RequestState(state): RequestState,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    RouteQuery { access_profile, .. }: RouteQuery<OperatorDetailQuery>,
) -> Result<Json<CompletionDelivery>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) =
        authenticate(&state, &headers, access_profile.as_deref(), OPERATOR_ROLES).await?;
    Ok(Json(state.service.completion_delivery(&actor, id).await?))
}

async fn redeliver_completion(
    RequestState(state): RequestState,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    RouteQuery { access_profile, .. }: RouteQuery<OperatorDetailQuery>,
    StrictJson(input): StrictJson<CompletionRedeliveryRequest>,
) -> Result<StatusCode, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) =
        authenticate(&state, &headers, access_profile.as_deref(), RECOVERY_ROLES).await?;
    for name in [IF_MATCH_HEADER, IDEMPOTENCY_KEY_HEADER] {
        if headers.get_all(name).iter().nth(1).is_some() {
            return Err(HttpError::Invalid);
        }
    }
    let generation = if_match(&headers)?;
    if header(&headers, IF_MATCH_HEADER)? != format!("\"{generation}\"") {
        return Err(HttpError::Invalid);
    }
    state
        .service
        .redeliver_completion(
            &actor,
            id,
            generation,
            idempotency_key(&headers)?,
            input.reason_code,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn review_tasks(
    RequestState(state): RequestState,
    headers: HeaderMap,
    RouteQuery {
        access_profile: profile,
        query,
    }: RouteQuery<ReviewStaffingQuery>,
) -> Result<Json<ReviewTaskPage>, HttpError> {
    page_limit(&state, query.limit)?;
    let source = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .review_staffing_tasks(&actor, source, "", query)
            .await?,
    ))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DelegatedReviewTaskQuery {
    cursor: Option<Uuid>,
    limit: Option<usize>,
}

async fn delegated_review_tasks(
    RequestState(state): RequestState,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Result<Json<ReviewTaskPage>, HttpError> {
    let source = source_profile_optional(&headers)?;
    let (reader, token) = authenticate_delegated_staff_read(&state, &headers, &uri, source).await?;
    let Query(query) =
        Query::<DelegatedReviewTaskQuery>::try_from_uri(&uri).map_err(|_| HttpError::Invalid)?;
    let limit = page_limit(&state, query.limit)?;
    Ok(Json(
        state
            .service
            .delegated_review_tasks(&reader, source, token, query.cursor, limit)
            .await?,
    ))
}

async fn delegated_review_task_context(
    RequestState(state): RequestState,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Path(task_id): Path<Uuid>,
) -> Result<Json<ReviewTaskContext>, HttpError> {
    let source = source_profile_optional(&headers)?;
    let (reader, token) = authenticate_delegated_staff_read(&state, &headers, &uri, source).await?;
    Ok(Json(
        state
            .service
            .delegated_review_task_context(&reader, source, token, task_id)
            .await?,
    ))
}
async fn next_review_task(
    RequestState(state): RequestState,
    headers: HeaderMap,
    RouteQuery {
        access_profile: profile,
        query,
    }: RouteQuery<ReviewStaffingQuery>,
) -> Result<Json<Option<ReviewTask>>, HttpError> {
    page_limit(&state, query.limit)?;
    let source = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .next_review_task(&actor, source, "", query)
            .await?,
    ))
}
async fn review_task_holdings(
    RequestState(state): RequestState,
    headers: HeaderMap,
    RouteQuery {
        access_profile: profile,
        mut query,
    }: RouteQuery<ReviewStaffingQuery>,
) -> Result<Json<ReviewTaskPage>, HttpError> {
    page_limit(&state, query.limit)?;
    let source = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    query.ownership = Some(ReviewTaskOwnership::AssignedToMe);
    Ok(Json(
        state
            .service
            .review_staffing_tasks(&actor, source, "", query)
            .await?,
    ))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnReviewDecisionQuery {
    queue: Option<String>,
    cursor: Option<Uuid>,
    limit: Option<usize>,
}

async fn own_review_decisions(
    RequestState(state): RequestState,
    headers: HeaderMap,
    RouteQuery {
        access_profile: profile,
        query,
    }: RouteQuery<OwnReviewDecisionQuery>,
) -> Result<Json<OwnReviewDecisionPage>, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .own_review_decisions(
                &actor,
                source_profile_id,
                "",
                query.queue.as_deref(),
                query.cursor,
                page_limit(&state, query.limit)?,
            )
            .await?,
    ))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SupervisoryReviewTaskQuery {
    queue: Option<String>,
    request_id: Option<Uuid>,
    state: Option<SupervisoryReviewTaskState>,
    cursor: Option<Uuid>,
    limit: Option<usize>,
}

async fn supervisory_review_tasks(
    RequestState(state): RequestState,
    headers: HeaderMap,
    RouteQuery {
        access_profile: profile,
        query,
    }: RouteQuery<SupervisoryReviewTaskQuery>,
) -> Result<Json<SupervisoryReviewTaskPage>, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), SUPERVISOR_ROLES).await?;
    Ok(Json(
        state
            .service
            .supervisory_review_tasks_with_state(
                &actor,
                source_profile_id,
                "",
                query.queue.as_deref(),
                query.request_id,
                query.state,
                query.cursor,
                page_limit(&state, query.limit)?,
            )
            .await?,
    ))
}

async fn get_review_task(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
) -> Result<Json<ReviewTask>, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .review_task(&actor, task_id, source_profile_id, "")
            .await?,
    ))
}

async fn get_review_task_context(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
) -> Result<Json<ReviewTaskContext>, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .review_task_context(&actor, task_id, source_profile_id, "")
            .await?,
    ))
}

async fn get_review_request(
    RequestState(state): RequestState,
    headers: HeaderMap,
    Path(request_id): Path<Uuid>,
    RouteQuery {
        access_profile: profile,
        query,
    }: RouteQuery<ReviewRequestQuery>,
) -> Result<Json<ReviewRequestView>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    let view = match query.include {
        Some(ReviewRequestInclude::Progress) => {
            state
                .service
                .review_request_progress(&actor, request_id)
                .await
        }
        None => state.service.review_request(&actor, request_id).await,
    }?;
    Ok(Json(view))
}

async fn lookup_review_acceptance(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    let key = idempotency_key(&headers)?;
    let digest = submission_digest_header(&headers)?;
    let (producer, receipt) = state
        .service
        .lookup_review_acceptance(&actor, key, &digest)
        .await?;
    Ok(([(REVIEW_PRODUCER_HEADER, producer)], Json(receipt)).into_response())
}

fn submission_digest_header(headers: &HeaderMap) -> Result<SubmissionDigest, HttpError> {
    if headers
        .get_all(REVIEW_SUBMISSION_DIGEST_HEADER)
        .iter()
        .count()
        != 1
    {
        return Err(HttpError::Invalid);
    }
    SubmissionDigest::parse(header(headers, REVIEW_SUBMISSION_DIGEST_HEADER)?)
        .map_err(|_invalid_submission_digest| HttpError::Invalid)
}

async fn close_review_submission(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    StrictJson(selector): StrictJson<ReviewCloseRequest>,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    let key = idempotency_key(&headers)?;
    let digest = submission_digest_header(&headers)?;
    let (producer, receipt) = state
        .service
        .close_review_submission(&actor, key, &digest, selector)
        .await?;
    Ok(([(REVIEW_PRODUCER_HEADER, producer)], Json(receipt)).into_response())
}

async fn get_review_acceptance(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(request_id): Path<Uuid>,
) -> Result<Json<ReviewAcceptance>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    Ok(Json(
        state.service.review_acceptance(&actor, request_id).await?,
    ))
}

async fn get_review_result(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(request_id): Path<Uuid>,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    review_result_response(state.service.review_result(&actor, request_id).await)
}

async fn settle_review_expiry(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(request_id): Path<Uuid>,
    StrictJson(expected): StrictJson<TimedReviewRequestAccepted>,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    review_result_response(
        state
            .service
            .settle_review_expiry(&actor, request_id, expected)
            .await,
    )
}

fn review_result_response(
    result: Result<ReviewResultRead, ReviewRuntimeError>,
) -> Result<Response, HttpError> {
    match result {
        Ok(ReviewResultRead::Available(result)) => Ok(Json(result).into_response()),
        Ok(ReviewResultRead::Pending) => Ok(StatusCode::ACCEPTED.into_response()),
        Ok(ReviewResultRead::Expired) => Ok(StatusCode::GONE.into_response()),
        Err(ReviewRuntimeError::NotFound) => Ok(bare_not_found()),
        Err(error) => Err(HttpError::from(error)),
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReviewFeedQuery {
    cursor: Option<Uuid>,
    limit: Option<usize>,
}

async fn review_result_feed(
    RequestState(state): RequestState,
    headers: HeaderMap,
    RouteQuery {
        access_profile: profile,
        query,
    }: RouteQuery<ReviewFeedQuery>,
) -> Result<Json<ReviewResultFeedPage>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    Ok(Json(
        state
            .service
            .review_result_feed(&actor, query.cursor, page_limit(&state, query.limit)?)
            .await
            .map_err(HttpError::from)?,
    ))
}

async fn cancel_review_request(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(request_id): Path<Uuid>,
    StrictJson(request): StrictJson<ReviewCancelRequest>,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    Ok(Json(
        state
            .service
            .cancel_review_request(&actor, request_id, request, idempotency_key(&headers)?)
            .await
            .map_err(HttpError::from)?,
    )
    .into_response())
}

async fn review_ask_feed(
    RequestState(state): RequestState,
    headers: HeaderMap,
    RouteQuery {
        access_profile: profile,
        query,
    }: RouteQuery<ReviewFeedQuery>,
) -> Result<Json<ReviewAskFeedPage>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    Ok(Json(
        state
            .service
            .review_ask_feed(&actor, query.cursor, page_limit(&state, query.limit)?)
            .await
            .map_err(HttpError::from)?,
    ))
}

async fn get_review_ask(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path((request_id, ask_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    match state.service.review_ask(&actor, request_id, ask_id).await {
        Ok(ask) => Ok(Json(ask).into_response()),
        Err(ReviewRuntimeError::NotFound) => Ok(bare_not_found()),
        Err(error) => Err(HttpError::from(error)),
    }
}

async fn answer_review_ask(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path((request_id, ask_id)): Path<(Uuid, Uuid)>,
    StrictJson(answer): StrictJson<ReviewAskAnswer>,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    match state
        .service
        .answer_review_ask(
            &actor,
            request_id,
            ask_id,
            answer,
            idempotency_key(&headers)?,
        )
        .await
    {
        Ok(ask) => Ok(Json(ask).into_response()),
        Err(ReviewRuntimeError::NotFound) => Ok(bare_not_found()),
        Err(error) => Err(HttpError::from(error)),
    }
}

async fn task_followups(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task): Path<Uuid>,
) -> Result<Json<ReviewFollowUps>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(state.service.task_followups(&actor, task).await?))
}

async fn request_followup(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task): Path<Uuid>,
    StrictJson(body): StrictJson<FollowUpRequest>,
) -> Result<Json<ReviewFollowUp>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .request_followup(
                &actor,
                task,
                body,
                if_match(&headers)?,
                idempotency_key(&headers)?,
            )
            .await?,
    ))
}

async fn applicant_followups(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(request): Path<Uuid>,
) -> Result<Json<ReviewFollowUps>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate_with_fit(
        &state,
        &headers,
        profile.as_deref(),
        REVIEW_ROLES,
        crate::auth::RequesterFit::TrustedProducerOrInitiator,
    )
    .await?;
    Ok(Json(
        state.service.applicant_followups(&actor, request).await?,
    ))
}

async fn reply_followup(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path((request, id)): Path<(Uuid, Uuid)>,
    StrictJson(body): StrictJson<FollowUpReply>,
) -> Result<Json<ReviewFollowUp>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate_with_fit(
        &state,
        &headers,
        profile.as_deref(),
        REVIEW_ROLES,
        crate::auth::RequesterFit::TrustedProducerOrInitiator,
    )
    .await?;
    Ok(Json(
        state
            .service
            .reply_followup(&actor, request, id, body, idempotency_key(&headers)?)
            .await?,
    ))
}

async fn ask_applicant(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
    StrictJson(request): StrictJson<ReviewTaskAskRequest>,
) -> Result<Response, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .ask_applicant(
                &actor,
                task_id,
                request,
                source_profile_id,
                "",
                if_match(&headers)?,
                idempotency_key(&headers)?,
            )
            .await
            .map_err(HttpError::from)?,
    )
    .into_response())
}

async fn claim_review_task(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, HttpError> {
    if !body.is_empty() {
        return Err(HttpError::Invalid);
    }
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .claim_review_task(
                &actor,
                task_id,
                source_profile_id,
                "",
                if_match(&headers)?,
                idempotency_key(&headers)?,
            )
            .await
            .map_err(HttpError::from)?,
    )
    .into_response())
}

async fn assign_review_task(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
    StrictJson(request): StrictJson<AssignmentRequest>,
) -> Result<Json<ReviewTask>, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), SUPERVISOR_ROLES).await?;
    Ok(Json(
        state
            .service
            .assign_review_task(
                &actor,
                task_id,
                source_profile_id,
                "",
                if_match(&headers)?,
                request,
                idempotency_key(&headers)?,
            )
            .await?,
    ))
}

async fn delegate_review_task(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
    StrictJson(request): StrictJson<DelegateRequest>,
) -> Result<Json<ReviewTask>, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .delegate_review_task(
                &actor,
                task_id,
                source_profile_id,
                "",
                if_match(&headers)?,
                request,
                idempotency_key(&headers)?,
            )
            .await?,
    ))
}

/// A 404 with no body, counted as a concealed target.
fn bare_not_found() -> Response {
    let mut response = StatusCode::NOT_FOUND.into_response();
    response
        .extensions_mut()
        .insert(RefusalNote::new(FailedCheck::Visibility));
    response
}

async fn get_review_task_draft(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
) -> Result<Response, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    match state
        .service
        .review_task_draft(&actor, task_id, source_profile_id, "")
        .await?
    {
        Some(draft) => Ok(Json(draft).into_response()),
        // No saved draft on a task the reviewer may read is absence, not a
        // refusal, so it is not counted.
        None => Ok(StatusCode::NOT_FOUND.into_response()),
    }
}

async fn save_review_task_draft(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
    StrictJson(input): StrictJson<ReviewTaskDraftInput>,
) -> Result<Json<ReviewTaskDraft>, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .save_review_task_draft(
                &actor,
                task_id,
                source_profile_id,
                "",
                if_match(&headers)?,
                input,
                idempotency_key(&headers)?,
            )
            .await?,
    ))
}

async fn delete_review_task_draft(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
) -> Result<StatusCode, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    state
        .service
        .delete_review_task_draft(
            &actor,
            task_id,
            source_profile_id,
            "",
            if_match(&headers)?,
            idempotency_key(&headers)?,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReviewHistoryQuery {
    cursor: Option<Uuid>,
    limit: Option<usize>,
}

async fn review_history(
    RequestState(state): RequestState,
    headers: HeaderMap,
    Path(request_id): Path<Uuid>,
    RouteQuery {
        access_profile: profile,
        query,
    }: RouteQuery<ReviewHistoryQuery>,
) -> Result<Json<ReviewHistoryPage>, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let roles = if source_profile_id.is_some() {
        REVIEWER_ROLES
    } else {
        REVIEWER_OR_REQUESTER_ROLES
    };
    let (actor, _) = authenticate_with_fit(
        &state,
        &headers,
        profile.as_deref(),
        roles,
        crate::auth::RequesterFit::TrustedProducerOrInitiator,
    )
    .await?;
    Ok(Json(
        state
            .service
            .review_history(
                &actor,
                request_id,
                source_profile_id,
                "",
                query.cursor,
                page_limit(&state, query.limit)?,
            )
            .await?,
    ))
}

async fn review_clocks(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(request_id): Path<Uuid>,
) -> Result<Json<Vec<registry_casework_core::ReviewClockOccurrence>>, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let roles = if source_profile_id.is_some() {
        REVIEWER_ROLES
    } else {
        REVIEWER_OR_REQUESTER_ROLES
    };
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), roles).await?;
    Ok(Json(
        state
            .service
            .review_clocks(&actor, request_id, source_profile_id, "")
            .await?,
    ))
}

async fn add_review_note(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(request_id): Path<Uuid>,
    StrictJson(request): StrictJson<ReviewNoteRequest>,
) -> Result<Json<ReviewHistoryEntry>, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let roles = if source_profile_id.is_some() {
        REVIEWER_ROLES
    } else {
        REVIEWER_OR_REQUESTER_ROLES
    };
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), roles).await?;
    Ok(Json(
        state
            .service
            .add_review_note(
                &actor,
                request_id,
                source_profile_id,
                "",
                request,
                idempotency_key(&headers)?,
            )
            .await?,
    ))
}

async fn review_accountability(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(event_id): Path<Uuid>,
) -> Result<Json<ReviewAccountabilityRecord>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), SUPERVISOR_ROLES).await?;
    Ok(Json(
        state
            .service
            .review_accountability(&actor, event_id)
            .await?,
    ))
}

async fn release_review_task(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    if !body.is_empty() {
        return Err(HttpError::Invalid);
    }
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .release_review_task(
                &actor,
                task_id,
                if_match(&headers)?,
                idempotency_key(&headers)?,
            )
            .await
            .map_err(HttpError::from)?,
    )
    .into_response())
}

async fn decide_review_task(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
    StrictJson(request): StrictJson<ReviewTaskDecisionRequest>,
) -> Result<StatusCode, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    state
        .service
        .decide_review_task(
            &actor,
            task_id,
            request,
            source_profile_id,
            "",
            if_match(&headers)?,
            idempotency_key(&headers)?,
        )
        .await
        .map_err(HttpError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn directory(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
) -> Result<Json<DirectoryResponse>, HttpError> {
    let (actor, _) =
        authenticate(&state, &headers, profile.as_deref(), ADMINISTRATOR_ROLES).await?;
    let (revision, teams) = state.service.store().directory(&actor).await?;
    Ok(Json(DirectoryResponse { revision, teams }))
}

async fn directory_targets(
    RequestState(state): RequestState,
    headers: HeaderMap,
    RouteQuery {
        access_profile: profile,
        query,
    }: RouteQuery<DirectoryTargetsQuery>,
) -> Result<Json<DirectoryTargetPage>, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) =
        authenticate(&state, &headers, profile.as_deref(), STAFF_DIRECTORY_ROLES).await?;
    query.check().map_err(|_| HttpError::Invalid)?;
    let person = query.person();
    Ok(Json(
        state
            .service
            .directory_targets(
                &actor,
                query.purpose,
                query.queue.as_deref(),
                person.as_ref(),
                page_limit(&state, query.limit)?,
                query.cursor.as_deref(),
            )
            .await?,
    ))
}

async fn update_directory_team(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(team_id): Path<String>,
    StrictJson(request): StrictJson<DirectoryTeamUpdateRequest>,
) -> Result<Json<DirectoryResponse>, HttpError> {
    let (actor, _) =
        authenticate(&state, &headers, profile.as_deref(), ADMINISTRATOR_ROLES).await?;
    state
        .service
        .update_directory_team(
            &actor,
            if_match_allow_zero(&headers)?,
            &team_id,
            &request,
            idempotency_key(&headers)?,
        )
        .await?;
    let (revision, teams) = state.service.store().directory(&actor).await?;
    Ok(Json(DirectoryResponse { revision, teams }))
}

async fn bootstrap(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    StrictJson(request): StrictJson<BootstrapDirectoryRequest>,
) -> Result<Json<DirectoryResponse>, HttpError> {
    let (actor, _) =
        authenticate(&state, &headers, profile.as_deref(), ADMINISTRATOR_ROLES).await?;
    state
        .service
        .bootstrap_directory(
            &actor,
            if_match_allow_zero(&headers)?,
            &request,
            idempotency_key(&headers)?,
        )
        .await?;
    let (revision, teams) = state.service.store().directory(&actor).await?;
    Ok(Json(DirectoryResponse { revision, teams }))
}

async fn create_holiday_revision(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    StrictJson(input): StrictJson<HolidaySetRevisionInput>,
) -> Result<(StatusCode, Json<HolidaySetDocument>), HttpError> {
    let (actor, _) =
        authenticate(&state, &headers, profile.as_deref(), ADMINISTRATOR_ROLES).await?;
    state
        .service
        .create_holiday_revision(&actor, &input.document, idempotency_key(&headers)?)
        .await?;
    Ok((StatusCode::CREATED, Json(input.document)))
}

async fn holiday_revision(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path((id, revision)): Path<(String, u64)>,
) -> Result<Json<HolidaySetDocument>, HttpError> {
    let (actor, _) =
        authenticate(&state, &headers, profile.as_deref(), ADMINISTRATOR_ROLES).await?;
    Ok(Json(
        state
            .service
            .holiday_revision(&actor, &id, revision)
            .await?,
    ))
}

async fn preview_clock_recompute(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    StrictJson(request): StrictJson<ReviewClockRecomputeRequest>,
) -> Result<Json<ReviewClockRecomputePreview>, HttpError> {
    let source = source_profile_optional(&headers)?;
    let (actor, _) =
        authenticate(&state, &headers, profile.as_deref(), ADMINISTRATOR_ROLES).await?;
    Ok(Json(
        state
            .service
            .preview_review_clock_recompute(&actor, source, "", request)
            .await?,
    ))
}

async fn apply_clock_recompute(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    StrictJson(request): StrictJson<ReviewClockRecomputeApplyRequest>,
) -> Result<Json<ReviewClockRecomputeResult>, HttpError> {
    let source = source_profile_optional(&headers)?;
    let (actor, _) =
        authenticate(&state, &headers, profile.as_deref(), ADMINISTRATOR_ROLES).await?;
    Ok(Json(
        state
            .service
            .apply_review_clock_recompute(&actor, source, "", request)
            .await?,
    ))
}

async fn absences(
    RequestState(state): RequestState,
    headers: HeaderMap,
    RouteQuery {
        access_profile: profile,
        query,
    }: RouteQuery<AbsencesQuery>,
) -> Result<Json<AbsenceList>, HttpError> {
    let (actor, _) =
        authenticate(&state, &headers, profile.as_deref(), STAFF_DIRECTORY_ROLES).await?;
    Ok(Json(
        state
            .service
            .absences_page(
                &actor,
                bounded_limit(
                    query.limit,
                    MAXIMUM_ABSENCE_PAGE_SIZE,
                    MAXIMUM_ABSENCE_PAGE_SIZE,
                )?,
                query.cursor.as_deref(),
            )
            .await?,
    ))
}

async fn create_absence(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    StrictJson(input): StrictJson<AbsenceInput>,
) -> Result<(StatusCode, Json<AbsenceRecord>), HttpError> {
    let (actor, _) =
        authenticate(&state, &headers, profile.as_deref(), STAFF_DIRECTORY_ROLES).await?;
    let absence = state
        .service
        .create_absence(
            &actor,
            if_match_allow_zero(&headers)?,
            &input,
            idempotency_key(&headers)?,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(absence)))
}

async fn update_absence(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(absence_id): Path<Uuid>,
    StrictJson(input): StrictJson<AbsenceInput>,
) -> Result<Json<AbsenceRecord>, HttpError> {
    let (actor, _) =
        authenticate(&state, &headers, profile.as_deref(), STAFF_DIRECTORY_ROLES).await?;
    Ok(Json(
        state
            .service
            .update_absence(
                &actor,
                absence_id,
                if_match(&headers)?,
                &input,
                idempotency_key(&headers)?,
            )
            .await?,
    ))
}

async fn delete_absence(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(absence_id): Path<Uuid>,
) -> Result<StatusCode, HttpError> {
    let (actor, _) =
        authenticate(&state, &headers, profile.as_deref(), STAFF_DIRECTORY_ROLES).await?;
    state
        .service
        .delete_absence(
            &actor,
            absence_id,
            if_match(&headers)?,
            idempotency_key(&headers)?,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn preview_caseload_move(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    StrictJson(request): StrictJson<ReviewCaseloadMoveRequest>,
) -> Result<Json<ReviewCaseloadPreview>, HttpError> {
    let source = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), SUPERVISOR_ROLES).await?;
    Ok(Json(
        state
            .service
            .preview_review_caseload(&actor, source, "", request)
            .await?,
    ))
}

async fn apply_caseload_move(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    StrictJson(request): StrictJson<ReviewCaseloadApplyRequest>,
) -> Result<Json<ReviewCaseloadResult>, HttpError> {
    let source = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), SUPERVISOR_ROLES).await?;
    Ok(Json(
        state
            .service
            .apply_review_caseload(&actor, source, "", request)
            .await?,
    ))
}

async fn task_jwks(
    RequestState(state): RequestState,
) -> Result<Json<serde_json::Value>, HttpError> {
    Ok(Json(state.service.task_jwks()?))
}

async fn preview_review_task_templates(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
) -> Result<Json<registry_casework_core::TaskTemplatePreviews>, HttpError> {
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .preview_review_task_templates(&actor, task_id, source_profile_optional(&headers)?, "")
            .await?,
    ))
}
async fn approve_review_task_grant(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
    StrictJson(request): StrictJson<registry_casework_core::TaskApprovalRequest>,
) -> Result<Json<registry_casework_core::TaskGrantView>, HttpError> {
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .approve_review_task(
                &actor,
                task_id,
                if_match(&headers)?,
                source_profile_optional(&headers)?,
                idempotency_key(&headers)?,
                "",
                request,
            )
            .await?,
    ))
}
async fn list_review_task_grants(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
) -> Result<Json<registry_casework_core::TaskGrantList>, HttpError> {
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .list_review_task_grants(&actor, task_id, source_profile_optional(&headers)?, "")
            .await?,
    ))
}
async fn revoke_review_task_grant(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path((task_id, grant_id)): Path<(Uuid, Uuid)>,
    body: Bytes,
) -> Result<Json<registry_casework_core::TaskGrantRevocation>, HttpError> {
    if !body.is_empty() {
        return Err(HttpError::Invalid);
    }
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .revoke_review_task_grant(&actor, task_id, grant_id)
            .await?,
    ))
}
async fn task_client(
    state: &HttpState,
    headers: &HeaderMap,
    uri: &axum::http::Uri,
    scope: &str,
    kind: registry_platform_oidc::ActorKind,
) -> Result<registry_platform_oidc::VerifiedToken, HttpError> {
    reject_retired_profile_headers(headers)?;
    if has_access_profile_query(uri) || headers.contains_key(SOURCE_PROFILE_HEADER) {
        return Err(refusal_from_check(FailedCheck::AccessProfile));
    }
    let token = bearer_credential(headers)?;
    let primary = verify_request(&state.authenticator, headers, token, None).await?;
    CaseworkAuthenticator::authorize_task_client(primary, scope, kind).map_err(HttpError::from)
}
async fn task_assertion(
    RequestState(state): RequestState,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Path(grant): Path<Uuid>,
    body: Bytes,
) -> Result<Json<registry_casework_core::TaskAssertionResponse>, HttpError> {
    if !body.is_empty() {
        return Err(HttpError::Invalid);
    }
    let client = task_client(
        &state,
        &headers,
        &uri,
        "casework:grants:assert",
        registry_platform_oidc::ActorKind::Agent,
    )
    .await?;
    Ok(Json(state.service.task_assertion(grant, &client).await?))
}
async fn task_status(
    RequestState(state): RequestState,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Path(grant): Path<Uuid>,
) -> Result<Json<registry_casework_core::TaskGrantStatus>, HttpError> {
    let client = task_client(
        &state,
        &headers,
        &uri,
        "casework:grants:status",
        registry_platform_oidc::ActorKind::Service,
    )
    .await?;
    Ok(Json(state.service.task_status(grant, &client).await?))
}

/// The source probe and handler see the same primary credential and context
/// headers. Neither a source bearer nor a represented person binds the call.
async fn verify_request<'a>(
    auth: &'a CaseworkAuthenticator,
    headers: &HeaderMap,
    token: &str,
    delegated_policy: Option<&str>,
) -> Result<(VerifiedCaller, &'a IssuerFacts), HttpError> {
    let (caller, facts) = match delegated_policy {
        Some(policy) => auth
            .verify_delegated_caller(token, policy)
            .await
            .map_err(HttpError::DelegatedStaff)?,
        None => auth.verify_caller(token).await?,
    };
    REQUEST_CALL_CONTEXT.with(|slot| {
        if slot.get().is_some() {
            return Ok(());
        }
        let context = auth
            .verify_call_context(headers, token, facts)
            .map_err(HttpError::CallContextInvalid)?;
        refuse_unsupported_acting_for(headers).map_err(HttpError::ActingForUnsupported)?;
        if let Some(context) = context {
            if context.acting_for.is_some() {
                return Err(HttpError::CallContextInvalid(
                    CallContextVerificationError::MissingActingForHeader,
                ));
            }
            slot.set(context).map_err(|_| HttpError::Internal)?;
        }
        Ok(())
    })?;
    Ok((caller, facts))
}

async fn authenticate<'a>(
    state: &HttpState,
    headers: &'a HeaderMap,
    selected_profile: Option<&str>,
    admitted_roles: &[CaseworkActsAs],
) -> Result<(registry_casework_core::ActorContext, &'a str), HttpError> {
    authenticate_with_fit(
        state,
        headers,
        selected_profile,
        admitted_roles,
        crate::auth::RequesterFit::TrustedProducer,
    )
    .await
}

async fn authenticate_with_fit<'a>(
    state: &HttpState,
    headers: &'a HeaderMap,
    selected_profile: Option<&str>,
    admitted_roles: &[CaseworkActsAs],
    requester_fit: crate::auth::RequesterFit,
) -> Result<(registry_casework_core::ActorContext, &'a str), HttpError> {
    reject_retired_profile_headers(headers)?;
    let token = bearer_credential(headers)?;
    let primary = verify_request(&state.authenticator, headers, token, None).await?;
    let actor = state
        .authenticator
        .authorize_for_roles(primary, selected_profile, admitted_roles, requester_fit)
        .map_err(HttpError::from)?;
    // Explicit selectors ordinarily defer role checks to the service. Keep
    // the deployment-wide operator separate even on project discovery routes.
    if (OPERATOR_ROLES.contains(&actor.role) || admitted_roles.contains(&CaseworkActsAs::Recovery))
        && !admitted_roles.contains(&actor.role)
    {
        return Err(HttpError::ProfileNotAuthorized(FailedCheck::AccessProfile));
    }
    Ok((actor, token))
}

async fn authenticate_delegated_staff_read<'a>(
    state: &HttpState,
    headers: &'a HeaderMap,
    uri: &axum::http::Uri,
    source_profile: Option<&str>,
) -> Result<(crate::auth::delegated::DelegatedStaffReader, &'a str), HttpError> {
    reject_retired_profile_headers(headers)?;
    if has_access_profile_query(uri) {
        return Err(HttpError::DelegatedStaff(AuthenticationError::Profile(
            FailedCheck::AccessProfile,
        )));
    }
    let token = bearer_credential(headers)?;
    let policy = profile_header(headers, DELEGATED_READER_HEADER)?;
    let primary = verify_request(&state.authenticator, headers, token, Some(policy)).await?;
    let reader = state
        .authenticator
        .authorize_staff_read(primary, policy, source_profile)
        .map_err(HttpError::DelegatedStaff)?;
    Ok((reader, token))
}

/// The bearer token of a request, or the refusal that names why there is
/// none: no header, a scheme other than Bearer, or a value that is repeated or
/// not a well-formed bearer credential.
fn bearer_credential(headers: &HeaderMap) -> Result<&str, HttpError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Err(HttpError::AuthenticationRefused(
            FailedCheck::CredentialMissing,
        ));
    };
    if values.next().is_some() {
        return Err(HttpError::AuthenticationRefused(
            FailedCheck::CredentialMalformed,
        ));
    }
    let value = value
        .to_str()
        .map_err(|_| HttpError::AuthenticationRefused(FailedCheck::CredentialMalformed))?;
    parse_bearer_token(value).map_err(bearer_refusal)
}

/// The refusal for an `Authorization` value that is not a bearer credential.
fn bearer_refusal(error: BearerParseError) -> HttpError {
    HttpError::AuthenticationRefused(error.failed_check())
}

fn source_profile(headers: &HeaderMap) -> Result<&str, HttpError> {
    if !headers.contains_key(SOURCE_PROFILE_HEADER) {
        return Err(HttpError::SourceProfileRequired);
    }
    profile_header(headers, SOURCE_PROFILE_HEADER)
}

fn source_profile_optional(headers: &HeaderMap) -> Result<Option<&str>, HttpError> {
    headers
        .contains_key(SOURCE_PROFILE_HEADER)
        .then(|| source_profile(headers))
        .transpose()
}

fn reject_source_profile(headers: &HeaderMap) -> Result<(), HttpError> {
    if headers.contains_key(SOURCE_PROFILE_HEADER) {
        return Err(HttpError::SourceProfileNotApplicable);
    }
    Ok(())
}

fn page_limit(state: &HttpState, requested: Option<usize>) -> Result<usize, HttpError> {
    bounded_limit(
        requested,
        state.service.inbox_policy().default_page_size,
        MAXIMUM_PAGE_SIZE,
    )
}

/// A `limit` of zero or a value above the route's maximum (100, or 1000 on
/// the directory absence list) is refused with the closed problem whose
/// detail names the parameter and each accepted range.
fn bounded_limit(
    requested: Option<usize>,
    default: usize,
    maximum: usize,
) -> Result<usize, HttpError> {
    let limit = requested.unwrap_or(default);
    (1..=maximum)
        .contains(&limit)
        .then_some(limit)
        .ok_or(HttpError::LimitOutOfRange)
}

fn idempotency_key(headers: &HeaderMap) -> Result<&str, HttpError> {
    registry_platform_httpsec::extract_idempotency_key(headers)
        .map_err(|_| HttpError::IdempotencyKeyInvalid)
}

fn profile_header<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a str, HttpError> {
    let value = header(headers, name)?;
    if value.len() > MAXIMUM_CASEWORK_PROFILE_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(HttpError::Invalid);
    }
    Ok(value)
}

fn header<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a str, HttpError> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .ok_or(HttpError::Invalid)
}

fn if_match(headers: &HeaderMap) -> Result<i64, HttpError> {
    if_match_with_minimum(headers, 1)
}

fn if_match_allow_zero(headers: &HeaderMap) -> Result<i64, HttpError> {
    if_match_with_minimum(headers, 0)
}

fn if_match_with_minimum(headers: &HeaderMap, minimum: i64) -> Result<i64, HttpError> {
    let value = headers
        .get(IF_MATCH_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .ok_or(HttpError::PreconditionRequired)?;
    let value = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .ok_or(HttpError::Invalid)?;
    value
        .parse()
        .ok()
        .filter(|value| *value >= minimum)
        .ok_or(HttpError::Invalid)
}

#[derive(Debug)]
pub enum HttpError {
    AccessProfileAmbiguous(Vec<String>),
    ActingForUnsupported(ActingForUnsupported),
    AuthenticationRefused(FailedCheck),
    CallContextInvalid(CallContextVerificationError),
    ProfileNotAuthorized(FailedCheck),
    ProfileNotHuman(FailedCheck),
    UnavailableRefusal(FailedCheck),
    /// A refusal of the delegated staff read, which answers a person's
    /// refusal as a profile refusal and carries its own operator hint.
    DelegatedStaff(AuthenticationError),
    Forbidden(FailedCheck),
    /// A target that is absent or that the caller may not see, answered
    /// alike.
    NotFound(FailedCheck),
    /// An absence that conceals nothing. It answers like `NotFound` and is
    /// not recorded as a refusal.
    Absent,
    PreconditionFailed,
    PreconditionRequired,
    IdempotencyKeyReused,
    IdempotencyExpired,
    Invalid,
    IdempotencyKeyInvalid,
    LimitOutOfRange,
    ServiceUnavailable,
    SourceAuthorizationRequired,
    SourceAuthorizationExpired,
    SourceProfileNotApplicable,
    SourceProfileRequired,
    SourceBadGateway,
    SourceUnavailable,
    SourceVersionMismatch,
    SourceVersionUnavailable,
    ReviewAskAlreadyOpen,
    ReviewAskAnswerRequired,
    ReviewAskLimitReached,
    ReviewAskAnswerTimeInvalid,
    ReviewAskNotOffered,
    ReviewAskFormUnknown,
    ReviewAskNotOpen,
    ReviewAskProducerUnsupported,
    ReviewAskTaskInactive,
    ReviewBlocked,
    ReviewDistinctApproverRequired,
    ReviewInitiatorExcluded,
    ReviewInitiatorRequired,
    ReviewResultExpired,
    ReviewSubmissionConflict,
    ReviewTaskNotHeld,
    ReviewFileNotAttached,
    ReviewFileNotReady,
    ReviewFileNotAccepted,
    ReviewFileStoreUnavailable,
    ReviewFileStoreNotConfigured,
    ReviewPolicyMismatch,
    ReviewQueryTooBroad,
    CursorInvalid,
    CursorExpired,
    Absence(AbsenceError),
    Internal,
    Validation(ReviewValidationError),
}
// A refused operation carries the check its producer named. A concealed
// target is recorded as `visibility`, unless the producer named the check that
// hid it. An absence that conceals nothing records no check.
impl From<StoreError> for HttpError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Absence(e) => Self::Absence(e),
            StoreError::CursorExpired => Self::CursorExpired,
            StoreError::CursorInvalid => Self::CursorInvalid,
            StoreError::IdempotencyExpired => Self::IdempotencyExpired,
            StoreError::NotFound => Self::NotFound(FailedCheck::Visibility),
            StoreError::Absent => Self::Absent,
            StoreError::Forbidden(check) => Self::Forbidden(check),
            StoreError::Conflict => Self::PreconditionFailed,
            StoreError::AlreadyClaimed | StoreError::NotHolder => Self::ReviewTaskNotHeld,
            StoreError::IdempotencyConflict => Self::IdempotencyKeyReused,
            StoreError::Invalid => Self::Invalid,
            StoreError::ReviewValidation(e) => Self::Validation(e),
            StoreError::Unavailable
            | StoreError::AuditUnavailable
            | StoreError::Postgres(_)
            | StoreError::SchemaNotCurrent { .. }
            | StoreError::LedgerUnreadable { .. } => Self::ServiceUnavailable,
            _ => Self::Internal,
        }
    }
}
impl From<ServiceError> for HttpError {
    fn from(e: ServiceError) -> Self {
        match e {
            ServiceError::Store(e) => e.into(),
            ServiceError::NotFound(check) => Self::NotFound(check),
            ServiceError::Absent => Self::Absent,
            ServiceError::SourceAuthorizationRequired => Self::SourceAuthorizationRequired,
            ServiceError::SourceAuthentication(error) => Self::from(error),
            ServiceError::SourceHeaderNotAllowed => Self::Invalid,
            ServiceError::Context(ReviewContextError::SourceAuthorizationExpired) => {
                Self::SourceAuthorizationExpired
            }
            ServiceError::Forbidden(check) => Self::Forbidden(check),
            ServiceError::ReviewValidation(e) => Self::Validation(e),
            ServiceError::Configuration => Self::Internal,
            ServiceError::Context(ReviewContextError::VersionMismatch) => {
                Self::SourceVersionMismatch
            }
            ServiceError::Context(ReviewContextError::VersionUnavailable) => {
                Self::SourceVersionUnavailable
            }
            ServiceError::Context(ReviewContextError::Unavailable) => Self::SourceUnavailable,
            ServiceError::Context(
                ReviewContextError::Invalid | ReviewContextError::Unsupported,
            ) => Self::SourceBadGateway,
            ServiceError::Context(ReviewContextError::Concealed | ReviewContextError::Denied) => {
                Self::NotFound(FailedCheck::SourceAuthority)
            }
            ServiceError::Context(_) => Self::NotFound(FailedCheck::Visibility),
        }
    }
}
impl From<ReviewRuntimeError> for HttpError {
    fn from(e: ReviewRuntimeError) -> Self {
        match e {
            ReviewRuntimeError::NotFound => Self::NotFound(FailedCheck::Visibility),
            ReviewRuntimeError::SourceConcealed => Self::NotFound(FailedCheck::SourceAuthority),
            ReviewRuntimeError::NotHeldByReader => Self::NotFound(FailedCheck::Ownership),
            ReviewRuntimeError::Forbidden(check) => Self::Forbidden(check),
            ReviewRuntimeError::SubmissionConflict => Self::ReviewSubmissionConflict,
            ReviewRuntimeError::ResultExpired => Self::ReviewResultExpired,
            ReviewRuntimeError::TaskNotHeld => Self::ReviewTaskNotHeld,
            ReviewRuntimeError::FileNotAttached => Self::ReviewFileNotAttached,
            ReviewRuntimeError::FileNotReady => Self::ReviewFileNotReady,
            ReviewRuntimeError::FileNotAccepted => Self::ReviewFileNotAccepted,
            ReviewRuntimeError::FileStoreUnavailable => Self::ReviewFileStoreUnavailable,
            ReviewRuntimeError::FileStoreNotConfigured => Self::ReviewFileStoreNotConfigured,
            ReviewRuntimeError::ReviewAskAlreadyOpen => Self::ReviewAskAlreadyOpen,
            ReviewRuntimeError::ReviewAskAnswerRequired => Self::ReviewAskAnswerRequired,
            ReviewRuntimeError::ReviewAskLimitReached => Self::ReviewAskLimitReached,
            ReviewRuntimeError::ReviewAskAnswerTimeInvalid => Self::ReviewAskAnswerTimeInvalid,
            ReviewRuntimeError::ReviewAskNotOffered => Self::ReviewAskNotOffered,
            ReviewRuntimeError::ReviewAskFormUnknown => Self::ReviewAskFormUnknown,
            ReviewRuntimeError::ReviewAskNotOpen => Self::ReviewAskNotOpen,
            ReviewRuntimeError::ReviewAskProducerUnsupported => Self::ReviewAskProducerUnsupported,
            ReviewRuntimeError::ReviewAskTaskInactive => Self::ReviewAskTaskInactive,
            ReviewRuntimeError::Blocked(reason) => {
                tracing::info!(reason, "refused an action on a blocked Casework review");
                Self::ReviewBlocked
            }
            ReviewRuntimeError::DistinctApproverRequired => Self::ReviewDistinctApproverRequired,
            ReviewRuntimeError::InitiatorExcluded => Self::ReviewInitiatorExcluded,
            ReviewRuntimeError::InitiatorRequired => Self::ReviewInitiatorRequired,
            ReviewRuntimeError::SourceAuthorizationRequired => Self::SourceAuthorizationRequired,
            ReviewRuntimeError::SourceAuthorizationExpired => Self::SourceAuthorizationExpired,
            ReviewRuntimeError::SourceAuthentication(error) => Self::from(error),
            ReviewRuntimeError::SourceHeaderNotAllowed => Self::Invalid,
            ReviewRuntimeError::SourceProfileRequired => Self::SourceProfileRequired,
            ReviewRuntimeError::SourceProfileNotApplicable => Self::SourceProfileNotApplicable,
            ReviewRuntimeError::SourceUnavailable => {
                tracing::warn!("Casework review context provider unavailable");
                Self::SourceUnavailable
            }
            ReviewRuntimeError::SourceInvalid => Self::SourceBadGateway,
            ReviewRuntimeError::SourceVersionMismatch => Self::SourceVersionMismatch,
            ReviewRuntimeError::SourceVersionUnavailable => Self::SourceVersionUnavailable,
            ReviewRuntimeError::RevisionConflict => Self::PreconditionFailed,
            ReviewRuntimeError::IdempotencyConflict => Self::IdempotencyKeyReused,
            ReviewRuntimeError::IdempotencyExpired => Self::IdempotencyExpired,
            ReviewRuntimeError::Invalid => Self::Invalid,
            ReviewRuntimeError::Validation(e) => Self::Validation(e),
            ReviewRuntimeError::Corrupt => Self::Internal,
            ReviewRuntimeError::PolicyMismatch => Self::ReviewPolicyMismatch,
            ReviewRuntimeError::QueryTooBroad => Self::ReviewQueryTooBroad,
            ReviewRuntimeError::Store(e) => e.into(),
        }
    }
}
impl From<RouteAuthError> for HttpError {
    fn from(error: RouteAuthError) -> Self {
        match error {
            RouteAuthError::Auth(error) => Self::from(error),
            RouteAuthError::Ambiguous(profiles) => Self::AccessProfileAmbiguous(profiles),
        }
    }
}
#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
fn refusal_from_check(check: FailedCheck) -> HttpError {
    match check.class() {
        RefusalClass::Credential => HttpError::AuthenticationRefused(check),
        RefusalClass::Admission => HttpError::ProfileNotAuthorized(check),
        RefusalClass::Unavailable => HttpError::UnavailableRefusal(check),
    }
}

impl From<AuthenticationError> for HttpError {
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    fn from(error: AuthenticationError) -> Self {
        match error {
            AuthenticationError::DevelopmentAssertion => {
                Self::AuthenticationRefused(FailedCheck::TaskGrantClaims)
            }
            AuthenticationError::Refused(check) | AuthenticationError::Claims(check) => {
                refusal_from_check(check)
            }
            AuthenticationError::Profile(check) => Self::ProfileNotAuthorized(check),
            AuthenticationError::NotHuman(check) => Self::ProfileNotHuman(check),
        }
    }
}

/// Operator hint on a scope refusal.
const SCOPE_REMEDY: &str =
    "check the scopeClaim of the issuer entry under authentication.oidc.issuers and accessProfiles requiredScopes";
/// Operator hint on a refusal of the selected profile or of a person's session.
const PROFILE_REMEDY: &str = "check selected accessProfiles profile category and the caller's actor kind, declared in actorKind or clientActorKinds under authentication.oidc.issuers or carried as registry_actor_kind";
/// Operator hint on a delegated staff read refused by its configured bindings.
const DELEGATED_STAFF_REMEDY: &str = "check delegatedStaffReaders and authentication.oidc client, assertion, actor, scope and lifetime bindings";
/// Operator hint on a current-source human request sent without a source bearer token.
const SOURCE_AUTHORIZATION_REMEDY: &str = "send a separate human source bearer token in Registry-Source-Authorization alongside Registry-Source-Profile";

impl HttpError {
    /// The check a refused request failed, for the operator's counter and
    /// log line. `None` for an answer that is not an authentication or
    /// authorization refusal. Never written to a response.
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    fn failed_check(&self) -> Option<FailedCheck> {
        match self {
            Self::ActingForUnsupported(error) => Some(error.failed_check()),
            Self::CallContextInvalid(error) => Some(error.failed_check()),
            Self::AuthenticationRefused(check)
            | Self::ProfileNotAuthorized(check)
            | Self::ProfileNotHuman(check)
            | Self::UnavailableRefusal(check)
            | Self::Forbidden(check)
            | Self::NotFound(check) => Some(*check),
            Self::SourceAuthorizationRequired | Self::SourceAuthorizationExpired => {
                Some(FailedCheck::CredentialMissing)
            }
            Self::DelegatedStaff(error) => Some(error.failed_check()),
            Self::ReviewDistinctApproverRequired | Self::ReviewInitiatorExcluded => {
                Some(FailedCheck::SeparationOfDuties)
            }
            Self::AccessProfileAmbiguous(_)
            | Self::Absent
            | Self::PreconditionFailed
            | Self::PreconditionRequired
            | Self::IdempotencyKeyReused
            | Self::IdempotencyExpired
            | Self::IdempotencyKeyInvalid
            | Self::Invalid
            | Self::LimitOutOfRange
            | Self::ServiceUnavailable
            | Self::SourceProfileNotApplicable
            | Self::SourceProfileRequired
            | Self::SourceBadGateway
            | Self::SourceUnavailable
            | Self::SourceVersionMismatch
            | Self::SourceVersionUnavailable
            | Self::ReviewInitiatorRequired
            | Self::ReviewAskAlreadyOpen
            | Self::ReviewAskAnswerRequired
            | Self::ReviewAskLimitReached
            | Self::ReviewAskAnswerTimeInvalid
            | Self::ReviewAskNotOffered
            | Self::ReviewAskFormUnknown
            | Self::ReviewAskNotOpen
            | Self::ReviewAskProducerUnsupported
            | Self::ReviewAskTaskInactive
            | Self::ReviewBlocked
            | Self::ReviewResultExpired
            | Self::ReviewSubmissionConflict
            | Self::ReviewTaskNotHeld
            | Self::ReviewFileNotAttached
            | Self::ReviewFileNotReady
            | Self::ReviewFileNotAccepted
            | Self::ReviewFileStoreUnavailable
            | Self::ReviewFileStoreNotConfigured
            | Self::ReviewPolicyMismatch
            | Self::ReviewQueryTooBroad
            | Self::CursorInvalid
            | Self::CursorExpired
            | Self::Absence(_)
            | Self::Internal
            | Self::Validation(_) => None,
        }
    }

    /// The fixed operator hint that goes with the refusal, if there is one.
    fn remedy(&self) -> Option<&'static str> {
        match self {
            Self::CallContextInvalid(error) => Some(error.reason()),
            Self::SourceAuthorizationRequired => Some(SOURCE_AUTHORIZATION_REMEDY),
            Self::ProfileNotAuthorized(FailedCheck::Scope) => Some(SCOPE_REMEDY),
            Self::ProfileNotAuthorized(FailedCheck::AccessProfile)
            | Self::ProfileNotHuman(FailedCheck::ActorKind) => Some(PROFILE_REMEDY),
            Self::DelegatedStaff(error) => matches!(
                error.failed_check(),
                FailedCheck::AccessProfile
                    | FailedCheck::TokenAssertionIssuer
                    | FailedCheck::TokenClient
                    | FailedCheck::TaskGrantClaims
                    | FailedCheck::TokenAudience
                    | FailedCheck::TokenClaims
                    | FailedCheck::Delegation
                    | FailedCheck::Scope
                    | FailedCheck::ActorKind
            )
            .then_some(DELEGATED_STAFF_REMEDY),
            _ => None,
        }
    }

    fn problem(&self) -> ProblemCode {
        match self {
            Self::AccessProfileAmbiguous(_) => ProblemCode::AccessProfileAmbiguous,
            Self::ActingForUnsupported(_) => ProblemCode::ActingForUnsupported,
            Self::AuthenticationRefused(_) => ProblemCode::AuthenticationRefused,
            Self::CallContextInvalid(_) => ProblemCode::CallContextInvalid,
            Self::ProfileNotAuthorized(_) => ProblemCode::ProfileNotAuthorized,
            Self::ProfileNotHuman(_) => ProblemCode::ProfileNotHuman,
            Self::UnavailableRefusal(_) => ProblemCode::ServiceUnavailable,
            Self::DelegatedStaff(error) => match error {
                AuthenticationError::DevelopmentAssertion => ProblemCode::AuthenticationRefused,
                AuthenticationError::Refused(check) | AuthenticationError::Claims(check) => {
                    match check.class() {
                        RefusalClass::Credential => ProblemCode::AuthenticationRefused,
                        RefusalClass::Admission => ProblemCode::ProfileNotAuthorized,
                        RefusalClass::Unavailable => ProblemCode::ServiceUnavailable,
                    }
                }
                AuthenticationError::Profile(_) | AuthenticationError::NotHuman(_) => {
                    ProblemCode::ProfileNotAuthorized
                }
            },
            Self::Forbidden(_) => ProblemCode::OperationNotAuthorized,
            Self::NotFound(_) | Self::Absent => ProblemCode::RequestNotFound,
            Self::PreconditionFailed => ProblemCode::PreconditionFailed,
            Self::PreconditionRequired => ProblemCode::PreconditionRequired,
            Self::IdempotencyKeyReused => ProblemCode::IdempotencyKeyReused,
            Self::IdempotencyExpired => ProblemCode::IdempotencyExpired,
            Self::IdempotencyKeyInvalid => ProblemCode::IdempotencyKeyInvalid,
            Self::Invalid | Self::Validation(_) => ProblemCode::RequestInvalid,
            Self::LimitOutOfRange => ProblemCode::RequestLimitOutOfRange,
            Self::ServiceUnavailable => ProblemCode::ServiceUnavailable,
            Self::SourceAuthorizationRequired | Self::SourceAuthorizationExpired => {
                ProblemCode::SourceAuthorizationRequired
            }
            Self::SourceProfileNotApplicable => ProblemCode::SourceProfileNotApplicable,
            Self::SourceProfileRequired => ProblemCode::SourceProfileRequired,
            Self::SourceBadGateway => ProblemCode::SourceBadGateway,
            Self::SourceUnavailable => ProblemCode::SourceUnavailable,
            Self::SourceVersionMismatch => ProblemCode::SourceVersionMismatch,
            Self::SourceVersionUnavailable => ProblemCode::SourceVersionUnavailable,
            Self::ReviewAskAlreadyOpen => ProblemCode::ReviewAskAlreadyOpen,
            Self::ReviewAskAnswerRequired => ProblemCode::ReviewAskAnswerRequired,
            Self::ReviewAskLimitReached => ProblemCode::ReviewAskLimitReached,
            Self::ReviewAskAnswerTimeInvalid => ProblemCode::ReviewAskAnswerTimeInvalid,
            Self::ReviewAskNotOffered => ProblemCode::ReviewAskNotOffered,
            Self::ReviewAskFormUnknown => ProblemCode::ReviewAskFormUnknown,
            Self::ReviewAskNotOpen => ProblemCode::ReviewAskNotOpen,
            Self::ReviewAskProducerUnsupported => ProblemCode::ReviewAskProducerUnsupported,
            Self::ReviewAskTaskInactive => ProblemCode::ReviewAskTaskInactive,
            Self::ReviewBlocked => ProblemCode::ReviewBlocked,
            Self::ReviewDistinctApproverRequired => ProblemCode::ReviewDistinctApproverRequired,
            Self::ReviewInitiatorExcluded => ProblemCode::ReviewInitiatorExcluded,
            Self::ReviewInitiatorRequired => ProblemCode::ReviewInitiatorRequired,
            Self::ReviewResultExpired => ProblemCode::ReviewResultExpired,
            Self::ReviewSubmissionConflict => ProblemCode::ReviewSubmissionConflict,
            Self::ReviewTaskNotHeld => ProblemCode::ReviewTaskNotHeld,
            Self::ReviewFileNotAttached => ProblemCode::ReviewFileNotAttached,
            Self::ReviewFileNotReady => ProblemCode::ReviewFileNotReady,
            Self::ReviewFileNotAccepted => ProblemCode::ReviewFileNotAccepted,
            Self::ReviewFileStoreUnavailable => ProblemCode::ReviewFileStoreUnavailable,
            Self::ReviewFileStoreNotConfigured => ProblemCode::ReviewFileStoreNotConfigured,
            Self::ReviewPolicyMismatch => ProblemCode::ReviewPolicyMismatch,
            Self::ReviewQueryTooBroad => ProblemCode::ReviewQueryTooBroad,
            Self::CursorInvalid => ProblemCode::CursorInvalid,
            Self::CursorExpired => ProblemCode::CursorExpired,
            Self::Internal => ProblemCode::RuntimeFailure,
            Self::Absence(e) => match e {
                AbsenceError::InvalidPeriod => ProblemCode::AbsenceInvalidPeriod,
                AbsenceError::SelfCover => ProblemCode::AbsenceSelfCover,
                AbsenceError::OverlappingPeriod => ProblemCode::AbsenceOverlap,
                AbsenceError::CoverCycle => ProblemCode::AbsenceCoverCycle,
            },
        }
    }
}
impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        if let Self::AccessProfileAmbiguous(profiles) = self {
            return build_ambiguous_profile_response(profiles);
        }
        let validation = match &self {
            Self::Validation(v) => Some(v),
            _ => None,
        };
        // The issuer set names the setting a token refusal involves. It
        // outranks the route's general hint.
        let caller_remedy = CALLER_REMEDY.try_with(std::cell::Cell::get).ok().flatten();
        let note = self.failed_check().map(|check| {
            let note = RefusalNote::new(check);
            match caller_remedy.or_else(|| self.remedy()) {
                Some(remedy) => note.with_remedy(remedy),
                None => note,
            }
        });
        match note {
            Some(note) => {
                let mut response = refusal_response(self.problem(), note, validation);
                let declared = DECLARED_SCOPE
                    .try_with(|slot| slot.borrow().clone())
                    .ok()
                    .flatten();
                if let Some(declared) = declared.filter(|_| note.check == FailedCheck::Scope) {
                    response.extensions_mut().insert(declared);
                }
                response
            }
            None => problem_response(self.problem(), None, validation),
        }
    }
}

/// A refusal of authority, with the check it failed. The note reaches the
/// operator's counter and log line through the response extensions and never
/// the caller's body.
fn refusal_response(
    problem: ProblemCode,
    note: RefusalNote,
    validation: Option<&ReviewValidationError>,
) -> Response {
    let mut response = build_problem_response(problem, validation);
    if problem == ProblemCode::CallContextInvalid {
        response.extensions_mut().insert(CallContextRefusal(note));
    } else {
        response.extensions_mut().insert(note);
    }
    response
}

/// An answer that is not a refusal of authority. A 401 or 403 is built with
/// [`refusal_response`] so it names its check. One arriving here is a defect:
/// it is answered unchanged and logged once, and a debug build stops.
fn problem_response(
    problem: ProblemCode,
    _attempt_reference: Option<Uuid>,
    validation: Option<&ReviewValidationError>,
) -> Response {
    if matches!(
        problem.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        debug_assert!(false, "a refusal was built without its failed check");
        tracing::error!(
            code = problem.code(),
            "a refusal was answered without its failed check"
        );
    }
    build_problem_response(problem, validation)
}

fn build_ambiguous_profile_response(access_profiles: Vec<String>) -> Response {
    let trace = REQUEST_TRACE
        .try_with(Clone::clone)
        .unwrap_or_else(|_| TraceContext::server_created());
    let problem = ProblemCode::AccessProfileAmbiguous;
    let status = problem.status();
    let body = ProblemBody {
        type_uri: format!(
            "{}{}",
            CASEWORK_PROBLEM_TYPE_BASE,
            problem.code().replace('.', "/")
        ),
        title: problem.title(),
        status: status.as_u16(),
        detail: problem.detail(),
        code: problem.code(),
        trace_id: trace.trace_id.clone(),
    };
    let mut value = serde_json::to_value(&body).expect("ProblemBody serialization is infallible");
    value
        .as_object_mut()
        .expect("ProblemBody serializes as an object")
        .insert(
            "accessProfiles".to_owned(),
            serde_json::Value::Array(
                access_profiles
                    .into_iter()
                    .map(serde_json::Value::String)
                    .collect(),
            ),
        );
    let mut response = (
        status,
        [(CONTENT_TYPE, "application/problem+json")],
        Json(value),
    )
        .into_response();
    trace.apply(response.headers_mut());
    response
}

fn build_problem_response(
    problem: ProblemCode,
    validation: Option<&ReviewValidationError>,
) -> Response {
    let trace = REQUEST_TRACE
        .try_with(Clone::clone)
        .unwrap_or_else(|_| TraceContext::server_created());
    let status = problem.status();
    let body = ProblemBody {
        type_uri: format!(
            "{}{}",
            CASEWORK_PROBLEM_TYPE_BASE,
            problem.code().replace('.', "/")
        ),
        title: problem.title(),
        status: status.as_u16(),
        detail: match validation {
            Some(error)
                if problem == ProblemCode::RequestInvalid
                    && error.path == crate::task_grants::TASK_ASSERTION_PATH
                    && error.reason == ReviewValidationReason::MaximumBytesExceeded =>
            {
                "The task grant assertion exceeds the 32768-byte exchange limit. Choose a template with fewer permissions, scopes or subject fields."
            }
            _ => problem.detail(),
        },
        code: problem.code(),
        trace_id: trace.trace_id.clone(),
    };
    let mut response = (
        status,
        [(CONTENT_TYPE, "application/problem+json")],
        Json(body),
    )
        .into_response();
    trace.apply(response.headers_mut());
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            "Bearer"
                .parse()
                .expect("the bearer challenge is a valid header value"),
        );
    }
    if status == StatusCode::SERVICE_UNAVAILABLE {
        response.headers_mut().insert(
            RETRY_AFTER,
            "5".parse()
                .expect("the retry interval is a valid header value"),
        );
    }
    if let Some(validation) = validation {
        let (path_header, reason_header) = HttpContract::current().validation_headers();
        response.headers_mut().insert(
            path_header,
            validation
                .path
                .parse()
                .expect("bounded JSON paths are valid header values"),
        );
        response.headers_mut().insert(
            reason_header,
            review_validation_reason(validation.reason)
                .parse()
                .expect("validation reasons are valid header values"),
        );
        // Only a human decision names allowed outcomes: the declared ones, or
        // the one an earlier approval in the stage chose. Both are policy
        // identifiers the reviewer already reads from the review policy.
        if !validation.allowed.is_empty() {
            response.headers_mut().insert(
                VALIDATION_ALLOWED_HEADER,
                validation
                    .allowed
                    .join(",")
                    .parse()
                    .expect("declared identifiers are valid header values"),
            );
        }
    }
    response
}

fn review_validation_reason(reason: ReviewValidationReason) -> &'static str {
    match reason {
        ReviewValidationReason::PolicyNotAllowed => "policy-not-allowed",
        ReviewValidationReason::ReferenceInvalid => "reference-invalid",
        ReviewValidationReason::ObjectRequired => "object-required",
        ReviewValidationReason::MaximumBytesExceeded => "maximum-bytes-exceeded",
        ReviewValidationReason::MaximumDepthExceeded => "maximum-depth-exceeded",
        ReviewValidationReason::SchemaMismatch => "schema-mismatch",
        ReviewValidationReason::OutcomeNotDeclared => "outcome-not-declared",
        ReviewValidationReason::ReasonRequired => "reason-required",
        ReviewValidationReason::TextInvalid => "text-invalid",
        ReviewValidationReason::ResultNotDeclared => "result-not-declared",
        ReviewValidationReason::ResultRequired => "result-required",
        ReviewValidationReason::FieldNotDeclared => "field-not-declared",
        ReviewValidationReason::ConstraintInvalid => "constraint-invalid",
        ReviewValidationReason::ConstraintViolated => "constraint-violated",
        ReviewValidationReason::PublicReasonRequired => "public-reason-required",
        ReviewValidationReason::PublicReasonNotDeclared => "public-reason-not-declared",
        ReviewValidationReason::ApprovalOutcomeDiffers => "approval-outcome-differs",
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use axum::body::{to_bytes, Body};
    use axum::extract::{Path, State};
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use serde::Deserialize;
    use tower::ServiceExt;
    use uuid::Uuid;

    use super::*;

    const TRACEPARENT: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";

    #[tokio::test]
    async fn call_context_on_request_phase_only() {
        use crate::audit::tests::{delegated_request, keyed_capture};
        use crate::audit::{request_record, AuditOutcome};
        use crate::auth::tests::call_context::{input, session};
        use serde_json::json;

        let (audit, capture) = keyed_capture();
        let read = || async {
            audit
                .begin(delegated_request())
                .await
                .unwrap()
                .conclude_without_change(AuditOutcome::Succeeded)
                .await
                .unwrap();
        };
        // The signed caller must not replace the staff, gateway or client
        // attribution the same operation carries outside an HTTP request.
        read().await;

        let (signer, verifier) = session();
        let call = input("urn:casework:test");
        let signed = signer.sign(&call, "test-bearer", 60).await.unwrap();
        let verified = verifier
            .verify_token(signed.as_str(), &call.audience, "test-bearer")
            .unwrap();
        let trace = TraceContext::server_created();
        let work = async {
            read().await;
            let mut background = audit.begin_background().await.unwrap();
            background
                .record(
                    Uuid::new_v4(),
                    request_record(
                        "task-grant-invalidated",
                        None,
                        "system:task-grants",
                        json!({}),
                    ),
                )
                .unwrap();
            background.complete().await.unwrap();
        };
        REQUEST_TRACE
            .scope(
                trace.clone(),
                REQUEST_CALL_CONTEXT.scope(verified.into(), work),
            )
            .await;

        let entries = capture.entries();
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[2]["phase"], "request");
        assert_eq!(entries[2]["correlation"], entries[3]["correlation"]);
        assert_ne!(entries[2]["correlation"], entries[4]["correlation"]);
        for entry in [&entries[3], &entries[4]] {
            assert_eq!(entry["phase"], "response");
            assert!(entry["record"].get("callContext").is_none());
            assert!(entry["record"].get("traceId").is_none());
        }
        assert!(entries[3]["record"] == entries[1]["record"]);
        assert_eq!(
            entries[4]["record"]["event"],
            "casework.task-grant-invalidated"
        );
        let mut record = entries[2]["record"].clone();
        let fields = record.as_object_mut().unwrap();
        let context = fields.remove("callContext");
        let trace_id = fields.remove("traceId");
        assert!(record == entries[0]["record"]);
        assert!(context.expect("verified context on request")["callId"] == call.call_id);
        assert!(trace_id == Some(json!(trace.trace_id)));
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        value: String,
    }

    async fn json_route(Path(_id): Path<Uuid>, StrictJson(input): StrictJson<Input>) -> StatusCode {
        let _ = input.value;
        StatusCode::NO_CONTENT
    }

    async fn bounded_header_route(
        State(calls): State<Arc<AtomicUsize>>,
        headers: HeaderMap,
        OptionalAccessProfile(_profile): OptionalAccessProfile,
    ) -> Result<StatusCode, HttpError> {
        reject_retired_profile_headers(&headers)?;
        source_profile_optional(&headers)?;
        idempotency_key(&headers)?;
        calls.fetch_add(1, Ordering::Relaxed);
        Ok(StatusCode::NO_CONTENT)
    }

    fn edge_fixture() -> Router {
        http_edge(Router::new().route("/json/{id}", post(json_route)), None)
    }

    #[tokio::test]
    async fn review_and_staff_routes_accept_access_profile_query_and_reject_retired_headers() {
        async fn selected_profile(
            headers: HeaderMap,
            OptionalAccessProfile(profile): OptionalAccessProfile,
        ) -> Result<Json<Option<String>>, HttpError> {
            reject_retired_profile_headers(&headers)?;
            Ok(Json(profile))
        }
        let app = http_edge(Router::new().route("/staff", post(selected_profile)), None).merge(
            contract_edge(
                Router::new().route("/review", post(selected_profile)),
                HttpContract::Review,
                None,
                crate::metrics::refusal_recorder(),
            ),
        );
        for path in ["/review", "/staff"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("{path}?accessProfile=expected"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                to_bytes(response.into_body(), 1024).await.unwrap(),
                "\"expected\""
            );
            for retired in RETIRED_PROFILE_HEADERS {
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(path)
                            .header(retired, "legacy")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                let problem: serde_json::Value =
                    serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap())
                        .unwrap();
                assert_eq!(
                    problem["type"],
                    format!("{CASEWORK_PROBLEM_TYPE_BASE}request/invalid")
                );
            }
        }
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
    async fn review_contract_covers_framework_and_validation_failures() {
        let app = contract_edge(
            Router::new().route("/json/{id}", post(json_route)).route(
                "/validation",
                post(|| async {
                    Err::<StatusCode, _>(HttpError::Validation(ReviewValidationError::new(
                        "$.policy",
                        ReviewValidationReason::PolicyNotAllowed,
                    )))
                }),
            ),
            HttpContract::Review,
            None,
            crate::metrics::refusal_recorder(),
        );
        for (method, path, media, body, expected) in [
            (
                "GET",
                "/json/00000000-0000-0000-0000-000000000000",
                "application/json",
                Vec::new(),
                ProblemCode::RequestMethodNotAllowed,
            ),
            (
                "POST",
                "/json/invalid",
                "application/json",
                b"{}".to_vec(),
                ProblemCode::RequestInvalid,
            ),
            (
                "POST",
                "/json/00000000-0000-0000-0000-000000000000",
                "text/plain",
                b"{}".to_vec(),
                ProblemCode::RequestUnsupportedMediaType,
            ),
            (
                "POST",
                "/json/00000000-0000-0000-0000-000000000000",
                "application/json",
                vec![b'x'; 1024 * 1024 + 1],
                ProblemCode::RequestBodyTooLarge,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header(CONTENT_TYPE, media)
                        .header("traceparent", TRACEPARENT)
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected.status());
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
            let problem: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap())
                    .unwrap();
            assert_eq!(
                problem["type"],
                format!(
                    "{CASEWORK_PROBLEM_TYPE_BASE}{}",
                    expected.code().replace('.', "/")
                )
            );
            assert_eq!(problem["traceId"], "0123456789abcdef0123456789abcdef");
        }
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/validation")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.headers()[REVIEW_VALIDATION_PATH_HEADER],
            "$.policy"
        );
        assert_eq!(
            response.headers()[REVIEW_VALIDATION_REASON_HEADER],
            "policy-not-allowed"
        );
        assert!(!response.headers().contains_key(VALIDATION_PATH_HEADER));
        assert!(!response.headers().contains_key(VALIDATION_REASON_HEADER));
    }

    #[test]
    fn provider_failures_preserve_concealment_and_distinguish_invalid_responses() {
        let concealed = HttpError::from(ServiceError::Context(ReviewContextError::Concealed));
        assert_eq!(concealed.problem(), ProblemCode::RequestNotFound);
        let malformed = HttpError::from(ServiceError::Context(ReviewContextError::Invalid));
        assert_eq!(malformed.problem(), ProblemCode::SourceBadGateway);
        assert_eq!(malformed.problem().status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn a_source_refusal_answers_as_a_local_concealment_but_names_the_source_to_the_operator() {
        let local = [
            HttpError::from(ReviewRuntimeError::NotFound),
            HttpError::from(ServiceError::NotFound(FailedCheck::Visibility)),
        ];
        let source = [
            HttpError::from(ServiceError::Context(ReviewContextError::Concealed)),
            HttpError::from(ServiceError::Context(ReviewContextError::Denied)),
            HttpError::from(ReviewRuntimeError::SourceConcealed),
        ];
        for error in local.iter().chain(&source) {
            assert_eq!(error.problem(), ProblemCode::RequestNotFound);
            assert!(error.remedy().is_none());
        }
        for error in &local {
            assert_eq!(error.failed_check(), Some(FailedCheck::Visibility));
        }
        for error in &source {
            assert_eq!(error.failed_check(), Some(FailedCheck::SourceAuthority));
        }
        // A moved binding is not the source refusing the reader.
        assert_eq!(
            HttpError::from(ServiceError::Context(ReviewContextError::BindingMoved)).failed_check(),
            Some(FailedCheck::Visibility)
        );
    }

    #[test]
    fn a_review_source_timeout_is_reported_as_source_unavailable_and_logged() {
        let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
        let mapped = tracing::dispatcher::with_default(&logs.subscriber(), || {
            HttpError::from(ReviewRuntimeError::SourceUnavailable)
        });

        assert_eq!(mapped.problem(), ProblemCode::SourceUnavailable);
        assert_eq!(mapped.problem().status(), StatusCode::SERVICE_UNAVAILABLE);

        let output = logs.text();
        let logged: serde_json::Value =
            serde_json::from_str(output.lines().next().expect("a log line was written"))
                .expect("captured log line is JSON");
        assert_eq!(logged["level"], "WARN");
    }

    #[tokio::test]
    async fn http_edge_returns_closed_problems_with_request_trace_and_security_headers() {
        let id = Uuid::nil();
        let cases = [
            (
                Request::builder()
                    .method("GET")
                    .uri("/missing")
                    .body(Body::empty())
                    .expect("fallback request"),
                ProblemCode::RequestNotFound,
            ),
            (
                Request::builder()
                    .method("GET")
                    .uri(format!("/json/{id}"))
                    .body(Body::empty())
                    .expect("method request"),
                ProblemCode::RequestMethodNotAllowed,
            ),
            (
                Request::builder()
                    .method("POST")
                    .uri("/json/not-a-uuid")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"value":"ok"}"#))
                    .expect("path request"),
                ProblemCode::RequestInvalid,
            ),
            (
                Request::builder()
                    .method("POST")
                    .uri(format!("/json/{id}"))
                    .header(CONTENT_TYPE, "text/plain")
                    .body(Body::from(r#"{"value":"ok"}"#))
                    .expect("media request"),
                ProblemCode::RequestUnsupportedMediaType,
            ),
            (
                Request::builder()
                    .method("POST")
                    .uri(format!("/json/{id}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"value":1}"#))
                    .expect("shape request"),
                ProblemCode::RequestUnprocessable,
            ),
            (
                Request::builder()
                    .method("POST")
                    .uri(format!("/json/{id}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(vec![b'x'; 1024 * 1024 + 1]))
                    .expect("large request"),
                ProblemCode::RequestBodyTooLarge,
            ),
            (
                Request::builder()
                    .method("POST")
                    .uri(format!("/json/{id}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"value":"ok""#))
                    .expect("syntax request"),
                ProblemCode::RequestInvalid,
            ),
            (
                Request::builder()
                    .method("POST")
                    .uri(format!("/json/{id}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"value":9007199254740993x}"#))
                    .expect("malformed inexact integer request"),
                ProblemCode::RequestInvalid,
            ),
            (
                Request::builder()
                    .method("POST")
                    .uri(format!("/json/{id}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"value":9007199254740993}"#))
                    .expect("inexact integer request"),
                ProblemCode::RequestUnprocessable,
            ),
            (
                Request::builder()
                    .method("POST")
                    .uri(format!("/json/{id}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"value":"ok","value":"smuggled"}"#))
                    .expect("duplicate member request"),
                ProblemCode::RequestUnprocessable,
            ),
            (
                Request::builder()
                    .method("POST")
                    .uri(format!("/json/{id}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"value":"ok","nested":[{"a":1,"a":2}]}"#))
                    .expect("nested duplicate member request"),
                ProblemCode::RequestUnprocessable,
            ),
        ];

        for (mut request, expected) in cases {
            request
                .headers_mut()
                .insert("traceparent", TRACEPARENT.parse().expect("trace header"));
            let response = edge_fixture()
                .oneshot(request)
                .await
                .expect("edge response");
            assert_eq!(response.status(), expected.status(), "{expected}");
            assert_eq!(
                response
                    .headers()
                    .get(CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok()),
                Some("no-store"),
                "{expected}"
            );
            assert!(response.headers().contains_key("content-security-policy"));
            assert!(response.headers().contains_key("x-content-type-options"));
            assert!(!response
                .headers()
                .contains_key("access-control-allow-origin"));
            assert!(!response.headers().contains_key("strict-transport-security"));
            assert_eq!(
                response
                    .headers()
                    .get("traceparent")
                    .and_then(|value| value.to_str().ok()),
                Some(TRACEPARENT),
                "{expected}"
            );
            let body = to_bytes(response.into_body(), 16 * 1024)
                .await
                .expect("bounded problem");
            let problem: serde_json::Value = serde_json::from_slice(&body).expect("problem JSON");
            assert_eq!(problem["code"], expected.code(), "{expected}");
            assert_eq!(
                problem["type"],
                format!(
                    "{}{}",
                    registry_casework_core::CASEWORK_PROBLEM_TYPE_BASE,
                    expected.code().replace('.', "/")
                ),
                "{expected}"
            );
            assert_eq!(
                problem["traceId"], "0123456789abcdef0123456789abcdef",
                "{expected}"
            );
        }
    }

    #[tokio::test]
    async fn strict_json_accepts_one_unambiguous_document_in_a_json_media_type() {
        let id = Uuid::nil();
        for content_type in [
            "application/json",
            "application/json; charset=utf-8",
            "Application/JSON",
            "application/merge-patch+json",
            "application/json;charset=\"utf-8\"",
        ] {
            let response = edge_fixture()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/json/{id}"))
                        .header(CONTENT_TYPE, content_type)
                        .body(Body::from(r#"{"value":"ok"}"#))
                        .expect("valid request"),
                )
                .await
                .expect("edge response");
            assert_eq!(response.status(), StatusCode::NO_CONTENT, "{content_type}");
        }
        for content_type in [
            None,
            Some("text/json"),
            Some("application/jsonx"),
            Some("application/json; charset"),
            Some("application/not a type+json"),
            Some("application/json; =utf-8"),
            Some("application/json; charset=\"utf-8"),
        ] {
            let mut request = Request::builder().method("POST").uri(format!("/json/{id}"));
            if let Some(content_type) = content_type {
                request = request.header(CONTENT_TYPE, content_type);
            }
            let response = edge_fixture()
                .oneshot(
                    request
                        .body(Body::from(r#"{"value":"ok"}"#))
                        .expect("media request"),
                )
                .await
                .expect("edge response");
            assert_eq!(
                response.status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{content_type:?}"
            );
        }
    }

    #[tokio::test]
    async fn authentication_and_outage_problems_carry_recovery_headers() {
        let app = http_edge(
            Router::new()
                .route(
                    "/authentication",
                    axum::routing::get(|| async {
                        Err::<StatusCode, _>(HttpError::AuthenticationRefused(
                            FailedCheck::TokenSignature,
                        ))
                    }),
                )
                .route(
                    "/outage",
                    axum::routing::get(|| async {
                        Err::<StatusCode, _>(HttpError::ServiceUnavailable)
                    }),
                ),
            None,
        );
        let authentication = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/authentication")
                    .body(Body::empty())
                    .expect("authentication request"),
            )
            .await
            .expect("authentication response");
        assert_eq!(authentication.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            authentication
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok()),
            Some("Bearer")
        );
        let outage = app
            .oneshot(
                Request::builder()
                    .uri("/outage")
                    .body(Body::empty())
                    .expect("outage request"),
            )
            .await
            .expect("outage response");
        assert_eq!(outage.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            outage
                .headers()
                .get(RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("5")
        );
    }

    #[tokio::test]
    async fn invalid_bounded_headers_are_rejected_before_handler_work() {
        for (uri, header, expected_code) in [
            (
                format!(
                    "/headers?accessProfile={}",
                    "x".repeat(MAXIMUM_CASEWORK_PROFILE_BYTES + 1)
                ),
                None,
                ProblemCode::RequestInvalid,
            ),
            (
                "/headers?accessProfile=staff".to_owned(),
                Some((SOURCE_PROFILE_HEADER, "invalid/profile".to_owned())),
                ProblemCode::RequestInvalid,
            ),
            (
                "/headers?accessProfile=staff".to_owned(),
                Some((
                    IDEMPOTENCY_KEY_HEADER,
                    "x".repeat(MAXIMUM_CASEWORK_IDEMPOTENCY_KEY_BYTES + 1),
                )),
                ProblemCode::IdempotencyKeyInvalid,
            ),
            (
                "/headers?accessProfile=staff".to_owned(),
                Some((IDEMPOTENCY_KEY_HEADER, String::new())),
                ProblemCode::IdempotencyKeyInvalid,
            ),
            (
                "/headers?accessProfile=staff".to_owned(),
                Some((IDEMPOTENCY_KEY_HEADER, "bad key".to_owned())),
                ProblemCode::IdempotencyKeyInvalid,
            ),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let app = http_edge(
                Router::new()
                    .route("/headers", post(bounded_header_route))
                    .with_state(Arc::clone(&calls)),
                None,
            );
            let mut request = Request::builder()
                .method("POST")
                .uri(&uri)
                .header(SOURCE_PROFILE_HEADER, "reviewer")
                .header(IDEMPOTENCY_KEY_HEADER, "attempt-1")
                .body(Body::empty())
                .expect("bounded header request");
            if let Some((name, value)) = header {
                request.headers_mut().insert(
                    name,
                    value
                        .parse()
                        .expect("fixture header value is syntactically valid"),
                );
            }
            let response = app.oneshot(request).await.expect("bounded header response");
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let body = to_bytes(response.into_body(), 16 * 1024)
                .await
                .expect("bounded problem");
            let problem: serde_json::Value = serde_json::from_slice(&body).expect("problem JSON");
            assert_eq!(problem["code"], expected_code.code(), "{uri}");
            assert_eq!(calls.load(Ordering::Relaxed), 0, "{uri}");
        }
        let mut duplicate = HeaderMap::new();
        duplicate.append(
            IDEMPOTENCY_KEY_HEADER,
            axum::http::HeaderValue::from_static("one"),
        );
        duplicate.append(
            IDEMPOTENCY_KEY_HEADER,
            axum::http::HeaderValue::from_static("two"),
        );
        assert!(matches!(
            idempotency_key(&duplicate),
            Err(error) if error.problem() == ProblemCode::IdempotencyKeyInvalid
        ));
        let mut maximum = HeaderMap::new();
        let key_256 = "x".repeat(MAXIMUM_CASEWORK_IDEMPOTENCY_KEY_BYTES);
        maximum.insert(IDEMPOTENCY_KEY_HEADER, key_256.parse().unwrap());
        assert_eq!(idempotency_key(&maximum).unwrap(), key_256.as_str());
    }

    async fn decision_route(
        StrictJson(request): StrictJson<ReviewTaskDecisionRequest>,
    ) -> StatusCode {
        let _ = request;
        StatusCode::NO_CONTENT
    }

    async fn refused_shape(body: &str) -> (Response, serde_json::Value) {
        let response = http_edge(Router::new().route("/decision", post(decision_route)), None)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/decision")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_owned()))
                    .expect("decision request"),
            )
            .await
            .expect("bounded shape response");
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, 16 * 1024).await.expect("bounded problem");
        let problem: serde_json::Value = serde_json::from_slice(&bytes).expect("problem JSON");
        (Response::from_parts(parts, Body::empty()), problem)
    }

    /// A member the closed request type does not declare is named by path, so
    /// the client sees which field was refused rather than a generic 422.
    #[tokio::test]
    async fn an_undeclared_member_is_refused_with_its_json_path() {
        let (response, problem) = refused_shape(
            r#"{"decision":{"type":"approve","outcome":"approved","reason":"private words"}}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(problem["code"], ProblemCode::RequestUnprocessable.code());
        let headers = response.headers();
        assert_eq!(headers[VALIDATION_PATH_HEADER], "$.decision.reason");
        assert_eq!(headers[VALIDATION_REASON_HEADER], "schema-mismatch");
        assert!(!problem.to_string().contains("private words"));
        assert!(!format!("{headers:?}").contains("private words"));

        let (response, _) = refused_shape(r#"{"decision":{"type":"approve"},"extra":1}"#).await;
        assert_eq!(response.headers()[VALIDATION_PATH_HEADER], "$.extra");
    }

    /// A member name is client-chosen text, so a name that is not a short
    /// identifier is never echoed: the path stops at its parent.
    #[tokio::test]
    async fn an_unsafe_member_name_is_not_echoed() {
        let (response, _) = refused_shape(
            r#"{"decision":{"type":"approve","outcome":"approved","pri vate;words":"x"}}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(response.headers()[VALIDATION_PATH_HEADER], "$.decision");
        assert!(!format!("{:?}", response.headers()).contains("pri vate"));

        let long = "a".repeat(80);
        let (response, _) = refused_shape(&format!(r#"{{"{long}":1}}"#)).await;
        assert_eq!(response.headers()[VALIDATION_PATH_HEADER], "$");
    }

    /// A wrongly typed member is refused with the deepest path the parser can
    /// attribute and no submitted value; inside a tagged decision that is the
    /// decision itself.
    #[tokio::test]
    async fn a_mistyped_member_is_refused_without_its_value() {
        let (response, problem) = refused_shape(
            r#"{"decision":{"type":"approve","outcome":"approved","publicReason":7}}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(problem["code"], ProblemCode::RequestUnprocessable.code());
        assert_eq!(response.headers()[VALIDATION_PATH_HEADER], "$.decision");
        assert_eq!(
            response.headers()[VALIDATION_REASON_HEADER],
            "schema-mismatch"
        );
    }

    /// A create request as a release without `work` declares it.
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    #[allow(dead_code)]
    struct EarlierCreateRequest {
        policy: serde::de::IgnoredAny,
        subject: serde::de::IgnoredAny,
        requester_reference: serde::de::IgnoredAny,
        context: serde::de::IgnoredAny,
    }

    /// A decision request whose one member this service does not know.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct EarlierDecisionRequest {}

    /// Both clients read which member this service refused, from the answer it
    /// really sends. Read as anything else, a producer could not tell a request
    /// that stored nothing from one with an unknown outcome.
    #[tokio::test]
    async fn the_clients_read_which_member_the_service_does_not_know() {
        let app: Router = http_edge(
            Router::new().route(
                "/v1/review-tasks/{task_id}/decisions",
                post(|_: StrictJson<EarlierDecisionRequest>| async { StatusCode::NO_CONTENT }),
            ),
            None,
        )
        .merge(contract_edge(
            Router::new().route(
                "/v1/review-requests",
                post(|_: StrictJson<EarlierCreateRequest>| async { StatusCode::CREATED }),
            ),
            HttpContract::Review,
            None,
            crate::metrics::refusal_recorder(),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base =
            reqwest::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let token = registry_casework_client::BearerToken::new("one-call-secret").unwrap();

        let request: ReviewCreateRequest = serde_json::from_value(serde_json::json!({
            "policy": {"id": "office-question"},
            "subject": {
                "source": "events", "type": "event", "id": "event-7", "version": "1",
                "digest": ContentDigest::for_bytes(b"event-7"),
            },
            "requesterReference": "event-7",
            "work": {"procedure": "small-event-permit", "step": "check-place"},
            "context": {"mode": "submitted", "snapshot": {}},
        }))
        .unwrap();
        let digest = submission_digest("coordinator", "events", &request).unwrap();
        let refused = registry_review_client::ReviewClient::new(
            registry_review_client::ReviewClientConfig::new_without_peer_policy(base.clone()),
        )
        .unwrap()
        .create_or_recover_request(
            registry_review_client::ReviewAuth::new(&token, "producer"),
            "ask-check-place",
            &request,
            &digest,
        )
        .await
        .expect_err("a member the service does not know");
        assert_eq!(
            refused.mutation_class(),
            registry_review_client::ReviewMutationErrorClass::Deterministic
        );
        let registry_review_client::ReviewClientError::Problem { status, problem } = refused else {
            panic!("the refusal is a problem: {refused:?}");
        };
        assert_eq!(
            (status, problem.code.as_str()),
            (422, "request.unprocessable")
        );
        let validation = problem.validation.expect("the refused member");
        assert_eq!(validation.path, "$.work");
        assert_eq!(
            validation.reason,
            registry_review_client::ReviewValidationReason::SchemaMismatch
        );

        let refused = registry_casework_client::CaseworkClient::new(
            registry_casework_client::CaseworkClientConfig::new_without_peer_policy(base),
        )
        .unwrap()
        .decide_review_task(
            registry_casework_client::CaseworkAuth::new(&token, "staff"),
            Uuid::nil(),
            1,
            "decide-check-place",
            &ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".to_owned(),
                    public_reason: None,
                },
            },
        )
        .await
        .expect_err("a member the service does not know");
        let registry_casework_client::CaseworkClientError::Problem {
            status: 422,
            code: registry_casework_client::CaseworkProblemCode::RequestUnprocessable,
            validation: Some(validation),
            ..
        } = refused
        else {
            panic!("the refusal names the member: {refused:?}");
        };
        assert_eq!(validation.path, "$.decision");
        assert_eq!(validation.reason, ReviewValidationReason::SchemaMismatch);
        assert!(validation.allowed.is_empty());
        server.abort();
    }

    /// Producers test how they wait for an upgrade against this recorded
    /// answer, so it is the one the service gives.
    #[tokio::test]
    async fn an_unknown_member_refusal_is_the_recorded_one() {
        let recorded: serde_json::Value = serde_json::from_str(include_str!(
            "../../registry-review-client/tests/fixtures/unknown-member-refusal.json"
        ))
        .unwrap();
        let response = contract_edge(
            Router::new().route(
                "/v1/review-requests",
                post(|_: StrictJson<EarlierCreateRequest>| async { StatusCode::CREATED }),
            ),
            HttpContract::Review,
            None,
            crate::metrics::refusal_recorder(),
        )
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/review-requests")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"policy":{},"subject":{},"requesterReference":"event-7","context":{},"firstSubmittedAt":"2026-12-01T00:00:00Z"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(u64::from(response.status().as_u16()), recorded["status"]);
        for (name, value) in recorded["headers"].as_object().unwrap() {
            if name != "traceparent" {
                assert_eq!(response.headers()[name.as_str()], value.as_str().unwrap());
            }
        }
        let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let mut problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
        problem["traceId"] = recorded["body"]["traceId"].clone();
        assert_eq!(problem, recorded["body"]);
    }

    /// An outcome refusal lists the declared outcomes the reviewer may send,
    /// so the fix is in the response.
    #[test]
    fn an_outcome_refusal_lists_the_declared_outcomes() {
        let response = HttpError::Validation(
            ReviewValidationError::new("$.outcome", ReviewValidationReason::OutcomeNotDeclared)
                .allowing(vec!["approved".to_owned(), "approved-with-note".to_owned()]),
        )
        .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let headers = response.headers();
        assert_eq!(headers[VALIDATION_PATH_HEADER], "$.outcome");
        assert_eq!(headers[VALIDATION_REASON_HEADER], "outcome-not-declared");
        assert_eq!(
            headers[VALIDATION_ALLOWED_HEADER],
            "approved,approved-with-note"
        );
        let other = HttpError::Validation(ReviewValidationError::new(
            "$.reason",
            ReviewValidationReason::ReasonRequired,
        ))
        .into_response();
        assert!(other.headers().get(VALIDATION_ALLOWED_HEADER).is_none());
    }

    /// The validation reason header carries the word the SDK type
    /// serializes to, so a reader of either sees one spelling.
    #[test]
    fn every_validation_reason_header_is_the_kebab_case_word_of_its_type() {
        let reasons = [
            ReviewValidationReason::PolicyNotAllowed,
            ReviewValidationReason::ReferenceInvalid,
            ReviewValidationReason::ObjectRequired,
            ReviewValidationReason::MaximumBytesExceeded,
            ReviewValidationReason::MaximumDepthExceeded,
            ReviewValidationReason::SchemaMismatch,
            ReviewValidationReason::OutcomeNotDeclared,
            ReviewValidationReason::ReasonRequired,
            ReviewValidationReason::TextInvalid,
            ReviewValidationReason::ResultNotDeclared,
            ReviewValidationReason::ResultRequired,
            ReviewValidationReason::FieldNotDeclared,
            ReviewValidationReason::ConstraintInvalid,
            ReviewValidationReason::ConstraintViolated,
            ReviewValidationReason::PublicReasonRequired,
            ReviewValidationReason::PublicReasonNotDeclared,
            ReviewValidationReason::ApprovalOutcomeDiffers,
        ];
        for reason in reasons {
            let word = review_validation_reason(reason);
            assert_eq!(serde_json::to_value(reason).expect("reason"), word);
            assert!(
                word.bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-'),
                "{word}"
            );
        }
    }

    fn refusing_router(recorder: Arc<RefusalRecorder>) -> Router {
        let answer = |error: fn() -> HttpError| {
            axum::routing::get(move || async move { Err::<StatusCode, _>(error()) })
        };
        http_edge_recording(
            Router::new()
                .route(
                    "/signature",
                    answer(|| HttpError::AuthenticationRefused(FailedCheck::TokenSignature)),
                )
                .route(
                    "/scope",
                    answer(|| HttpError::ProfileNotAuthorized(FailedCheck::Scope)),
                )
                .route(
                    "/not-human",
                    answer(|| HttpError::ProfileNotHuman(FailedCheck::ActorKind)),
                )
                .route(
                    "/delegated",
                    answer(|| {
                        HttpError::DelegatedStaff(AuthenticationError::Profile(
                            FailedCheck::AccessProfile,
                        ))
                    }),
                )
                .route(
                    "/forbidden",
                    answer(|| HttpError::Forbidden(FailedCheck::Operation)),
                )
                .route(
                    "/concealed",
                    answer(|| HttpError::NotFound(FailedCheck::Visibility)),
                )
                .route(
                    "/distinct",
                    answer(|| HttpError::ReviewDistinctApproverRequired),
                )
                .route("/excluded", answer(|| HttpError::ReviewInitiatorExcluded))
                .route("/absent", answer(|| HttpError::Absent))
                .route("/invalid", answer(|| HttpError::Invalid))
                .route("/outage", answer(|| HttpError::ServiceUnavailable)),
            None,
            recorder,
        )
    }

    async fn refused(app: &Router, path: &str) -> StatusCode {
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("traceparent", TRACEPARENT)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response")
            .status()
    }

    fn recorder() -> Arc<RefusalRecorder> {
        Arc::new(RefusalRecorder::new("casework").expect("the casework recorder"))
    }

    #[test]
    fn store_service_and_review_refusals_keep_the_check_their_producer_named() {
        for check in [
            FailedCheck::Operation,
            FailedCheck::AccessProfile,
            FailedCheck::SeparationOfDuties,
            FailedCheck::TaskGrantExpired,
            FailedCheck::TaskGrantStatus,
            FailedCheck::RequesterClient,
        ] {
            assert_eq!(
                HttpError::from(StoreError::Forbidden(check)).failed_check(),
                Some(check)
            );
            assert_eq!(
                HttpError::from(ServiceError::Forbidden(check)).failed_check(),
                Some(check)
            );
            assert_eq!(
                HttpError::from(ReviewRuntimeError::Forbidden(check)).failed_check(),
                Some(check)
            );
        }
        for check in [FailedCheck::TaskGrantBinding, FailedCheck::AccessProfile] {
            assert_eq!(
                HttpError::from(ServiceError::NotFound(check)).failed_check(),
                Some(check)
            );
        }
        assert_eq!(HttpError::from(StoreError::Absent).failed_check(), None);
        assert_eq!(HttpError::from(ServiceError::Absent).failed_check(), None);
        assert_eq!(
            HttpError::from(StoreError::NotFound).failed_check(),
            Some(FailedCheck::Visibility)
        );
        assert_eq!(
            HttpError::from(ReviewRuntimeError::NotHeldByReader).failed_check(),
            Some(FailedCheck::Ownership)
        );
        assert_eq!(
            HttpError::from(ReviewRuntimeError::NotFound).failed_check(),
            Some(FailedCheck::Visibility)
        );
        assert_eq!(
            HttpError::from(ReviewRuntimeError::NotHeldByReader).problem(),
            ProblemCode::RequestNotFound
        );
    }

    #[tokio::test]
    async fn a_bare_not_found_is_empty_and_counted_as_concealed() {
        let response = bare_not_found();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.extensions().get::<RefusalNote>().map(|n| n.check),
            Some(FailedCheck::Visibility)
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn each_refusal_is_counted_once_under_its_own_check() {
        let recorder = recorder();
        let app = refusing_router(Arc::clone(&recorder));
        for (path, status, check) in [
            ("/signature", 401, "token-signature"),
            ("/scope", 403, "scope"),
            ("/not-human", 403, "actor-kind"),
            ("/delegated", 403, "access-profile"),
            ("/forbidden", 403, "operation"),
            ("/concealed", 404, "visibility"),
            ("/distinct", 403, "separation-of-duties"),
            ("/excluded", 403, "separation-of-duties"),
        ] {
            let before = recorder.counter().get(&[check]).expect("a declared check");
            assert_eq!(refused(&app, path).await.as_u16(), status, "{path}");
            assert_eq!(
                recorder.counter().get(&[check]),
                Some(before + 1),
                "{path} counts under {check}"
            );
        }
        let counted: u64 = FailedCheck::ALL
            .iter()
            .map(|check| recorder.counter().get(&[check.as_str()]).unwrap_or(0))
            .sum();
        assert_eq!(counted, 8, "no other check moved");
    }

    #[tokio::test]
    async fn an_answer_that_is_not_a_refusal_is_not_counted() {
        let recorder = recorder();
        let app = refusing_router(Arc::clone(&recorder));
        assert_eq!(refused(&app, "/invalid").await, StatusCode::BAD_REQUEST);
        assert_eq!(
            refused(&app, "/outage").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(refused(&app, "/unrouted").await, StatusCode::NOT_FOUND);
        assert_eq!(refused(&app, "/absent").await, StatusCode::NOT_FOUND);
        let counted: u64 = FailedCheck::ALL
            .iter()
            .map(|check| recorder.counter().get(&[check.as_str()]).unwrap_or(0))
            .sum();
        assert_eq!(counted, 0);
    }

    /// Every answer that refuses a caller's credential or authority carries a
    /// check, so the operator's counter sees it. A variant that answers 401 or
    /// 403 and names no check fails here.
    #[test]
    fn every_unauthorized_or_forbidden_answer_names_a_check() {
        use registry_casework_core::AbsenceError;
        let check = FailedCheck::Operation;
        let answers = [
            HttpError::AccessProfileAmbiguous(vec!["a".into(), "b".into()]),
            HttpError::ActingForUnsupported(ActingForUnsupported),
            HttpError::AuthenticationRefused(check),
            HttpError::CallContextInvalid(CallContextVerificationError::MalformedToken),
            HttpError::ProfileNotAuthorized(check),
            HttpError::ProfileNotHuman(check),
            HttpError::UnavailableRefusal(FailedCheck::KeySourceUnavailable),
            HttpError::DelegatedStaff(AuthenticationError::DevelopmentAssertion),
            HttpError::DelegatedStaff(AuthenticationError::Refused(check)),
            HttpError::DelegatedStaff(AuthenticationError::Claims(check)),
            HttpError::DelegatedStaff(AuthenticationError::Profile(check)),
            HttpError::DelegatedStaff(AuthenticationError::NotHuman(check)),
            HttpError::Forbidden(check),
            HttpError::NotFound(check),
            HttpError::Absent,
            HttpError::PreconditionFailed,
            HttpError::PreconditionRequired,
            HttpError::IdempotencyKeyReused,
            HttpError::IdempotencyExpired,
            HttpError::Invalid,
            HttpError::LimitOutOfRange,
            HttpError::ServiceUnavailable,
            HttpError::SourceProfileNotApplicable,
            HttpError::SourceProfileRequired,
            HttpError::SourceBadGateway,
            HttpError::SourceUnavailable,
            HttpError::SourceVersionMismatch,
            HttpError::SourceVersionUnavailable,
            HttpError::ReviewAskAlreadyOpen,
            HttpError::ReviewAskAnswerRequired,
            HttpError::ReviewAskLimitReached,
            HttpError::ReviewAskAnswerTimeInvalid,
            HttpError::ReviewAskNotOffered,
            HttpError::ReviewAskNotOpen,
            HttpError::ReviewAskProducerUnsupported,
            HttpError::ReviewAskTaskInactive,
            HttpError::ReviewBlocked,
            HttpError::ReviewDistinctApproverRequired,
            HttpError::ReviewInitiatorExcluded,
            HttpError::ReviewInitiatorRequired,
            HttpError::ReviewResultExpired,
            HttpError::ReviewSubmissionConflict,
            HttpError::ReviewTaskNotHeld,
            HttpError::ReviewPolicyMismatch,
            HttpError::ReviewQueryTooBroad,
            HttpError::CursorInvalid,
            HttpError::CursorExpired,
            HttpError::Absence(AbsenceError::SelfCover),
            HttpError::Internal,
        ];
        for answer in answers {
            let status = answer.problem().status();
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                assert!(
                    answer.failed_check().is_some(),
                    "{answer:?} answers {status} and names no check"
                );
            }
        }
    }

    /// Every code answered as a 401 or 403 is built with its check. The list
    /// comes from the code catalogue, so a code added later is covered.
    #[test]
    fn every_refusal_code_is_built_with_its_check() {
        let refusals: Vec<ProblemCode> = ProblemCode::ALL
            .iter()
            .copied()
            .filter(|code| {
                matches!(
                    code.status(),
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                )
            })
            .collect();
        assert!(refusals.len() >= 4, "the catalogue lists its refusals");
        for code in refusals {
            let response = refusal_response(code, RefusalNote::new(FailedCheck::Operation), None);
            assert_eq!(response.status(), code.status());
            assert!(response.extensions().get::<RefusalNote>().is_some());
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn a_refusal_built_without_its_check_stops_a_debug_build() {
        for code in ProblemCode::ALL.iter().copied().filter(|code| {
            matches!(
                code.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            )
        }) {
            let outcome = std::panic::catch_unwind(|| problem_response(code, None, None));
            assert!(
                outcome.is_err(),
                "{} was built without a check",
                code.code()
            );
        }
    }

    #[tokio::test]
    async fn a_refusal_logs_one_value_free_line_with_its_check_remedy_and_trace() {
        use registry_platform_testing::CapturedDiagnosticLogs;
        use tracing::instrument::WithSubscriber;

        let app = refusing_router(recorder());
        let captured = CapturedDiagnosticLogs::default();
        let subscriber = captured.subscriber();
        for path in ["/scope", "/delegated", "/signature"] {
            refused(&app, path)
                .with_subscriber(subscriber.clone())
                .await;
        }
        let lines: Vec<serde_json::Value> = captured
            .text()
            .lines()
            .map(|line| serde_json::from_str(line).expect("a JSON log line"))
            .collect();
        assert_eq!(lines.len(), 3, "{}", captured.text());
        for (line, check, remedy) in [
            (&lines[0], "scope", Some(SCOPE_REMEDY)),
            (&lines[1], "access-profile", Some(DELEGATED_STAFF_REMEDY)),
            (&lines[2], "token-signature", None),
        ] {
            let fields = &line["fields"];
            assert_eq!(fields["message"], "request refused");
            assert_eq!(fields["decision"], "refused");
            assert_eq!(fields["failed_check"], check);
            assert_eq!(fields["suppressed"], 0);
            assert_eq!(fields["trace_id"], "0123456789abcdef0123456789abcdef");
            assert_eq!(
                fields.get("remedy").and_then(|value| value.as_str()),
                remedy
            );
            assert_eq!(
                fields.as_object().expect("fields").len(),
                if remedy.is_some() { 6 } else { 5 },
                "{line}"
            );
        }
    }

    #[tokio::test]
    async fn a_flood_of_one_check_logs_five_lines_and_counts_every_refusal() {
        use registry_platform_testing::CapturedDiagnosticLogs;
        use tracing::instrument::WithSubscriber;

        let recorder = recorder();
        let app = refusing_router(Arc::clone(&recorder));
        let captured = CapturedDiagnosticLogs::default();
        let subscriber = captured.subscriber();
        for _ in 0..20 {
            refused(&app, "/signature")
                .with_subscriber(subscriber.clone())
                .await;
        }
        assert_eq!(recorder.counter().get(&["token-signature"]), Some(20));
        assert_eq!(captured.text().lines().count(), 5, "{}", captured.text());
    }

    #[test]
    fn an_authentication_error_maps_status_from_failed_check_class() {
        for (error, problem) in [
            (
                AuthenticationError::DevelopmentAssertion,
                ProblemCode::AuthenticationRefused,
            ),
            (
                AuthenticationError::Refused(FailedCheck::TokenKey),
                ProblemCode::AuthenticationRefused,
            ),
            (
                AuthenticationError::Claims(FailedCheck::TokenClaims),
                ProblemCode::AuthenticationRefused,
            ),
            (
                AuthenticationError::Refused(FailedCheck::TokenClient),
                ProblemCode::ProfileNotAuthorized,
            ),
            (
                AuthenticationError::Refused(FailedCheck::ActorKind),
                ProblemCode::ProfileNotAuthorized,
            ),
            (
                AuthenticationError::Refused(FailedCheck::TaskGrantClaims),
                ProblemCode::ProfileNotAuthorized,
            ),
            (
                AuthenticationError::Refused(FailedCheck::KeySourceUnavailable),
                ProblemCode::ServiceUnavailable,
            ),
            (
                AuthenticationError::Profile(FailedCheck::Scope),
                ProblemCode::ProfileNotAuthorized,
            ),
            (
                AuthenticationError::NotHuman(FailedCheck::ActorKind),
                ProblemCode::ProfileNotHuman,
            ),
        ] {
            assert_eq!(HttpError::from(error).problem(), problem, "{error:?}");
        }
        // The delegated staff read answers a person's refusal as a profile one,
        // and classifies other checks by FailedCheck::class().
        assert_eq!(
            HttpError::DelegatedStaff(AuthenticationError::NotHuman(FailedCheck::ActorKind))
                .problem(),
            ProblemCode::ProfileNotAuthorized
        );
        assert_eq!(
            HttpError::DelegatedStaff(AuthenticationError::Refused(FailedCheck::TokenClient))
                .problem(),
            ProblemCode::ProfileNotAuthorized
        );
        assert_eq!(
            HttpError::DelegatedStaff(AuthenticationError::Refused(
                FailedCheck::KeySourceUnavailable
            ))
            .problem(),
            ProblemCode::ServiceUnavailable
        );
        assert_eq!(
            HttpError::DelegatedStaff(AuthenticationError::DevelopmentAssertion).problem(),
            ProblemCode::AuthenticationRefused
        );
    }

    #[test]
    fn a_bearer_header_is_missing_when_absent_or_not_bearer_and_malformed_otherwise() {
        let check = |value: Option<&str>| {
            let mut headers = HeaderMap::new();
            if let Some(value) = value {
                headers.insert(AUTHORIZATION, value.parse().expect("a header value"));
            }
            match bearer_credential(&headers) {
                Err(HttpError::AuthenticationRefused(check)) => check,
                other => panic!("expected a refusal, got {other:?}"),
            }
        };
        assert_eq!(check(None), FailedCheck::CredentialMissing);
        assert_eq!(check(Some("Basic abc")), FailedCheck::CredentialMissing);
        assert_eq!(check(Some("Bearer")), FailedCheck::CredentialMalformed);
        assert_eq!(check(Some("Bearer a b")), FailedCheck::CredentialMalformed);
        assert_eq!(check(Some("Bearer  a")), FailedCheck::CredentialMalformed);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, "Bearer token".parse().unwrap());
        assert_eq!(bearer_credential(&headers).unwrap(), "token");
        let mut unreadable = HeaderMap::new();
        unreadable.insert(
            AUTHORIZATION,
            axum::http::HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
        );
        assert!(matches!(
            bearer_credential(&unreadable),
            Err(HttpError::AuthenticationRefused(
                FailedCheck::CredentialMalformed
            ))
        ));
        let mut repeated = HeaderMap::new();
        repeated.append(AUTHORIZATION, "Bearer first".parse().unwrap());
        repeated.append(AUTHORIZATION, "Bearer second".parse().unwrap());
        assert!(matches!(
            bearer_credential(&repeated),
            Err(HttpError::AuthenticationRefused(
                FailedCheck::CredentialMalformed
            ))
        ));
    }
}

#[cfg(test)]
mod token_characterisation;
