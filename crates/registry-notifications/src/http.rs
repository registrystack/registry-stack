// SPDX-License-Identifier: Apache-2.0

//! The HTTP surface: the pinned routes, the request boundary, and the one
//! problem rendering every refusal flows through.
//!
//! Every refusal leaves this edge as one problem shape: a code from the
//! closed vocabulary in `registry-notifications-core`, under the Notifications
//! problem base, with the answering request's trace id. Framework rejections
//! keep their status and take the vocabulary's `request.*` body.
//!
//! The public listener serves `/health`, `/ready`, and the `/v1` routes.
//! `/metrics` is served only by [`metrics_router`], on the operator-private
//! metrics listener.
//!
//! The template preview route renders a template version from the active
//! package for a sender whose profile lists the template. It persists
//! nothing and journals metadata only: the profile, the principal's keyed
//! pseudonym, the template version and locale the package ships, and the
//! outcome. Template data and rendered parts never reach the journal.
//!
//! The submission route authenticates, requires the sender role and an
//! `Idempotency-Key`, and hands the body to [`crate::messages`], which
//! checks the closed shape, authorizes the sender profile and template,
//! renders at acceptance, and records the message. The route writes an audit
//! request before reading the body and a response after the submission
//! transaction commits; refusals and replayed receipts carry metadata only.
//! The status and cancel routes answer the submitter and operator
//! profiles alone, and a message anyone else asks for answers exactly like
//! one that does not exist.
//!
//! The provider callback routes take no bearer token: the provider's
//! configured verifier authenticates each request, and [`crate::callbacks`]
//! reads and records it.

use std::sync::Arc;

use registry_platform_config::{Posture, PostureReport};

use axum::extract::rejection::PathRejection;
use axum::extract::{FromRequest, Path, Request, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use registry_notifications_core::{
    type_uri, ActsAs, Caller, ContentRefusal, MessageSettlement, MessageView, Package, ProblemCode,
    TemplatePreview, TemplatePreviewRequest, HEALTH_PATH, MESSAGES_PATH, MESSAGE_CANCEL_PATH,
    MESSAGE_PATH, MESSAGE_RECEIPT_PATH, MESSAGE_SETTLEMENT_PATH, METRICS_PATH,
    PROVIDER_CALLBACK_PATH, PROVIDER_CALLBACK_TOKEN_PATH, READY_PATH, TEMPLATE_PREVIEW_PATH,
};
use registry_platform_authcommon::{
    parse_bearer_token, record_refusal, BearerParseError, DeclaredScope, FailedCheck, RefusalClass,
    RefusalNote,
};
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_httpsec::refusal_detail::name_failed_check;
use registry_platform_httpsec::{
    normalize_framework_rejection, request_body_limit_default, security_headers, CspBuilder,
    FrameworkRejection, ProblemBody, TraceContext,
};
use registry_platform_oidc::call_context::{
    refuse_unsupported_acting_for, CallContextVerificationError, VerifiedCallContext,
};
use serde::Serialize;

use crate::audit::{HttpRequestAudit, NotificationsAudit, REQUEST_AUDIT};
use crate::auth::{AuthenticationError, NotificationsAuthenticator, RequestRefusal};
use crate::callbacks;
use crate::limits::{CallbackLimits, CallerLimits, LimitRefusal};
use crate::messages::{
    prepare_submission, MessageService, SubmissionAnswer, SubmissionRefusal, MESSAGE_REFUSED_EVENT,
    MESSAGE_REPLAYED_EVENT,
};
use crate::metrics::{count_requests, serve_metrics, LimitKind, Metrics, MetricsState};
use crate::providers::CallbackReceivers;
use crate::store::PostgresStore;

/// What `/ready` asks before it answers.
#[derive(Clone, Debug)]
pub enum Readiness {
    /// The store answers, carries the expected schema, and its package
    /// ledger still names active the package this runtime serves. Once an
    /// operator applies another package, the runtime answers not ready
    /// until it is restarted onto it.
    Store {
        store: PostgresStore,
        database_id: String,
        package_digest: String,
        audit: Arc<NotificationsAudit>,
    },
    /// A fixed answer, for tests of the HTTP surface without a database.
    #[cfg(test)]
    Fixed(bool),
}

impl Readiness {
    async fn is_ready(&self, posture: Posture) -> bool {
        match self {
            Self::Store {
                store,
                database_id,
                package_digest,
                audit,
            } => {
                if !audit.ready().await {
                    tracing::warn!("the Notifications audit destination is not ready");
                    return false;
                }
                match crate::activation::check_runtime(store, database_id, package_digest, posture)
                    .await
                {
                    Ok(_) => true,
                    Err(error) => {
                        tracing::warn!(error = %error, "the Notifications store is not ready");
                        false
                    }
                }
            }
            #[cfg(test)]
            Self::Fixed(ready) => *ready,
        }
    }
}

#[derive(Clone)]
pub struct HttpState {
    pub posture: PostureReport,
    pub authenticator: Arc<NotificationsAuthenticator>,
    pub readiness: Readiness,
    pub metrics: Arc<Metrics>,
    /// The package the ledger names active.
    pub package: Arc<Package>,
    /// The request rate of each of the package's access profiles.
    pub limits: Arc<CallerLimits>,
    pub audit: Arc<NotificationsAudit>,
    /// The message store, absent only in tests of the HTTP surface without
    /// a database, where every route that needs it answers unavailable.
    pub messages: Option<Arc<MessageService>>,
    /// The callback receiver of each activated provider that declares
    /// `receipts: callback`, by provider id.
    pub callbacks: Arc<CallbackReceivers>,
    /// The rate the callback routes admit, charged before a callback is
    /// verified.
    pub callback_limits: Arc<CallbackLimits>,
}

/// The audited event for every preview an authenticated caller asked for.
pub const TEMPLATE_PREVIEWED_EVENT: &str = "notifications.template.previewed";

/// One operation of the public HTTP contract. The router and the generated
/// OpenAPI document both read this table, so neither can publish a route the
/// other does not.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operation {
    pub method: &'static str,
    pub path: &'static str,
    pub operation_id: &'static str,
    pub summary: &'static str,
    /// Whether the operation requires a bearer access token.
    pub authenticated: bool,
    /// The success status.
    pub success_status: u16,
    /// Whether the operation requires the `Idempotency-Key` header.
    pub idempotency_key: bool,
    /// The request body the operation takes.
    pub request_body: RequestBody,
    /// The component schema of the JSON success body, or `None` for an
    /// empty body.
    pub response_body: Option<&'static str>,
    /// Every problem the operation can answer with.
    pub problems: &'static [ProblemCode],
}

/// The request body of one operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestBody {
    None,
    /// A JSON body described by this component schema.
    Json(&'static str),
    /// A provider's delivery callback: whatever JSON or form body the
    /// provider sends, read only by that provider's receipt script.
    ProviderCallback,
}

/// The problems every operation can answer at the request edge.
const EDGE_PROBLEMS: [ProblemCode; 2] = [
    ProblemCode::RequestMethodNotAllowed,
    ProblemCode::ServiceUnavailable,
];

pub const OPERATIONS: &[Operation] = &[
    Operation {
        method: "get",
        path: HEALTH_PATH,
        operation_id: "getHealth",
        summary: "Report that the process is serving.",
        authenticated: false,
        success_status: 200,
        idempotency_key: false,
        request_body: RequestBody::None,
        response_body: None,
        problems: &[ProblemCode::RequestMethodNotAllowed],
    },
    Operation {
        method: "get",
        path: READY_PATH,
        operation_id: "getReady",
        summary: "Report that the store answers with the expected schema.",
        authenticated: false,
        success_status: 200,
        idempotency_key: false,
        request_body: RequestBody::None,
        response_body: Some("ReadyStatus"),
        problems: &EDGE_PROBLEMS,
    },
    Operation {
        method: "post",
        path: MESSAGES_PATH,
        operation_id: "submitMessage",
        summary: "Submit one message through a sender profile the caller's access profile lists, \
                  rendered from a template version at acceptance or, where the profile allows \
                  it, from direct content. The `Idempotency-Key` header is required: the same \
                  key and request answer the stored receipt again.",
        authenticated: true,
        success_status: 202,
        idempotency_key: true,
        request_body: RequestBody::Json("SubmitMessageRequest"),
        response_body: Some("MessageReceipt"),
        problems: &[
            ProblemCode::RequestInvalid,
            ProblemCode::AuthenticationRefused,
            ProblemCode::CallContextInvalid,
            ProblemCode::ActingForUnsupported,
            ProblemCode::OperationNotAuthorized,
            ProblemCode::ProfileNotAuthorized,
            ProblemCode::TemplateNotFound,
            ProblemCode::RequestMethodNotAllowed,
            ProblemCode::IdempotencyKeyInvalid,
            ProblemCode::IdempotencyKeyReused,
            ProblemCode::IdempotencyExpired,
            ProblemCode::RequestBodyTooLarge,
            ProblemCode::RequestUnsupportedMediaType,
            ProblemCode::RequestUnprocessable,
            ProblemCode::ContentInvalid,
            ProblemCode::ContentTooLarge,
            ProblemCode::ContentTooManySegments,
            ProblemCode::TemplateDataInvalid,
            ProblemCode::TemplateLocaleUnavailable,
            ProblemCode::TemplateRenderRefused,
            ProblemCode::RateLimitExceeded,
            ProblemCode::QuotaExceeded,
            ProblemCode::ServiceUnavailable,
        ],
    },
    Operation {
        method: "post",
        path: MESSAGE_RECEIPT_PATH,
        operation_id: "readMessageReceipt",
        summary: "Read the retained original acceptance receipt for this caller, key and exact request without submitting or rendering a message. An unresolved receipt does not establish that no effect occurred.",
        authenticated: true,
        success_status: 200,
        idempotency_key: true,
        request_body: RequestBody::Json("SubmitMessageRequest"),
        response_body: Some("MessageReceipt"),
        problems: &[
            ProblemCode::AuthenticationRefused, ProblemCode::ProfileNotAuthorized,
            ProblemCode::CallContextInvalid, ProblemCode::ActingForUnsupported,
            ProblemCode::ReceiptUnresolved,
            ProblemCode::IdempotencyKeyInvalid,
            ProblemCode::RequestInvalid, ProblemCode::RequestUnprocessable,
            ProblemCode::RequestBodyTooLarge, ProblemCode::RequestUnsupportedMediaType,
            ProblemCode::RequestMethodNotAllowed, ProblemCode::ServiceUnavailable,
        ],
    },
    Operation {
        method: "post",
        path: MESSAGE_SETTLEMENT_PATH,
        operation_id: "settleMessage",
        summary: "Return the original acceptance or permanently prevent a future submission under this sender's key. Requires the same authorized request. Never submits, dispatches or cancels a message. An unresolved answer proves neither outcome.",
        authenticated: true,
        success_status: 200,
        idempotency_key: true,
        request_body: RequestBody::Json("SubmitMessageRequest"),
        response_body: Some("MessageSettlement"),
        problems: &[
            ProblemCode::RequestInvalid,
            ProblemCode::AuthenticationRefused,
            ProblemCode::CallContextInvalid,
            ProblemCode::ActingForUnsupported,
            ProblemCode::OperationNotAuthorized,
            ProblemCode::ProfileNotAuthorized,
            ProblemCode::TemplateNotFound,
            ProblemCode::RequestMethodNotAllowed,
            ProblemCode::IdempotencyKeyInvalid,
            ProblemCode::ReceiptUnresolved,
            ProblemCode::RequestBodyTooLarge,
            ProblemCode::RequestUnsupportedMediaType,
            ProblemCode::RequestUnprocessable,
            ProblemCode::ContentInvalid,
            ProblemCode::ContentTooLarge,
            ProblemCode::ContentTooManySegments,
            ProblemCode::TemplateDataInvalid,
            ProblemCode::TemplateLocaleUnavailable,
            ProblemCode::TemplateRenderRefused,
            ProblemCode::RateLimitExceeded,
            ProblemCode::ServiceUnavailable,
        ],
    },
    Operation {
        method: "get",
        path: MESSAGE_PATH,
        operation_id: "getMessage",
        summary: "Read the status of a message the caller submitted, or any message for an \
                  operator. A message the caller may not see answers exactly like one that does \
                  not exist. The recipient is masked, and no part or template data is returned.",
        authenticated: true,
        success_status: 200,
        idempotency_key: false,
        request_body: RequestBody::None,
        response_body: Some("MessageView"),
        problems: &[
            ProblemCode::AuthenticationRefused,
            ProblemCode::CallContextInvalid,
            ProblemCode::ActingForUnsupported,
            ProblemCode::ProfileNotAuthorized,
            ProblemCode::MessageNotVisible,
            ProblemCode::RequestMethodNotAllowed,
            ProblemCode::ServiceUnavailable,
        ],
    },
    Operation {
        method: "post",
        path: MESSAGE_CANCEL_PATH,
        operation_id: "cancelMessage",
        summary: "Cancel a queued message, including one waiting for a retry, the caller \
                  submitted, or any queued message for an operator. A message whose dispatch \
                  started or that reached a final state is refused.",
        authenticated: true,
        success_status: 200,
        idempotency_key: false,
        request_body: RequestBody::None,
        response_body: Some("MessageView"),
        problems: &[
            ProblemCode::AuthenticationRefused,
            ProblemCode::CallContextInvalid,
            ProblemCode::ActingForUnsupported,
            ProblemCode::ProfileNotAuthorized,
            ProblemCode::MessageNotVisible,
            ProblemCode::RequestMethodNotAllowed,
            ProblemCode::MessageDispatchStarted,
            ProblemCode::MessageTerminal,
            ProblemCode::ServiceUnavailable,
        ],
    },
    Operation {
        method: "post",
        path: TEMPLATE_PREVIEW_PATH,
        operation_id: "previewTemplate",
        summary: "Render a template version of the active package with the given locale and \
                  data, for a sender whose profile lists the template. Nothing is persisted; \
                  the body is byte-identical to `notificationsctl preview --format json`.",
        authenticated: true,
        success_status: 200,
        idempotency_key: false,
        request_body: RequestBody::Json("TemplatePreviewRequest"),
        response_body: Some("TemplatePreview"),
        problems: &[
            ProblemCode::RequestInvalid,
            ProblemCode::AuthenticationRefused,
            ProblemCode::CallContextInvalid,
            ProblemCode::ActingForUnsupported,
            ProblemCode::OperationNotAuthorized,
            ProblemCode::ProfileNotAuthorized,
            ProblemCode::TemplateNotFound,
            ProblemCode::RequestMethodNotAllowed,
            ProblemCode::RequestBodyTooLarge,
            ProblemCode::RequestUnsupportedMediaType,
            ProblemCode::RequestUnprocessable,
            ProblemCode::TemplateDataInvalid,
            ProblemCode::TemplateLocaleUnavailable,
            ProblemCode::TemplateRenderRefused,
            ProblemCode::ContentTooLarge,
            ProblemCode::ServiceUnavailable,
        ],
    },
    Operation {
        method: "post",
        path: PROVIDER_CALLBACK_PATH,
        operation_id: "receiveProviderCallback",
        summary: "Take one delivery callback from a provider whose runtime configuration names \
                  an `hmac-sha1-url-form` or `hmac-sha256-body` callback verifier. The verifier, \
                  not a bearer token, authenticates the request; the provider package's receipt \
                  script reads it. A verified callback answers 204 whether or not its reference \
                  names a message, and a receipt never moves a message's report backwards.",
        authenticated: false,
        success_status: 204,
        idempotency_key: false,
        request_body: RequestBody::ProviderCallback,
        response_body: None,
        problems: &CALLBACK_PROBLEMS,
    },
    Operation {
        method: "post",
        path: PROVIDER_CALLBACK_TOKEN_PATH,
        operation_id: "receiveProviderCallbackWithToken",
        summary: "Take one delivery callback from a provider whose runtime configuration names \
                  a `path-token` callback verifier, with the secret token as the last path \
                  segment. Otherwise as `receiveProviderCallback`.",
        authenticated: false,
        success_status: 204,
        idempotency_key: false,
        request_body: RequestBody::ProviderCallback,
        response_body: None,
        problems: &CALLBACK_PROBLEMS,
    },
];

/// Every problem a provider callback can answer with. An unknown provider,
/// a verifier refusal, and a token on the wrong route all answer
/// `callback.unverified`, so the route does not reveal which providers
/// receive callbacks.
const CALLBACK_PROBLEMS: [ProblemCode; 7] = [
    ProblemCode::RequestInvalid,
    ProblemCode::CallbackUnverified,
    ProblemCode::RequestMethodNotAllowed,
    ProblemCode::RequestBodyTooLarge,
    ProblemCode::CallbackUnreadable,
    ProblemCode::RateLimitExceeded,
    ProblemCode::ServiceUnavailable,
];

pub fn router(state: HttpState) -> Router {
    let posture = state.posture.posture();
    let metrics = Arc::clone(&state.metrics);
    let refusals = Arc::clone(&state.metrics);
    http_edge(
        Router::new()
            .route(HEALTH_PATH, get(health))
            .route(READY_PATH, get(ready))
            .route(MESSAGES_PATH, post(submit_message))
            .route(MESSAGE_RECEIPT_PATH, post(message_receipt))
            .route(MESSAGE_SETTLEMENT_PATH, post(settle_message))
            .route(MESSAGE_PATH, get(get_message))
            .route(MESSAGE_CANCEL_PATH, post(cancel_message))
            .route(TEMPLATE_PREVIEW_PATH, post(preview_template))
            .route(PROVIDER_CALLBACK_PATH, post(callbacks::receive))
            .route(
                PROVIDER_CALLBACK_TOKEN_PATH,
                post(callbacks::receive_with_token),
            )
            .with_state(state)
            .layer(middleware::from_fn_with_state(refusals, record_refusals))
            .layer(name_failed_check(posture))
            .layer(middleware::from_fn_with_state(metrics, count_requests)),
        posture,
    )
}

/// The operator-private router the metrics listener serves: the counters,
/// and the dispatch queue sampled from `store` when there is one.
pub fn metrics_router(
    metrics: Arc<Metrics>,
    store: Option<PostgresStore>,
    posture: Posture,
) -> Router {
    http_edge(
        Router::new()
            .route(METRICS_PATH, get(serve_metrics))
            .with_state(MetricsState { metrics, store }),
        posture,
    )
}

fn http_edge(router: Router, posture: Posture) -> Router {
    router
        .fallback(route_not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(request_body_limit_default())
        .layer(middleware::from_fn(http_boundary))
        .layer(security_headers(CspBuilder::restrictive(), posture).without_hsts())
}

async fn http_boundary(request: axum::http::Request<axum::body::Body>, next: Next) -> Response {
    let trace = TraceContext::from_headers(request.headers());
    let audit = HttpRequestAudit {
        trace: trace.clone(),
        call_context: Default::default(),
    };
    let mut response = REQUEST_AUDIT
        .scope(audit, async move {
            normalize_framework_rejection(next.run(request).await, framework_rejection_problem)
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

/// Framework rejections carry axum's own bodies, which no Notifications caller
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

async fn health() -> StatusCode {
    StatusCode::OK
}

async fn ready(State(state): State<HttpState>) -> Result<Json<serde_json::Value>, HttpError> {
    if state.readiness.is_ready(state.posture.posture()).await {
        let mut body = state.posture.ready_member();
        body.insert("status".to_owned(), serde_json::Value::from("ready"));
        Ok(Json(serde_json::Value::Object(body)))
    } else {
        Err(HttpError::problem(ProblemCode::ServiceUnavailable))
    }
}

async fn submit_message(
    State(state): State<HttpState>,
    request: Request,
) -> Result<Response, HttpError> {
    let caller = authenticate_audited(&state, request.headers()).await?;
    let requested = SubmissionRecord::new(&state, &caller, "notifications.message.requested")?;
    let mut audit = state
        .audit
        .begin(serde_json::to_value(requested).map_err(|_| {
            HttpError::problem(ProblemCode::ServiceUnavailable)
        })?)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "the Notifications audit destination refused a submission request");
            HttpError::problem(ProblemCode::ServiceUnavailable)
        })?;
    let result = match admit_submission(&state, &caller, request.headers()).await {
        Ok(key) => match read_request_body(request).await {
            Ok(body) => accept_submission(&state, &caller, &key, &body).await,
            Err(error) => Err(error.code().into()),
        },
        Err(refusal) => Err(refusal),
    };
    let record = match &result {
        Ok(answer) if !answer.replayed => answer
            .audit_record
            .clone()
            .ok_or(HttpError::problem(ProblemCode::ServiceUnavailable))?,
        Ok(answer) => serde_json::to_value(SubmissionRecord::replayed(&state, &caller, answer)?)
            .map_err(|_| HttpError::problem(ProblemCode::ServiceUnavailable))?,
        Err(refusal) if refusal.problem == ProblemCode::ServiceUnavailable => {
            count_limit_refusal(&state.metrics, refusal.problem);
            return Ok(refusal_response(*refusal));
        }
        Err(refusal) => {
            count_limit_refusal(&state.metrics, refusal.problem);
            serde_json::to_value(SubmissionRecord::refused(&state, &caller, refusal.problem)?)
                .map_err(|_| HttpError::problem(ProblemCode::ServiceUnavailable))?
        }
    };
    audit.respond(record).await.map_err(|error| {
        tracing::error!(error = %error, "the Notifications audit destination refused a submission response");
        HttpError::problem(ProblemCode::ServiceUnavailable)
    })?;
    let answer = match result {
        Ok(answer) => answer,
        Err(refusal) => return Ok(refusal_response(refusal)),
    };
    let status = StatusCode::from_u16(answer.status).map_err(|_| {
        tracing::error!("a stored Notifications receipt carries an invalid status");
        HttpError::problem(ProblemCode::ServiceUnavailable)
    })?;
    Ok((status, Json(answer.receipt)).into_response())
}

/// Count a refusal by the request rate or the daily limit under the limit
/// that refused.
fn count_limit_refusal(metrics: &Metrics, problem: ProblemCode) {
    match problem {
        ProblemCode::RateLimitExceeded => metrics.record_limit_refusal(LimitKind::Rate),
        ProblemCode::QuotaExceeded => metrics.record_limit_refusal(LimitKind::Daily),
        _ => {}
    }
}

/// Admit a submission before its body is read: require the sender role,
/// charge the caller's request rate, then validate the body-independent
/// headers.
async fn admit_submission(
    state: &HttpState,
    caller: &Caller,
    headers: &HeaderMap,
) -> Result<String, SubmissionRefusal> {
    if caller.role() != ActsAs::Sender {
        return Err(ProblemCode::OperationNotAuthorized.into());
    }
    check_caller_rate(state, caller).await?;
    if !is_json(headers) {
        return Err(ProblemCode::RequestUnsupportedMediaType.into());
    }
    let key = registry_platform_httpsec::extract_idempotency_key(headers)
        .map_err(|_| ProblemCode::IdempotencyKeyInvalid)?;
    Ok(key.to_owned())
}

/// Read and accept a submission after its caller passed admission. The daily
/// limit is counted when the submission is recorded.
async fn accept_submission(
    state: &HttpState,
    caller: &Caller,
    key: &str,
    body: &[u8],
) -> Result<SubmissionAnswer, SubmissionRefusal> {
    let submission = prepare_submission(&state.package, caller, body)?;
    message_service(state)?
        .submit(caller, key, &submission)
        .await
}

/// Charge one submission to the caller's access profile, keyed by the
/// caller's audit pseudonym.
async fn check_caller_rate(state: &HttpState, caller: &Caller) -> Result<(), SubmissionRefusal> {
    let pseudonym = state
        .audit
        .principal_pseudonym(&caller.identity)
        .map_err(|error| {
            tracing::error!(error = %error, "a Notifications principal pseudonym failed");
            ProblemCode::ServiceUnavailable
        })?;
    match state.limits.check(&caller.profile.id, &pseudonym).await {
        Ok(()) => Ok(()),
        Err(LimitRefusal::Exceeded { retry_after }) => Err(SubmissionRefusal {
            problem: ProblemCode::RateLimitExceeded,
            retry_after: Some(retry_after),
        }),
        Err(LimitRefusal::Unavailable) => {
            tracing::error!("the Notifications request-rate limiter could not decide");
            Err(ProblemCode::ServiceUnavailable.into())
        }
    }
}

/// The journal record of a refused or replayed submission. It names the
/// caller's profile and pseudonym and the outcome only: the body is the
/// caller's text until the package accepts it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SubmissionRecord {
    event: &'static str,
    access_profile: String,
    principal_pseudonym: String,
    package_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<&'static str>,
}

impl SubmissionRecord {
    fn new(state: &HttpState, caller: &Caller, event: &'static str) -> Result<Self, HttpError> {
        let principal_pseudonym =
            state
                .audit
                .principal_pseudonym(&caller.identity)
                .map_err(|error| {
                    tracing::error!(error = %error, "a Notifications principal pseudonym failed");
                    HttpError::problem(ProblemCode::ServiceUnavailable)
                })?;
        Ok(Self {
            event,
            access_profile: caller.profile.id.clone(),
            principal_pseudonym,
            package_digest: state.package.digest().to_owned(),
            message_id: None,
            problem: None,
        })
    }

    fn refused(
        state: &HttpState,
        caller: &Caller,
        problem: ProblemCode,
    ) -> Result<Self, HttpError> {
        let mut record = Self::new(state, caller, MESSAGE_REFUSED_EVENT)?;
        record.problem = Some(problem.code());
        Ok(record)
    }

    fn replayed(
        state: &HttpState,
        caller: &Caller,
        answer: &SubmissionAnswer,
    ) -> Result<Self, HttpError> {
        let mut record = Self::new(state, caller, MESSAGE_REPLAYED_EVENT)?;
        record.message_id = Some(answer.message_id.to_string());
        Ok(record)
    }
}

async fn get_message(
    State(state): State<HttpState>,
    message_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<MessageView>, HttpError> {
    let (caller, _context) = authenticate(&state, &headers).await?;
    let message_id = message_path(message_id)?;
    let service = visible_service(&state, &message_id)?;
    let message = service
        .visible_message(&caller, &message_id)
        .await
        .map_err(HttpError::problem)?;
    Ok(Json(message.view))
}

async fn message_receipt(
    State(state): State<HttpState>,
    request: Request,
) -> Result<Response, HttpError> {
    let caller = authenticate_audited(&state, request.headers()).await?;
    // Observation neither renders nor submits. Keep the original receipt
    // available even when the caller has spent its submission budget.
    if !is_json(request.headers()) {
        return Err(HttpError::problem(ProblemCode::RequestUnsupportedMediaType));
    }
    let key = registry_platform_httpsec::extract_idempotency_key(request.headers())
        .map_err(|_| HttpError::problem(ProblemCode::IdempotencyKeyInvalid))?
        .to_owned();
    let body = read_request_body(request).await?;
    let service = state
        .messages
        .as_ref()
        .ok_or(HttpError::problem(ProblemCode::ServiceUnavailable))?;
    Ok(Json(
        service
            .message_receipt(&caller, &key, &body)
            .await
            .map_err(HttpError::problem)?,
    )
    .into_response())
}

async fn settle_message(
    State(state): State<HttpState>,
    request: Request,
) -> Result<Response, HttpError> {
    let caller = authenticate_audited(&state, request.headers()).await?;
    let mut record = SubmissionRecord::new(
        &state,
        &caller,
        "notifications.message.settlement-requested",
    )?;
    let unavailable = HttpError::problem(ProblemCode::ServiceUnavailable);
    let mut audit = state
        .audit
        .begin(serde_json::to_value(&record).map_err(|_may_quote_record| unavailable)?)
        .await
        .map_err(|_audit_unavailable| HttpError::problem(ProblemCode::ServiceUnavailable))?;
    let result: Result<MessageSettlement, SubmissionRefusal> = async {
        let key = admit_submission(&state, &caller, request.headers()).await?;
        let body = read_request_body(request)
            .await
            .map_err(|error| error.code())?;
        message_service(&state)?
            .settle_message(&state.package, &caller, &key, &body)
            .await
            .map_err(Into::into)
    }
    .await;
    record.event = match &result {
        Ok(MessageSettlement::Accepted { receipt, .. }) => {
            record.message_id = Some(receipt.id.clone());
            "notifications.message.acceptance-observed"
        }
        Ok(MessageSettlement::Prevented { .. }) => "notifications.message.prevented",
        Err(refusal) => {
            count_limit_refusal(&state.metrics, refusal.problem);
            record.problem = Some(refusal.problem.code());
            "notifications.message.settlement-unresolved"
        }
    };
    audit
        .respond(
            serde_json::to_value(record)
                .map_err(|_may_quote_record| HttpError::problem(ProblemCode::ServiceUnavailable))?,
        )
        .await
        .map_err(|_audit_not_confirmed| HttpError::problem(ProblemCode::ServiceUnavailable))?;
    Ok(match result {
        Ok(answer) => Json(answer).into_response(),
        Err(refusal) => refusal_response(refusal),
    })
}

async fn cancel_message(
    State(state): State<HttpState>,
    message_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<MessageView>, HttpError> {
    let caller = authenticate_audited(&state, &headers).await?;
    let message_id = message_path(message_id)?;
    let service = visible_service(&state, &message_id)?;
    let view = service
        .cancel(&caller, &message_id)
        .await
        .map_err(HttpError::problem)?;
    Ok(Json(view))
}

/// The identifier a message route names. A segment that does not decode
/// to text names no message, so it is not visible, like any other
/// identifier no message can carry, and is refused only after the caller
/// authenticated.
fn message_path(extracted: Result<Path<String>, PathRejection>) -> Result<String, HttpError> {
    extracted
        .map(|Path(message_id)| message_id)
        .map_err(|_| HttpError::problem(ProblemCode::MessageNotVisible))
}

/// The message service for a route naming `message_id`. An identifier no
/// message can carry is not visible before the store is consulted.
fn visible_service<'a>(
    state: &'a HttpState,
    message_id: &str,
) -> Result<&'a MessageService, HttpError> {
    if uuid::Uuid::parse_str(message_id).is_err() {
        return Err(HttpError::problem(ProblemCode::MessageNotVisible));
    }
    message_service(state).map_err(HttpError::problem)
}

fn message_service(state: &HttpState) -> Result<&MessageService, ProblemCode> {
    state
        .messages
        .as_deref()
        .ok_or(ProblemCode::ServiceUnavailable)
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
}

/// The bytes of a preview document, shared by the preview route and
/// `notificationsctl preview --format json` so both answer the same bytes.
pub fn preview_json(preview: &TemplatePreview) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(preview)
}

async fn preview_template(
    State(state): State<HttpState>,
    template: Result<Path<(String, String)>, PathRejection>,
    request: Request,
) -> Result<Response, HttpError> {
    let caller = authenticate_audited(&state, request.headers()).await?;
    // A path that does not decode names no template the package ships, so
    // it is answered like one, after authentication.
    let (template_id, version) = template.map(|Path(named)| named).unwrap_or_default();
    let mut requested = serde_json::json!({
        "event": "notifications.template.preview.requested",
        "accessProfile": caller.profile.id,
        "packageDigest": state.package.digest(),
    });
    // Like the response record, the request names only a template version
    // the active package ships, never the caller's path text.
    if let Some(shipped) = state.package.template(&template_id, &version) {
        requested["templateId"] = shipped.id().into();
        requested["templateVersion"] = shipped.version().into();
    }
    let mut audit = state
        .audit
        .begin(requested)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "the Notifications audit destination refused a preview request");
            HttpError::problem(ProblemCode::ServiceUnavailable)
        })?;
    let headers = request.headers().clone();
    let outcome = match read_request_body(request).await {
        Ok(body) => render_preview(
            &state.package,
            &caller,
            &template_id,
            &version,
            &headers,
            &body,
        ),
        Err(error) => PreviewOutcome {
            locale: None,
            result: Err(error.code()),
        },
    };
    let record = PreviewRecord::new(&state, &caller, &template_id, &version, &outcome)?;
    audit
        .respond(serde_json::to_value(record).map_err(|_| {
            HttpError::problem(ProblemCode::ServiceUnavailable)
        })?)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "the Notifications audit destination refused a preview response");
            HttpError::problem(ProblemCode::ServiceUnavailable)
        })?;
    let preview = outcome.result.map_err(HttpError::problem)?;
    let body = preview_json(&preview).map_err(|error| {
        tracing::error!(error = %error, "a Notifications preview could not be serialized");
        HttpError::problem(ProblemCode::ServiceUnavailable)
    })?;
    Ok((StatusCode::OK, [(CONTENT_TYPE, "application/json")], body).into_response())
}

/// Buffer the request only after the route's authentication or rate admission
/// has succeeded. This uses the same Axum extraction as the former handler
/// arguments, including the edge's configured body limit and rejection shape.
pub(crate) async fn read_request_body(request: Request) -> Result<axum::body::Bytes, HttpError> {
    axum::body::Bytes::from_request(request, &())
        .await
        .map_err(|rejection| {
            let problem = match rejection.into_response().status() {
                StatusCode::PAYLOAD_TOO_LARGE => ProblemCode::RequestBodyTooLarge,
                _ => ProblemCode::RequestInvalid,
            };
            HttpError::problem(problem)
        })
}

/// A preview's result, with the locale the request named once the body
/// was read.
struct PreviewOutcome {
    locale: Option<String>,
    result: Result<TemplatePreview, ProblemCode>,
}

fn render_preview(
    package: &Package,
    caller: &Caller,
    template_id: &str,
    version: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> PreviewOutcome {
    let request = match preview_request(headers, body) {
        Ok(request) => request,
        Err(problem) => {
            return PreviewOutcome {
                locale: None,
                result: Err(problem),
            }
        }
    };
    let result = package
        .preview_for(caller, template_id, version, &request)
        .map_err(|refusal: ContentRefusal| refusal.problem());
    PreviewOutcome {
        locale: Some(request.locale),
        result,
    }
}

/// Read a preview body: JSON by media type, then JSON by syntax, then the
/// request's closed shape.
fn preview_request(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<TemplatePreviewRequest, ProblemCode> {
    if !is_json(headers) {
        return Err(ProblemCode::RequestUnsupportedMediaType);
    }
    let value = parse_json_strict(body).map_err(|_| ProblemCode::RequestInvalid)?;
    serde_json::from_value(value).map_err(|_| ProblemCode::RequestUnprocessable)
}

/// The journal record of one preview. It names the template version and
/// locale only when the active package ships them, so a caller cannot write
/// arbitrary text into the journal through the path or the body.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewRecord {
    event: &'static str,
    access_profile: String,
    principal_pseudonym: String,
    package_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    template: Option<PreviewedTemplate>,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewedTemplate {
    id: String,
    version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
}

impl PreviewRecord {
    fn new(
        state: &HttpState,
        caller: &Caller,
        template_id: &str,
        version: &str,
        outcome: &PreviewOutcome,
    ) -> Result<Self, HttpError> {
        let principal_pseudonym =
            state
                .audit
                .principal_pseudonym(&caller.identity)
                .map_err(|error| {
                    tracing::error!(error = %error, "a Notifications principal pseudonym failed");
                    HttpError::problem(ProblemCode::ServiceUnavailable)
                })?;
        let template =
            state
                .package
                .template(template_id, version)
                .map(|shipped| PreviewedTemplate {
                    id: shipped.id().to_owned(),
                    version: shipped.version().to_owned(),
                    locale: outcome
                        .locale
                        .as_deref()
                        .and_then(|locale| shipped.locales().find(|shipped| *shipped == locale))
                        .map(str::to_owned),
                });
        let (outcome, problem) = match &outcome.result {
            Ok(_) => ("rendered", None),
            Err(problem) => ("refused", Some(problem.code())),
        };
        Ok(Self {
            event: TEMPLATE_PREVIEWED_EVENT,
            access_profile: caller.profile.id.clone(),
            principal_pseudonym,
            package_digest: state.package.digest().to_owned(),
            template,
            outcome,
            problem,
        })
    }
}

async fn authenticate_audited(state: &HttpState, headers: &HeaderMap) -> Result<Caller, HttpError> {
    let (caller, context) = authenticate(state, headers).await?;
    if let Some(context) = context {
        let minimized = state.audit.call_context(&context).map_err(|error| {
            tracing::error!(error = %error, "the Notifications call context could not be audited");
            HttpError::problem(ProblemCode::ServiceUnavailable)
        })?;
        REQUEST_AUDIT
            .with(|request| request.call_context.set(Arc::new(minimized)))
            .map_err(|_| HttpError::problem(ProblemCode::ServiceUnavailable))?;
    }
    Ok(caller)
}

async fn authenticate(
    state: &HttpState,
    headers: &HeaderMap,
) -> Result<(Caller, Option<VerifiedCallContext>), HttpError> {
    let result = match bearer_token(headers) {
        Ok(token) => {
            state
                .authenticator
                .authenticate_with_context(token, headers)
                .await
        }
        Err(check) => Err(RequestRefusal::Authentication(
            AuthenticationError::Refused(check).into(),
        )),
    };
    let (caller, context) = result.map_err(|error| match error {
        RequestRefusal::Authentication(refusal) => {
            state.metrics.record_authentication_refusal(refusal.error);
            authentication_problem(refusal.error)
                .with_declared(refusal.declared)
                .with_remedy(refusal.remedy)
        }
        RequestRefusal::CallContext(error) => invalid_context(error),
    })?;
    refuse_unsupported_acting_for(headers).map_err(|error| {
        HttpError::refused(ProblemCode::ActingForUnsupported, error.failed_check())
    })?;
    if context
        .as_ref()
        .is_some_and(|verified| verified.acting_for.is_some())
    {
        return Err(invalid_context(
            CallContextVerificationError::MissingActingForHeader,
        ));
    }
    Ok((caller, context))
}

fn invalid_context(error: CallContextVerificationError) -> HttpError {
    HttpError::refused(ProblemCode::CallContextInvalid, error.failed_check())
        .with_remedy(Some(error.reason()))
}

/// The bearer credential an `Authorization` header carries, or the check that
/// refuses it: no header, or not the Bearer scheme, is a missing credential. An
/// unreadable or misshapen header is a malformed one.
fn bearer_token(headers: &HeaderMap) -> Result<&str, FailedCheck> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let authorization = values.next().ok_or(FailedCheck::CredentialMissing)?;
    if values.next().is_some() {
        return Err(FailedCheck::CredentialMalformed);
    }
    let authorization = authorization
        .to_str()
        .map_err(|_| FailedCheck::CredentialMalformed)?;
    parse_bearer_token(authorization).map_err(BearerParseError::failed_check)
}

/// Map any failed check to its HTTP refusal problem through the shared
/// [`RefusalClass`], so a new check cannot get a status without a class.
///
/// Provider webhook callbacks are not OAuth Bearer callers and answer the
/// closed 403 `callback.unverified` contract with no `Bearer` challenge.
#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
pub(crate) const fn refusal_problem_for_check(check: FailedCheck) -> ProblemCode {
    if matches!(
        check,
        FailedCheck::DeliveryBinding | FailedCheck::DeliverySignature | FailedCheck::SharedSecret
    ) {
        return ProblemCode::CallbackUnverified;
    }
    match check.class() {
        RefusalClass::Credential => ProblemCode::AuthenticationRefused,
        RefusalClass::Admission => ProblemCode::ProfileNotAuthorized,
        RefusalClass::Unavailable => {
            if matches!(check, FailedCheck::RateLimit) {
                ProblemCode::RateLimitExceeded
            } else {
                ProblemCode::ServiceUnavailable
            }
        }
    }
}

#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
fn authentication_problem(error: AuthenticationError) -> HttpError {
    let check = error.failed_check();
    let problem = match error {
        AuthenticationError::DevelopmentAssertion => ProblemCode::AuthenticationRefused,
        AuthenticationError::Refused(_)
        | AuthenticationError::Claims(_)
        | AuthenticationError::Profile(_)
        | AuthenticationError::Unavailable => refusal_problem_for_check(check),
    };
    HttpError::refused(problem, check)
}

/// A problem answer, and the check that failed when the problem refuses the
/// caller. The check travels with the answer to the one layer that records
/// it; it is never written to the response.
pub struct HttpError {
    problem: ProblemCode,
    check: Option<FailedCheck>,
    /// What the deployment declared about a scope refusal. It rides with the
    /// check to the recording layer and is never written to the response.
    declared: Option<DeclaredScope>,
    /// The sentence the verifier gave for the log line when it refused the
    /// credential. It replaces the fixed advice for the check and is never
    /// written to the response.
    remedy: Option<&'static str>,
}

impl HttpError {
    /// An answer whose check the producer names: a refusal, or an answer that
    /// counts under a check although it is not one.
    pub(crate) fn refused(problem: ProblemCode, check: FailedCheck) -> Self {
        Self {
            problem,
            check: Some(check),
            declared: None,
            remedy: None,
        }
    }

    /// Attach the values a scope refusal's log line may name.
    #[must_use]
    pub(crate) fn with_declared(self, declared: Option<DeclaredScope>) -> Self {
        Self { declared, ..self }
    }

    /// Attach the verifier's sentence for the refusal's log line.
    #[must_use]
    pub(crate) fn with_remedy(self, remedy: Option<&'static str>) -> Self {
        Self { remedy, ..self }
    }

    /// An answer whose check follows from its problem code alone: the
    /// problems the service answers once a caller is resolved.
    /// [`attribution`] sorts every problem code, so a code added to the
    /// vocabulary does not compile until it says which side it is on.
    pub(crate) fn problem(problem: ProblemCode) -> Self {
        let check = match attribution(problem) {
            Attribution::Plain => None,
            Attribution::Service(check) => Some(check),
            Attribution::Named => {
                tracing::error!("a refusal that names its failed check was answered without one");
                None
            }
        };
        Self {
            problem,
            check,
            declared: None,
            remedy: None,
        }
    }

    /// The problem this answer carries.
    pub(crate) fn code(&self) -> ProblemCode {
        self.problem
    }
}

/// How a problem code relates to the failed-check record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Attribution {
    /// The problem does not refuse the caller.
    Plain,
    /// The problem refuses the caller, and every producer past
    /// authentication means this one check.
    Service(FailedCheck),
    /// The problem refuses the caller, and its producer (authentication or
    /// the callback verifier) names the check itself.
    Named,
}

/// Sort every problem code. No wildcard arm: a new code must pick a side.
#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
const fn attribution(problem: ProblemCode) -> Attribution {
    match problem {
        ProblemCode::ActingForUnsupported
        | ProblemCode::AuthenticationRefused
        | ProblemCode::CallContextInvalid
        | ProblemCode::CallbackUnverified => Attribution::Named,
        // Past authentication, the sender role, the sender profile, the
        // template and direct content are what the profile does not allow.
        ProblemCode::OperationNotAuthorized | ProblemCode::ProfileNotAuthorized => {
            Attribution::Service(FailedCheck::Operation)
        }
        ProblemCode::MessageNotVisible => Attribution::Service(FailedCheck::Visibility),
        ProblemCode::RateLimitExceeded => Attribution::Service(FailedCheck::RateLimit),
        ProblemCode::CallbackUnreadable
        | ProblemCode::ContentInvalid
        | ProblemCode::ContentTooLarge
        | ProblemCode::ContentTooManySegments
        | ProblemCode::IdempotencyExpired
        | ProblemCode::IdempotencyKeyInvalid
        | ProblemCode::IdempotencyKeyReused
        | ProblemCode::MessageDispatchStarted
        | ProblemCode::MessageTerminal
        | ProblemCode::QuotaExceeded
        | ProblemCode::ReceiptUnresolved
        | ProblemCode::RequestBodyTooLarge
        | ProblemCode::RequestInvalid
        | ProblemCode::RequestMethodNotAllowed
        | ProblemCode::RequestNotFound
        | ProblemCode::RequestUnprocessable
        | ProblemCode::RequestUnsupportedMediaType
        | ProblemCode::ServiceUnavailable
        | ProblemCode::TemplateDataInvalid
        | ProblemCode::TemplateLocaleUnavailable
        | ProblemCode::TemplateNotFound
        | ProblemCode::TemplateRenderRefused => Attribution::Plain,
    }
}

/// The fixed advice a refusal's log line carries for the checks an operator
/// fixes in the access profiles or the issuer's scope claim.
const fn remedy(check: FailedCheck) -> Option<&'static str> {
    match check {
        FailedCheck::Scope => {
            Some("check scopeClaim of the issuer entry and accessProfiles requiredScopes")
        }
        FailedCheck::AccessProfile | FailedCheck::ActorKind => {
            Some("check accessProfiles actorKind and requesterClients")
        }
        _ => None,
    }
}

/// Count a refused request and write its admitted log line. The note rides in
/// the answer's extensions, which no serializer reads.
async fn record_refusals(
    State(metrics): State<Arc<Metrics>>,
    request: Request,
    next: Next,
) -> Response {
    let response = next.run(request).await;
    if let Some(note) = response.extensions().get::<RefusalNote>().copied() {
        record_refusal!(
            metrics.refusal_recorder(),
            note,
            trace_id = current_trace().trace_id,
            declared = response.extensions().get::<DeclaredScope>()
        );
    }
    response
}

/// Render a refused submission: its problem, with `Retry-After` in whole
/// seconds, never below one, when a limit says how long to wait.
fn refusal_response(refusal: SubmissionRefusal) -> Response {
    let mut response = problem_response(refusal.problem);
    if let Some(retry_after) = refusal.retry_after {
        response
            .headers_mut()
            .insert(RETRY_AFTER, retry_after_seconds(retry_after).into());
    }
    response
}

/// Render a request refused by a rate limit, with the wait it needs.
pub(crate) fn rate_limited_response(retry_after: std::time::Duration) -> Response {
    refusal_response(SubmissionRefusal {
        problem: ProblemCode::RateLimitExceeded,
        retry_after: Some(retry_after),
    })
}

/// Whole seconds to wait, rounded up and never below one.
fn retry_after_seconds(wait: std::time::Duration) -> u64 {
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    seconds.max(1)
}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        let mut response = problem_answer(self.problem, self.check);
        if let Some(declared) = self.declared {
            response.extensions_mut().insert(declared);
        }
        if let (Some(remedy), Some(note)) = (
            self.remedy,
            response.extensions().get::<RefusalNote>().copied(),
        ) {
            response.extensions_mut().insert(note.with_remedy(remedy));
        }
        response
    }
}

fn current_trace() -> TraceContext {
    REQUEST_AUDIT
        .try_with(|request| request.trace.clone())
        .unwrap_or_else(|_| TraceContext::server_created())
}

/// Render one problem whose failed check, if it refuses the caller, follows
/// from its code.
fn problem_response(problem: ProblemCode) -> Response {
    HttpError::problem(problem).into_response()
}

/// Render one problem: the pinned code, title, status, and detail from the
/// closed vocabulary, under the answering request's trace. The failed check
/// rides in the response extensions for [`record_refusals`].
fn problem_answer(problem: ProblemCode, check: Option<FailedCheck>) -> Response {
    let trace = current_trace();
    let status = problem.http_status();
    let body = ProblemBody {
        type_uri: type_uri(problem.code()),
        title: problem.title(),
        status,
        detail: problem.detail(),
        code: problem.code(),
        trace_id: trace.trace_id.clone(),
    };
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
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
    if let Some(check) = check {
        let note = RefusalNote::new(check);
        response
            .extensions_mut()
            .insert(remedy(check).map_or(note, |remedy| note.with_remedy(remedy)));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::tests::{memory_journal, MemorySink};
    use crate::auth::tests::{
        authenticator, authenticator_over, operator_claims, sender_claims, token,
        token_signed_with, UNPROFILED_CLIENT,
    };
    use crate::limits::{CALLBACK_BURST, CALLBACK_REQUESTS_PER_MINUTE};
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use registry_notifications_core::{ProblemDocument, IDEMPOTENCY_KEY_HEADER};
    use registry_platform_httputil::FetchUrlPolicy;
    use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig};
    use serde_json::json;
    use tower::ServiceExt as _;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn starter_package() -> Package {
        crate::package::load_project(&crate::package::tests::starter_root())
            .unwrap()
            .package
    }

    fn state_with(authenticator: NotificationsAuthenticator, ready: bool) -> HttpState {
        state_over(authenticator, ready, memory_journal().1)
    }

    fn state_over(
        authenticator: NotificationsAuthenticator,
        ready: bool,
        audit: NotificationsAudit,
    ) -> HttpState {
        let package = starter_package();
        HttpState {
            posture: PostureReport::new(crate::config::DEFAULT_POSTURE),
            authenticator: Arc::new(authenticator),
            readiness: Readiness::Fixed(ready),
            metrics: Arc::new(Metrics::default()),
            limits: Arc::new(unmetered_limits(&package)),
            package: Arc::new(package),
            audit: Arc::new(audit),
            messages: None,
            callbacks: Arc::default(),
            callback_limits: Arc::new(
                CallbackLimits::new(CALLBACK_REQUESTS_PER_MINUTE, CALLBACK_BURST).unwrap(),
            ),
        }
    }

    /// Limits no test of another behavior reaches: the starter's burst of
    /// ten would refuse a test that sends more.
    fn unmetered_limits(package: &Package) -> CallerLimits {
        let profiles = package
            .access_profiles()
            .iter()
            .cloned()
            .map(|profile| registry_notifications_core::AccessProfile {
                requests_per_minute: 60_000,
                burst: 10_000,
                ..profile
            })
            .collect();
        CallerLimits::new(&registry_notifications_core::AccessProfiles::new(profiles).unwrap())
            .unwrap()
    }

    /// A router over the starter package and an in-memory journal the test
    /// can read.
    fn preview_app() -> (Router, Arc<MemorySink>) {
        let (sink, journal) = memory_journal();
        (router(state_over(authenticator(), true, journal)), sink)
    }

    const PREVIEW: &str = "/v1/templates/appointment-reminder/versions/1/preview";

    fn sample_request() -> serde_json::Value {
        json!({
            "locale": "fr",
            "data": {"name": "Ada Lovelace", "day": "2026-10-01", "office": "Central Registry Office"}
        })
    }

    async fn post(
        app: Router,
        uri: &str,
        bearer: Option<&str>,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Response {
        let mut request = Request::builder().method("POST").uri(uri);
        if let Some(bearer) = bearer {
            request = request.header(AUTHORIZATION, format!("Bearer {bearer}"));
        }
        if let Some(content_type) = content_type {
            request = request.header(CONTENT_TYPE, content_type);
        }
        app.oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap()
    }

    async fn post_json(
        app: Router,
        uri: &str,
        bearer: Option<&str>,
        body: &serde_json::Value,
    ) -> Response {
        post(
            app,
            uri,
            bearer,
            Some("application/json"),
            serde_json::to_vec(body).unwrap(),
        )
        .await
    }

    /// A body whose first bytes beyond the edge limit expose any attempt to
    /// poll it. The request deliberately carries no `Content-Length`, so the
    /// edge layer cannot reject it from headers alone.
    fn body_poll_canary() -> Vec<u8> {
        vec![b'a'; registry_platform_httpsec::DEFAULT_REQUEST_BODY_LIMIT_BYTES + 1]
    }

    fn journal(sink: &MemorySink) -> Vec<serde_json::Value> {
        sink.records()
    }

    #[test]
    fn the_openapi_document_names_every_served_route_and_problem() {
        let document: serde_json::Value = serde_json::from_str(include_str!(
            "../../../products/notifications/generated/registry-notifications.openapi.json"
        ))
        .unwrap();
        registry_platform_testing::assert_routes_match_openapi(&app().0, &document);
        registry_platform_testing::assert_problems_match_openapi(
            ProblemCode::ALL
                .iter()
                .map(|problem| (problem.code(), problem.http_status())),
            &["request.not-found"],
            &document,
        );
    }

    fn app() -> (Router, Arc<Metrics>) {
        let state = state_with(authenticator(), true);
        let metrics = Arc::clone(&state.metrics);
        (router(state), metrics)
    }

    async fn call(app: Router, method: &str, uri: &str, bearer: Option<&str>) -> Response {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(bearer) = bearer {
            request = request.header(AUTHORIZATION, format!("Bearer {bearer}"));
        }
        app.oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn each_framework_rejection_class_answers_its_request_problem() {
        for (status, kind, expected) in [
            (
                StatusCode::BAD_REQUEST,
                FrameworkRejection::Invalid,
                ProblemCode::RequestInvalid,
            ),
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                FrameworkRejection::BodyTooLarge,
                ProblemCode::RequestBodyTooLarge,
            ),
            (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                FrameworkRejection::UnsupportedMediaType,
                ProblemCode::RequestUnsupportedMediaType,
            ),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                FrameworkRejection::Unprocessable,
                ProblemCode::RequestUnprocessable,
            ),
        ] {
            let rejected = (status, "axum's own text").into_response();
            let normalized = normalize_framework_rejection(rejected, framework_rejection_problem);
            assert_eq!(normalized.status(), status);
            assert_eq!(
                problem(normalized).await.problem(),
                Some(expected),
                "{kind:?}"
            );
        }
        let other = (StatusCode::NOT_FOUND, "kept").into_response();
        let kept = normalize_framework_rejection(other, framework_rejection_problem);
        assert_eq!(kept.status(), StatusCode::NOT_FOUND);
        assert!(kept
            .headers()
            .get(CONTENT_TYPE)
            .is_some_and(|v| v != "application/problem+json"));
    }

    async fn problem(response: Response) -> ProblemDocument {
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// Assert the response is exactly the pinned problem and hand back its
    /// headers.
    async fn expect_problem(response: Response, expected: ProblemCode) -> HeaderMap {
        assert_eq!(response.status().as_u16(), expected.http_status());
        let headers = response.headers().clone();
        let document = problem(response).await;
        assert_eq!(document.problem(), Some(expected));
        assert!(!document.trace_id.is_empty());
        assert_eq!(headers.get(CACHE_CONTROL).unwrap(), "no-store");
        headers
    }

    #[tokio::test]
    async fn health_and_ready_answer_without_a_credential() {
        let (app, _) = app();
        let response = call(app.clone(), "GET", HEALTH_PATH, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        let response = call(app, "GET", READY_PATH, None).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn development_marks_readiness_and_the_metrics_listener() {
        let mut state = state_with(authenticator(), true);
        state.posture = PostureReport::new(registry_platform_config::DeclaredPosture {
            posture: Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        });
        let metrics = metrics_router(Arc::clone(&state.metrics), None, Posture::Development);
        let ready = call(router(state), "GET", READY_PATH, None).await;
        assert_eq!(ready.headers()["registry-posture"], "development");
        let body = to_bytes(ready.into_body(), 4096).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"status":"ready", "posture":"development", "developmentSettings":[]}),
        );
        let metrics = call(metrics, "GET", METRICS_PATH, None).await;
        assert_eq!(metrics.headers()["registry-posture"], "development");
    }

    /// A state declared as `posture`, over an in-memory journal the test can
    /// read.
    fn state_declared(
        posture: Posture,
        authenticator: NotificationsAuthenticator,
        audit: NotificationsAudit,
    ) -> HttpState {
        let mut state = state_over(authenticator, true, audit);
        state.posture = PostureReport::new(registry_platform_config::DeclaredPosture {
            posture,
            source: registry_platform_config::PostureSource::Flag,
        });
        state
    }

    async fn problem_members(response: Response) -> serde_json::Map<String, serde_json::Value> {
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let mut members = serde_json::from_slice::<serde_json::Value>(&bytes)
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        // Each request carries its own trace.
        assert!(members.remove("traceId").is_some());
        members
    }

    #[tokio::test]
    async fn the_development_body_names_the_failed_check_and_production_does_not() {
        let message = "/v1/messages/0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";
        let forged = token_signed_with(sender_claims(), b"another-secret-another-secret-another!");
        let mut answers = Vec::new();
        for posture in [Posture::Production, Posture::Development] {
            let state = state_declared(posture, authenticator(), memory_journal().1);
            let response = call(router(state), "GET", message, Some(&forged)).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{posture:?}");
            answers.push(problem_members(response).await);
        }
        let [production, mut development] = <[_; 2]>::try_from(answers).unwrap();
        assert!(!production.contains_key("failedCheck"), "{production:?}");
        assert_eq!(
            development.remove("failedCheck"),
            Some(json!(FailedCheck::TokenSignature.as_str()))
        );
        assert_eq!(
            development, production,
            "the development body adds failedCheck and nothing else"
        );
    }

    #[tokio::test]
    async fn the_same_token_reaches_the_same_profile_in_both_postures() {
        let mut answers = Vec::new();
        for posture in [Posture::Production, Posture::Development] {
            let (sink, journal) = memory_journal();
            let state = state_declared(posture, authenticator(), journal);
            let response = post_json(
                router(state),
                PREVIEW,
                Some(&token(sender_claims())),
                &sample_request(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK, "{posture:?}");
            let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            let records = self::journal(&sink);
            assert_eq!(records.len(), 1, "{posture:?}");
            answers.push((body, records[0]["accessProfile"].clone()));
        }
        assert_eq!(answers[0], answers[1]);
        assert_eq!(answers[0].1, json!("case-notices"));

        // A token no profile names is refused the same way in both postures,
        // and development alone says which check refused it.
        let mut unprofiled = sender_claims();
        unprofiled["azp"] = json!(UNPROFILED_CLIENT);
        let mut refusals = Vec::new();
        for posture in [Posture::Production, Posture::Development] {
            let state = state_declared(posture, authenticator(), memory_journal().1);
            let response = post_json(
                router(state),
                PREVIEW,
                Some(&token(unprofiled.clone())),
                &sample_request(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{posture:?}");
            refusals.push(problem_members(response).await);
        }
        let [production, mut development] = <[_; 2]>::try_from(refusals).unwrap();
        assert_eq!(
            development.remove("failedCheck"),
            Some(json!(FailedCheck::AccessProfile.as_str()))
        );
        assert_eq!(development, production);
    }

    #[tokio::test]
    async fn ready_answers_unavailable_when_the_store_is_not_ready() {
        let app = router(state_with(authenticator(), false));
        let headers = expect_problem(
            call(app, "GET", READY_PATH, None).await,
            ProblemCode::ServiceUnavailable,
        )
        .await;
        assert_eq!(headers.get(RETRY_AFTER).unwrap(), "5");
    }

    #[tokio::test]
    async fn metrics_are_not_served_on_the_public_listener() {
        let (app, _) = app();
        expect_problem(
            call(app, "GET", METRICS_PATH, None).await,
            ProblemCode::RequestNotFound,
        )
        .await;
    }

    #[tokio::test]
    async fn the_metrics_listener_serves_counters_and_nothing_else() {
        let (app, metrics) = app();
        call(app, "GET", "/v1/messages/m-1", None).await;
        let metrics_app = metrics_router(metrics, None, Posture::Production);
        let response = call(metrics_app.clone(), "GET", METRICS_PATH, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            text.contains("route=\"/v1/messages/{message_id}\""),
            "{text}"
        );
        assert!(text.contains("reason=\"refused\"} 1"), "{text}");
        assert!(!text.contains("m-1"));
        expect_problem(
            call(metrics_app, "GET", HEALTH_PATH, None).await,
            ProblemCode::RequestNotFound,
        )
        .await;
    }

    #[tokio::test]
    async fn a_missing_or_malformed_credential_is_challenged() {
        let (app, _) = app();
        let headers = expect_problem(
            call(app.clone(), "GET", "/v1/messages/m-1", None).await,
            ProblemCode::AuthenticationRefused,
        )
        .await;
        assert_eq!(headers.get(WWW_AUTHENTICATE).unwrap(), "Bearer");
        let request = Request::builder()
            .uri("/v1/messages/m-1")
            .header(AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .body(Body::empty())
            .unwrap();
        expect_problem(
            app.oneshot(request).await.unwrap(),
            ProblemCode::AuthenticationRefused,
        )
        .await;
    }

    mod call_context {
        use super::*;
        use crate::audit::tests::{journal_with_keys, test_audit_keys};
        use crate::config::tests::{package_value, runtime_value, write_project};
        use crate::config::{RuntimeConfig, DEFAULT_POSTURE};
        use registry_platform_audit::{derive_client_pseudonym, derive_principal_pseudonym};
        use registry_platform_httpsec::response_trace_id;
        use registry_platform_oidc::call_context::{
            ActingForContext, CallContextCall, CallContextFunction, CallContextPerson,
            CallContextService, CallContextSigner, CallContextSigningInput, RunCorrelation,
            ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
        };
        use registry_platform_testing::{
            access_token_test_key, jwks_from_private_jwk, sign_compact_jwt_with_key,
        };
        use std::fs;
        use std::os::unix::fs::DirBuilderExt as _;

        fn signer() -> CallContextSigner {
            let mut key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
            key.kid = Some("session".to_owned());
            CallContextSigner::from_private_jwk("https://session.example.test", key).unwrap()
        }

        fn fixture(
            root: &std::path::Path,
            signer: Option<&CallContextSigner>,
            mut claims: serde_json::Value,
        ) -> (RuntimeConfig, String) {
            let secrets = root.join("secrets");
            fs::DirBuilder::new().mode(0o700).create(&secrets).unwrap();
            let mut runtime = runtime_value(root);
            let issuer = &mut runtime["authentication"]["oidc"]["issuers"]["main"];
            issuer["scopeClaim"] = json!("registry_scopes");
            issuer["jwksSource"] =
                json!({"type": "static", "documentRef": "secret:file/issuer-jwks"});
            let key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
            fs::write(
                secrets.join("issuer-jwks"),
                jwks_from_private_jwk(&key).to_string(),
            )
            .unwrap();
            let now = chrono::Utc::now().timestamp();
            claims["iss"] = issuer["issuer"].clone();
            claims["aud"] = issuer["audience"].clone();
            claims["iat"] = json!(now);
            claims["exp"] = json!(now + 300);
            let access =
                sign_compact_jwt_with_key(&key, "at+jwt", key.kid.as_deref().unwrap(), claims);
            if let Some(signer) = signer {
                runtime["authentication"]["callContext"] = json!({
                    "trustDomain": signer.trust_domain(),
                    "jwksSource": {"type": "static", "documentRef": "secret:file/context-jwks"}
                });
                fs::write(
                    secrets.join("context-jwks"),
                    json!({"keys": [signer.public_jwk()]}).to_string(),
                )
                .unwrap();
            }
            let path = write_project(root, &runtime, &package_value());
            (RuntimeConfig::load(path, DEFAULT_POSTURE).unwrap(), access)
        }

        async fn startup(
            config: &RuntimeConfig,
        ) -> Result<NotificationsAuthenticator, crate::config::RuntimeConfigError> {
            let resolver = config.secret_resolver()?;
            crate::runtime::build_authenticator(
                config,
                &resolver,
                starter_package().access_profiles(),
            )
            .await
        }

        async fn authenticated_state(
            signer: Option<&CallContextSigner>,
        ) -> (HttpState, Arc<MemorySink>, String) {
            let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
            let (config, access) = fixture(root.path(), signer, sender_claims());
            let auth = startup(&config).await.unwrap();
            let (sink, audit) = journal_with_keys(test_audit_keys());
            (state_over(auth, true, audit), sink, access)
        }

        async fn preview(signer: Option<&CallContextSigner>) -> (Router, Arc<MemorySink>, String) {
            let (state, sink, access) = authenticated_state(signer).await;
            (router(state), sink, access)
        }

        async fn with_header(
            app: &Router,
            access: &str,
            name: &'static str,
            value: &str,
        ) -> Response {
            let mut req = request("POST", PREVIEW, bearer(access), Some(&sample_request()));
            req.headers_mut().insert(name, value.parse().unwrap());
            app.clone().oneshot(req).await.unwrap()
        }

        #[tokio::test]
        async fn unsupported_product_refuses_party_header_with_and_without_context_key() {
            let signer = signer();
            let untrusted = token(sender_claims());
            for key in [None, Some(&signer)] {
                let (app, sink, access) = preview(key).await;
                for name in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
                    expect_problem(
                        with_header(&app, &untrusted, name, "party-canary").await,
                        ProblemCode::AuthenticationRefused,
                    )
                    .await;
                    let response = with_header(&app, &access, name, "party-canary").await;
                    assert_eq!(response.status(), StatusCode::FORBIDDEN, "{name}");
                    assert_eq!(problem(response).await.code, "acting-for.unsupported");
                    assert!(sink.entries().is_empty());
                }
            }
        }

        #[tokio::test]
        async fn txn_token_is_ignored_without_a_context_key() {
            let (app, sink, access) = preview(None).await;
            let response = with_header(&app, &access, TXN_TOKEN_HEADER, "malformed").await;
            assert_eq!(response.status(), StatusCode::OK);
            let entries = sink.entries();
            assert_eq!(entries.len(), 2);
            assert!(entries
                .iter()
                .all(|entry| entry["record"].get("callContext").is_none()));
        }

        fn preview_function() -> CallContextFunction {
            CallContextFunction {
                function: "preview".to_owned(),
                service: "notices".to_owned(),
                declaration_digest: format!("sha256:{}", "a".repeat(64)),
            }
        }

        // Distinct from the bearer client so a hash of the bearer cannot pass.
        const MACHINE: &str = "machine-canary";

        fn input() -> CallContextSigningInput {
            CallContextSigningInput {
                call_id: "0123456789abcdef0123456789abcdef".to_owned(),
                audience: "urn:example:notifications".to_owned(),
                call: CallContextCall::ServiceFunction {
                    service: CallContextService::Machine {
                        client: MACHINE.to_owned(),
                        caller_role: None,
                    },
                    function: preview_function(),
                    service_role: None,
                },
            }
        }

        #[tokio::test]
        async fn preview_audits_verified_call_context_only_on_the_request() {
            let signer = signer();
            let keys = test_audit_keys();
            let client = derive_client_pseudonym(&keys, MACHINE).unwrap();
            let issuer = "https://signin.example.test";
            let principal = derive_principal_pseudonym(&keys, issuer, "person-canary").unwrap();
            let person = CallContextSigningInput {
                call: CallContextCall::PersonFunction {
                    person: CallContextPerson {
                        sign_in_issuer: issuer.to_owned(),
                        sign_in: "staff".to_owned(),
                        subject: "person-canary".to_owned(),
                    },
                    function: preview_function(),
                    service_role: Some("sender".to_owned()),
                    acting_for: None,
                },
                ..input()
            };
            for (call, mut expected, pseudonym) in [
                (
                    input(),
                    json!({"callerKind": "service", "via": "machine", "clientPseudonym": client}),
                    client.as_str(),
                ),
                (
                    person,
                    json!({
                        "callerKind": "person", "via": "page", "signIn": "staff",
                        "serviceRole": "sender", "principalPseudonym": principal
                    }),
                    principal.as_str(),
                ),
            ] {
                let (app, sink, access) = preview(Some(&signer)).await;
                let signed = signer.sign(&call, &access, 60).await.unwrap();
                let captured = crate::smtp::tests::Captured::install();
                let response = with_header(&app, &access, TXN_TOKEN_HEADER, signed.as_str()).await;
                let logs = captured.finish();
                assert_eq!(response.status(), StatusCode::OK);
                let returned = response_trace_id(response.headers()).unwrap();
                let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
                let body = std::str::from_utf8(&body).unwrap();
                let entries = sink.entries();
                assert_eq!(entries.len(), 2);
                assert!(entries[0]["phase"] == "request");
                assert!(entries[1]["phase"] == "response");
                expected["callId"] = json!(call.call_id);
                expected["function"] = json!("preview");
                expected["declarationDigest"] = json!(preview_function().declaration_digest);
                assert!(entries[0]["record"]["callContext"] == expected);
                assert!(entries[0]["record"]["traceId"] == returned.as_str());
                assert!(entries[1]["record"].get("callContext").is_none());
                assert!(!entries[1].to_string().contains(pseudonym));
                assert!(!body.contains(pseudonym));
                assert!(!logs.contains(pseudonym));
                let written = serde_json::to_string(&entries).unwrap();
                for private in [
                    MACHINE,
                    "person-canary",
                    issuer,
                    access.as_str(),
                    signed.as_str(),
                ] {
                    assert!(!written.contains(private));
                    assert!(!body.contains(private));
                    assert!(!logs.contains(private));
                }
            }
        }

        #[tokio::test]
        async fn preview_without_context_audits_the_returned_generated_or_inbound_trace() {
            let signer = signer();
            let inbound = "fedcba9876543210fedcba9876543210";
            let parent = format!("00-{inbound}-1234567890abcdef-01");
            for trace in [None, Some(parent.as_str())] {
                let (app, sink, access) = preview(Some(&signer)).await;
                let response = match trace {
                    Some(parent) => with_header(&app, &access, "traceparent", parent).await,
                    None => post_json(app, PREVIEW, Some(&access), &sample_request()).await,
                };
                assert_eq!(response.status(), StatusCode::OK);
                let returned = response_trace_id(response.headers()).unwrap();
                if trace.is_some() {
                    assert!(returned.as_str() == inbound);
                }
                let entries = sink.entries();
                assert_eq!(entries.len(), 2);
                assert!(entries
                    .iter()
                    .all(|entry| entry["record"].get("callContext").is_none()));
                assert!(entries[0]["phase"] == "request");
                assert!(entries[0]["record"]["traceId"] == returned.as_str());
            }
        }

        #[tokio::test]
        async fn unfinished_submission_omits_verified_call_context() {
            let signer = signer();
            let (state, sink, access) = authenticated_state(Some(&signer)).await;
            let audit = Arc::clone(&state.audit);
            let signed = signer.sign(&input(), &access, 60).await.unwrap();
            let mut req = request("POST", MESSAGES_PATH, bearer(&access), Some(&submission()));
            req.headers_mut()
                .insert(IDEMPOTENCY_KEY_HEADER, "key-1".parse().unwrap());
            req.headers_mut()
                .insert(TXN_TOKEN_HEADER, signed.as_str().parse().unwrap());
            let response = router(state).oneshot(req).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let returned = response_trace_id(response.headers()).unwrap();
            let document = problem(response).await;
            assert_eq!(document.problem(), Some(ProblemCode::ServiceUnavailable));
            assert!(document.trace_id == returned.as_str());
            audit.wait_for_detached_entries();
            let entries = sink.entries();
            assert_eq!(entries.len(), 2);
            let requested = &entries[0]["record"];
            let client = derive_client_pseudonym(&test_audit_keys(), MACHINE).unwrap();
            assert!(requested["callContext"]["clientPseudonym"] == client);
            assert!(requested["traceId"] == returned.as_str());
            let unfinished = &entries[1]["record"];
            assert!(unfinished["outcome"] == "unfinished");
            assert!(unfinished.get("callContext").is_none());
            let written = unfinished.to_string();
            for private in [MACHINE, client.as_str(), access.as_str(), signed.as_str()] {
                assert!(!written.contains(private));
            }
        }

        // The pool is lazy. These tests reach the audit methods without a connection.
        async fn with_message_store(
            signer: &CallContextSigner,
        ) -> (HttpState, Arc<MemorySink>, String) {
            use crate::dispatch::{dispatcher, Transports};
            use crate::messages::MessageStore;
            use std::os::unix::fs::OpenOptionsExt as _;

            let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
            let (mut config, access) = fixture(root.path(), Some(signer), sender_claims());
            let (sink, audit) = journal_with_keys(test_audit_keys());
            let mut state = state_over(startup(&config).await.unwrap(), true, audit);
            config.database.runtime_url_ref = "secret:file/runtime-url".to_owned();
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.path().join("secrets/runtime-url"))
                .unwrap();
            std::io::Write::write_all(
                &mut file,
                b"postgresql://app@db.invalid/notifications?sslmode=verify-full",
            )
            .unwrap();
            let store = PostgresStore::connect_runtime(
                &config.database.as_database_config(),
                &config.secret_resolver().unwrap(),
                config.development_witness(),
                config.database.pool.as_ref(),
            )
            .unwrap();
            let dispatch = dispatcher(
                store.clone(),
                "notifications",
                Arc::new(Transports::new()),
                state.audit.clone(),
            )
            .unwrap();
            state.messages = Some(Arc::new(MessageService::new(
                MessageStore::new(store, dispatch, state.audit.clone()),
                state.audit.clone(),
                config.retention,
                Default::default(),
            )));
            (state, sink, access)
        }

        #[tokio::test]
        async fn cancellation_carries_request_audit_across_the_dispatch_task_boundary() {
            use crate::dispatch::{acting_as, Actor, MessageJob, MESSAGE_PART};
            use registry_platform_dispatch::postgres::{
                DispatchStore, JobKey, Transition, TransitionAudit, TransitionOutcome,
            };

            let signer = signer();
            let (state, sink, access) = with_message_store(&signer).await;
            let signed = signer.sign(&input(), &access, 60).await.unwrap();
            let id = uuid::Uuid::new_v4();
            let mut req = request(
                "POST",
                &format!("/v1/messages/{id}/cancel"),
                bearer(&access),
                None,
            );
            req.headers_mut()
                .insert(TXN_TOKEN_HEADER, signed.as_str().parse().unwrap());
            let trace = TraceContext::server_created();
            let audit = HttpRequestAudit {
                trace: trace.clone(),
                call_context: Default::default(),
            };
            let dispatcher = state
                .messages
                .as_ref()
                .unwrap()
                .messages()
                .dispatcher()
                .clone();
            // Dispatcher::cancel captures the caller before spawning the transaction.
            let context = REQUEST_AUDIT
                .scope(audit, async {
                    let Ok(caller) = authenticate_audited(&state, req.headers()).await else {
                        panic!("expected an authenticated cancellation");
                    };
                    let actor = Actor::Caller {
                        access_profile: caller.profile.id.clone(),
                        principal_pseudonym: state
                            .audit
                            .principal_pseudonym(&caller.identity)
                            .unwrap(),
                    };
                    acting_as(actor, async { dispatcher.store().capture_context() }).await
                })
                .await;
            tokio::spawn(async move {
                let transition = TransitionAudit {
                    key: JobKey::new(id, MESSAGE_PART).unwrap(),
                    generation: 1,
                    attempt: 0,
                    record: MessageJob {
                        provider: "relay".into(),
                        sender_profile: "email".into(),
                    },
                    transition: Transition::Cancelled,
                };
                let store = dispatcher.store();
                store
                    .begin_transition_audit(&transition, &context)
                    .await
                    .unwrap();
                store
                    .record_transition_audit(&transition, TransitionOutcome::Committed, &context)
                    .await
                    .unwrap();
                let operator =
                    acting_as(Actor::OperatorTool, async { store.capture_context() }).await;
                store
                    .begin_transition_audit(&transition, &operator)
                    .await
                    .unwrap();
            })
            .await
            .unwrap();
            let entries = sink.entries();
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
            let record = &entries[0]["record"];
            assert_eq!(record["transition"], "cancelled");
            assert_eq!(record["actor"]["kind"], "caller");
            assert!(record["traceId"] == trace.trace_id.as_str());
            let client = derive_client_pseudonym(&test_audit_keys(), MACHINE).unwrap();
            assert!(record["callContext"]["clientPseudonym"] == client);
            assert!(!record.to_string().contains(MACHINE));
            for entry in &entries[1..] {
                assert!(entry["record"].get("callContext").is_none());
                assert!(entry["record"].get("traceId").is_none());
            }
        }

        #[tokio::test]
        async fn receipt_refusal_audits_the_verified_call_before_decoding_the_submission() {
            let signer = signer();
            let (state, sink, access) = with_message_store(&signer).await;
            let signed = signer.sign(&input(), &access, 60).await.unwrap();
            let mut req = request(
                "POST",
                MESSAGE_RECEIPT_PATH,
                bearer(&access),
                Some(&json!({})),
            );
            req.headers_mut()
                .insert(IDEMPOTENCY_KEY_HEADER, "key-1".parse().unwrap());
            req.headers_mut()
                .insert(TXN_TOKEN_HEADER, signed.as_str().parse().unwrap());
            let response = router(state).oneshot(req).await.unwrap();
            let returned = response_trace_id(response.headers()).unwrap();
            expect_problem(response, ProblemCode::RequestUnprocessable).await;
            let entries = sink.entries();
            assert_eq!(entries.len(), 2);
            let record = &entries[0]["record"];
            assert_eq!(record["event"], "notifications.message.receipt-read");
            assert!(record["traceId"] == returned.as_str());
            let client = derive_client_pseudonym(&test_audit_keys(), MACHINE).unwrap();
            assert!(record["callContext"]["clientPseudonym"] == client);
            assert!(entries[1]["record"].get("callContext").is_none());
            assert_eq!(entries[1]["record"]["outcome"], "unresolved");
        }

        #[tokio::test]
        async fn service_calls_preserve_run_and_webhook_facts_without_exposing_the_client() {
            let signer = signer();
            let (app, sink, access) = preview(Some(&signer)).await;
            let run = RunCorrelation {
                id: "run-1".into(),
                step: "notify".into(),
                attempt: 2,
            };
            let inline = "urn:registry:service:notices:function:preview";
            for (service, via, client) in [
                (
                    CallContextService::Schedule {
                        client: MACHINE.into(),
                        caller_role: Some("runner".into()),
                        run: run.clone(),
                        schedule: None,
                    },
                    "schedule",
                    MACHINE,
                ),
                (
                    CallContextService::QueuedWebhook {
                        client: MACHINE.into(),
                        caller_role: Some("runner".into()),
                        run,
                        event_id: "event-1".into(),
                    },
                    "webhook",
                    MACHINE,
                ),
                (
                    CallContextService::InlineWebhook {
                        subject: inline.into(),
                        event_id: "event-1".into(),
                    },
                    "webhook",
                    inline,
                ),
            ] {
                let call = CallContextSigningInput {
                    call: CallContextCall::ServiceFunction {
                        service,
                        function: preview_function(),
                        service_role: Some("sender".into()),
                    },
                    ..input()
                };
                let signed = signer.sign(&call, &access, 60).await.unwrap();
                let response = with_header(&app, &access, TXN_TOKEN_HEADER, signed.as_str()).await;
                assert_eq!(response.status(), StatusCode::OK);
                let entries = sink.entries();
                let context = &entries[entries.len() - 2]["record"]["callContext"];
                let pseudonym = derive_client_pseudonym(&test_audit_keys(), client).unwrap();
                assert!(context["clientPseudonym"] == pseudonym);
                assert!(!context.to_string().contains(client));
                assert_eq!(context["via"], via);
                assert_eq!(context["serviceRole"], "sender");
                if client == inline {
                    assert!(context.get("callerRole").is_none());
                    assert!(context.get("runId").is_none());
                } else {
                    assert_eq!(context["callerRole"], "runner");
                    assert_eq!(context["runId"], "run-1");
                    assert_eq!(context["runStep"], "notify");
                    assert_eq!(context["runAttempt"], 2);
                }
                if via == "webhook" {
                    assert_eq!(context["webhookEventId"], "event-1");
                }
            }
        }

        #[tokio::test]
        async fn startup_refuses_unusable_context_keys() {
            let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
            let (config, _) = fixture(root.path(), Some(&signer()), sender_claims());
            fs::write(root.path().join("secrets/context-jwks"), "document-canary").unwrap();
            let error = startup(&config).await.unwrap_err();
            assert_eq!(error.code(), "notifications.runtime.unreadable-jwks-secret");
            assert_eq!(
                error.pointer(),
                "/authentication/callContext/jwksSource/documentRef"
            );
            assert!(!error.to_string().contains("document-canary"));
        }

        #[tokio::test]
        async fn valid_context_preserves_the_bearer_profile() {
            let signer = signer();
            let (app, _, access) = preview(Some(&signer)).await;
            let valid = signer.sign(&input(), &access, 60).await.unwrap();
            let response = with_header(&app, &access, TXN_TOKEN_HEADER, valid.as_str()).await;
            assert_eq!(response.status(), StatusCode::OK);
            let response = post_json(app, PREVIEW, Some(&access), &sample_request()).await;
            assert_eq!(response.status(), StatusCode::OK);

            let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
            let (config, operator) = fixture(root.path(), Some(&signer), operator_claims());
            let state = state_with(startup(&config).await.unwrap(), true);
            let valid = signer.sign(&input(), &operator, 60).await.unwrap();
            let mut req = request("POST", PREVIEW, bearer(&operator), Some(&sample_request()));
            req.headers_mut()
                .insert(TXN_TOKEN_HEADER, valid.as_str().parse().unwrap());
            let Ok((_, Some(context))) = authenticate(&state, req.headers()).await else {
                panic!("authentication must return the verified context");
            };
            assert_eq!(context.call_id, input().call_id);
            expect_problem(
                router(state).oneshot(req).await.unwrap(),
                ProblemCode::OperationNotAuthorized,
            )
            .await;
        }

        #[tokio::test]
        async fn invalid_call_context_is_refused_after_bearer_verification() {
            let signer = signer();
            let (app, sink, access) = preview(Some(&signer)).await;
            let input = input();
            let other = token(sender_claims());
            expect_problem(
                with_header(&app, &other, TXN_TOKEN_HEADER, "malformed").await,
                ProblemCode::AuthenticationRefused,
            )
            .await;
            let mismatched = signer.sign(&input, &other, 60).await.unwrap();
            let mut wrong_audience = input.clone();
            wrong_audience.audience = "urn:example:other".to_owned();
            let wrong = signer.sign(&wrong_audience, &access, 60).await.unwrap();
            let captured = crate::smtp::tests::Captured::install();
            for context in ["malformed", mismatched.as_str(), wrong.as_str()] {
                let response = with_header(&app, &access, TXN_TOKEN_HEADER, context).await;
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                assert_eq!(problem(response).await.code, "call-context.invalid");
                assert!(sink.entries().is_empty());
            }
            let logs = captured.finish();
            assert!(logs.contains("ath-mismatch"));
            assert!(logs.contains("target-audience-mismatch"));
            assert!(!logs.contains(&access));
            assert!(!logs.contains(mismatched.as_str()));
        }

        #[tokio::test]
        async fn every_authenticated_route_checks_context_before_party_headers_and_handler_work() {
            let signer = signer();
            let (app, sink, access) = preview(Some(&signer)).await;
            let valid = signer.sign(&input(), &access, 60).await.unwrap();
            for (method, path) in [
                ("POST", MESSAGES_PATH),
                ("POST", MESSAGE_RECEIPT_PATH),
                ("POST", MESSAGE_SETTLEMENT_PATH),
                ("GET", "/v1/messages/not-an-id"),
                ("POST", "/v1/messages/not-an-id/cancel"),
                ("POST", PREVIEW),
            ] {
                for (context, status, code) in [
                    ("malformed", StatusCode::BAD_REQUEST, "call-context.invalid"),
                    (
                        valid.as_str(),
                        StatusCode::FORBIDDEN,
                        "acting-for.unsupported",
                    ),
                ] {
                    let mut req = request(method, path, bearer(&access), None);
                    req.headers_mut()
                        .insert(TXN_TOKEN_HEADER, context.parse().unwrap());
                    req.headers_mut()
                        .insert(ACTING_FOR_HEADER, "party-canary".parse().unwrap());
                    let response = app.clone().oneshot(req).await.unwrap();
                    assert_eq!(response.status(), status, "{path}");
                    assert_eq!(problem(response).await.code, code);
                }
            }
            assert!(sink.entries().is_empty());
        }

        #[tokio::test]
        async fn signed_party_without_a_party_header_is_invalid() {
            let signer = signer();
            let (app, sink, access) = preview(Some(&signer)).await;
            let mut input = input();
            input.call = CallContextCall::DirectPageParty {
                person: CallContextPerson {
                    sign_in_issuer: "https://identity.example.test".to_owned(),
                    sign_in: "staff".to_owned(),
                    subject: "person-canary".to_owned(),
                },
                acting_for: ActingForContext {
                    register: "urn:example:register".to_owned(),
                    party: "01234567-89ab-4cde-89ab-0123456789ab".to_owned(),
                },
            };
            let signed = signer.sign(&input, &access, 60).await.unwrap();
            let response = with_header(&app, &access, TXN_TOKEN_HEADER, signed.as_str()).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(problem(response).await.code, "call-context.invalid");
            assert!(sink.entries().is_empty());
        }
    }

    #[tokio::test]
    async fn a_forged_credential_is_challenged() {
        let (app, _) = app();
        let forged = token_signed_with(sender_claims(), b"another-secret-another-secret-another!");
        expect_problem(
            call(app, "GET", "/v1/messages/m-1", Some(&forged)).await,
            ProblemCode::AuthenticationRefused,
        )
        .await;
    }

    #[tokio::test]
    async fn a_credential_for_another_audience_is_challenged() {
        let (app, _) = app();
        let mut claims = sender_claims();
        claims["aud"] = json!("urn:elsewhere");
        expect_problem(
            call(app, "GET", "/v1/messages/m-1", Some(&token(claims))).await,
            ProblemCode::AuthenticationRefused,
        )
        .await;
    }

    #[tokio::test]
    async fn a_client_without_a_profile_or_scope_is_not_authorized() {
        let (app, _) = app();
        let mut unprofiled = sender_claims();
        unprofiled["azp"] = json!(UNPROFILED_CLIENT);
        expect_problem(
            call(
                app.clone(),
                "GET",
                "/v1/messages/m-1",
                Some(&token(unprofiled)),
            )
            .await,
            ProblemCode::ProfileNotAuthorized,
        )
        .await;
        let mut no_scope = sender_claims();
        no_scope["registry_scopes"] = json!("notifications:read");
        expect_problem(
            call(
                app.clone(),
                "GET",
                "/v1/messages/m-1",
                Some(&token(no_scope)),
            )
            .await,
            ProblemCode::ProfileNotAuthorized,
        )
        .await;
        let mut wrong_kind = sender_claims();
        wrong_kind["registry_actor_kind"] = json!("agent");
        expect_problem(
            call(app, "GET", "/v1/messages/m-1", Some(&token(wrong_kind))).await,
            ProblemCode::ProfileNotAuthorized,
        )
        .await;
    }

    #[tokio::test]
    async fn a_key_endpoint_outage_answers_unavailable_with_retry_after() {
        let issuer_keys = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks.json"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&issuer_keys)
            .await;
        let during_outage = authenticator_over(Arc::new(JwksFetcher::new_with_fetch_url_policy(
            format!("{}/jwks.json", issuer_keys.uri()),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )));
        let app = router(state_with(during_outage, true));
        let headers = expect_problem(
            call(
                app,
                "GET",
                "/v1/messages/m-1",
                Some(&token(sender_claims())),
            )
            .await,
            ProblemCode::ServiceUnavailable,
        )
        .await;
        assert_eq!(headers.get(RETRY_AFTER).unwrap(), "5");
        assert!(headers.get(WWW_AUTHENTICATE).is_none());
    }

    #[tokio::test]
    async fn an_authenticated_caller_is_told_an_unknown_message_is_not_visible() {
        let (app, _) = app();
        for claims in [sender_claims(), operator_claims()] {
            expect_problem(
                call(app.clone(), "GET", "/v1/messages/m-1", Some(&token(claims))).await,
                ProblemCode::MessageNotVisible,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn unknown_routes_and_methods_answer_as_problems() {
        let (app, _) = app();
        expect_problem(
            call(app.clone(), "GET", "/v1/unknown", None).await,
            ProblemCode::RequestNotFound,
        )
        .await;
        expect_problem(
            call(app, "POST", HEALTH_PATH, None).await,
            ProblemCode::RequestMethodNotAllowed,
        )
        .await;
    }

    #[tokio::test]
    async fn a_preview_answers_the_bytes_the_cli_prints_and_journals_metadata_only() {
        let (app, sink) = preview_app();
        let response = post_json(
            app,
            PREVIEW,
            Some(&token(sender_claims())),
            &sample_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();

        let request: TemplatePreviewRequest = serde_json::from_value(sample_request()).unwrap();
        let expected = starter_package()
            .preview("appointment-reminder", "1", &request)
            .unwrap();
        assert_eq!(body.as_ref(), preview_json(&expected).unwrap().as_slice());
        let answered: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(answered["channel"], "email");
        assert!(answered["parts"]["subject"]
            .as_str()
            .unwrap()
            .contains("01/10/2026"));
        assert!(answered["parts"]["html"]
            .as_str()
            .unwrap()
            .contains("Ada Lovelace"));

        let records = journal(&sink);
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record["event"], TEMPLATE_PREVIEWED_EVENT);
        assert_eq!(record["accessProfile"], "case-notices");
        assert_eq!(record["outcome"], "rendered");
        assert_eq!(
            record["template"],
            json!({"id": "appointment-reminder", "version": "1", "locale": "fr"})
        );
        assert!(record.get("problem").is_none());
        let written = record.to_string();
        for leaked in [
            "Ada Lovelace",
            "Central Registry Office",
            "2026-10-01",
            "subject-1",
            "case-system",
        ] {
            assert!(
                !written.contains(leaked),
                "{leaked} reached the journal: {written}"
            );
        }
    }

    #[tokio::test]
    async fn a_preview_requires_a_credential_and_journals_nothing_without_one() {
        let (app, sink) = preview_app();
        let headers = expect_problem(
            post_json(app.clone(), PREVIEW, None, &sample_request()).await,
            ProblemCode::AuthenticationRefused,
        )
        .await;
        assert_eq!(headers.get(WWW_AUTHENTICATE).unwrap(), "Bearer");
        expect_problem(
            post(
                app.clone(),
                PREVIEW,
                None,
                Some("application/json"),
                body_poll_canary(),
            )
            .await,
            ProblemCode::AuthenticationRefused,
        )
        .await;
        let forged = token_signed_with(sender_claims(), b"another-secret-another-secret-another!");
        expect_problem(
            post_json(app.clone(), PREVIEW, Some(&forged), &sample_request()).await,
            ProblemCode::AuthenticationRefused,
        )
        .await;
        let mut unprofiled = sender_claims();
        unprofiled["azp"] = json!(UNPROFILED_CLIENT);
        expect_problem(
            post_json(app, PREVIEW, Some(&token(unprofiled)), &sample_request()).await,
            ProblemCode::ProfileNotAuthorized,
        )
        .await;
        assert!(journal(&sink).is_empty());
    }

    #[tokio::test]
    async fn a_preview_outside_the_callers_profile_is_refused_and_journaled() {
        let (app, sink) = preview_app();
        // An operator resolves to a profile but does not send.
        expect_problem(
            post_json(
                app.clone(),
                PREVIEW,
                Some(&token(operator_claims())),
                &sample_request(),
            )
            .await,
            ProblemCode::OperationNotAuthorized,
        )
        .await;
        // The package ships this template, but the sender's profile does not
        // list it.
        expect_problem(
            post_json(
                app.clone(),
                "/v1/templates/appointment-reminder-sms/versions/1/preview",
                Some(&token(sender_claims())),
                &json!({"locale": "en", "data": {}}),
            )
            .await,
            ProblemCode::ProfileNotAuthorized,
        )
        .await;
        // A template the package does not ship is refused on the profile
        // before its existence is consulted.
        expect_problem(
            post_json(
                app,
                "/v1/templates/unshipped/versions/1/preview",
                Some(&token(sender_claims())),
                &sample_request(),
            )
            .await,
            ProblemCode::ProfileNotAuthorized,
        )
        .await;
        let records = journal(&sink);
        assert_eq!(records.len(), 3);
        assert_eq!(records[0]["accessProfile"], "operations");
        assert_eq!(records[0]["problem"], "operation.not-authorized");
        assert_eq!(
            records[1]["template"],
            json!({"id": "appointment-reminder-sms", "version": "1", "locale": "en"})
        );
        assert_eq!(records[1]["problem"], "profile.not-authorized");
        assert!(records[2].get("template").is_none(), "{}", records[2]);
    }

    #[tokio::test]
    async fn a_preview_refuses_each_malformed_request_with_its_problem() {
        let (app, sink) = preview_app();
        let sender = token(sender_claims());
        let cases: Vec<(&str, Option<&str>, Vec<u8>, ProblemCode)> = vec![
            (
                PREVIEW,
                None,
                b"{}".to_vec(),
                ProblemCode::RequestUnsupportedMediaType,
            ),
            (
                PREVIEW,
                Some("text/plain"),
                b"{}".to_vec(),
                ProblemCode::RequestUnsupportedMediaType,
            ),
            (
                PREVIEW,
                Some("application/json"),
                b"{".to_vec(),
                ProblemCode::RequestInvalid,
            ),
            (
                PREVIEW,
                Some("application/json"),
                br#"{"locale": "fr", "locale": "fr", "data": {"name": "Ada Lovelace", "day": "2026-10-01", "office": "Central Registry Office"}}"#.to_vec(),
                ProblemCode::RequestInvalid,
            ),
            (
                PREVIEW,
                Some("application/json"),
                br#"{"locale": "fr", "data": {"name": "Ada Lovelace", "name": "Ada Lovelace", "day": "2026-10-01", "office": "Central Registry Office"}}"#.to_vec(),
                ProblemCode::RequestInvalid,
            ),
            (
                PREVIEW,
                Some("application/json"),
                br#"{"locale": "en"}"#.to_vec(),
                ProblemCode::RequestUnprocessable,
            ),
            (
                PREVIEW,
                Some("application/json"),
                b"[]".to_vec(),
                ProblemCode::RequestUnprocessable,
            ),
            (
                PREVIEW,
                Some("application/json; charset=utf-8"),
                br#"{"locale": "en", "data": {}, "extra": 1}"#.to_vec(),
                ProblemCode::RequestUnprocessable,
            ),
            (
                "/v1/templates/appointment-reminder/versions/2/preview",
                Some("application/json"),
                serde_json::to_vec(&sample_request()).unwrap(),
                ProblemCode::TemplateNotFound,
            ),
            (
                PREVIEW,
                Some("application/json"),
                br#"{"locale": "de", "data": {"name": "A", "day": "2026-10-01", "office": "B"}}"#
                    .to_vec(),
                ProblemCode::TemplateLocaleUnavailable,
            ),
            (
                PREVIEW,
                Some("application/json"),
                br#"{"locale": "en", "data": {"name": "A"}}"#.to_vec(),
                ProblemCode::TemplateDataInvalid,
            ),
        ];
        for (uri, content_type, body, expected) in cases {
            assert!(
                declared("previewTemplate").contains(&expected),
                "{expected:?}"
            );
            expect_problem(
                post(app.clone(), uri, Some(&sender), content_type, body).await,
                expected,
            )
            .await;
        }
        let records = journal(&sink);
        assert_eq!(records.len(), 11);
        // The undeclared locale is not written; the declared template is.
        assert_eq!(
            records[9]["template"],
            json!({"id": "appointment-reminder", "version": "1"})
        );
        assert_eq!(records[9]["problem"], "template.locale-unavailable");
        assert!(records[8].get("template").is_none());
        for record in &records {
            assert_eq!(record["outcome"], "refused");
        }
    }

    #[tokio::test]
    async fn a_preview_the_journal_cannot_record_is_not_answered() {
        let (app, sink) = preview_app();
        sink.refuse.store(true, std::sync::atomic::Ordering::SeqCst);
        let headers = expect_problem(
            post_json(
                app,
                PREVIEW,
                Some(&token(sender_claims())),
                &sample_request(),
            )
            .await,
            ProblemCode::ServiceUnavailable,
        )
        .await;
        assert_eq!(headers.get(RETRY_AFTER).unwrap(), "5");
    }

    #[tokio::test]
    async fn a_preview_terminal_audit_refusal_returns_no_preview_bytes() {
        let (app, sink) = preview_app();
        sink.refuse_after(1);
        let headers = expect_problem(
            post_json(
                app,
                PREVIEW,
                Some(&token(sender_claims())),
                &sample_request(),
            )
            .await,
            ProblemCode::ServiceUnavailable,
        )
        .await;
        assert_eq!(headers.get(RETRY_AFTER).unwrap(), "5");
        let entries = sink.entries();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(
            entries[0]["record"]["event"],
            "notifications.template.preview.requested"
        );
    }

    #[tokio::test]
    async fn a_preview_request_record_names_only_a_template_the_package_ships() {
        let (app, sink) = preview_app();
        let sender = token(sender_claims());
        expect_problem(
            post_json(
                app.clone(),
                "/v1/templates/canary-template/versions/canary-version/preview",
                Some(&sender),
                &sample_request(),
            )
            .await,
            ProblemCode::ProfileNotAuthorized,
        )
        .await;
        expect_problem(
            post_json(
                app.clone(),
                "/v1/templates/appointment-reminder/versions/canary-version/preview",
                Some(&sender),
                &sample_request(),
            )
            .await,
            ProblemCode::TemplateNotFound,
        )
        .await;
        // The package ships this version, so both phases name it, even for a
        // caller the role check then refuses.
        expect_problem(
            post_json(
                app,
                PREVIEW,
                Some(&token(operator_claims())),
                &sample_request(),
            )
            .await,
            ProblemCode::OperationNotAuthorized,
        )
        .await;
        let requests: Vec<serde_json::Value> = sink
            .entries()
            .into_iter()
            .filter(|entry| entry["phase"] == "request")
            .map(|entry| entry["record"].clone())
            .collect();
        assert_eq!(requests.len(), 3);
        for record in &requests[..2] {
            assert!(record.get("templateId").is_none(), "{record}");
            assert!(record.get("templateVersion").is_none(), "{record}");
        }
        assert_eq!(requests[2]["templateId"], "appointment-reminder");
        assert_eq!(requests[2]["templateVersion"], "1");
        let written = serde_json::to_string(&sink.entries()).unwrap();
        assert!(!written.contains("canary"), "{written}");
    }

    #[tokio::test]
    async fn an_oversized_body_is_journaled_as_a_refusal_with_its_problem() {
        let (app, sink) = preview_app();
        let sender = token(sender_claims());
        expect_problem(
            submit(
                app.clone(),
                &sender,
                Some("key-1"),
                Some("application/json"),
                body_poll_canary(),
            )
            .await,
            ProblemCode::RequestBodyTooLarge,
        )
        .await;
        expect_problem(
            post(
                app,
                PREVIEW,
                Some(&sender),
                Some("application/json"),
                body_poll_canary(),
            )
            .await,
            ProblemCode::RequestBodyTooLarge,
        )
        .await;
        let records = journal(&sink);
        assert_eq!(records.len(), 2, "{records:?}");
        assert_eq!(records[0]["event"], MESSAGE_REFUSED_EVENT);
        assert_eq!(
            records[0]["problem"],
            ProblemCode::RequestBodyTooLarge.code()
        );
        assert_eq!(records[1]["event"], TEMPLATE_PREVIEWED_EVENT);
        assert_eq!(records[1]["outcome"], "refused");
        assert_eq!(
            records[1]["problem"],
            ProblemCode::RequestBodyTooLarge.code()
        );
    }

    /// The problems `operation_id` declares in the published contract.
    fn declared(operation_id: &str) -> &'static [ProblemCode] {
        OPERATIONS
            .iter()
            .find(|operation| operation.operation_id == operation_id)
            .expect("a catalogued operation")
            .problems
    }

    #[tokio::test]
    async fn a_preview_whose_rendered_part_is_too_large_is_refused_as_declared() {
        let root = tempfile::tempdir().unwrap();
        crate::package::tests::copy_starter(root.path());
        std::fs::write(
            root.path()
                .join("templates/appointment-reminder/1/en/subject.j2"),
            "{{ name }}{{ name }}{{ name }}",
        )
        .unwrap();
        let (_, journal_handle) = memory_journal();
        let mut state = state_over(authenticator(), true, journal_handle);
        state.package = Arc::new(crate::package::load_project(root.path()).unwrap().package);
        let body = json!({
            "locale": "en",
            "data": {"name": "x".repeat(200), "day": "2026-10-01", "office": "B"}
        });
        expect_problem(
            post_json(router(state), PREVIEW, Some(&token(sender_claims())), &body).await,
            ProblemCode::ContentTooLarge,
        )
        .await;
        assert!(declared("previewTemplate").contains(&ProblemCode::ContentTooLarge));
    }

    #[tokio::test]
    async fn an_undecodable_message_identifier_is_not_visible_after_authentication() {
        let (app, _) = app();
        let sender = token(sender_claims());
        for (method, uri, operation_id) in [
            ("GET", "/v1/messages/%FF", "getMessage"),
            ("POST", "/v1/messages/%FF/cancel", "cancelMessage"),
        ] {
            expect_problem(
                call(app.clone(), method, uri, Some(&sender)).await,
                ProblemCode::MessageNotVisible,
            )
            .await;
            expect_problem(
                call(app.clone(), method, uri, None).await,
                ProblemCode::AuthenticationRefused,
            )
            .await;
            assert!(declared(operation_id).contains(&ProblemCode::MessageNotVisible));
        }
    }

    #[tokio::test]
    async fn an_undecodable_template_path_is_refused_after_authentication() {
        let (app, _) = app();
        let uri = "/v1/templates/%FF/versions/1/preview";
        // Like any template the package does not ship, it is refused on the
        // caller's profile.
        expect_problem(
            post_json(
                app.clone(),
                uri,
                Some(&token(sender_claims())),
                &sample_request(),
            )
            .await,
            ProblemCode::ProfileNotAuthorized,
        )
        .await;
        expect_problem(
            post_json(app, uri, None, &sample_request()).await,
            ProblemCode::AuthenticationRefused,
        )
        .await;
        assert!(declared("previewTemplate").contains(&ProblemCode::ProfileNotAuthorized));
    }

    fn submission() -> serde_json::Value {
        json!({
            "senderProfile": "transactional",
            "to": {"email": "ada@example.org"},
            "template": {"id": "appointment-reminder", "version": "1"},
            "locale": "en",
            "data": {"name": "Ada Lovelace", "day": "2026-10-01", "office": "Central Registry Office"},
            "correlationId": "case-42"
        })
    }

    async fn submit(
        app: Router,
        bearer: &str,
        key: Option<&str>,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Response {
        let mut request = Request::builder()
            .method("POST")
            .uri(MESSAGES_PATH)
            .header(AUTHORIZATION, format!("Bearer {bearer}"));
        if let Some(key) = key {
            request = request.header(IDEMPOTENCY_KEY_HEADER, key);
        }
        if let Some(content_type) = content_type {
            request = request.header(CONTENT_TYPE, content_type);
        }
        app.oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap()
    }

    async fn submit_json(app: Router, bearer: &str, body: &serde_json::Value) -> Response {
        submit(
            app,
            bearer,
            Some("key-1"),
            Some("application/json"),
            serde_json::to_vec(body).unwrap(),
        )
        .await
    }

    /// No refusal record may carry what the caller wrote in the body.
    fn assert_no_submission_values(records: &[serde_json::Value]) {
        let written = serde_json::to_string(records).unwrap();
        for leaked in [
            "ada@example.org",
            "Ada Lovelace",
            "Central Registry Office",
            "case-42",
            "case-system-principal",
            "operator-1",
        ] {
            assert!(
                !written.contains(leaked),
                "{leaked} reached the journal: {written}"
            );
        }
    }

    #[tokio::test]
    async fn a_submission_authentication_refusal_does_not_poll_the_body() {
        let (app, sink) = preview_app();
        let request = Request::builder()
            .method("POST")
            .uri(MESSAGES_PATH)
            .header(IDEMPOTENCY_KEY_HEADER, "key-1")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body_poll_canary()))
            .unwrap();
        let headers = expect_problem(
            app.oneshot(request).await.unwrap(),
            ProblemCode::AuthenticationRefused,
        )
        .await;
        assert_eq!(headers.get(WWW_AUTHENTICATE).unwrap(), "Bearer");
        assert!(journal(&sink).is_empty());
    }

    #[tokio::test]
    async fn a_caller_past_its_profile_rate_is_refused_with_the_wait_needed() {
        let (sink, journal_handle) = memory_journal();
        let mut state = state_over(authenticator(), true, journal_handle);
        state.limits = Arc::new(CallerLimits::new(state.package.access_profiles()).unwrap());
        let metrics = Arc::clone(&state.metrics);
        let app = router(state);
        let sender = token(sender_claims());
        // The starter's `case-notices` profile admits a burst of ten; the
        // runtime here has no message store, so each admitted submission
        // is answered as unavailable after its rate was charged.
        for _ in 0..10 {
            expect_problem(
                submit_json(app.clone(), &sender, &submission()).await,
                ProblemCode::ServiceUnavailable,
            )
            .await;
        }
        // The rate refusal is decided without polling this over-limit body.
        // Before delayed collection, Axum extracted it first and answered 413.
        let headers = expect_problem(
            submit(
                app.clone(),
                &sender,
                Some("key-1"),
                Some("application/json"),
                body_poll_canary(),
            )
            .await,
            ProblemCode::RateLimitExceeded,
        )
        .await;
        assert_eq!(headers.get(RETRY_AFTER).unwrap(), "1");
        // The operator's own profile has its own budget, and the role
        // refusal comes before the rate is charged.
        expect_problem(
            submit_json(app, &token(operator_claims()), &submission()).await,
            ProblemCode::OperationNotAuthorized,
        )
        .await;
        let records = journal(&sink);
        let refused = records
            .iter()
            .find(|record| record["problem"] == "rate-limit.exceeded")
            .expect("the rate refusal is journaled");
        assert_eq!(refused["event"], MESSAGE_REFUSED_EVENT);
        assert_eq!(refused["accessProfile"], "case-notices");
        assert_no_submission_values(&records);
        let text = metrics.render(None);
        assert!(
            text.contains("notifications_limit_refusals_total{limit=\"rate\"} 1\n"),
            "{text}"
        );
        assert!(text.contains("notifications_limit_refusals_total{limit=\"daily\"} 0\n"));
    }

    #[test]
    fn retry_after_rounds_up_to_whole_seconds() {
        use std::time::Duration;
        assert_eq!(retry_after_seconds(Duration::ZERO), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_seconds(Duration::from_secs(1)), 1);
        assert_eq!(retry_after_seconds(Duration::from_millis(1_001)), 2);
        assert_eq!(retry_after_seconds(Duration::from_secs(3_600)), 3_600);
    }

    #[tokio::test]
    async fn only_the_sender_role_submits_and_only_through_what_its_profile_lists() {
        let (app, sink) = preview_app();
        let sender = token(sender_claims());
        expect_problem(
            submit_json(app.clone(), &token(operator_claims()), &submission()).await,
            ProblemCode::OperationNotAuthorized,
        )
        .await;
        let mut unlisted_profile = submission();
        unlisted_profile["senderProfile"] = json!("another-program");
        let mut unlisted_template = submission();
        unlisted_template["template"] = json!({"id": "unshipped", "version": "1"});
        let direct = json!({
            "senderProfile": "transactional",
            "to": {"email": "ada@example.org"},
            "content": {"subject": "Hello", "text": "Ada Lovelace"}
        });
        for body in [unlisted_profile, unlisted_template, direct] {
            expect_problem(
                submit_json(app.clone(), &sender, &body).await,
                ProblemCode::ProfileNotAuthorized,
            )
            .await;
        }
        let records = journal(&sink);
        assert_eq!(records.len(), 4);
        assert_eq!(records[0]["event"], MESSAGE_REFUSED_EVENT);
        assert_eq!(records[0]["accessProfile"], "operations");
        assert_eq!(records[0]["problem"], "operation.not-authorized");
        for record in &records[1..] {
            assert_eq!(record["accessProfile"], "case-notices");
            assert_eq!(record["problem"], "profile.not-authorized");
        }
        assert_no_submission_values(&records);
    }

    /// The idempotency key, the media type, the body, and the expected
    /// refusal of one malformed submission.
    type SubmissionCase<'a> = (Option<&'a str>, Option<&'a str>, Vec<u8>, ProblemCode);

    #[tokio::test]
    async fn a_submission_body_is_closed_and_needs_an_idempotency_key() {
        let (app, sink) = preview_app();
        let sender = token(sender_claims());
        let body = serde_json::to_vec(&submission()).unwrap();
        let mut provider_chosen = submission();
        provider_chosen["provider"] = json!("https://attacker.example");
        let mut credential_chosen = submission();
        credential_chosen["to"]["passwordRef"] = json!("secret:env/SMTP");
        let mut wrong_channel = submission();
        wrong_channel["to"] = json!({"phone": "+15551234567"});
        let mut bad_instant = submission();
        bad_instant["expiresAt"] = json!("tomorrow");
        let long_key = "k".repeat(257);
        let cases: Vec<SubmissionCase<'_>> = vec![
            (
                None,
                Some("application/json"),
                body.clone(),
                ProblemCode::IdempotencyKeyInvalid,
            ),
            (
                Some(""),
                Some("application/json"),
                body.clone(),
                ProblemCode::IdempotencyKeyInvalid,
            ),
            (
                Some("has space"),
                Some("application/json"),
                body.clone(),
                ProblemCode::IdempotencyKeyInvalid,
            ),
            (
                Some(&long_key),
                Some("application/json"),
                body.clone(),
                ProblemCode::IdempotencyKeyInvalid,
            ),
            (
                Some("key-1"),
                Some("text/plain"),
                body,
                ProblemCode::RequestUnsupportedMediaType,
            ),
            (
                Some("key-1"),
                None,
                b"{}".to_vec(),
                ProblemCode::RequestUnsupportedMediaType,
            ),
            (
                Some("key-1"),
                Some("application/json"),
                b"{".to_vec(),
                ProblemCode::RequestInvalid,
            ),
            (
                Some("key-1"),
                Some("application/json"),
                br#"{"a": 1, "a": 2}"#.to_vec(),
                ProblemCode::RequestInvalid,
            ),
            (
                Some("key-1"),
                Some("application/json"),
                b"[]".to_vec(),
                ProblemCode::RequestUnprocessable,
            ),
            (
                Some("key-1"),
                Some("application/json"),
                serde_json::to_vec(&provider_chosen).unwrap(),
                ProblemCode::RequestUnprocessable,
            ),
            (
                Some("key-1"),
                Some("application/json"),
                serde_json::to_vec(&credential_chosen).unwrap(),
                ProblemCode::RequestUnprocessable,
            ),
            (
                Some("key-1"),
                Some("application/json"),
                serde_json::to_vec(&wrong_channel).unwrap(),
                ProblemCode::RequestUnprocessable,
            ),
            (
                Some("key-1"),
                Some("application/json"),
                serde_json::to_vec(&bad_instant).unwrap(),
                ProblemCode::RequestUnprocessable,
            ),
        ];
        let count = cases.len();
        for (key, content_type, body, expected) in cases {
            assert!(
                declared("submitMessage").contains(&expected),
                "{expected:?}"
            );
            expect_problem(
                submit(app.clone(), &sender, key, content_type, body).await,
                expected,
            )
            .await;
        }
        let records = journal(&sink);
        assert_eq!(records.len(), count);
        assert_no_submission_values(&records);
    }

    #[tokio::test]
    async fn an_unavailable_submission_has_an_unfinished_audit_fate() {
        let (sink, audit) = memory_journal();
        let audit_wait = audit.clone();
        let app = router(state_over(authenticator(), true, audit));
        let headers = expect_problem(
            submit_json(app, &token(sender_claims()), &submission()).await,
            ProblemCode::ServiceUnavailable,
        )
        .await;
        assert_eq!(headers.get(RETRY_AFTER).unwrap(), "5");
        audit_wait.wait_for_detached_entries();
        let records = journal(&sink);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["event"], "notifications.message.requested");
        assert_eq!(records[0]["outcome"], "unfinished");
        assert!(records[0].get("problem").is_none());
        assert_no_submission_values(&records);
    }

    #[tokio::test]
    async fn a_submission_the_journal_cannot_record_is_not_answered() {
        let (app, sink) = preview_app();
        sink.refuse.store(true, std::sync::atomic::Ordering::SeqCst);
        expect_problem(
            submit_json(app, &token(operator_claims()), &submission()).await,
            ProblemCode::ServiceUnavailable,
        )
        .await;
    }

    #[tokio::test]
    async fn a_message_route_reaches_the_store_only_for_an_identifier_a_message_can_carry() {
        let (app, _) = app();
        let sender = token(sender_claims());
        for (method, uri) in [
            ("GET", "/v1/messages/m-1"),
            ("POST", "/v1/messages/m-1/cancel"),
        ] {
            expect_problem(
                call(app.clone(), method, uri, Some(&sender)).await,
                ProblemCode::MessageNotVisible,
            )
            .await;
        }
        let id = uuid::Uuid::new_v4();
        for (method, uri) in [
            ("GET", format!("/v1/messages/{id}")),
            ("POST", format!("/v1/messages/{id}/cancel")),
        ] {
            expect_problem(
                call(app.clone(), method, &uri, Some(&sender)).await,
                ProblemCode::ServiceUnavailable,
            )
            .await;
        }
        expect_problem(
            call(app, "POST", "/v1/messages/m-1/cancel", None).await,
            ProblemCode::AuthenticationRefused,
        )
        .await;
    }

    const CALLBACK_TOKEN: &[u8] = b"callback-token-4f1b90";
    const CALLBACK_SECRET: &[u8] = b"callback-secret-8a3c55";

    /// A router whose `sms-gateway` receives callbacks through `verifier`,
    /// with no message store.
    fn callback_app(verifier: serde_json::Value) -> (Router, Arc<Metrics>) {
        let state = callback_state(verifier);
        let metrics = Arc::clone(&state.metrics);
        (router(state), metrics)
    }

    fn callback_state(verifier: serde_json::Value) -> HttpState {
        let mut state = state_with(authenticator(), true);
        state.callbacks = Arc::new(crate::providers::tests::callback_receivers(
            verifier,
            &[
                ("callback-token", CALLBACK_TOKEN),
                ("callback-secret", CALLBACK_SECRET),
            ],
        ));
        state
    }

    fn path_token_verifier() -> serde_json::Value {
        json!({"type": "path-token", "tokenRef": "secret:file/callback-token"})
    }

    fn body_verifier() -> serde_json::Value {
        json!({
            "type": "hmac-sha256-body",
            "header": "x-gateway-signature",
            "encoding": "hex",
            "secretRef": "secret:file/callback-secret"
        })
    }

    fn callbacks_counted(metrics: &Metrics, outcome: &str, count: u64) {
        let text = metrics.render(None);
        assert!(
            text.contains(&format!(
                "notifications_provider_callbacks_total{{outcome=\"{outcome}\"}} {count}\n"
            )),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_callback_for_a_provider_that_receives_none_is_unverified() {
        let (app, metrics) = callback_app(path_token_verifier());
        for uri in [
            "/v1/provider-callbacks/mail-relay",
            "/v1/provider-callbacks/no-such-provider",
            "/v1/provider-callbacks/no-such-provider/callback-token-4f1b90",
        ] {
            let headers = expect_problem(
                post(
                    app.clone(),
                    uri,
                    None,
                    Some("application/json"),
                    b"{}".to_vec(),
                )
                .await,
                ProblemCode::CallbackUnverified,
            )
            .await;
            assert!(headers.get(WWW_AUTHENTICATE).is_none());
        }
        callbacks_counted(&metrics, "unverified", 3);
    }

    #[tokio::test]
    async fn a_path_token_callback_verifies_only_on_the_token_route_with_its_token() {
        let (app, metrics) = callback_app(path_token_verifier());
        for uri in [
            "/v1/provider-callbacks/sms-gateway",
            "/v1/provider-callbacks/sms-gateway/callback-token-000000",
            "/v1/provider-callbacks/sms-gateway/callback-token-4f1b9",
        ] {
            expect_problem(
                post(
                    app.clone(),
                    uri,
                    None,
                    Some("application/json"),
                    b"{}".to_vec(),
                )
                .await,
                ProblemCode::CallbackUnverified,
            )
            .await;
        }
        callbacks_counted(&metrics, "unverified", 3);
        // The token verifies; with no store the callback cannot be recorded,
        // so the provider is told to retry.
        expect_problem(
            post(
                app,
                "/v1/provider-callbacks/sms-gateway/callback-token-4f1b90",
                None,
                Some("application/json"),
                b"{}".to_vec(),
            )
            .await,
            ProblemCode::ServiceUnavailable,
        )
        .await;
        callbacks_counted(&metrics, "unavailable", 1);
        let text = metrics.render(None);
        assert!(!text.contains("callback-token-4f1b90"), "{text}");
        assert!(text.contains("route=\"/v1/provider-callbacks/{provider_id}/{token}\""));
    }

    #[tokio::test]
    async fn a_body_signed_callback_refuses_a_token_route_and_a_forged_signature() {
        let (app, metrics) = callback_app(body_verifier());
        expect_problem(
            post(
                app.clone(),
                "/v1/provider-callbacks/sms-gateway/anything",
                None,
                Some("application/json"),
                b"{}".to_vec(),
            )
            .await,
            ProblemCode::CallbackUnverified,
        )
        .await;
        let body = br#"{"id":"gw-1","status":"delivered"}"#.to_vec();
        let forged = Request::builder()
            .method("POST")
            .uri("/v1/provider-callbacks/sms-gateway")
            .header(CONTENT_TYPE, "application/json")
            .header("x-gateway-signature", "00".repeat(32))
            .body(Body::from(body))
            .unwrap();
        expect_problem(
            app.oneshot(forged).await.unwrap(),
            ProblemCode::CallbackUnverified,
        )
        .await;
        callbacks_counted(&metrics, "unverified", 2);
    }

    #[tokio::test]
    async fn callbacks_past_the_rate_are_refused_before_they_are_verified() {
        let mut state = callback_state(path_token_verifier());
        state.callback_limits = Arc::new(CallbackLimits::new(60, 2).unwrap());
        let metrics = Arc::clone(&state.metrics);
        let app = router(state);
        for _ in 0..2 {
            expect_problem(
                post(
                    app.clone(),
                    "/v1/provider-callbacks/sms-gateway/callback-token-000000",
                    None,
                    Some("application/json"),
                    b"{}".to_vec(),
                )
                .await,
                ProblemCode::CallbackUnverified,
            )
            .await;
        }
        // The provider's budget is spent, so even its own token is refused
        // before it is checked, and the provider is told how long to wait.
        // The rate refusal is decided without polling this over-limit body.
        // Before delayed collection, Axum extracted it first and answered 413.
        let headers = expect_problem(
            post(
                app.clone(),
                "/v1/provider-callbacks/sms-gateway/callback-token-4f1b90",
                None,
                Some("application/json"),
                body_poll_canary(),
            )
            .await,
            ProblemCode::RateLimitExceeded,
        )
        .await;
        assert_eq!(headers.get(RETRY_AFTER).unwrap(), "1");
        callbacks_counted(&metrics, "unverified", 2);
        callbacks_counted(&metrics, "unavailable", 0);

        // Paths naming no receiving provider share one budget of their own
        // and are refused alike, so the refusal names no provider either.
        for uri in [
            "/v1/provider-callbacks/no-such-provider",
            "/v1/provider-callbacks/another-one/callback-token-4f1b90",
        ] {
            expect_problem(
                post(
                    app.clone(),
                    uri,
                    None,
                    Some("application/json"),
                    b"{}".to_vec(),
                )
                .await,
                ProblemCode::CallbackUnverified,
            )
            .await;
        }
        let headers = expect_problem(
            post(
                app,
                "/v1/provider-callbacks/mail-relay",
                None,
                Some("application/json"),
                b"{}".to_vec(),
            )
            .await,
            ProblemCode::RateLimitExceeded,
        )
        .await;
        assert_eq!(headers.get(RETRY_AFTER).unwrap(), "1");
        callbacks_counted(&metrics, "unverified", 4);
        let text = metrics.render(None);
        assert!(
            text.contains("notifications_limit_refusals_total{limit=\"callback\"} 2\n"),
            "{text}"
        );
        assert!(text.contains("notifications_limit_refusals_total{limit=\"rate\"} 0\n"));
    }

    #[tokio::test]
    async fn a_callback_body_over_the_edge_limit_is_refused() {
        let (app, _) = callback_app(path_token_verifier());
        expect_problem(
            post(
                app,
                "/v1/provider-callbacks/sms-gateway/callback-token-4f1b90",
                None,
                Some("application/json"),
                body_poll_canary(),
            )
            .await,
            ProblemCode::RequestBodyTooLarge,
        )
        .await;
    }

    /// One refusal answer reduced to what a caller can observe: the status,
    /// the headers that carry a decision, and the body without its per-request
    /// `traceId`.
    async fn answer_snapshot(name: &str, response: Response) -> serde_json::Value {
        let status = response.status().as_u16();
        let header = |response: &Response, name: &str| {
            response
                .headers()
                .get(name)
                .map(|value| value.to_str().unwrap().to_owned())
        };
        let headers = json!({
            "content-type": header(&response, "content-type"),
            "www-authenticate": header(&response, "www-authenticate"),
            "retry-after": header(&response, "retry-after"),
            "cache-control": header(&response, "cache-control"),
        });
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let mut body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(body["traceId"].is_string(), "{name}: {body}");
        body.as_object_mut().unwrap().remove("traceId");
        json!({"name": name, "status": status, "headers": headers, "body": body})
    }

    /// Every authentication, authorization, visibility and rate refusal the
    /// HTTP surface answers without a database.
    async fn refusal_snapshots() -> Vec<serde_json::Value> {
        let mut snapshots = Vec::new();
        let (app, _) = app();
        let message = "/v1/messages/0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";
        snapshots.push(
            answer_snapshot(
                "no credential",
                call(app.clone(), "GET", message, None).await,
            )
            .await,
        );
        let basic = Request::builder()
            .uri(message)
            .header(AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .body(Body::empty())
            .unwrap();
        snapshots.push(
            answer_snapshot(
                "not the bearer scheme",
                app.clone().oneshot(basic).await.unwrap(),
            )
            .await,
        );
        snapshots.push(
            answer_snapshot(
                "not a compact token",
                call(app.clone(), "GET", message, Some("not-a-jwt")).await,
            )
            .await,
        );
        let forged = token_signed_with(sender_claims(), b"another-secret-another-secret-another!");
        snapshots.push(
            answer_snapshot(
                "forged signature",
                call(app.clone(), "GET", message, Some(&forged)).await,
            )
            .await,
        );
        let mut claims = sender_claims();
        claims["aud"] = json!("urn:elsewhere");
        snapshots.push(
            answer_snapshot(
                "other audience",
                call(app.clone(), "GET", message, Some(&token(claims))).await,
            )
            .await,
        );
        let mut claims = sender_claims();
        claims["azp"] = json!("unrelated-app");
        snapshots.push(
            answer_snapshot(
                "client the verifier does not admit",
                call(app.clone(), "GET", message, Some(&token(claims))).await,
            )
            .await,
        );
        let mut claims = sender_claims();
        claims["azp"] = json!(UNPROFILED_CLIENT);
        snapshots.push(
            answer_snapshot(
                "client with no access profile",
                call(app.clone(), "GET", message, Some(&token(claims))).await,
            )
            .await,
        );
        let mut claims = sender_claims();
        claims["registry_scopes"] = json!("notifications:read");
        snapshots.push(
            answer_snapshot(
                "scope the profile requires is missing",
                call(app.clone(), "GET", message, Some(&token(claims))).await,
            )
            .await,
        );
        let mut claims = sender_claims();
        claims["registry_actor_kind"] = json!("human");
        snapshots.push(
            answer_snapshot(
                "actor kind the profile does not admit",
                call(app.clone(), "GET", message, Some(&token(claims))).await,
            )
            .await,
        );
        let mut claims = sender_claims();
        claims["registry_actor_kind"] = json!("robot");
        snapshots.push(
            answer_snapshot(
                "malformed actor kind",
                call(app.clone(), "GET", message, Some(&token(claims))).await,
            )
            .await,
        );
        let mut claims = sender_claims();
        claims.as_object_mut().unwrap().remove("sub");
        snapshots.push(
            answer_snapshot(
                "no principal",
                call(app.clone(), "GET", message, Some(&token(claims))).await,
            )
            .await,
        );
        let mut claims = sender_claims();
        claims[registry_platform_oidc::ASSERTION_ISSUER_CLAIM] =
            json!("https://assertions.example.test");
        snapshots.push(
            answer_snapshot(
                "exchanged token with no declared authority",
                call(app.clone(), "GET", message, Some(&token(claims))).await,
            )
            .await,
        );
        let mut claims = sender_claims();
        claims[registry_platform_oidc::POSTURE_CLAIM] = json!("development");
        snapshots.push(
            answer_snapshot(
                "development-marked token",
                call(app.clone(), "GET", message, Some(&token(claims))).await,
            )
            .await,
        );
        snapshots.push(
            answer_snapshot(
                "a message id no message can carry",
                call(
                    app.clone(),
                    "GET",
                    "/v1/messages/not-an-id",
                    Some(&token(sender_claims())),
                )
                .await,
            )
            .await,
        );
        snapshots.push(
            answer_snapshot(
                "operator submits",
                post_json(
                    app.clone(),
                    "/v1/messages",
                    Some(&token(operator_claims())),
                    &json!({}),
                )
                .await,
            )
            .await,
        );
        snapshots.push(
            answer_snapshot(
                "operator previews",
                post_json(
                    app.clone(),
                    PREVIEW,
                    Some(&token(operator_claims())),
                    &sample_request(),
                )
                .await,
            )
            .await,
        );
        snapshots.push(
            answer_snapshot(
                "sender previews a template its profile does not list",
                post_json(
                    app.clone(),
                    "/v1/templates/unlisted-template/versions/1/preview",
                    Some(&token(sender_claims())),
                    &sample_request(),
                )
                .await,
            )
            .await,
        );
        snapshots.push(
            answer_snapshot(
                "callback for a provider that receives none",
                post(
                    app,
                    "/v1/provider-callbacks/mail-relay",
                    None,
                    Some("application/json"),
                    b"{}".to_vec(),
                )
                .await,
            )
            .await,
        );
        let mut state = callback_state(path_token_verifier());
        state.callback_limits = Arc::new(CallbackLimits::new(60, 2).unwrap());
        let app = router(state);
        let mut limited = None;
        for _ in 0..3 {
            limited = Some(
                post(
                    app.clone(),
                    "/v1/provider-callbacks/sms-gateway/callback-token-000000",
                    None,
                    Some("application/json"),
                    b"{}".to_vec(),
                )
                .await,
            );
        }
        snapshots.push(answer_snapshot("callback past the rate", limited.unwrap()).await);
        let issuer_keys = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks.json"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&issuer_keys)
            .await;
        let outage = authenticator_over(Arc::new(JwksFetcher::new_with_fetch_url_policy(
            format!("{}/jwks.json", issuer_keys.uri()),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )));
        let app = router(state_with(outage, true));
        snapshots.push(
            answer_snapshot(
                "key endpoint outage",
                call(app, "GET", message, Some(&token(sender_claims()))).await,
            )
            .await,
        );
        snapshots
    }

    /// The refusal answers are frozen in `tests/golden/refusals.json`. Set
    /// `REGISTRY_UPDATE_GOLDEN=1` to rewrite the file from the current code.
    #[tokio::test]
    async fn refusal_answers_match_the_golden_file() {
        let golden =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/refusals.json");
        let actual = serde_json::Value::Array(refusal_snapshots().await);
        if std::env::var_os("REGISTRY_UPDATE_GOLDEN").is_some() {
            std::fs::create_dir_all(golden.parent().unwrap()).unwrap();
            let mut text = serde_json::to_string_pretty(&actual).unwrap();
            text.push('\n');
            std::fs::write(&golden, text).unwrap();
        }
        let expected: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&golden).expect("the golden file"))
                .expect("the golden file is JSON");
        assert_eq!(actual, expected);
    }

    fn request(
        method: &str,
        uri: &str,
        authorization: Option<String>,
        body: Option<&serde_json::Value>,
    ) -> Request<Body> {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(authorization) = authorization {
            request = request.header(AUTHORIZATION, authorization);
        }
        match body {
            Some(body) => request
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(body).unwrap()))
                .unwrap(),
            None => request.body(Body::empty()).unwrap(),
        }
    }

    fn bearer(token: &str) -> Option<String> {
        Some(format!("Bearer {token}"))
    }

    /// The request counts under `check` once: the counter moved by one, and
    /// the log carries one line naming it.
    fn assert_counted_under(metrics: &Metrics, logs: &str, check: FailedCheck, context: &str) {
        let text = metrics.render(None);
        assert!(
            text.contains(&format!(
                "notifications_request_refusals_total{{check=\"{}\"}} 1\n",
                check.as_str()
            )),
            "{context}: {text}"
        );
        let counted: u64 = text
            .lines()
            .filter(|line| line.starts_with("notifications_request_refusals_total{"))
            .map(|line| line.rsplit(' ').next().unwrap().parse::<u64>().unwrap())
            .sum();
        assert_eq!(counted, 1, "{context}: {text}");
        assert!(
            logs.contains(&format!("failed_check=\"{}\"", check.as_str())),
            "{context}: {logs}"
        );
        assert_eq!(
            logs.matches("request refused").count(),
            1,
            "{context}: {logs}"
        );
    }

    /// One request per check the service decides, each answered by the golden
    /// problem and counted and logged under the check that failed.
    #[tokio::test]
    async fn each_refusal_is_counted_and_logged_under_the_check_that_failed() {
        use crate::smtp::tests::Captured;
        let message = "/v1/messages/0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";
        let claims_with = |key: &str, value: serde_json::Value| {
            let mut claims = sender_claims();
            claims[key] = value;
            token(claims)
        };
        let forged = token_signed_with(sender_claims(), b"another-secret-another-secret-another!");
        let mut without_principal = sender_claims();
        without_principal.as_object_mut().unwrap().remove("sub");
        let basic = Some("Basic dXNlcjpwYXNz".to_owned());
        let cases: Vec<(&str, FailedCheck, Request<Body>)> = vec![
            (
                "no credential",
                FailedCheck::CredentialMissing,
                request("GET", message, None, None),
            ),
            (
                "not the bearer scheme",
                FailedCheck::CredentialMissing,
                request("GET", message, basic, None),
            ),
            (
                "not a compact token",
                FailedCheck::CredentialMalformed,
                request("GET", message, bearer("not-a-jwt"), None),
            ),
            (
                "forged signature",
                FailedCheck::TokenSignature,
                request("GET", message, bearer(&forged), None),
            ),
            (
                "other audience",
                FailedCheck::TokenAudience,
                request(
                    "GET",
                    message,
                    bearer(&claims_with("aud", json!("urn:elsewhere"))),
                    None,
                ),
            ),
            (
                "expired access token",
                FailedCheck::TokenTime,
                request("GET", message, bearer(&claims_with("exp", json!(1))), None),
            ),
            (
                "other issuer",
                FailedCheck::TokenIssuer,
                request(
                    "GET",
                    message,
                    bearer(&claims_with("iss", json!("https://elsewhere.test"))),
                    None,
                ),
            ),
            (
                "client the verifier does not admit",
                FailedCheck::TokenClient,
                request(
                    "GET",
                    message,
                    bearer(&claims_with("azp", json!("unrelated-app"))),
                    None,
                ),
            ),
            (
                "client with no access profile",
                FailedCheck::AccessProfile,
                request(
                    "GET",
                    message,
                    bearer(&claims_with("azp", json!(UNPROFILED_CLIENT))),
                    None,
                ),
            ),
            (
                "missing scope",
                FailedCheck::Scope,
                request(
                    "GET",
                    message,
                    bearer(&claims_with("registry_scopes", json!("notifications:read"))),
                    None,
                ),
            ),
            (
                "actor kind the profile does not admit",
                FailedCheck::ActorKind,
                request(
                    "GET",
                    message,
                    bearer(&claims_with("registry_actor_kind", json!("human"))),
                    None,
                ),
            ),
            (
                "malformed actor kind",
                FailedCheck::ActorKind,
                request(
                    "GET",
                    message,
                    bearer(&claims_with("registry_actor_kind", json!("robot"))),
                    None,
                ),
            ),
            (
                "no principal",
                FailedCheck::TokenClaims,
                request("GET", message, bearer(&token(without_principal)), None),
            ),
            (
                "exchanged token with no declared authority",
                FailedCheck::TokenAssertionIssuer,
                request(
                    "GET",
                    message,
                    bearer(&claims_with(
                        registry_platform_oidc::ASSERTION_ISSUER_CLAIM,
                        json!("https://assertions.example.test"),
                    )),
                    None,
                ),
            ),
            (
                "development-marked token",
                FailedCheck::TaskGrantClaims,
                request(
                    "GET",
                    message,
                    bearer(&claims_with(
                        registry_platform_oidc::POSTURE_CLAIM,
                        json!("development"),
                    )),
                    None,
                ),
            ),
            (
                "a message id no message can carry",
                FailedCheck::Visibility,
                request(
                    "GET",
                    "/v1/messages/not-an-id",
                    bearer(&token(sender_claims())),
                    None,
                ),
            ),
            (
                "operator submits",
                FailedCheck::Operation,
                request(
                    "POST",
                    "/v1/messages",
                    bearer(&token(operator_claims())),
                    Some(&json!({})),
                ),
            ),
            (
                "operator previews",
                FailedCheck::Operation,
                request(
                    "POST",
                    PREVIEW,
                    bearer(&token(operator_claims())),
                    Some(&sample_request()),
                ),
            ),
            (
                "sender previews a template its profile does not list",
                FailedCheck::Operation,
                request(
                    "POST",
                    "/v1/templates/unlisted-template/versions/1/preview",
                    bearer(&token(sender_claims())),
                    Some(&sample_request()),
                ),
            ),
        ];
        for (name, check, request) in cases {
            let (app, metrics) = app();
            let captured = Captured::install();
            let response = app.oneshot(request).await.unwrap();
            let logs = captured.finish();
            assert!(response.status().is_client_error(), "{name}");
            assert_counted_under(&metrics, &logs, check, name);
            let guidance = match check {
                FailedCheck::TokenAudience => Some("aud claim"),
                FailedCheck::TokenTime => Some("exp claim"),
                FailedCheck::Scope => Some("required_scope="),
                _ => None,
            };
            if let Some(guidance) = guidance {
                assert!(logs.contains(guidance), "{name}: {logs}");
            }
        }
    }

    /// A scope refusal's line names the values the deployment declared: the
    /// scope claim it reads, the scope the profile requires and the profile.
    /// The scope the token carries never reaches the line, and no other
    /// refusal writes any of the three.
    #[tokio::test]
    async fn a_scope_refusal_line_names_the_declared_scope_and_none_of_the_tokens() {
        use crate::smtp::tests::Captured;
        let message = "/v1/messages/0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";
        let canary = "canary:never-logged";
        let mut scoped = sender_claims();
        scoped["registry_scopes"] = json!(canary);
        let (first_app, _metrics) = app();
        let captured = Captured::install();
        let response = first_app
            .oneshot(request("GET", message, bearer(&token(scoped)), None))
            .await
            .unwrap();
        let logs = captured.finish();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(!logs.contains(canary), "{logs}");
        assert!(logs.contains("failed_check=\"scope\""), "{logs}");
        assert!(logs.contains("scope_claim=\"registry_scopes\""), "{logs}");
        assert!(
            logs.contains("required_scope=\"notifications:send\""),
            "{logs}"
        );
        assert!(logs.contains("access_profile=\"case-notices\""), "{logs}");

        let mut unprofiled = sender_claims();
        unprofiled["azp"] = json!(UNPROFILED_CLIENT);
        unprofiled["registry_scopes"] = json!(canary);
        let (second_app, _metrics) = app();
        let captured = Captured::install();
        let response = second_app
            .oneshot(request("GET", message, bearer(&token(unprofiled)), None))
            .await
            .unwrap();
        let logs = captured.finish();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(logs.contains("failed_check=\"access-profile\""), "{logs}");
        for name in ["scope_claim", "required_scope", "access_profile="] {
            assert!(!logs.contains(name), "{name}: {logs}");
        }
        assert!(!logs.contains(canary), "{logs}");
    }

    #[tokio::test]
    async fn a_key_endpoint_outage_counts_under_the_key_source() {
        use crate::smtp::tests::Captured;
        let issuer_keys = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks.json"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&issuer_keys)
            .await;
        let outage = authenticator_over(Arc::new(JwksFetcher::new_with_fetch_url_policy(
            format!("{}/jwks.json", issuer_keys.uri()),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )));
        let state = state_with(outage, true);
        let metrics = Arc::clone(&state.metrics);
        let captured = Captured::install();
        let response = call(
            router(state),
            "GET",
            "/v1/messages/0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d",
            Some(&token(sender_claims())),
        )
        .await;
        let logs = captured.finish();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_counted_under(&metrics, &logs, FailedCheck::KeySourceUnavailable, "outage");
    }

    #[tokio::test]
    async fn each_callback_refusal_is_counted_and_logged_under_the_check_that_failed() {
        use crate::smtp::tests::Captured;
        let signed_wrong = Request::builder()
            .method("POST")
            .uri("/v1/provider-callbacks/sms-gateway")
            .header(CONTENT_TYPE, "application/json")
            .header("x-gateway-signature", "00".repeat(32))
            .body(Body::from(br#"{"id":"gw-1"}"#.to_vec()))
            .unwrap();
        let unsigned = Request::builder()
            .method("POST")
            .uri("/v1/provider-callbacks/sms-gateway")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(br#"{"id":"gw-1"}"#.to_vec()))
            .unwrap();
        let callback = |uri: &str| request("POST", uri, None, Some(&json!({})));
        let cases: Vec<(&str, serde_json::Value, FailedCheck, Request<Body>)> = vec![
            (
                "no provider that receives callbacks",
                path_token_verifier(),
                FailedCheck::DeliveryBinding,
                callback("/v1/provider-callbacks/no-such-provider"),
            ),
            (
                "a token on a route the verifier does not use",
                body_verifier(),
                FailedCheck::DeliveryBinding,
                callback("/v1/provider-callbacks/sms-gateway/anything"),
            ),
            (
                "no token on the route that needs one",
                path_token_verifier(),
                FailedCheck::DeliveryBinding,
                callback("/v1/provider-callbacks/sms-gateway"),
            ),
            (
                "a wrong path token",
                path_token_verifier(),
                FailedCheck::SharedSecret,
                callback("/v1/provider-callbacks/sms-gateway/callback-token-000000"),
            ),
            (
                "a wrong signature",
                body_verifier(),
                FailedCheck::DeliverySignature,
                signed_wrong,
            ),
            (
                "a missing signature",
                body_verifier(),
                FailedCheck::DeliverySignature,
                unsigned,
            ),
        ];
        for (name, verifier, check, request) in cases {
            let (app, metrics) = callback_app(verifier);
            let captured = Captured::install();
            let response = app.oneshot(request).await.unwrap();
            let logs = captured.finish();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{name}");
            assert_counted_under(&metrics, &logs, check, name);
            for needle in ["callback-token", "sms-gateway", "no-such-provider", "gw-1"] {
                assert!(
                    !logs.contains(needle),
                    "{name}: the log carries {needle:?}: {logs}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_callback_past_the_rate_and_a_caller_past_the_rate_count_as_rate_limits() {
        use crate::smtp::tests::Captured;
        let mut state = callback_state(path_token_verifier());
        state.callback_limits = Arc::new(CallbackLimits::new(60, 1).unwrap());
        let metrics = Arc::clone(&state.metrics);
        let app = router(state);
        let uri = "/v1/provider-callbacks/sms-gateway/callback-token-000000";
        let first = post(
            app.clone(),
            uri,
            None,
            Some("application/json"),
            b"{}".to_vec(),
        )
        .await;
        assert_eq!(first.status(), StatusCode::FORBIDDEN);
        let captured = Captured::install();
        let second = post(app, uri, None, Some("application/json"), b"{}".to_vec()).await;
        let logs = captured.finish();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        let text = metrics.render(None);
        assert!(
            text.contains("notifications_request_refusals_total{check=\"rate-limit\"} 1\n"),
            "{text}"
        );
        assert!(logs.contains("failed_check=\"rate-limit\""), "{logs}");

        let package = starter_package();
        let profiles = package
            .access_profiles()
            .iter()
            .cloned()
            .map(|profile| registry_notifications_core::AccessProfile {
                requests_per_minute: 60,
                burst: 1,
                ..profile
            })
            .collect();
        let mut state = state_with(authenticator(), true);
        state.limits = Arc::new(
            CallerLimits::new(&registry_notifications_core::AccessProfiles::new(profiles).unwrap())
                .unwrap(),
        );
        let metrics = Arc::clone(&state.metrics);
        let app = router(state);
        let sender = token(sender_claims());
        let submit = |app: Router| {
            let sender = sender.clone();
            async move { post_json(app, "/v1/messages", Some(&sender), &json!({})).await }
        };
        assert_ne!(
            submit(app.clone()).await.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        let limited = submit(app).await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        let text = metrics.render(None);
        assert!(
            text.contains("notifications_request_refusals_total{check=\"rate-limit\"} 1\n"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_refusal_log_carries_the_check_and_a_fixed_remedy_and_no_value() {
        use crate::smtp::tests::Captured;
        let (app, _) = app();
        let credential = token(sender_claims_with_scope("notifications:read"));
        let captured = Captured::install();
        call(app.clone(), "GET", "/v1/messages/m-1", Some(&credential)).await;
        let logs = captured.finish();
        assert!(logs.contains("failed_check=\"scope\""), "{logs}");
        assert!(logs.contains("scopeClaim"), "{logs}");
        // The scope refusal names the configured scope claim, scope and
        // profile, and nothing the credential or the request carried.
        for needle in [
            "scope_claim=\"registry_scopes\"",
            "required_scope=\"notifications:send\"",
            "access_profile=\"case-notices\"",
        ] {
            assert!(logs.contains(needle), "logs lack {needle:?}:\n{logs}");
        }
        for needle in [
            credential.as_str(),
            "notifications:read",
            "case-system",
            "registry_actor_kind",
            "m-1",
        ] {
            assert!(!logs.contains(needle), "logs carry {needle:?}:\n{logs}");
        }
        let human = {
            let mut claims = sender_claims();
            claims["registry_actor_kind"] = json!("human");
            token(claims)
        };
        let captured = Captured::install();
        call(app, "GET", "/v1/messages/m-1", Some(&human)).await;
        let logs = captured.finish();
        assert!(logs.contains("failed_check=\"actor-kind\""), "{logs}");
        assert!(!logs.contains("scopeClaim"), "{logs}");
        for needle in ["scope_claim", "required_scope", "access_profile="] {
            assert!(!logs.contains(needle), "logs carry {needle:?}:\n{logs}");
        }
    }

    fn sender_claims_with_scope(scope: &str) -> serde_json::Value {
        let mut claims = sender_claims();
        claims["registry_scopes"] = json!(scope);
        claims
    }

    #[tokio::test]
    async fn malformed_credentials_log_a_bounded_value_free_line() {
        use crate::smtp::tests::Captured;
        use registry_platform_testing::malformed_access_token_fixtures;
        let tokens = malformed_access_token_fixtures();
        let (app, metrics) = app();
        let captured = Captured::install();
        for _ in 0..3 {
            for token in &tokens {
                let response = call(app.clone(), "GET", "/v1/messages/m-1", Some(token)).await;
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            }
        }
        let logs = captured.finish();
        let sent = u64::try_from(3 * tokens.len()).unwrap();
        let text = metrics.render(None);
        assert!(
            text.contains(&format!(
                "notifications_request_refusals_total{{check=\"credential-malformed\"}} {sent}\n"
            )),
            "{text}"
        );
        assert_eq!(logs.matches("request refused").count(), 5, "{logs}");
        for token in &tokens {
            assert!(token.is_empty() || !logs.contains(token.as_str()), "{logs}");
        }
    }

    #[test]
    fn every_problem_that_answers_401_or_403_is_attributed() {
        for problem in ProblemCode::ALL {
            let refuses = matches!(problem.http_status(), 401 | 403);
            assert!(
                !refuses || attribution(*problem) != Attribution::Plain,
                "{problem:?} refuses a caller and names no check"
            );
        }
        assert_eq!(
            attribution(ProblemCode::MessageNotVisible),
            Attribution::Service(FailedCheck::Visibility)
        );
        assert_eq!(
            attribution(ProblemCode::RateLimitExceeded),
            Attribution::Service(FailedCheck::RateLimit)
        );
        assert_eq!(
            attribution(ProblemCode::OperationNotAuthorized),
            Attribution::Service(FailedCheck::Operation)
        );
    }

    #[test]
    fn the_operation_table_answers_only_catalogued_problems_and_unique_ids() {
        let mut ids = std::collections::BTreeSet::new();
        for operation in OPERATIONS {
            assert!(ids.insert(operation.operation_id));
            for problem in operation.problems {
                assert!(ProblemCode::ALL.contains(problem));
            }
            if operation.authenticated {
                assert!(operation
                    .problems
                    .contains(&ProblemCode::AuthenticationRefused));
                assert!(operation
                    .problems
                    .contains(&ProblemCode::ServiceUnavailable));
            }
        }
    }

    #[tokio::test]
    async fn production_refuses_a_development_marked_token_and_development_admits_it() {
        use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
        use registry_platform_oidc::{PeerPolicy, POSTURE_CLAIM};

        let mut marked_claims = sender_claims();
        marked_claims[POSTURE_CLAIM] = json!("development");
        let marked = token(marked_claims);

        let mut prod_state = state_with(
            authenticator().with_peer_policy(PeerPolicy::RefuseDevelopmentPeer),
            true,
        );
        prod_state.posture = PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        });
        let prod_metrics = Arc::clone(&prod_state.metrics);
        let prod_response = post_json(
            router(prod_state),
            PREVIEW,
            Some(&marked),
            &sample_request(),
        )
        .await;
        assert_eq!(prod_response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            prod_response
                .headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok()),
            Some("Bearer")
        );
        let bytes = axum::body::to_bytes(prod_response.into_body(), 64 * 1024)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(body["code"], "authentication.refused");
        assert!(
            body.get("failedCheck").is_none(),
            "production body must not gain failedCheck: {body}"
        );
        let rendered = prod_metrics.render(None);
        assert!(
            rendered
                .contains("notifications_request_refusals_total{check=\"task-grant-claims\"} 1\n"),
            "{rendered}"
        );

        let mut dev_state = state_with(
            authenticator().with_peer_policy(PeerPolicy::AcceptDevelopmentPeer),
            true,
        );
        dev_state.posture = PostureReport::new(DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        });
        let dev_response =
            post_json(router(dev_state), PREVIEW, Some(&marked), &sample_request()).await;
        assert_eq!(dev_response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn admission_refusals_answer_403_while_anonymous_and_concealed_keep_their_status() {
        use crate::auth::IssuerSource;
        use jsonwebtoken::Algorithm;
        use registry_platform_oidc::{ActorKind, DeclaredKinds, TokenVerifierConfig};

        let message = "/v1/messages/0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";

        // Identity-only token (no scope, no declared kind): 403 profile.not-authorized.
        let mut identity_only = sender_claims();
        identity_only
            .as_object_mut()
            .unwrap()
            .remove("registry_scopes");
        let response = call(
            router(state_with(authenticator(), true)),
            "GET",
            message,
            Some(&token(identity_only)),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
        let body: ProblemDocument =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(body.problem(), Some(ProblemCode::ProfileNotAuthorized));

        // Unlisted client: 403 profile.not-authorized.
        let mut unlisted = sender_claims();
        unlisted["azp"] = json!("unrelated-app");
        let response = call(
            router(state_with(authenticator(), true)),
            "GET",
            message,
            Some(&token(unlisted)),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
        let body: ProblemDocument =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(body.problem(), Some(ProblemCode::ProfileNotAuthorized));

        // Kind conflict (declared service, token claims human): 403 profile.not-authorized.
        let verifier = TokenVerifierConfig::access_token_profile(
            crate::auth::tests::ISSUER,
            vec![crate::auth::tests::AUDIENCE.to_owned()],
            vec![Algorithm::HS256],
            registry_platform_oidc::access_token_typ_set("at+jwt"),
        )
        .with_scope_claim("registry_scopes")
        .with_allowed_clients(vec![crate::auth::tests::SENDER_CLIENT.to_owned()]);
        let conflict_auth = NotificationsAuthenticator::new(
            vec![IssuerSource::new(
                "main",
                verifier,
                crate::auth::tests::keys(),
                DeclaredKinds::Issuer(ActorKind::Service),
            )],
            crate::auth::tests::profiles(),
        )
        .unwrap();
        let mut conflicting = sender_claims();
        conflicting["registry_actor_kind"] = json!("human");
        let response = call(
            router(state_with(conflict_auth, true)),
            "GET",
            message,
            Some(&token(conflicting)),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
        let body: ProblemDocument =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(body.problem(), Some(ProblemCode::ProfileNotAuthorized));

        // Anonymous request still answers 401 with Bearer challenge.
        let response = call(
            router(state_with(authenticator(), true)),
            "GET",
            message,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers().get(WWW_AUTHENTICATE).unwrap(), "Bearer");

        // Concealed message still answers 404 message.not-visible.
        let response = call(
            router(state_with(authenticator(), true)),
            "GET",
            "/v1/messages/not-an-id",
            Some(&token(sender_claims())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body: ProblemDocument =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(body.problem(), Some(ProblemCode::MessageNotVisible));
    }

    #[test]
    fn every_failed_check_maps_through_refusal_class() {
        for check in FailedCheck::ALL {
            let problem = refusal_problem_for_check(check);
            if matches!(
                check,
                FailedCheck::DeliveryBinding
                    | FailedCheck::DeliverySignature
                    | FailedCheck::SharedSecret
            ) {
                assert_eq!(problem, ProblemCode::CallbackUnverified, "{check:?}");
                assert_eq!(problem.http_status(), 403);
                continue;
            }
            match check.class() {
                RefusalClass::Credential => {
                    assert_eq!(problem, ProblemCode::AuthenticationRefused, "{check:?}");
                    assert_eq!(problem.http_status(), 401);
                }
                RefusalClass::Admission => {
                    assert_eq!(problem, ProblemCode::ProfileNotAuthorized, "{check:?}");
                    assert_eq!(problem.http_status(), 403);
                }
                RefusalClass::Unavailable => {
                    if check == FailedCheck::RateLimit {
                        assert_eq!(problem, ProblemCode::RateLimitExceeded, "{check:?}");
                        assert_eq!(problem.http_status(), 429);
                    } else {
                        assert_eq!(problem, ProblemCode::ServiceUnavailable, "{check:?}");
                        assert_eq!(problem.http_status(), 503);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn refusal_metrics_match_the_mapped_http_status() {
        let message = "/v1/messages/0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";

        // Unlisted client -> 403 profile.not-authorized and reason="profile".
        let state = state_with(authenticator(), true);
        let metrics = Arc::clone(&state.metrics);
        let mut unlisted = sender_claims();
        unlisted["azp"] = json!("unrelated-app");
        let response = call(router(state), "GET", message, Some(&token(unlisted))).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let rendered = metrics.render(None);
        assert!(
            rendered.contains("notifications_authentication_refusals_total{reason=\"profile\"} 1"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("notifications_authentication_refusals_total{reason=\"refused\"}"),
            "{rendered}"
        );

        // Undeclared assertion_issuer -> 401 authentication.refused and reason="refused".
        let state = state_with(authenticator(), true);
        let metrics = Arc::clone(&state.metrics);
        let mut exchanged = sender_claims();
        exchanged[registry_platform_oidc::ASSERTION_ISSUER_CLAIM] =
            json!("https://federated.example.test");
        let response = call(router(state), "GET", message, Some(&token(exchanged))).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let rendered = metrics.render(None);
        assert!(
            rendered.contains("notifications_authentication_refusals_total{reason=\"refused\"} 1"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("notifications_authentication_refusals_total{reason=\"profile\"}"),
            "{rendered}"
        );

        // Config-refused KeySourceUnavailable -> 503 service.unavailable and reason="unavailable".
        let metrics = Metrics::default();
        let error = AuthenticationError::Refused(FailedCheck::KeySourceUnavailable);
        metrics.record_authentication_refusal(error);
        let response = authentication_problem(error).into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let rendered = metrics.render(None);
        assert!(
            rendered
                .contains("notifications_authentication_refusals_total{reason=\"unavailable\"} 1"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("notifications_authentication_refusals_total{reason=\"refused\"}"),
            "{rendered}"
        );
    }
}

#[cfg(test)]
mod token_characterisation;
