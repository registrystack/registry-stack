// SPDX-License-Identifier: Apache-2.0

//! The HTTP surface: the pinned routes, the request boundary, and the one
//! problem rendering every refusal flows through.
//!
//! Every refusal leaves this edge as one problem shape: a code from the closed
//! vocabulary, the product refusals (authentication, authorization,
//! admission, idempotency, cursors, availability) and the `request.*` family
//! carrying the request-edge rejections (a route that does not exist, a
//! method the route refuses, a body too large or not JSON), under the
//! Scheduling problem base, with the answering request's trace id. No shared
//! platform problem prefix exists in the Registry Stack catalog, so the edge
//! codes live in this product's own vocabulary exactly as Casework's do.
//!
//! Mutations answer through the service's commitment verdict. A minted
//! commitment answers with the route's success status and its document. A
//! replayed idempotency key answers as the stored attempt first did: a
//! success receipt projects through the same document, a refusal receipt
//! re-renders its pinned problem under the answering request's trace, and a
//! release's empty receipt answers as an empty 204 again.

use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::sync::Arc;

use registry_platform_audit::CallContextAudit;
use registry_platform_config::{Posture, PostureReport};

use axum::extract::{FromRequest, Path, Query, Request, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use registry_platform_authcommon::{
    parse_bearer_token, record_refusal, DeclaredScope, FailedCheck, RefusalClass, RefusalNote,
    RefusalRecorder,
};
use registry_platform_httpsec::refusal_detail::name_failed_check;
use registry_platform_httpsec::{
    normalize_framework_rejection, request_body_limit_default, security_headers, CspBuilder,
    FrameworkRejection, ProblemBody, TraceContext,
};
use registry_platform_httputil::probe::{HEALTH_BODY, HEALTH_PATH, READY_PATH};
use registry_platform_oidc::call_context::{
    refuse_unsupported_acting_for, CallContextVerificationError,
};
use registry_scheduling_core::{
    type_uri, valid_identifier, valid_reference, AdmissionRequest, AvailabilityPreviewRequest,
    CancelAppointmentRequest, CreateAppointmentRequest, ExternalReference, ProblemCode,
    RecordAttendanceRequest, RescheduleAppointmentRequest, APPOINTMENTS_PATH,
    APPOINTMENT_RECEIPT_PATH, AVAILABILITY_EXPLAIN_PATH, AVAILABILITY_PATH,
    AVAILABILITY_PREVIEW_PATH, HOLDS_PATH, LOCATIONS_PATH, MAXIMUM_COLLECTION_ENTRIES,
    OFFERINGS_PATH, OPERATIONAL_APPOINTMENTS_PATH, RESOURCES_PATH, SCHEDULING_PATH, SERVICES_PATH,
};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use crate::auth::{
    Authenticated, AuthenticationError, AuthenticationFailure, SchedulingAuthenticator,
};
use crate::metrics::{serve_metrics, Metrics, MetricsState, METRICS_PATH};
use crate::service::{
    Caller, CommitmentAnswer, DetailAdmission, RefusalCode, SchedulingService, ServiceError,
    RECEIPT_FAILED_CHECK,
};
use crate::source_busy::{
    validate_busy_reconciliation_request, BusyReconciliationRequest, BusyRequestError,
    BUSY_SOURCE_APPLY_PATH, BUSY_SOURCE_PREVIEW_PATH,
};
use crate::store::{BusyStoreError, PostgresStore};

tokio::task_local! {
    static REQUEST_TRACE: TraceContext;
    /// Only verified facts for this request's audit. No context supplies authority.
    pub(crate) static REQUEST_CALL_CONTEXT: OnceCell<CallContextAudit>;
}

#[derive(Clone)]
pub struct HttpState {
    pub posture: PostureReport,
    pub service: Arc<SchedulingService>,
    pub authenticator: Arc<SchedulingAuthenticator>,
}

const HOLD_ROUTE: &str = "/v1/holds/{hold_id}";
const APPOINTMENT_ROUTE: &str = "/v1/appointments/{appointment_id}";
const APPOINTMENT_RESCHEDULE_ROUTE: &str = "/v1/appointments/{appointment_id}/reschedule";
const APPOINTMENT_CANCEL_ROUTE: &str = "/v1/appointments/{appointment_id}/cancel";
const APPOINTMENT_HISTORY_ROUTE: &str = "/v1/appointments/{appointment_id}/history";
const APPOINTMENT_ATTENDANCE_ROUTE: &str = "/v1/appointments/{appointment_id}/attendance";
/// The operator-private router the metrics listener serves: the series, with
/// the queues sampled from `store` at each scrape.
pub fn metrics_router(metrics: Arc<Metrics>, store: PostgresStore, posture: Posture) -> Router {
    http_edge(
        Router::new()
            .route(METRICS_PATH, get(serve_metrics))
            .with_state(MetricsState { metrics, store }),
        posture,
    )
}

pub fn router(state: HttpState) -> Router {
    let posture = state.posture.posture();
    let refusals = Arc::clone(state.authenticator.refusals());
    unbound_router(posture, refusals).with_state(state)
}

/// The whole served router, waiting for its state, so a test can read its
/// routes without a store. Add every route here.
fn unbound_router(posture: Posture, refusals: Arc<RefusalRecorder>) -> Router<HttpState> {
    http_edge(
        with_refusal_recording(
            Router::new()
                .route(HEALTH_PATH, get(health))
                .route(READY_PATH, get(ready))
                .route(SCHEDULING_PATH, get(scheduling))
                .route(SERVICES_PATH, get(list_services))
                .route(OFFERINGS_PATH, get(list_offerings))
                .route(RESOURCES_PATH, get(list_resources))
                .route(LOCATIONS_PATH, get(list_locations))
                .route(AVAILABILITY_PATH, get(availability))
                .route(AVAILABILITY_PREVIEW_PATH, post(preview_availability))
                .route(AVAILABILITY_EXPLAIN_PATH, get(explain))
                .route(BUSY_SOURCE_PREVIEW_PATH, post(preview_source_busy))
                .route(BUSY_SOURCE_APPLY_PATH, post(apply_source_busy))
                .route(HOLDS_PATH, post(create_hold))
                .route(HOLD_ROUTE, delete(release_hold))
                .route(
                    OPERATIONAL_APPOINTMENTS_PATH,
                    get(list_operational_appointments),
                )
                .route(APPOINTMENTS_PATH, get(list_appointments))
                .route(APPOINTMENTS_PATH, post(create_appointment))
                .route(APPOINTMENT_RECEIPT_PATH, post(appointment_receipt))
                .route(APPOINTMENT_ROUTE, get(get_appointment))
                .route(APPOINTMENT_RESCHEDULE_ROUTE, post(reschedule_appointment))
                .route(APPOINTMENT_CANCEL_ROUTE, post(cancel_appointment))
                .route(APPOINTMENT_HISTORY_ROUTE, get(appointment_history))
                .route(APPOINTMENT_ATTENDANCE_ROUTE, put(record_attendance)),
            refusals,
        )
        .layer(name_failed_check(posture)),
        posture,
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BusySourceProfileQuery {
    #[serde(default)]
    access_profile: Option<String>,
}

async fn preview_source_busy(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(query): Query<BusySourceProfileQuery>,
    Json(request): Json<BusyReconciliationRequest>,
) -> Result<Json<crate::source_busy::BusyReconciliationPreview>, HttpError> {
    let authority =
        authenticate_busy_source(&state, &headers, query.access_profile.as_deref()).await?;
    validate_busy_reconciliation_request(&request, &authority, state.service.observed_now())
        .map_err(busy_request_problem)?;
    state
        .service
        .preview_source_busy(&authority, &request)
        .await
        .map(Json)
        .map_err(busy_store_problem)
}

async fn apply_source_busy(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(query): Query<BusySourceProfileQuery>,
    Json(request): Json<BusyReconciliationRequest>,
) -> Result<Json<crate::source_busy::BusyApplyOutcome>, HttpError> {
    let authority =
        authenticate_busy_source(&state, &headers, query.access_profile.as_deref()).await?;
    validate_busy_reconciliation_request(&request, &authority, state.service.observed_now())
        .map_err(busy_request_problem)?;
    state
        .service
        .apply_source_busy(&authority, &request)
        .await
        .map(Json)
        .map_err(busy_store_problem)
}

async fn authenticate_busy_source(
    state: &HttpState,
    headers: &HeaderMap,
    access_profile: Option<&str>,
) -> Result<crate::source_busy::AuthorizedBusySource, HttpError> {
    if access_profile.is_some_and(|profile| !valid_identifier(profile)) {
        return Err(HttpError::plain(ProblemCode::RequestInvalid));
    }
    authenticate_request(state, headers, |verified| {
        state
            .authenticator
            .authorize_busy_source(verified, access_profile)
    })
    .await
}

fn busy_request_problem(error: BusyRequestError) -> HttpError {
    match error {
        BusyRequestError::Authority => {
            HttpError::refused(RefusalCode::ProfileNotAuthorized, FailedCheck::Operation)
        }
        BusyRequestError::Invalid | BusyRequestError::Bound => {
            HttpError::plain(ProblemCode::RequestInvalid)
        }
    }
}

fn busy_store_problem(error: BusyStoreError) -> HttpError {
    match error {
        BusyStoreError::RevisionMismatch { .. } => HttpError::plain(ProblemCode::RevisionMismatch),
        BusyStoreError::CoverageBoundary | BusyStoreError::ObservationConflict => {
            HttpError::plain(ProblemCode::PreconditionFailed)
        }
        BusyStoreError::ResourceMissing => HttpError::plain(ProblemCode::ResourceUnavailable),
        BusyStoreError::AuditUnavailable
        | BusyStoreError::RecoveryUnavailable
        | BusyStoreError::Query(_)
        | BusyStoreError::Store(_) => {
            tracing::error!(%error, "the source-busy operation failed");
            HttpError::plain(ProblemCode::ServiceUnavailable)
        }
    }
}

fn http_edge<S>(router: Router<S>, posture: Posture) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router
        .fallback(route_not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(request_body_limit_default())
        .layer(middleware::from_fn(http_boundary))
        .layer(security_headers(CspBuilder::restrictive(), posture).without_hsts())
}

async fn http_boundary(request: axum::http::Request<axum::body::Body>, next: Next) -> Response {
    let trace = TraceContext::from_headers(request.headers());
    let mut response = REQUEST_TRACE
        .scope(
            trace.clone(),
            REQUEST_CALL_CONTEXT.scope(OnceCell::new(), async move {
                normalize_framework_rejection(next.run(request).await, request_problem)
            }),
        )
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

/// Framework rejections carry axum's own bodies, which no Scheduling caller
/// was promised. The statuses are kept; the body becomes the vocabulary's
/// `request.*` problem for that status, so every answer still reads as one
/// problem shape.
fn request_problem(rejection: FrameworkRejection) -> Response {
    problem_response(match rejection {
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

fn probe_response(body: &'static str) -> Response {
    ([(CONTENT_TYPE, "application/json")], body).into_response()
}

async fn health() -> Response {
    probe_response(HEALTH_BODY)
}

/// Ready only while the database is at this release's schema and the audit
/// destination still accepts entries: a stopped writer refuses every
/// commitment, so a load balancer must stop routing to this process.
async fn ready(State(state): State<HttpState>) -> Result<Json<serde_json::Value>, HttpError> {
    if state.service.ready().await.is_ok() {
        let mut body = state.posture.ready_member();
        body.insert("status".to_owned(), serde_json::Value::from("ready"));
        Ok(Json(serde_json::Value::Object(body)))
    } else {
        Err(HttpError::plain(ProblemCode::ServiceUnavailable))
    }
}

async fn scheduling(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Result<Json<registry_scheduling_core::SchedulingServiceDocument>, HttpError> {
    authenticate_read(&state, &headers).await?;
    Ok(Json(state.service.scheduling()))
}

async fn list_services(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(page): Query<ListingQuery>,
) -> Result<
    Json<registry_scheduling_core::PageDocument<registry_scheduling_core::ServiceDocument>>,
    HttpError,
> {
    authenticate_read(&state, &headers).await?;
    Ok(Json(
        state
            .service
            .list_services(
                page.cursor.as_deref(),
                page.limit,
                state.service.observed_now(),
            )
            .await?,
    ))
}

async fn list_offerings(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(page): Query<ListingQuery>,
) -> Result<
    Json<registry_scheduling_core::PageDocument<registry_scheduling_core::OfferingDocument>>,
    HttpError,
> {
    authenticate_read(&state, &headers).await?;
    Ok(Json(
        state
            .service
            .list_offerings(
                page.cursor.as_deref(),
                page.limit,
                state.service.observed_now(),
            )
            .await?,
    ))
}

async fn list_resources(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(page): Query<ListingQuery>,
) -> Result<
    Json<registry_scheduling_core::PageDocument<registry_scheduling_core::ResourceDocument>>,
    HttpError,
> {
    authenticate_read(&state, &headers).await?;
    Ok(Json(
        state
            .service
            .list_resources(
                page.cursor.as_deref(),
                page.limit,
                state.service.observed_now(),
            )
            .await?,
    ))
}

async fn list_locations(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(page): Query<ListingQuery>,
) -> Result<
    Json<registry_scheduling_core::PageDocument<registry_scheduling_core::LocationDocument>>,
    HttpError,
> {
    authenticate_read(&state, &headers).await?;
    Ok(Json(
        state
            .service
            .list_locations(
                page.cursor.as_deref(),
                page.limit,
                state.service.observed_now(),
            )
            .await?,
    ))
}

async fn availability(
    State(state): State<HttpState>,
    method: Method,
    headers: HeaderMap,
    Query(query): Query<AvailabilityQuery>,
) -> Result<
    Json<registry_scheduling_core::PageDocument<registry_scheduling_core::AvailabilityEntry>>,
    HttpError,
> {
    let caller_to_audit = if method == Method::GET {
        authenticate_request(&state, &headers, |verified| {
            state.authenticator.authenticate_availability(verified)
        })
        .await
        .map_err(HttpError::with_scope_remedy)?
    } else {
        // Axum also answers HEAD through this handler.
        authenticate_read(&state, &headers).await?;
        None
    };
    bounded_identifier(&query.offering)?;
    let selection = bounded_selection(query.duration_minutes, query.resource)?;
    let page = state
        .service
        .availability_with_selection(
            &query.offering,
            query.start,
            query.end,
            query.cursor.as_deref(),
            query.limit,
            &selection,
            state.service.observed_now(),
        )
        .await?;
    if let Some(caller) = caller_to_audit {
        state.service.audit_availability_read(&caller).await?;
    }
    Ok(Json(page))
}

async fn explain(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(query): Query<ExplainQuery>,
) -> Result<Json<registry_scheduling_core::ExplainDocument>, HttpError> {
    authenticate_explain(&state, &headers).await?;
    bounded_identifier(&query.offering)?;
    let selection = bounded_selection(query.duration_minutes, query.resource)?;
    Ok(Json(
        state
            .service
            .explain_with_selection(
                &query.offering,
                query.start,
                &selection,
                state.service.observed_now(),
            )
            .await?,
    ))
}

async fn preview_availability(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(request): Json<AvailabilityPreviewRequest>,
) -> Result<Json<registry_scheduling_core::AvailabilityPreviewDocument>, HttpError> {
    authenticate_read(&state, &headers).await?;
    Ok(Json(
        state
            .service
            .preview_availability(&request, state.service.observed_now())
            .await?,
    ))
}

async fn create_hold(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(request): Json<AdmissionRequest>,
) -> Result<Response, HttpError> {
    let caller = authenticate_mutate(&state, &headers).await?;
    let key = idempotency_key(&headers)?;
    bounded_admission(&request)?;
    let answer = state
        .service
        .create_hold(&caller, key, &request, state.service.observed_now())
        .await?;
    Ok(match answer {
        CommitmentAnswer::Minted(hold) => (StatusCode::CREATED, Json(hold)).into_response(),
        CommitmentAnswer::Replay {
            status_code,
            receipt,
        } => replay_response(status_code, receipt),
    })
}

async fn release_hold(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(hold_id): Path<Uuid>,
) -> Result<Response, HttpError> {
    let caller = authenticate_mutate(&state, &headers).await?;
    let answer = state
        .service
        .release_hold(&caller, hold_id, state.service.observed_now())
        .await?;
    Ok(match answer {
        CommitmentAnswer::Minted(()) => StatusCode::NO_CONTENT.into_response(),
        CommitmentAnswer::Replay {
            status_code,
            receipt,
        } => replay_response(status_code, receipt),
    })
}

async fn create_appointment(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Json(request): Json<CreateAppointmentRequest>,
) -> Result<Response, HttpError> {
    let caller = authenticate_mutate(&state, &headers).await?;
    let key = idempotency_key(&headers)?;
    if let Some(admission) = &request.admission {
        bounded_admission(admission)?;
    }
    let answer = state
        .service
        .create_appointment(&caller, key, &request, state.service.observed_now())
        .await?;
    Ok(match answer {
        CommitmentAnswer::Minted(appointment) => {
            (StatusCode::CREATED, Json(appointment)).into_response()
        }
        CommitmentAnswer::Replay {
            status_code,
            receipt,
        } => replay_response(status_code, receipt),
    })
}

async fn appointment_receipt(
    State(state): State<HttpState>,
    request: Request,
) -> Result<Response, HttpError> {
    let caller = authenticate_read(&state, request.headers()).await?;
    let headers = request.headers().clone();
    // Keep Axum's media-type, request-shape and bounded-body semantics, but
    // authenticate the receipt observer before any JSON extraction.
    let Json(request) = match Json::<CreateAppointmentRequest>::from_request(request, &state).await
    {
        Ok(request) => request,
        Err(rejection) => return Ok(rejection.into_response()),
    };
    let key = idempotency_key(&headers)?;
    if let Some(admission) = &request.admission {
        bounded_admission(admission)?;
    }
    Ok(Json(
        state
            .service
            .appointment_receipt(&caller, key, &request, state.service.observed_now())
            .await?,
    )
    .into_response())
}

async fn get_appointment(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(appointment_id): Path<Uuid>,
) -> Result<Json<registry_scheduling_core::AppointmentDocument>, HttpError> {
    let (caller, admission) = authenticate_appointment_detail(&state, &headers).await?;
    Ok(Json(
        state
            .service
            .get_appointment(
                &caller,
                admission,
                appointment_id,
                state.service.observed_now(),
            )
            .await?,
    ))
}

async fn list_appointments(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(query): Query<AppointmentListingQuery>,
) -> Result<
    Json<registry_scheduling_core::PageDocument<registry_scheduling_core::AppointmentDocument>>,
    HttpError,
> {
    let caller = authenticate_read(&state, &headers).await?;
    let reference = ExternalReference {
        product: query.external_reference_product,
        record_type: query.external_reference_record_type,
        identifier: query.external_reference_identifier,
    };
    bounded_external_reference(&reference)?;
    Ok(Json(
        state
            .service
            .list_appointments(
                &caller,
                &reference,
                query.cursor.as_deref(),
                query.limit,
                state.service.observed_now(),
            )
            .await?,
    ))
}

async fn list_operational_appointments(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(query): Query<OperationalAppointmentHttpQuery>,
) -> Result<
    Json<
        registry_scheduling_core::PageDocument<
            registry_scheduling_core::OperationalAppointmentDocument,
        >,
    >,
    HttpError,
> {
    let OperationalAppointmentHttpQuery {
        service,
        location,
        start,
        end,
        time_basis,
        offering,
        state: appointment_state,
        resource,
        external_reference_product,
        external_reference_record_type,
        external_reference_identifier,
        access_profile,
        cursor,
        limit,
    } = query;
    let external_reference = match (
        external_reference_product,
        external_reference_record_type,
        external_reference_identifier,
    ) {
        (None, None, None) => None,
        (Some(product), Some(record_type), Some(identifier)) => Some(ExternalReference {
            product,
            record_type,
            identifier,
        }),
        _ => return Err(HttpError::plain(ProblemCode::RequestInvalid)),
    };
    if access_profile
        .as_deref()
        .is_some_and(|profile| !valid_identifier(profile))
    {
        return Err(HttpError::plain(ProblemCode::RequestInvalid));
    }
    let filter = crate::operational::OperationalReadFilter::with_optional_filters(
        service,
        location,
        resource,
        offering,
        appointment_state,
        external_reference,
        time_basis,
        start,
        end,
    )
    .map_err(|_| HttpError::plain(ProblemCode::RequestInvalid))?;
    let authority =
        authenticate_operational_read(&state, &headers, access_profile.as_deref(), filter).await?;
    Ok(Json(
        state
            .service
            .list_operational_appointments(
                &authority,
                cursor.as_deref(),
                limit,
                state.service.observed_now(),
            )
            .await?,
    ))
}

async fn reschedule_appointment(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(appointment_id): Path<Uuid>,
    Json(request): Json<RescheduleAppointmentRequest>,
) -> Result<Response, HttpError> {
    let caller = authenticate_mutate(&state, &headers).await?;
    let key = idempotency_key(&headers)?;
    bounded_admission(&request.admission)?;
    let answer = state
        .service
        .reschedule_appointment(
            &caller,
            appointment_id,
            key,
            &request,
            state.service.observed_now(),
        )
        .await?;
    Ok(match answer {
        CommitmentAnswer::Minted(appointment) => {
            (StatusCode::OK, Json(appointment)).into_response()
        }
        CommitmentAnswer::Replay {
            status_code,
            receipt,
        } => replay_response(status_code, receipt),
    })
}

async fn record_attendance(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(appointment_id): Path<Uuid>,
    Json(request): Json<RecordAttendanceRequest>,
) -> Result<Response, HttpError> {
    let caller = authenticate_mutate(&state, &headers).await?;
    let key = idempotency_key(&headers)?;
    let answer = state
        .service
        .record_attendance(
            &caller,
            appointment_id,
            key,
            &request,
            state.service.observed_now(),
        )
        .await?;
    Ok(match answer {
        CommitmentAnswer::Minted(attendance) => (StatusCode::OK, Json(attendance)).into_response(),
        CommitmentAnswer::Replay {
            status_code,
            receipt,
        } => replay_response(status_code, receipt),
    })
}

async fn cancel_appointment(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(appointment_id): Path<Uuid>,
    Json(request): Json<CancelAppointmentRequest>,
) -> Result<Response, HttpError> {
    let caller = authenticate_mutate(&state, &headers).await?;
    let key = idempotency_key(&headers)?;
    bounded_reason(request.reason.as_deref())?;
    let answer = state
        .service
        .cancel_appointment(
            &caller,
            appointment_id,
            key,
            &request,
            state.service.observed_now(),
        )
        .await?;
    Ok(match answer {
        CommitmentAnswer::Minted(appointment) => {
            (StatusCode::OK, Json(appointment)).into_response()
        }
        CommitmentAnswer::Replay {
            status_code,
            receipt,
        } => replay_response(status_code, receipt),
    })
}

async fn appointment_history(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Path(appointment_id): Path<Uuid>,
    Query(page): Query<ListingQuery>,
) -> Result<
    Json<
        registry_scheduling_core::PageDocument<
            registry_scheduling_core::AppointmentHistoryEntryDocument,
        >,
    >,
    HttpError,
> {
    let caller = authenticate_read(&state, &headers).await?;
    Ok(Json(
        state
            .service
            .appointment_history(
                &caller,
                appointment_id,
                page.cursor.as_deref(),
                page.limit,
                state.service.observed_now(),
            )
            .await?,
    ))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListingQuery {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AppointmentListingQuery {
    external_reference_product: String,
    external_reference_record_type: String,
    external_reference_identifier: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OperationalAppointmentHttpQuery {
    service: String,
    location: String,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    time_basis: registry_scheduling_core::OperationalTimeBasis,
    #[serde(default)]
    offering: Option<String>,
    #[serde(default)]
    state: Option<registry_scheduling_core::AppointmentStateDocument>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    external_reference_product: Option<String>,
    #[serde(default)]
    external_reference_record_type: Option<String>,
    #[serde(default)]
    external_reference_identifier: Option<String>,
    #[serde(default)]
    access_profile: Option<String>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AvailabilityQuery {
    offering: String,
    #[serde(default)]
    start: Option<DateTime<Utc>>,
    #[serde(default)]
    end: Option<DateTime<Utc>>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    duration_minutes: Option<u32>,
    #[serde(default)]
    resource: Option<String>,
}

fn bounded_selection(
    duration_minutes: Option<u32>,
    resource: Option<String>,
) -> Result<registry_scheduling_core::AvailabilitySelection, HttpError> {
    if duration_minutes.is_some_and(|value| {
        !(1..=registry_scheduling_core::MAXIMUM_BOOKING_DURATION_MINUTES).contains(&value)
    }) {
        return Err(HttpError::plain(ProblemCode::RequestInvalid));
    }
    if let Some(resource) = &resource {
        bounded_identifier(resource)?;
    }
    Ok(registry_scheduling_core::AvailabilitySelection {
        duration_minutes,
        resource,
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExplainQuery {
    offering: String,
    start: DateTime<Utc>,
    duration_minutes: Option<u32>,
    resource: Option<String>,
}

async fn authenticate_read(state: &HttpState, headers: &HeaderMap) -> Result<Caller, HttpError> {
    authenticate_request(state, headers, |verified| {
        state.authenticator.authorize_read(verified)
    })
    .await
    .map_err(HttpError::with_scope_remedy)
}

async fn authenticate_operational_read(
    state: &HttpState,
    headers: &HeaderMap,
    profile: Option<&str>,
    filter: crate::operational::OperationalReadFilter,
) -> Result<crate::operational::AuthorizedOperationalRead, HttpError> {
    let now = state.service.observed_now();
    authenticate_request(state, headers, |verified| {
        state
            .authenticator
            .authorize_operational_read(verified, profile, filter, now)
    })
    .await
}

async fn authenticate_appointment_detail(
    state: &HttpState,
    headers: &HeaderMap,
) -> Result<(Caller, DetailAdmission), HttpError> {
    authenticate_request(state, headers, |verified| {
        state.authenticator.authorize_appointment_detail(verified)
    })
    .await
}

async fn authenticate_explain(state: &HttpState, headers: &HeaderMap) -> Result<Caller, HttpError> {
    authenticate_request(state, headers, |verified| {
        state.authenticator.authorize_explain(verified)
    })
    .await
    .map_err(HttpError::with_scope_remedy)
}

async fn authenticate_mutate(state: &HttpState, headers: &HeaderMap) -> Result<Caller, HttpError> {
    authenticate_request(state, headers, |verified| Ok(verified.caller)).await
}

/// Keep the bearer and its verifying issuer's audience together until the
/// route admits the caller. A context cannot replace a failed profile check.
async fn authenticate_request<T>(
    state: &HttpState,
    headers: &HeaderMap,
    authorize: impl FnOnce(Authenticated<'_>) -> Result<T, AuthenticationFailure>,
) -> Result<T, HttpError> {
    let token = bearer_token(headers)?;
    let auth = &state.authenticator;
    let verified = auth
        .verified_caller(token)
        .await
        .map_err(authentication_problem)?;
    let audience = verified.audience;
    let authority = finish_authentication(headers, authorize(verified))?;
    if let Some(context) = auth
        .verify_context(headers, audience, token)
        .map_err(invalid_context)?
    {
        let context = crate::audit::call_context(state.service.audit_hasher(), &context).map_err(
            |error| {
                tracing::error!(%error, "the verified call context could not be audited");
                HttpError::plain(ProblemCode::ServiceUnavailable)
            },
        )?;
        REQUEST_CALL_CONTEXT.with(|slot| {
            assert!(slot.set(context).is_ok(), "one call context per request");
        });
    }
    Ok(authority)
}

fn invalid_context(error: CallContextVerificationError) -> HttpError {
    let mut problem = HttpError::refused(RefusalCode::CallContextInvalid, error.failed_check());
    problem.note = problem.note.map(|note| note.with_remedy(error.reason()));
    problem
}

fn finish_authentication<T>(
    headers: &HeaderMap,
    result: Result<T, AuthenticationFailure>,
) -> Result<T, HttpError> {
    let authority = result.map_err(authentication_problem)?;
    refuse_unsupported_acting_for(headers).map_err(|error| {
        HttpError::refused(RefusalCode::ActingForUnsupported, error.failed_check())
    })?;
    Ok(authority)
}

fn bearer_token(headers: &HeaderMap) -> Result<&str, HttpError> {
    let refused = |check| HttpError::refused(RefusalCode::AuthenticationRefused, check);
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let authorization = values
        .next()
        .ok_or_else(|| refused(FailedCheck::CredentialMissing))?;
    if values.next().is_some() {
        return Err(refused(FailedCheck::CredentialMalformed));
    }
    let authorization = authorization
        .to_str()
        .map_err(|_| refused(FailedCheck::CredentialMalformed))?;
    parse_bearer_token(authorization).map_err(|error| refused(error.failed_check()))
}

/// The answer for a refused authentication, carrying the values and the
/// sentence the operator's log line names. Neither enters the response body.
fn authentication_problem(failure: AuthenticationFailure) -> HttpError {
    let AuthenticationFailure {
        error,
        declared,
        remedy,
    } = failure;
    let mut problem = authentication_error_problem(error);
    problem.declared = declared;
    if let Some(remedy) = remedy {
        problem.note = problem.note.map(|note| note.with_remedy(remedy));
    }
    problem
}

#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
fn authentication_error_problem(error: AuthenticationError) -> HttpError {
    match error {
        AuthenticationError::Refused(check)
        | AuthenticationError::Claims(check)
        | AuthenticationError::Profile(check) => match check.class() {
            RefusalClass::Credential => {
                HttpError::refused(RefusalCode::AuthenticationRefused, check)
            }
            RefusalClass::Admission => HttpError::refused(RefusalCode::ProfileNotAuthorized, check),
            RefusalClass::Unavailable => HttpError::unavailable(check),
        },
        AuthenticationError::DevelopmentAssertion => HttpError::refused(
            RefusalCode::DevelopmentAssertion,
            FailedCheck::TaskGrantClaims,
        ),
        AuthenticationError::AmbiguousProfile(access_profiles) => {
            HttpError::ambiguous_profile(access_profiles)
        }
        // The verifier reached no verdict, so the credential is not what is
        // wrong. Answering 401 here would challenge a caller holding a good
        // token and invite it to rotate one during an outage that is ours;
        // `service.unavailable` carries `Retry-After` instead.
        AuthenticationError::Unavailable => {
            HttpError::unavailable(FailedCheck::KeySourceUnavailable)
        }
    }
}

/// The most octets of a cancellation reason.
///
/// The column the reason lands in refuses more, and a database CHECK that
/// fires during a commitment reaches the caller as service.unavailable: the
/// service would be reported down for a request only the caller can fix. The
/// edge refuses the same size first, and answers request.invalid.
const MAXIMUM_CANCELLATION_REASON_BYTES: usize = 4096;

/// Bound every caller-supplied string an admission request carries.
///
/// All of them are stored: the ledger entry and the idempotency receipt keep
/// them verbatim, so an unbounded string is an unbounded write for anyone
/// holding a credential. The bounds are the authoring
/// grammar's own, not new numbers: an offering and a channel are policy
/// identifiers, a capability, a prerequisite and a duplicate key are scoped
/// references, and a request may name no more references than a policy
/// collection may hold. A value outside them could never have matched
/// anything the deployment published.
fn bounded_admission(request: &AdmissionRequest) -> Result<(), HttpError> {
    bounded_identifier(&request.offering)?;
    if let Some(channel) = &request.channel {
        bounded_identifier(channel)?;
    }
    if let Some(duplicate_key) = &request.duplicate_key {
        bounded_reference(duplicate_key)?;
    }
    bounded_references(&request.capabilities)?;
    bounded_references(&request.prerequisites)?;
    if request.external_references.len() > MAXIMUM_COLLECTION_ENTRIES {
        return Err(HttpError::plain(ProblemCode::RequestInvalid));
    }
    let mut unique = BTreeSet::new();
    for reference in &request.external_references {
        bounded_external_reference(reference)?;
        if !unique.insert((
            reference.product.as_str(),
            reference.record_type.as_str(),
            reference.identifier.as_str(),
        )) {
            return Err(HttpError::plain(ProblemCode::RequestInvalid));
        }
    }
    if request.party_references.len() > registry_scheduling_core::MAXIMUM_PARTY_REFERENCES {
        return Err(HttpError::plain(ProblemCode::RequestInvalid));
    }
    let mut unique_parties = BTreeSet::new();
    for party in &request.party_references {
        bounded_external_reference(&party.reference)?;
        if !unique_parties.insert((
            party.role,
            party.reference.product.as_str(),
            party.reference.record_type.as_str(),
            party.reference.identifier.as_str(),
        )) {
            return Err(HttpError::plain(ProblemCode::RequestInvalid));
        }
    }
    Ok(())
}

fn bounded_external_reference(reference: &ExternalReference) -> Result<(), HttpError> {
    bounded_identifier(&reference.product)?;
    bounded_identifier(&reference.record_type)?;
    bounded_reference(&reference.identifier)
}

/// One policy identifier as the authored grammar admits it.
fn bounded_identifier(value: &str) -> Result<(), HttpError> {
    valid_identifier(value)
        .then_some(())
        .ok_or(HttpError::plain(ProblemCode::RequestInvalid))
}

/// One scoped reference as the authored grammar admits it.
fn bounded_reference(value: &str) -> Result<(), HttpError> {
    valid_reference(value)
        .then_some(())
        .ok_or(HttpError::plain(ProblemCode::RequestInvalid))
}

/// A list of scoped references, no longer than a policy collection may be.
fn bounded_references(values: &[String]) -> Result<(), HttpError> {
    if values.len() > MAXIMUM_COLLECTION_ENTRIES {
        return Err(HttpError::plain(ProblemCode::RequestInvalid));
    }
    values.iter().try_for_each(|value| bounded_reference(value))
}

/// The free text a cancellation may carry, bounded to what the column holds.
fn bounded_reason(reason: Option<&str>) -> Result<(), HttpError> {
    match reason {
        Some(reason) if reason.len() > MAXIMUM_CANCELLATION_REASON_BYTES => {
            Err(HttpError::plain(ProblemCode::RequestInvalid))
        }
        _ => Ok(()),
    }
}

/// The idempotency key every mutating command carries: present, bounded, and
/// graphical, so it can never smuggle a header-breaking byte.
fn idempotency_key(headers: &HeaderMap) -> Result<&str, HttpError> {
    registry_platform_httpsec::extract_idempotency_key(headers)
        .map_err(|_| HttpError::plain(ProblemCode::IdempotencyKeyInvalid))
}

#[derive(Clone)]
struct DevelopmentGrantPeer;

/// A stored refusal whose note is carried forward for rendering.
#[derive(Clone)]
struct ReplayedRefusal;

/// Record the check without exposing it through the development renderer.
#[derive(Clone)]
struct OperatorOnlyRefusal(RefusalNote);

/// One answer from the closed vocabulary, as an HTTP answer: every product
/// decision and every request-edge rejection renders through the same pinned
/// document. A refusal of authority also carries the check it failed, which
/// reaches the recorder and the development renderer through the response
/// extensions.
#[derive(Debug, Clone)]
pub struct HttpError {
    development_grant_peer: bool,
    problem: ProblemCode,
    note: Option<RefusalNote>,
    /// The operator-declared scope values a scope refusal's log line names.
    declared: Option<DeclaredScope>,
    /// Admitting access profile ids for `access-profile.ambiguous` answers.
    access_profiles: Option<Vec<String>>,
}

impl HttpError {
    /// An answer that is not a refusal of authority. A refusal code is built
    /// with [`HttpError::refused`] so it names its check.
    pub(crate) fn plain(problem: ProblemCode) -> Self {
        if RefusalCode::of(problem).is_some() {
            debug_assert!(false, "a refusal was built without its failed check");
            tracing::error!(
                code = problem.code(),
                "a refusal was answered without its failed check"
            );
        }
        Self {
            problem,
            note: None,
            declared: None,
            development_grant_peer: false,
            access_profiles: None,
        }
    }

    /// A refusal of authority, with the check it failed.
    pub(crate) fn refused(code: RefusalCode, check: FailedCheck) -> Self {
        Self {
            problem: code.problem(),
            note: Some(RefusalNote::new(check)),
            declared: None,
            development_grant_peer: false,
            access_profiles: None,
        }
    }

    /// `service.unavailable`, counted under the check that could not be made.
    pub(crate) fn unavailable(check: FailedCheck) -> Self {
        Self {
            problem: ProblemCode::ServiceUnavailable,
            note: Some(RefusalNote::new(check)),
            declared: None,
            development_grant_peer: false,
            access_profiles: None,
        }
    }

    /// `access-profile.ambiguous`, naming the sorted profiles that admitted
    /// this token on this route. Not counted as a refusal.
    pub(crate) fn ambiguous_profile(access_profiles: Vec<String>) -> Self {
        Self {
            problem: ProblemCode::AccessProfileAmbiguous,
            note: None,
            declared: None,
            development_grant_peer: false,
            access_profiles: Some(access_profiles),
        }
    }

    /// Name the setting the operator checks when this is a scope refusal of
    /// a read or explain route.
    fn with_scope_remedy(mut self) -> Self {
        self.note = self.note.map(|note| {
            if note.check == FailedCheck::Scope {
                note.with_remedy(SCOPE_REMEDY)
            } else {
                note
            }
        });
        self
    }
}

/// The fixed operator hint on a read or explain scope refusal.
const SCOPE_REMEDY: &str =
    "check scopeClaim on the issuer entry under authentication.oidc.issuers, and readsScope or explainScope";

impl From<ServiceError> for HttpError {
    fn from(error: ServiceError) -> Self {
        match error {
            ServiceError::Problem(problem) => Self::plain(problem),
            ServiceError::DevelopmentGrantPeer => Self {
                development_grant_peer: true,
                ..Self::unavailable(FailedCheck::TaskGrantStatus)
            },
            ServiceError::Refused { code, check } => Self::refused(code, check),
        }
    }
}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        let mut response = match self.access_profiles {
            Some(access_profiles) => ambiguous_profile_response(access_profiles),
            None => problem_response(self.problem),
        };
        if self.development_grant_peer {
            response.extensions_mut().insert(DevelopmentGrantPeer);
        }

        if let Some(note) = self.note {
            if self.problem == ProblemCode::CallContextInvalid {
                response.extensions_mut().insert(OperatorOnlyRefusal(note));
            } else {
                response.extensions_mut().insert(note);
            }
        }
        if let Some(declared) = self.declared {
            response.extensions_mut().insert(declared);
        }
        response
    }
}

/// Record the refusals the routes answer. The edge layers wrap this one, so
/// the request's trace is in scope when a refusal is recorded.
fn with_refusal_recording<S>(routes: Router<S>, recorder: Arc<RefusalRecorder>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    routes.layer(middleware::from_fn_with_state(recorder, record_refusals))
}

/// Count and log each fresh refusal once after the route has answered.
/// A replay carries its original note for development projection.
async fn record_refusals(
    State(recorder): State<Arc<RefusalRecorder>>,
    request: Request,
    next: Next,
) -> Response {
    let response = next.run(request).await;
    if response.extensions().get::<ReplayedRefusal>().is_some() {
        return response;
    }
    let extensions = response.extensions();
    if let Some(note) = extensions.get::<RefusalNote>().copied().or_else(|| {
        extensions
            .get::<OperatorOnlyRefusal>()
            .map(|private| private.0)
    }) {
        let trace = current_trace();
        let declared = response.extensions().get::<DeclaredScope>();
        if response
            .extensions()
            .get::<DevelopmentGrantPeer>()
            .is_some()
        {
            if let Some(line) = recorder.record(note.check) {
                tracing::warn!(
                    decision = "refused",
                    failed_check = line.failed_check,
                    suppressed = line.suppressed,
                    trace_id = %trace.trace_id,
                    error_code = registry_platform_oidc::task_grant::DEVELOPMENT_PEER_CODE,
                    pointer = "/taskGrantStatus",
                    suggested_action = "Point the runtime at a production grant authority.",
                    "task grant refused"
                );
            }
        } else {
            record_refusal!(
                recorder,
                note,
                trace_id = &trace.trace_id,
                declared = declared
            );
        }
    }
    response
}

fn current_trace() -> TraceContext {
    REQUEST_TRACE
        .try_with(Clone::clone)
        .unwrap_or_else(|_| TraceContext::server_created())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct AmbiguousProfileProblemBody {
    #[serde(flatten)]
    problem: ProblemBody,
    access_profiles: Vec<String>,
}

/// Render `access-profile.ambiguous` with the sorted profile ids that admitted
/// this token on this route.
fn ambiguous_profile_response(access_profiles: Vec<String>) -> Response {
    let trace = current_trace();
    let problem = ProblemCode::AccessProfileAmbiguous;
    let status = problem.http_status();
    let body = AmbiguousProfileProblemBody {
        problem: ProblemBody {
            type_uri: type_uri(problem.code()),
            title: problem.title(),
            status,
            detail: problem.detail(),
            code: problem.code(),
            trace_id: trace.trace_id.clone(),
        },
        access_profiles,
    };
    finish_problem(status, body, &trace)
}

/// Render one problem: the pinned code, title, status, and detail
/// from the closed vocabulary, under the answering request's trace.
fn problem_response(problem: ProblemCode) -> Response {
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
    finish_problem(status, body, &trace)
}

fn finish_problem<T: serde::Serialize>(status: u16, body: T, trace: &TraceContext) -> Response {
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
    response
}

/// Answer a replayed idempotency key exactly as the stored attempt first
/// answered. A release's empty receipt answers as an empty 204 again. A
/// refusal receipt carries its problem without a trace id, so it re-renders
/// from its pinned code under the answering request's trace: the first
/// answer's words, this answer's correlation. A stored check is restored
/// through the same refusal note the first answer used, with a marker that
/// skips recording. A receipt in no known shape is corrupt stored state:
/// the caller learns nothing from it.
fn replay_response(status_code: u16, receipt: Value) -> Response {
    if receipt.is_null() {
        return StatusCode::NO_CONTENT.into_response();
    }
    let Some(code) = receipt
        .get("problem")
        .and_then(|problem| problem.get("code"))
        .and_then(Value::as_str)
    else {
        tracing::error!("a stored attempt receipt carries no recognizable problem");
        return problem_response(ProblemCode::ServiceUnavailable);
    };
    match ProblemCode::from_code(code) {
        Some(problem) => {
            if problem.http_status() != status_code {
                tracing::warn!(
                    stored = status_code,
                    pinned = problem.http_status(),
                    "a stored attempt receipt disagrees with its pinned status"
                );
            }
            if let Some(value) = receipt.get(RECEIPT_FAILED_CHECK) {
                let check = value.as_str().and_then(|label| {
                    FailedCheck::ALL
                        .into_iter()
                        .find(|check| check.as_str() == label)
                });
                if let (Some(code), Some(check)) = (RefusalCode::of(problem), check) {
                    let mut response = HttpError::refused(code, check).into_response();
                    response.extensions_mut().insert(ReplayedRefusal);
                    return response;
                }
                tracing::error!("a stored attempt receipt carries an invalid failed check");
            }
            problem_response(problem)
        }
        None => {
            tracing::error!(code, "a stored attempt receipt carries an unknown code");
            problem_response(ProblemCode::ServiceUnavailable)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::header::IntoHeaderName;
    use axum::http::Request;
    use registry_scheduling_core::{
        PartyCounts, IDEMPOTENCY_KEY_HEADER, MAXIMUM_IDEMPOTENCY_KEY_BYTES,
    };
    use tower::ServiceExt;

    const TRACEPARENT: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";
    const TRACE_ID: &str = "0123456789abcdef0123456789abcdef";

    fn traced_request(method: &str, uri: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("traceparent", TRACEPARENT)
            .body(Body::empty())
            .expect("a traced test request")
    }

    /// Drive one in-process request to its answer; an infallible router
    /// always answers.
    async fn send(router: Router, request: Request<Body>) -> Response {
        router
            .oneshot(request)
            .await
            .expect("an in-process request always answers")
    }

    async fn body_json(response: Response) -> serde_json::Value {
        let bytes = to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("a bounded test body");
        serde_json::from_slice(&bytes).expect("a JSON test body")
    }

    /// The edge under test, without a service behind it: the boundary layers
    /// and the fallbacks are the surface these tests pin.
    ///
    /// The identified-resource routes are carried under their own templates,
    /// reading their segment with the extractor the real handlers use, so a
    /// segment the extractor refuses is refused here exactly as it is in the
    /// assembled router.
    fn edge_router() -> Router {
        async fn echo(Json(_): Json<CancelAppointmentRequest>) -> StatusCode {
            StatusCode::OK
        }
        async fn identified(Path(_): Path<Uuid>) -> StatusCode {
            StatusCode::NO_CONTENT
        }
        async fn listing(Query(_): Query<ListingQuery>) -> StatusCode {
            StatusCode::OK
        }
        async fn availability_query(Query(_): Query<AvailabilityQuery>) -> StatusCode {
            StatusCode::OK
        }
        async fn explain_query(Query(_): Query<ExplainQuery>) -> StatusCode {
            StatusCode::OK
        }
        http_edge(
            Router::new()
                .route("/v1/echo", post(echo))
                .route("/v1/listing", get(listing))
                .route("/v1/availability-query", get(availability_query))
                .route("/v1/explain-query", get(explain_query))
                .route(HOLD_ROUTE, delete(identified))
                .route(APPOINTMENT_ROUTE, get(identified)),
            Posture::Production,
        )
    }

    /// The refusals a request can meet, by case name, as the handlers build
    /// them: one route that answers each one under the recording layer.
    fn refusal_case(case: &str) -> HttpError {
        match case {
            "credential-missing" => bearer_token(&HeaderMap::new()).unwrap_err(),
            "credential-malformed" => {
                bearer_token(&headers_with(AUTHORIZATION, "Bearer a b")).unwrap_err()
            }
            "token-signature" => authentication_error_problem(AuthenticationError::Refused(
                FailedCheck::TokenSignature,
            )),
            "token-client" => {
                authentication_error_problem(AuthenticationError::Refused(FailedCheck::TokenClient))
            }
            "actor-kind" => {
                authentication_error_problem(AuthenticationError::Refused(FailedCheck::ActorKind))
            }
            "task-grant-claims" => authentication_error_problem(AuthenticationError::Claims(
                FailedCheck::TaskGrantClaims,
            )),
            "task-grant-expired" => authentication_error_problem(AuthenticationError::Claims(
                FailedCheck::TaskGrantExpired,
            )),
            "scope" => {
                authentication_error_problem(AuthenticationError::Profile(FailedCheck::Scope))
                    .with_scope_remedy()
            }
            "operation" => {
                HttpError::refused(RefusalCode::ProfileNotAuthorized, FailedCheck::Operation)
            }
            "acting-for" => {
                finish_authentication(&headers_with("registry-acting-for", "canary-party"), Ok(()))
                    .unwrap_err()
            }
            "task-grant-missing" => ServiceError::Refused {
                code: RefusalCode::OperationNotAuthorized,
                check: FailedCheck::TaskGrantMissing,
            }
            .into(),
            "visibility" => ServiceError::Refused {
                code: RefusalCode::OperationNotAuthorized,
                check: FailedCheck::Visibility,
            }
            .into(),
            "task-grant-lifetime" => HttpError::refused(
                RefusalCode::GrantLifetimeTooLong,
                FailedCheck::TaskGrantLifetime,
            ),
            "key-source-unavailable" => {
                authentication_error_problem(AuthenticationError::Unavailable)
            }
            "development-assertion" => {
                authentication_error_problem(AuthenticationError::DevelopmentAssertion)
            }
            "plain" => HttpError::plain(ProblemCode::RequestInvalid),
            "grant-peer" => ServiceError::DevelopmentGrantPeer.into(),
            "grant-unavailable" => ServiceError::Problem(ProblemCode::ServiceUnavailable).into(),
            other => unreachable!("no refusal case named {other}"),
        }
    }

    fn refusal_router(recorder: Arc<RefusalRecorder>) -> Router {
        async fn refuse(Path(case): Path<String>) -> HttpError {
            refusal_case(&case)
        }
        http_edge(
            with_refusal_recording(Router::new().route("/refuse/{case}", get(refuse)), recorder),
            Posture::Production,
        )
    }

    #[test]
    fn the_openapi_document_names_every_served_route_and_problem() {
        let document: Value = serde_json::from_str(include_str!(
            "../../../products/scheduling/generated/registry-scheduling.openapi.json"
        ))
        .unwrap();
        let refusals = Arc::new(RefusalRecorder::new("scheduling").unwrap());
        registry_platform_testing::assert_routes_match_openapi(
            &unbound_router(Posture::Production, refusals),
            &document,
        );
        // The document itself says which registered codes no operation answers yet.
        let reserved: Vec<&str> = document["x-registry-scheduling-reserved-problems"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        registry_platform_testing::assert_problems_match_openapi(
            ProblemCode::ALL
                .iter()
                .map(|problem| (problem.code(), problem.http_status())),
            &reserved,
            &document,
        );
    }

    fn refusal_exposition(recorder: &RefusalRecorder) -> String {
        let mut out = registry_platform_metrics::Exposition::new();
        recorder
            .counter()
            .write(&mut out)
            .expect("the counter writes");
        out.finish()
    }

    fn refusal_lines(captured: &registry_platform_testing::CapturedDiagnosticLogs) -> Vec<Value> {
        captured
            .text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("JSON diagnostic"))
            .filter(|event| event["fields"]["message"] == "request refused")
            .collect()
    }

    const REFUSAL_CASES: [&str; 12] = [
        "credential-missing",
        "credential-malformed",
        "token-signature",
        "token-client",
        "actor-kind",
        "task-grant-claims",
        "task-grant-expired",
        "scope",
        "operation",
        "task-grant-missing",
        "visibility",
        "task-grant-lifetime",
    ];

    /// The renderer answers each refusal code with the status, headers and
    /// body the golden file holds, with the trace id removed. The cases build
    /// each error directly, so this pins the rendering. The postgres suite
    /// pins which code each real path answers.
    #[tokio::test]
    async fn the_refusal_renderer_matches_the_golden_bodies() {
        use tracing::instrument::WithSubscriber as _;
        let recorder = Arc::new(RefusalRecorder::new("scheduling").unwrap());
        let mut observed = serde_json::Map::new();
        for case in REFUSAL_CASES
            .into_iter()
            .chain(["key-source-unavailable", "development-assertion"])
        {
            let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
            let response = refusal_router(Arc::clone(&recorder))
                .oneshot(traced_request("GET", &format!("/refuse/{case}")))
                .with_subscriber(captured.subscriber())
                .await
                .expect("an in-process request always answers");
            let header = |name: &str| {
                response
                    .headers()
                    .get(name)
                    .map(|value| value.to_str().expect("an ASCII header").to_owned())
            };
            let mut entry = serde_json::json!({
                "status": response.status().as_u16(),
                "contentType": header("content-type"),
                "wwwAuthenticate": header("www-authenticate"),
                "retryAfter": header("retry-after"),
                "cacheControl": header("cache-control"),
            });
            let mut body = body_json(response).await;
            assert_eq!(body["traceId"], TRACE_ID, "{case}");
            body.as_object_mut().unwrap().remove("traceId");
            entry["body"] = body;
            observed.insert(case.to_owned(), entry);
        }
        let golden: Value =
            serde_json::from_str(include_str!("../tests/golden/refusal-answers.json"))
                .expect("the golden file is JSON");
        assert_eq!(Value::Object(observed), golden);
    }

    #[tokio::test]
    async fn development_grant_peer_is_logged_without_changing_the_answer() {
        use tracing::instrument::WithSubscriber as _;
        let recorder = Arc::new(RefusalRecorder::new("scheduling").unwrap());
        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        let app = refusal_router(Arc::clone(&recorder));
        let peer = app
            .clone()
            .oneshot(traced_request("GET", "/refuse/grant-peer"))
            .with_subscriber(captured.subscriber())
            .await
            .unwrap();
        let unavailable = app
            .oneshot(traced_request("GET", "/refuse/grant-unavailable"))
            .await
            .unwrap();
        assert_eq!(peer.status(), unavailable.status());
        assert_eq!(peer.headers(), unavailable.headers());
        assert_eq!(
            to_bytes(peer.into_body(), 4096).await.unwrap(),
            to_bytes(unavailable.into_body(), 4096).await.unwrap(),
        );
        let logs = captured.text();
        assert!(
            logs.contains("platform.task-grant.development-peer"),
            "{logs}"
        );
        assert!(logs.contains("/taskGrantStatus"), "{logs}");
        assert!(refusal_exposition(&recorder).contains("check=\"task-grant-status\"} 1"));
    }

    #[tokio::test]
    async fn each_refusal_is_counted_and_logged_once_under_its_check() {
        use tracing::instrument::WithSubscriber as _;
        for (case, check) in [
            ("credential-missing", "credential-missing"),
            ("credential-malformed", "credential-malformed"),
            ("token-signature", "token-signature"),
            ("scope", "scope"),
            ("operation", "operation"),
            ("acting-for", "operation"),
            ("task-grant-missing", "task-grant-missing"),
            ("visibility", "visibility"),
            ("task-grant-lifetime", "task-grant-lifetime"),
            ("key-source-unavailable", "key-source-unavailable"),
        ] {
            let recorder = Arc::new(RefusalRecorder::new("scheduling").unwrap());
            let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
            let request = Request::builder()
                .uri(format!("/refuse/{case}"))
                .header("traceparent", TRACEPARENT)
                .header("authorization", "Bearer canary-credential-value")
                .header("x-canary", "canary-header-value")
                .body(Body::empty())
                .unwrap();
            refusal_router(Arc::clone(&recorder))
                .oneshot(request)
                .with_subscriber(captured.subscriber())
                .await
                .expect("an in-process request always answers");
            let exposition = refusal_exposition(&recorder);
            assert!(
                exposition.contains(&format!(
                    "scheduling_request_refusals_total{{check=\"{check}\"}} 1"
                )),
                "{case}: {exposition}"
            );
            assert_eq!(
                exposition.matches("} 1\n").count(),
                1,
                "{case} counted under one check only"
            );
            let lines = refusal_lines(&captured);
            assert_eq!(lines.len(), 1, "{case}");
            assert_eq!(lines[0]["fields"]["failed_check"], check, "{case}");
            assert_eq!(lines[0]["fields"]["decision"], "refused", "{case}");
            assert_eq!(lines[0]["fields"]["trace_id"], TRACE_ID, "{case}");
            let rendered = captured.text();
            assert!(!rendered.contains("canary"), "{case}: {rendered}");
        }
    }

    #[tokio::test]
    async fn a_scope_refusal_names_the_settings_to_check() {
        use tracing::instrument::WithSubscriber as _;
        let recorder = Arc::new(RefusalRecorder::new("scheduling").unwrap());
        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        refusal_router(recorder)
            .oneshot(traced_request("GET", "/refuse/scope"))
            .with_subscriber(captured.subscriber())
            .await
            .unwrap();
        let lines = refusal_lines(&captured);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["fields"]["remedy"], SCOPE_REMEDY);
    }

    #[tokio::test]
    async fn an_answer_that_is_not_a_refusal_records_nothing() {
        use tracing::instrument::WithSubscriber as _;
        let recorder = Arc::new(RefusalRecorder::new("scheduling").unwrap());
        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        let response = refusal_router(Arc::clone(&recorder))
            .oneshot(traced_request("GET", "/refuse/plain"))
            .with_subscriber(captured.subscriber())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(!refusal_exposition(&recorder).contains("} 1\n"));
        assert!(refusal_lines(&captured).is_empty());
    }

    #[tokio::test]
    async fn a_flood_of_one_refusal_is_counted_in_full_and_logged_in_part() {
        use tracing::instrument::WithSubscriber as _;
        let recorder = Arc::new(RefusalRecorder::new("scheduling").unwrap());
        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        let router = refusal_router(Arc::clone(&recorder));
        for _ in 0..50 {
            router
                .clone()
                .oneshot(traced_request("GET", "/refuse/token-signature"))
                .with_subscriber(captured.subscriber())
                .await
                .unwrap();
        }
        assert!(refusal_exposition(&recorder)
            .contains("scheduling_request_refusals_total{check=\"token-signature\"} 50"));
        assert_eq!(
            refusal_lines(&captured).len(),
            registry_platform_authcommon::REFUSAL_LOG_LINES_PER_WINDOW as usize
        );
    }

    #[tokio::test]
    async fn a_development_assertion_answers_with_one_bearer_challenge_and_claims_check() {
        let response =
            authentication_error_problem(AuthenticationError::DevelopmentAssertion).into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[WWW_AUTHENTICATE], "Bearer");
        assert_eq!(
            response.extensions().get::<RefusalNote>().unwrap().check,
            FailedCheck::TaskGrantClaims
        );
        assert_eq!(
            body_json(response).await["code"],
            registry_platform_oidc::DEVELOPMENT_ASSERTION_CODE
        );
    }

    #[test]
    fn a_problem_code_is_a_refusal_exactly_when_it_refuses_authority() {
        let refusals: Vec<_> = ProblemCode::ALL
            .iter()
            .filter(|problem| RefusalCode::of(**problem).is_some())
            .map(|problem| problem.code())
            .collect();
        assert_eq!(
            refusals,
            [
                "acting-for.unsupported",
                "authentication.refused",
                "call-context.invalid",
                "grant.lifetime-too-long",
                "operation.not-authorized",
                "platform.task-grant.development-assertion",
                "profile.not-authorized"
            ]
        );
        for problem in ProblemCode::ALL {
            if let Some(code) = RefusalCode::of(*problem) {
                assert_eq!(code.problem(), *problem);
            }
        }
    }

    #[tokio::test]
    async fn call_context_failure_is_operator_only_even_in_development() {
        use tracing::instrument::WithSubscriber as _;

        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        let recorder = Arc::new(RefusalRecorder::new("scheduling").unwrap());
        let app = with_refusal_recording(
            Router::new().route(
                "/",
                get(|| async { invalid_context(CallContextVerificationError::MalformedToken) }),
            ),
            recorder,
        )
        .layer(name_failed_check(Posture::Development));
        let response = app
            .oneshot(traced_request("GET", "/"))
            .with_subscriber(captured.subscriber())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert_eq!(body["code"], "call-context.invalid");
        assert!(body.get("failedCheck").is_none());
        assert!(!body.to_string().contains("malformed-token"));
        let lines = refusal_lines(&captured);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["fields"]["remedy"], "malformed-token");
    }

    #[tokio::test]
    async fn an_unknown_route_answers_the_pinned_problem_under_the_callers_trace() {
        let response = send(edge_router(), traced_request("GET", "/v1/nothing")).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        assert_eq!(response.headers().get("traceparent").unwrap(), TRACEPARENT);
        let body = body_json(response).await;
        assert_eq!(
            body["type"],
            "https://id.registrystack.org/problems/registry-scheduling/request/not-found"
        );
        assert_eq!(body["title"], "Route not found");
        assert_eq!(body["status"], 404);
        assert_eq!(body["detail"], "The requested route does not exist.");
        assert_eq!(body["code"], "request.not-found");
        assert_eq!(body["traceId"], TRACE_ID);
    }

    #[tokio::test]
    async fn a_known_route_with_a_foreign_method_is_method_not_allowed() {
        let response = send(edge_router(), traced_request("POST", "/v1/nothing")).await;
        // The method fallback wins over the route fallback for a path no
        // route claims at all.
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = send(edge_router(), traced_request("GET", "/v1/echo")).await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        let body = body_json(response).await;
        assert_eq!(body["code"], "request.method-not-allowed");
        assert_eq!(body["status"], 405);
    }

    #[tokio::test]
    async fn framework_rejections_normalize_to_request_problems() {
        // Malformed JSON is a 400, a type mismatch a 422, and a non-JSON
        // content type a 415: three framework answers, one problem vocabulary.
        let malformed = Request::builder()
            .method("POST")
            .uri("/v1/echo")
            .header("content-type", "application/json")
            .body(Body::from("this is not json"))
            .unwrap();
        let response = send(edge_router(), malformed).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert_eq!(body["code"], "request.invalid");

        let mismatched = Request::builder()
            .method("POST")
            .uri("/v1/echo")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"observedRevision": "not a number"}"#))
            .unwrap();
        let response = send(edge_router(), mismatched).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = body_json(response).await;
        assert_eq!(body["code"], "request.unprocessable");

        let wrong_media = Request::builder()
            .method("POST")
            .uri("/v1/echo")
            .header("content-type", "text/plain")
            .body(Body::from(r#"{"x":1}"#))
            .unwrap();
        let response = send(edge_router(), wrong_media).await;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let body = body_json(response).await;
        assert_eq!(body["code"], "request.unsupported-media-type");
    }

    #[tokio::test]
    async fn an_oversized_body_normalizes_to_the_body_too_large_problem() {
        let oversized = Request::builder()
            .method("POST")
            .uri("/v1/echo")
            .header("content-type", "application/json")
            .body(Body::from(vec![b' '; 1024 * 1024 + 1]))
            .unwrap();
        let response = send(edge_router(), oversized).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        let body = body_json(response).await;
        assert_eq!(body["code"], "request.body-too-large");
        assert_eq!(body["status"], 413);
        assert_eq!(body["traceId"].as_str().map(str::len), Some(32));
    }

    #[tokio::test]
    async fn listing_and_availability_queries_refuse_unknown_fields() {
        for uri in [
            "/v1/listing?limti=10",
            "/v1/availability-query?offering=general&strat=2026-10-23T00%3A00%3A00Z",
            "/v1/availability-query?offering=general&duration_minutes=60",
            "/v1/explain-query?offering=general&start=2026-10-23T00%3A00%3A00Z&duration_minutes=60",
            "/v1/explain-query?offering=general&start=2026-10-23T00%3A00%3A00Z&resorce=room-a",
        ] {
            let response = send(edge_router(), traced_request("GET", uri)).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let body = body_json(response).await;
            assert_eq!(body["code"], "request.invalid", "{uri}");
            assert_eq!(body["status"], 400, "{uri}");
        }
    }

    #[tokio::test]
    async fn listing_and_availability_queries_keep_their_declared_fields() {
        for uri in [
            "/v1/listing?cursor=opaque&limit=10",
            "/v1/availability-query?offering=general&start=2026-10-23T00%3A00%3A00Z&end=2026-10-24T00%3A00%3A00Z&cursor=opaque&limit=10",
            "/v1/availability-query?offering=general&durationMinutes=60&resource=room-a",
            "/v1/explain-query?offering=general&start=2026-10-23T00%3A00%3A00Z&durationMinutes=60&resource=room-a",
        ] {
            let response = send(edge_router(), traced_request("GET", uri)).await;
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
        }
    }

    #[tokio::test]
    async fn a_path_segment_that_is_not_an_identifier_is_a_request_problem() {
        // The two operations whose only caller-controlled input is the path
        // segment. The segment is read before the handler runs, so a segment
        // that is not an identifier never reaches authentication and never
        // reaches the store: the edge answers it, and the OpenAPI document
        // declares that answer for every operation carrying a path parameter.
        for (method, uri) in [
            ("DELETE", "/v1/holds/not-an-identifier"),
            ("GET", "/v1/appointments/not-an-identifier"),
        ] {
            let response = send(edge_router(), traced_request(method, uri)).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                response.headers().get(CONTENT_TYPE).unwrap(),
                "application/problem+json"
            );
            let body = body_json(response).await;
            assert_eq!(body["status"], 400);
            assert_eq!(body["code"], "request.invalid");
            assert_eq!(
                body["type"],
                "https://id.registrystack.org/problems/registry-scheduling/request/invalid"
            );
            assert_eq!(body["traceId"], TRACE_ID);
        }
    }

    #[tokio::test]
    async fn answers_carry_no_store_and_the_callers_trace() {
        let response = send(
            edge_router(),
            Request::builder()
                .method("POST")
                .uri("/v1/echo")
                .header("traceparent", TRACEPARENT)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"observedRevision": 1}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        // The answering traceparent keeps the caller's trace id under a fresh
        // server span id: pin the trace id segment, not the whole header.
        let answered = response
            .headers()
            .get("traceparent")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(&answered[3..35], TRACE_ID);
    }

    #[test]
    fn every_problem_of_the_closed_vocabulary_renders_its_pinned_document() {
        for problem in ProblemCode::ALL {
            let response = problem_response(*problem);
            let status = StatusCode::from_u16(problem.http_status()).unwrap();
            assert_eq!(response.status(), status, "the code {}", problem.code());
        }
    }

    #[tokio::test]
    async fn product_problems_carry_the_vocabulary_dialect() {
        let trace = TraceContext::from_headers(&{
            let mut headers = HeaderMap::new();
            headers.insert(
                "traceparent",
                TRACEPARENT.parse().expect("a valid traceparent"),
            );
            headers
        });
        let response = REQUEST_TRACE
            .scope(trace.clone(), async {
                problem_response(ProblemCode::CapacityExhausted)
            })
            .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = body_json(response).await;
        assert_eq!(body["type"], type_uri("capacity.exhausted"));
        assert_eq!(body["title"], "Capacity exhausted");
        assert_eq!(body["status"], 409);
        assert_eq!(body["detail"], ProblemCode::CapacityExhausted.detail());
        assert_eq!(body["code"], "capacity.exhausted");
        assert_eq!(
            body["traceId"],
            serde_json::to_value(&trace.trace_id).unwrap()
        );
    }

    #[tokio::test]
    async fn an_unauthenticated_problem_challenges_for_a_bearer() {
        let response = REQUEST_TRACE
            .scope(TraceContext::server_created(), async {
                problem_response(ProblemCode::AuthenticationRefused)
            })
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers().get(WWW_AUTHENTICATE).unwrap(), "Bearer");
    }

    #[tokio::test]
    async fn an_unavailable_problem_names_a_retry_interval() {
        let response = REQUEST_TRACE
            .scope(TraceContext::server_created(), async {
                problem_response(ProblemCode::ServiceUnavailable)
            })
            .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers().get(RETRY_AFTER).unwrap(), "5");
    }

    #[tokio::test]
    async fn a_verifier_that_cannot_answer_is_unavailable_not_a_challenge() {
        // A 401 tells a caller its credential is wrong. When the issuer's key
        // material cannot be reached, nothing has been learned about the
        // credential, so the caller is told to come back instead of being sent
        // to rotate a working token.
        let problem = authentication_error_problem(AuthenticationError::Unavailable);
        assert!(matches!(
            problem,
            HttpError {
                problem: ProblemCode::ServiceUnavailable,
                ..
            }
        ));
        let response = REQUEST_TRACE
            .scope(TraceContext::server_created(), async {
                problem_response(problem.problem)
            })
            .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers().get(RETRY_AFTER).unwrap(), "5");
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
        let body = body_json(response).await;
        assert_eq!(body["code"], "service.unavailable");
    }

    #[test]
    fn a_refused_credential_still_answers_a_challenge() {
        for refusal in [
            AuthenticationError::Refused(FailedCheck::TokenSignature),
            AuthenticationError::Claims(FailedCheck::TokenClaims),
        ] {
            assert!(matches!(
                authentication_error_problem(refusal),
                HttpError {
                    problem: ProblemCode::AuthenticationRefused,
                    ..
                }
            ));
        }
        assert!(matches!(
            authentication_error_problem(AuthenticationError::Profile(FailedCheck::Scope)),
            HttpError {
                problem: ProblemCode::ProfileNotAuthorized,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn unlisted_token_client_answers_403_without_bearer_challenge() {
        for error in [
            AuthenticationError::Refused(FailedCheck::TokenClient),
            AuthenticationError::Claims(FailedCheck::TokenClient),
        ] {
            let response = authentication_error_problem(error).into_response();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
            assert_eq!(body_json(response).await["code"], "profile.not-authorized");
        }
    }

    #[tokio::test]
    async fn actor_kind_refusal_answers_403_without_bearer_challenge() {
        let response =
            authentication_error_problem(AuthenticationError::Refused(FailedCheck::ActorKind))
                .into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
        assert_eq!(body_json(response).await["code"], "profile.not-authorized");
    }

    #[tokio::test]
    async fn malformed_task_grant_claims_answers_403_without_bearer_challenge() {
        let response =
            authentication_error_problem(AuthenticationError::Claims(FailedCheck::TaskGrantClaims))
                .into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
        assert_eq!(body_json(response).await["code"], "profile.not-authorized");
    }

    #[tokio::test]
    async fn expired_task_grant_answers_403_without_bearer_challenge() {
        let response = authentication_error_problem(AuthenticationError::Claims(
            FailedCheck::TaskGrantExpired,
        ))
        .into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
        assert_eq!(body_json(response).await["code"], "profile.not-authorized");
    }

    fn stored_refusal(problem: ProblemCode) -> Value {
        // The receipt shape the service records under a caller's refused
        // idempotency key: the pinned problem, deliberately without a trace.
        serde_json::json!({
            "problem": {
                "type": type_uri(problem.code()),
                "title": problem.title(),
                "status": problem.http_status(),
                "detail": problem.detail(),
                "code": problem.code(),
            }
        })
    }

    #[tokio::test]
    async fn a_replayed_refusal_re_renders_its_pinned_code_under_the_current_trace() {
        let trace = TraceContext::from_headers(&{
            let mut headers = HeaderMap::new();
            headers.insert(
                "traceparent",
                TRACEPARENT.parse().expect("a valid traceparent"),
            );
            headers
        });
        let response = REQUEST_TRACE
            .scope(trace.clone(), async {
                replay_response(409, stored_refusal(ProblemCode::CapacityExhausted))
            })
            .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = body_json(response).await;
        assert_eq!(body["code"], "capacity.exhausted");
        assert_eq!(body["status"], 409);
        assert_eq!(
            body["traceId"],
            serde_json::to_value(&trace.trace_id).unwrap()
        );
    }

    #[tokio::test]
    async fn a_replayed_authority_refusal_projects_only_a_stored_check() {
        async fn project(receipt: Value, posture: Posture, check: Option<FailedCheck>) -> Value {
            use tracing::instrument::WithSubscriber as _;

            let recorder = Arc::new(RefusalRecorder::new("scheduling").unwrap());
            let before = refusal_exposition(&recorder);
            let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
            let app = http_edge(
                with_refusal_recording(
                    Router::new().route(
                        "/replay",
                        get(move || {
                            let receipt = receipt.clone();
                            async move { replay_response(403, receipt) }
                        }),
                    ),
                    Arc::clone(&recorder),
                )
                .layer(name_failed_check(posture)),
                posture,
            );
            let response = send(app, traced_request("GET", "/replay"))
                .with_subscriber(captured.subscriber())
                .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                response
                    .extensions()
                    .get::<RefusalNote>()
                    .map(|note| note.check),
                check
            );
            let body = body_json(response).await;
            assert_eq!(body["code"], "operation.not-authorized");
            assert_eq!(body["traceId"], TRACE_ID);
            assert_eq!(refusal_exposition(&recorder), before, "{posture:?}");
            assert!(refusal_lines(&captured).is_empty(), "{posture:?}");
            body
        }

        let legacy = stored_refusal(ProblemCode::OperationNotAuthorized);
        let production = project(legacy.clone(), Posture::Production, None).await;
        assert!(production.get("failedCheck").is_none());
        assert_eq!(
            project(legacy.clone(), Posture::Development, None).await,
            production
        );
        for (check, label) in [
            (FailedCheck::Ownership, "ownership"),
            (FailedCheck::Visibility, "visibility"),
            (FailedCheck::TaskGrantExpired, "task-grant-expired"),
        ] {
            let mut receipt = legacy.clone();
            receipt["failedCheck"] = Value::from(label);
            assert_eq!(
                project(receipt.clone(), Posture::Production, Some(check)).await,
                production
            );
            let mut expected = production.clone();
            expected["failedCheck"] = Value::from(label);
            assert_eq!(
                project(receipt, Posture::Development, Some(check)).await,
                expected
            );
        }
    }

    #[tokio::test]
    async fn a_replayed_release_answers_an_empty_204_again() {
        let response = REQUEST_TRACE
            .scope(TraceContext::server_created(), async {
                replay_response(204, Value::Null)
            })
            .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let bytes = to_bytes(response.into_body(), 1 << 10).await.unwrap();
        assert!(bytes.is_empty());
    }

    #[tokio::test]
    async fn a_receipt_in_no_known_shape_is_never_shown_to_the_caller() {
        let response = REQUEST_TRACE
            .scope(TraceContext::server_created(), async {
                replay_response(409, serde_json::json!({"surprise": true}))
            })
            .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_json(response).await;
        assert_eq!(body["code"], "service.unavailable");
    }

    fn admission() -> AdmissionRequest {
        AdmissionRequest {
            offering: "registry-update-30".to_owned(),
            start: Utc::now(),
            duration_minutes: None,
            resource: None,
            resource_units: 1,
            additional_allocations: Vec::new(),
            party: Some(PartyCounts {
                recipients: 1,
                attendees: 1,
            }),
            manager: None,
            channel: None,
            duplicate_key: None,
            policy_revision: 1,
            window_revision: None,
            capabilities: Vec::new(),
            prerequisites: Vec::new(),
            external_references: Vec::new(),
            party_references: Vec::new(),
        }
    }

    #[test]
    fn an_admission_request_is_bounded_before_it_reaches_the_store() {
        bounded_admission(&admission()).expect("an ordinary admission request passes the edge");

        // Every one of these lands in the ledger and the idempotency receipt
        // verbatim, so a caller with a body allowance of a megabyte could
        // write a megabyte into each of them.
        let oversized = [
            AdmissionRequest {
                offering: "o".repeat(65),
                ..admission()
            },
            AdmissionRequest {
                channel: Some("c".repeat(65)),
                ..admission()
            },
            AdmissionRequest {
                duplicate_key: Some("k".repeat(257)),
                ..admission()
            },
            AdmissionRequest {
                capabilities: vec!["c".repeat(257)],
                ..admission()
            },
            AdmissionRequest {
                prerequisites: vec!["p".repeat(257)],
                ..admission()
            },
            AdmissionRequest {
                capabilities: vec!["cap".to_owned(); MAXIMUM_COLLECTION_ENTRIES + 1],
                ..admission()
            },
            AdmissionRequest {
                prerequisites: vec!["req".to_owned(); MAXIMUM_COLLECTION_ENTRIES + 1],
                ..admission()
            },
            AdmissionRequest {
                external_references: vec![
                    ExternalReference {
                        product: "registry-casework".to_owned(),
                        record_type: "case".to_owned(),
                        identifier: "case:1".to_owned(),
                    };
                    MAXIMUM_COLLECTION_ENTRIES + 1
                ],
                ..admission()
            },
            AdmissionRequest {
                external_references: vec![ExternalReference {
                    product: "Registry-Casework".to_owned(),
                    record_type: "case".to_owned(),
                    identifier: "case:1".to_owned(),
                }],
                ..admission()
            },
            // A reference is a stable scoped identifier, so an empty one and
            // one carrying a control byte are both malformed.
            AdmissionRequest {
                duplicate_key: Some(String::new()),
                ..admission()
            },
            AdmissionRequest {
                capabilities: vec!["cap\u{7}a".to_owned()],
                ..admission()
            },
        ];
        for request in oversized {
            assert!(
                matches!(
                    bounded_admission(&request),
                    Err(HttpError {
                        problem: ProblemCode::RequestInvalid,
                        ..
                    })
                ),
                "an unbounded caller string reached the store: {request:?}"
            );
        }

        let duplicate = ExternalReference {
            product: "registry-casework".to_owned(),
            record_type: "case".to_owned(),
            identifier: "case:1".to_owned(),
        };
        assert!(matches!(
            bounded_admission(&AdmissionRequest {
                external_references: vec![duplicate.clone(), duplicate],
                ..admission()
            }),
            Err(HttpError {
                problem: ProblemCode::RequestInvalid,
                ..
            })
        ));
    }

    #[test]
    fn a_cancellation_reason_is_bounded_below_the_column_that_stores_it() {
        bounded_reason(None).expect("a cancellation needs no reason");
        bounded_reason(Some(&"r".repeat(MAXIMUM_CANCELLATION_REASON_BYTES)))
            .expect("a reason the column accepts passes the edge");
        // Past this the column's own CHECK refuses the write, and a database
        // refusal projects to service.unavailable: the caller would be told
        // the service is down for a request only the caller can fix.
        assert!(matches!(
            bounded_reason(Some(&"r".repeat(MAXIMUM_CANCELLATION_REASON_BYTES + 1))),
            Err(HttpError {
                problem: ProblemCode::RequestInvalid,
                ..
            })
        ));
    }

    #[test]
    fn a_listing_offering_is_bounded_the_same_way_a_body_is() {
        bounded_identifier("registry-update-30").expect("an authored offering reads");
        assert!(matches!(
            bounded_identifier(&"o".repeat(65)),
            Err(HttpError {
                problem: ProblemCode::RequestInvalid,
                ..
            })
        ));
    }

    #[test]
    fn a_selected_duration_uses_the_booking_bound_across_midnight() {
        assert_eq!(
            bounded_selection(Some(1_500), None)
                .expect("a configured multi-day selection reaches policy evaluation")
                .duration_minutes,
            Some(1_500)
        );
        assert!(matches!(
            bounded_selection(
                Some(registry_scheduling_core::MAXIMUM_BOOKING_DURATION_MINUTES + 1),
                None
            ),
            Err(HttpError {
                problem: ProblemCode::RequestInvalid,
                ..
            })
        ));
    }

    fn headers_with<K: IntoHeaderName>(key: K, value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(key, value.parse().expect("a valid header value"));
        headers
    }

    #[test]
    fn the_idempotency_key_is_present_bounded_and_graphical() {
        assert!(matches!(
            idempotency_key(&HeaderMap::new()),
            Err(HttpError {
                problem: ProblemCode::IdempotencyKeyInvalid,
                ..
            })
        ));
        let mut duplicate = headers_with(IDEMPOTENCY_KEY_HEADER, "hold-1");
        duplicate.append(
            IDEMPOTENCY_KEY_HEADER,
            axum::http::HeaderValue::from_static("hold-2"),
        );
        assert!(matches!(
            idempotency_key(&duplicate),
            Err(HttpError {
                problem: ProblemCode::IdempotencyKeyInvalid,
                ..
            })
        ));
        assert!(matches!(
            idempotency_key(&headers_with(IDEMPOTENCY_KEY_HEADER, "")),
            Err(HttpError {
                problem: ProblemCode::IdempotencyKeyInvalid,
                ..
            })
        ));
        assert!(matches!(
            idempotency_key(&headers_with(IDEMPOTENCY_KEY_HEADER, "a key with spaces")),
            Err(HttpError {
                problem: ProblemCode::IdempotencyKeyInvalid,
                ..
            })
        ));
        let oversized = "k".repeat(MAXIMUM_IDEMPOTENCY_KEY_BYTES + 1);
        assert!(matches!(
            idempotency_key(&headers_with(IDEMPOTENCY_KEY_HEADER, &oversized)),
            Err(HttpError {
                problem: ProblemCode::IdempotencyKeyInvalid,
                ..
            })
        ));
        let maximum = "k".repeat(MAXIMUM_IDEMPOTENCY_KEY_BYTES);
        assert_eq!(
            idempotency_key(&headers_with(IDEMPOTENCY_KEY_HEADER, &maximum)).unwrap(),
            maximum.as_str()
        );
        assert_eq!(
            idempotency_key(&headers_with(IDEMPOTENCY_KEY_HEADER, "hold-7")).unwrap(),
            "hold-7"
        );
    }

    #[test]
    fn the_item_routes_sit_on_the_pinned_collection_paths() {
        assert!(HOLD_ROUTE.starts_with(HOLDS_PATH));
        assert!(APPOINTMENT_ROUTE.starts_with(APPOINTMENTS_PATH));
        assert!(APPOINTMENT_RESCHEDULE_ROUTE.starts_with(APPOINTMENTS_PATH));
        assert!(APPOINTMENT_CANCEL_ROUTE.starts_with(APPOINTMENTS_PATH));
        assert!(APPOINTMENT_HISTORY_ROUTE.starts_with(APPOINTMENTS_PATH));
    }

    #[test]
    fn a_bearer_header_is_parsed_and_anything_else_is_a_refusal() {
        assert_eq!(
            bearer_token(&headers_with(AUTHORIZATION, "Bearer fixture-secret")).unwrap(),
            "fixture-secret"
        );
        assert!(matches!(
            bearer_token(&headers_with(AUTHORIZATION, "Basic dXNlcjpwYXNz")),
            Err(HttpError {
                problem: ProblemCode::AuthenticationRefused,
                ..
            })
        ));
        assert!(matches!(
            bearer_token(&HeaderMap::new()),
            Err(HttpError {
                problem: ProblemCode::AuthenticationRefused,
                ..
            })
        ));
    }
}

#[cfg(test)]
mod token_characterisation;
