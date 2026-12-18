//! Native Evidence Version 1 HTTP boundary.
//!
//! Request admission, body collection, and concurrency queueing observe the
//! configured request timeout. Once [`EvidenceRuntime::evaluate`] starts, this
//! boundary deliberately does not wrap it in a cancelling timeout: evaluation
//! contains the durable access-audit, signing, and durable release-audit
//! critical section.

use std::{
    collections::BTreeSet,
    future::{Future, IntoFuture},
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{
        header::{
            ACCEPT, ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG,
            IF_NONE_MATCH, RETRY_AFTER, VARY,
        },
        HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode,
    },
    middleware::{from_fn, from_fn_with_state, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use registry_platform_authcommon::{
    parse_bearer_token, BearerParseError, FailedCheck, RefusalNote,
};
use registry_platform_crypto::parse_json_strict;
use registry_platform_httpsec::CspBuilder;
use registry_platform_oidc::call_context::{
    ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
};
use registry_platform_ratelimit::token_bucket::{
    TokenBucketConfig, TokenBucketError, TokenBucketLimiter,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::{net::TcpListener, sync::Semaphore};
use tower_http::cors::{Any, CorsLayer};

use crate::{
    config::{ListenerConfig, ResponseFormat},
    contracts::{
        request_batch_contract_accepts, request_contract_accepts, served_openapi_document,
    },
    model::{
        request_nonce_is_canonical, EvidenceRequest, EvidenceRequestBatch,
        EVIDENCE_REQUEST_BATCH_MAX_ITEMS,
    },
    observability::{self, operation_id, Metrics, OperationId},
    problem::{FailureProblem, PlainCode, ProblemCode, RefusalCode},
    public_check::{parse_request as parse_public_check_request, PUBLIC_CHECK_ROUTE},
    runtime::{EvidenceRuntime, RuntimeFailure},
    status::{ServedList, StatusListId},
    status_source_changes::IntakeAnswer,
    EVIDENCE_JWS_MEDIA_TYPE, EVIDENCE_REQUEST_BATCH_MEDIA_TYPE,
    EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE, EVIDENCE_SD_JWT_VC_MEDIA_TYPE,
    EVIDENCE_UNSIGNED_MEDIA_TYPE,
};

const EVIDENCE_ROUTE: &str = "/v1/evidence";
const EVIDENCE_BATCH_ROUTE: &str = "/v1/evidence/batch";
const DEFINITIONS_ROUTE: &str = "/v1/evidence-definitions";
const DISCOVERY_ROUTE: &str = "/catalog.jsonld";
const HEALTH_ROUTE: &str = "/health";
const OPENAPI_ROUTE: &str = "/openapi.json";
const READY_ROUTE: &str = "/ready";
const JWKS_ROUTE: &str = "/.well-known/evidence/jwks.json";
const JWT_VC_ISSUER_ROUTE: &str = "/.well-known/jwt-vc-issuer";
pub(crate) const PROTECTED_RESOURCE_METADATA_ROUTE: &str = "/.well-known/oauth-protected-resource";
pub(crate) const STATUS_LIST_ROUTE: &str = "/status/v1/lists/{list_id}";
const STATUS_LIST_PATH_PREFIX: &str = "/status/v1/lists/";
pub(crate) const SOURCE_CHANGE_ROUTE: &str = "/status/v1/source-changes";
const STATUS_LIST_MEDIA_TYPE: &str = "application/statuslist+jwt";
/// The status list route's own budget. The route takes no credential, so its
/// one limiter key is a fixed label and no caller can add a key.
const STATUS_LIST_LIMITER_KEY: &str = "status-list";
const STATUS_LIST_REQUESTS_PER_MINUTE: u32 = 6_000;
const STATUS_LIST_BURST: u32 = 600;

/// Every route template this listener registers.
///
/// Operational telemetry labels requests with a member of this set or with a
/// single fixed unmatched label, so a caller cannot introduce a label value.
pub(crate) const ROUTE_TEMPLATES: [&str; 13] = [
    EVIDENCE_ROUTE,
    EVIDENCE_BATCH_ROUTE,
    DEFINITIONS_ROUTE,
    DISCOVERY_ROUTE,
    HEALTH_ROUTE,
    OPENAPI_ROUTE,
    READY_ROUTE,
    JWKS_ROUTE,
    JWT_VC_ISSUER_ROUTE,
    PROTECTED_RESOURCE_METADATA_ROUTE,
    PUBLIC_CHECK_ROUTE,
    STATUS_LIST_ROUTE,
    SOURCE_CHANGE_ROUTE,
];

const JSON_MEDIA_TYPE: &str = "application/json";
const PROBLEM_MEDIA_TYPE: &str = "application/problem+json";
const JWKS_MEDIA_TYPE: &str = "application/jwk-set+json";
const RETRY_AFTER_SECONDS: &str = "1";
const PUBLIC_METADATA_CACHE_CONTROL: &str = "public, max-age=600";
const PUBLIC_CHECK_PREFLIGHT_MAX_AGE_SECONDS: u64 = 600;
pub(crate) const BEARER_AUTH_CHALLENGE: &str = "Bearer realm=\"registry-evidence\"";

#[derive(Clone)]
struct AuthenticationChallenge(HeaderValue);

#[derive(Clone)]
struct ServerState {
    runtime: Arc<EvidenceRuntime>,
    maximum_request_bytes: usize,
    request_timeout: Duration,
    request_slots: Arc<Semaphore>,
    evaluations: EvaluationTracker,
    evaluation_time: Option<chrono::DateTime<chrono::Utc>>,
    status_list_limiter: Arc<TokenBucketLimiter>,
}

impl ServerState {
    /// The instant a request is answered at: the fixed test instant when one
    /// is set.
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        self.evaluation_time.unwrap_or_else(chrono::Utc::now)
    }
}

/// Build the complete Version 1 application from one immutable runtime.
#[cfg(test)]
pub(crate) fn build_app(runtime: Arc<EvidenceRuntime>) -> Router {
    build_app_with_tracker(runtime).0
}

#[cfg(test)]
pub(crate) fn build_app_at_for_test(
    runtime: Arc<EvidenceRuntime>,
    evaluation_time: chrono::DateTime<chrono::Utc>,
) -> Router {
    build_app_with_tracker_at(runtime, Some(evaluation_time)).0
}

/// Build the application together with the registry its observation layer
/// feeds, so a test can read the counters a request produced.
#[cfg(test)]
pub(crate) fn build_app_with_metrics(runtime: Arc<EvidenceRuntime>) -> (Router, Arc<Metrics>) {
    let (app, _evaluations, metrics) = build_app_with_tracker_at(runtime, None);
    (app, metrics)
}

fn build_app_with_tracker(
    runtime: Arc<EvidenceRuntime>,
) -> (Router, EvaluationTracker, Arc<Metrics>) {
    build_app_with_tracker_at(runtime, None)
}

fn build_app_with_tracker_at(
    runtime: Arc<EvidenceRuntime>,
    evaluation_time: Option<chrono::DateTime<chrono::Utc>>,
) -> (Router, EvaluationTracker, Arc<Metrics>) {
    let listener = &runtime.runtime_config().listener;
    let maximum_request_bytes = listener.maximum_request_bytes.get() as usize;
    let request_timeout = Duration::from_millis(listener.request_timeout_milliseconds.get());
    let maximum_concurrent_requests = listener.maximum_concurrent_requests.get() as usize;
    let evaluations = EvaluationTracker::default();
    // Captured before `runtime` moves into the evidence app's state, so the
    // metrics registry can sample the same rate limiter the evidence routes
    // use, on the separate opt-in metrics listener.
    let rate_limiter = runtime.rate_limiter();
    let source_diagnostics = runtime.source_diagnostics();
    let declared_scope = runtime.declared_scope();
    let posture = runtime.posture().posture();
    let state = Arc::new(ServerState {
        runtime,
        maximum_request_bytes,
        request_timeout,
        request_slots: Arc::new(Semaphore::new(maximum_concurrent_requests)),
        evaluations: evaluations.clone(),
        evaluation_time,
        status_list_limiter: Arc::new(
            TokenBucketLimiter::new(TokenBucketConfig {
                requests_per_minute: STATUS_LIST_REQUESTS_PER_MINUTE,
                burst: STATUS_LIST_BURST,
            })
            .expect("the status list budget is positive"),
        ),
    });
    let public_origin = &state.runtime.bundle().config.service.public_origin;
    let authentication_challenge = authentication_challenge(public_origin.as_str());

    // The public check exists only when the active target authority opens
    // it. Unregistered, its path falls to the unknown-route fallback and is
    // indistinguishable from any other unknown path.
    let public_check_active = state.runtime.bundle().public_check_activation().is_some();
    // The status list route exists only while a status list publisher is
    // attached, which startup does exactly when `credentialStatus` is
    // configured. Unregistered, its path is an unknown route.
    let status_lists = state.runtime.status_lists().cloned();
    // The source-change route exists only while a hook source is
    // configured. Unregistered, its path is an unknown route.
    let source_changes = state.runtime.source_change_intake().cloned();

    let mut routes = Router::new()
        .route(EVIDENCE_ROUTE, post(create_evidence))
        .route(EVIDENCE_BATCH_ROUTE, post(create_evidence_batch))
        .route(DEFINITIONS_ROUTE, get(discover_evidence))
        .route(
            DISCOVERY_ROUTE,
            get(discovery_description).head(unknown_route),
        )
        .route(HEALTH_ROUTE, get(health))
        .route(OPENAPI_ROUTE, get(openapi))
        .route(READY_ROUTE, get(ready))
        .route(JWKS_ROUTE, get(jwks))
        .route(JWT_VC_ISSUER_ROUTE, get(jwt_vc_issuer_metadata))
        .route(
            PROTECTED_RESOURCE_METADATA_ROUTE,
            get(protected_resource_metadata),
        );
    if public_check_active {
        routes = routes.route(
            PUBLIC_CHECK_ROUTE,
            post(public_check)
                .fallback(unknown_route)
                .layer(public_check_cors()),
        );
    }
    if status_lists.is_some() {
        routes = routes.route(
            STATUS_LIST_ROUTE,
            get(status_list)
                .head(status_list_method_not_allowed)
                .fallback(status_list_method_not_allowed),
        );
    }
    if source_changes.is_some() {
        routes = routes.route(
            SOURCE_CHANGE_ROUTE,
            post(source_change).fallback(source_change_method_not_allowed),
        );
    }
    // The operator routes exist only while the runtime file lists operator
    // clients and the ledger is open. Unmounted, their paths are unknown.
    let operator_routes = crate::status_operator_routes::status_operator_routes(&state.runtime);
    let mut routes = routes
        .fallback(unknown_route)
        .method_not_allowed_fallback(unknown_route)
        .with_state(state);
    if let Some(operator_routes) = operator_routes {
        routes = routes.merge(operator_routes);
    }
    let routes = routes.layer(from_fn_with_state(
        authentication_challenge,
        attach_authentication_challenge,
    ));
    let metrics = Arc::new(
        Metrics::new(rate_limiter, source_diagnostics)
            .with_declared_scope(declared_scope)
            .with_status_lists(status_lists)
            .with_source_changes(source_changes),
    );
    (
        response_layers(routes, Arc::clone(&metrics), posture),
        evaluations,
        metrics,
    )
}

#[derive(Clone, Default)]
struct EvaluationTracker {
    inner: Arc<EvaluationTrackerInner>,
}

#[derive(Default)]
struct EvaluationTrackerInner {
    active: AtomicUsize,
    idle: tokio::sync::Notify,
}

impl EvaluationTracker {
    fn spawn<F, T>(&self, future: F) -> tokio::task::JoinHandle<T>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        self.inner.active.fetch_add(1, Ordering::AcqRel);
        let guard = ActiveEvaluation {
            tracker: self.clone(),
        };
        tokio::spawn(async move {
            let _guard = guard;
            future.await
        })
    }

    async fn wait_idle(&self) {
        loop {
            let idle = self.inner.idle.notified();
            if self.inner.active.load(Ordering::Acquire) == 0 {
                return;
            }
            idle.await;
        }
    }
}

struct ActiveEvaluation {
    tracker: EvaluationTracker,
}

impl Drop for ActiveEvaluation {
    fn drop(&mut self) {
        if self.tracker.inner.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.inner.idle.notify_one();
        }
    }
}

fn response_layers(
    routes: Router,
    metrics: Arc<Metrics>,
    posture: registry_platform_config::Posture,
) -> Router {
    routes
        .layer(from_fn(add_no_store))
        .layer(registry_platform_httpsec::corp_conditional())
        .layer(
            registry_platform_httpsec::security_headers(CspBuilder::restrictive(), posture)
                .without_hsts(),
        )
        // Outermost, so that every response including both fallbacks carries a
        // correlation identifier and produces exactly one operational record.
        .layer(from_fn_with_state(metrics, observability::observe))
        .layer(registry_platform_httpsec::refusal_detail::name_failed_check(posture))
}

fn authentication_challenge(public_origin: &str) -> AuthenticationChallenge {
    AuthenticationChallenge(
        HeaderValue::from_str(&format!(
            "Bearer realm=\"registry-evidence\", resource_metadata=\"{public_origin}{PROTECTED_RESOURCE_METADATA_ROUTE}\""
        ))
        .expect("validated public origin makes a valid challenge header"),
    )
}

async fn attach_authentication_challenge(
    State(challenge): State<AuthenticationChallenge>,
    request: Request<Body>,
    next: Next,
) -> Response {
    // A source-change sender authenticates by signature, never by a bearer
    // token, so its refusal carries no bearer challenge.
    let source_change = request.uri().path() == SOURCE_CHANGE_ROUTE;
    let mut response = next.run(request).await;
    if source_change {
        response
            .headers_mut()
            .remove(axum::http::header::WWW_AUTHENTICATE);
    } else if response.status() == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(axum::http::header::WWW_AUTHENTICATE, challenge.0);
    }
    response
}

/// Bind the configured private listener and serve until graceful shutdown.
pub async fn serve<F>(runtime: Arc<EvidenceRuntime>, shutdown: F) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener_config = runtime.runtime_config().listener.clone();
    let metrics_config = runtime.runtime_config().metrics_listener.clone();
    let package_digest = runtime.bundle().package_digest().to_owned();
    let listener = bind(listener_config.bind.socket_addr()).await?;
    let startup_runtime = Arc::clone(&runtime);
    let (app, evaluations, metrics) = build_app_with_tracker(runtime);

    // Both listeners are bound before either serves, so a misconfigured
    // metrics binding fails startup instead of leaving a service that reports
    // healthy while publishing no telemetry.
    let metrics_listener = match &metrics_config {
        Some(config) => Some(bind(config.bind.socket_addr()).await?),
        None => None,
    };

    // Announced only once both listeners are held, because whatever already
    // owns a taken port answers in this service's place. A start announced
    // before the bind reads as success to anyone who backgrounds the process
    // and greps the log, and their verification run then tests the deployment
    // that won the port.
    tracing::info!(
        target: "registry_evidence::startup",
        package_digest,
        bind = %listener_config.bind.socket_addr(),
        metrics = metrics_config.is_some(),
        "evidence service listening"
    );
    // Said here rather than left to the first rejected request, which an
    // operator reads as a bad token. Reported, not fatal: readiness is what
    // withholds traffic until the key set is in hand.
    startup_runtime.announce_key_source().await;
    // Same standing as the key set above. An extract this old refuses every
    // evaluation that reads it, and republishing it is the only cure, so the
    // operator is told while the deploy is still in front of them rather than
    // through a dependency failure per request.
    for (artifact, issue) in startup_runtime.source_freshness_issues() {
        tracing::warn!(target: "registry_evidence::startup", artifact, "{}", issue.message());
    }
    let (stop_metrics, metrics_stopped) = tokio::sync::watch::channel(());
    let posture = startup_runtime.posture().posture();
    let metrics_server = metrics_listener.map(|listener| {
        let mut stopped = metrics_stopped;
        tokio::spawn(async move {
            axum::serve(listener, observability::metrics_app(metrics, posture))
                .with_graceful_shutdown(async move {
                    // A dropped sender also ends the wait, so the metrics
                    // listener cannot outlive a failed evidence listener.
                    let _ = stopped.changed().await;
                })
                .await
        })
    });

    // The status list publisher, when this deployment issues credential
    // status, republishes every list on its interval and whenever an
    // issuance inherits a status. It stops with the server.
    let publication = startup_runtime.status_lists().is_some().then(|| {
        // A dropped sender also ends the wait.
        let mut stopped = stop_metrics.subscribe();
        let runtime = Arc::clone(&startup_runtime);
        tokio::spawn(async move {
            runtime
                .run_status_list_publication(async move {
                    let _ = stopped.changed().await;
                })
                .await;
        })
    });

    let result = serve_listener(listener, app, &listener_config, async move {
        shutdown.await;
        drop(stop_metrics);
    })
    .await;
    if let Some(server) = metrics_server {
        let _ = server.await;
    }
    if let Some(publication) = publication {
        let _ = publication.await;
    }

    // A disconnected client can cause axum to drop its handler future. The
    // admitted evaluation itself is owned by a detached task, so the server
    // must explicitly drain those tasks before production shutdown returns.
    evaluations.wait_idle().await;
    result
}

/// Bind one listener, naming the address in any failure.
///
/// A bind failure is reported to an operator who configured two addresses and
/// controls neither exclusively. Without the address, the two most common
/// causes read alike and neither points at its fix: a port already taken by
/// another process, and an address this host does not own.
async fn bind(address: SocketAddr) -> io::Result<TcpListener> {
    TcpListener::bind(address)
        .await
        .map_err(|error| io::Error::new(error.kind(), format!("could not bind {address}: {error}")))
}

/// Serve a pre-bound listener and drain client-bound handlers on shutdown.
///
/// The grace duration is an operational target, not a cancellation boundary.
/// A request already inside runtime evaluation is allowed to complete even if
/// it exceeds that target, preserving the audit and signing invariants. The
/// production [`serve`] entry point additionally drains detached evaluations.
async fn serve_listener<F>(
    listener: TcpListener,
    app: Router,
    config: &ListenerConfig,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let grace = Duration::from_millis(config.shutdown_grace_milliseconds.get());
    let (shutdown_started_tx, shutdown_started_rx) = tokio::sync::oneshot::channel();
    let graceful = async move {
        shutdown.await;
        let _ = shutdown_started_tx.send(());
    };
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(graceful)
        .into_future();
    tokio::pin!(server);

    let grace_watch = async move {
        if shutdown_started_rx.await.is_ok() {
            tokio::time::sleep(grace).await;
            tracing::warn!(
                target: "registry_evidence::server",
                "graceful shutdown target elapsed; waiting for protected operations to finish"
            );
        }
        std::future::pending::<()>().await;
    };
    tokio::pin!(grace_watch);

    tokio::select! {
        result = &mut server => result,
        () = &mut grace_watch => unreachable!("shutdown grace watcher never completes"),
    }
}

#[cfg(test)]
pub(crate) async fn serve_listener_for_test<F>(
    runtime: Arc<EvidenceRuntime>,
    listener: TcpListener,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener_config = runtime.runtime_config().listener.clone();
    let (app, evaluations, _metrics) = build_app_with_tracker(runtime);
    let result = serve_listener(listener, app, &listener_config, shutdown).await;
    evaluations.wait_idle().await;
    result
}

/// Every `/v1/evidence` response varies on the negotiated `Accept` value.
async fn create_evidence(
    State(state): State<Arc<ServerState>>,
    request: Request<Body>,
) -> Response {
    vary_accept(create_evidence_negotiated(state, request).await)
}

fn vary_accept(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(VARY, HeaderValue::from_static("Accept"));
    response
}

async fn create_evidence_negotiated(state: Arc<ServerState>, request: Request<Body>) -> Response {
    let operation = operation_id(request.extensions());
    let started = Instant::now();

    let access_token = match bearer_token(request.headers()) {
        Ok(token) => token.to_owned(),
        Err(check) => {
            return refusal_response(
                RefusalCode::AuthenticationFailed,
                "authentication",
                check,
                &operation,
            )
        }
    };
    // Strict media negotiation resolves the requested response format before
    // the body is read and long before credential acquisition or source
    // access. Selection creates no permission; the bundle and matched grant
    // decide authorization later.
    let format = match resolve_response_format(request.headers()) {
        Ok(format) => format,
        Err(code) => return problem_response(code, "response-format", &operation),
    };
    if !has_exact_content_type(request.headers(), JSON_MEDIA_TYPE)
        || content_length_exceeds(request.headers(), state.maximum_request_bytes)
    {
        return problem_response(PlainCode::MalformedRequest, "request-shape", &operation);
    }

    let admission_budget = match remaining(state.request_timeout, started) {
        Some(remaining) => remaining,
        None => return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation),
    };
    let request_slot = match tokio::time::timeout(
        admission_budget,
        Arc::clone(&state.request_slots).acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) | Err(_) => {
            return problem_response(PlainCode::ServiceUnavailable, "admission", &operation)
        }
    };

    let body_budget = match remaining(state.request_timeout, started) {
        Some(remaining) => remaining,
        None => return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation),
    };
    let headers = call_context_headers(request.headers());
    let body = match tokio::time::timeout(
        body_budget,
        to_bytes(request.into_body(), state.maximum_request_bytes),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => {
            return problem_response(PlainCode::MalformedRequest, "request-shape", &operation)
        }
        Err(_) => {
            return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation)
        }
    };
    let evidence_request = match parse_evidence_request(&body) {
        Ok(request) => request,
        Err(code) => return problem_response(code, "request-shape", &operation),
    };

    // The tracker-owned task, rather than this client-bound handler, owns the
    // admitted concurrency permit and complete fail-closed evaluation. If the
    // client disconnects while the handler awaits the join handle, dropping
    // that handle detaches the task instead of cancelling its audit writes.
    let evaluation_operation = operation.clone();
    let runtime = Arc::clone(&state.runtime);
    let evaluations = state.evaluations.clone();
    let evaluation_time = state.evaluation_time;
    let evaluation = evaluations.spawn(async move {
        let _request_slot = request_slot;
        runtime
            .evaluate_at(
                &evaluation_operation,
                &access_token,
                Some((headers, evaluation_operation.trace_id())),
                &evidence_request,
                format,
                evaluation_time,
            )
            .await
    });
    let result = match evaluation.await {
        Ok(result) => result,
        Err(_) => {
            return problem_response(PlainCode::ServiceUnavailable, "evaluation-task", &operation)
        }
    };

    match result {
        // Release exactly the immutable bytes serialized before the durable
        // disclosure-release audit event, with their exact media type.
        Ok(released) => {
            let media_type = released.media_type();
            bytes_response(StatusCode::OK, media_type, released.into_bytes())
        }
        Err(failure) => runtime_failure_response(failure, &operation),
    }
}

/// The request-batch route has one exact representation in both directions.
/// It is separate from the singular response-format negotiation because a
/// caller must opt into the batch envelope explicitly and no singular format
/// is an authorization or error fallback for it.
async fn create_evidence_batch(
    State(state): State<Arc<ServerState>>,
    request: Request<Body>,
) -> Response {
    vary_accept(create_evidence_batch_negotiated(state, request).await)
}

async fn create_evidence_batch_negotiated(
    state: Arc<ServerState>,
    request: Request<Body>,
) -> Response {
    let operation = operation_id(request.extensions());
    let started = Instant::now();

    let access_token = match bearer_token(request.headers()) {
        Ok(token) => token.to_owned(),
        Err(check) => {
            return refusal_response(
                RefusalCode::AuthenticationFailed,
                "authentication",
                check,
                &operation,
            )
        }
    };
    if !has_exact_accept(request.headers(), EVIDENCE_REQUEST_BATCH_MEDIA_TYPE) {
        return problem_response(
            PlainCode::ResponseFormatNotAcceptable,
            "response-format",
            &operation,
        );
    }
    if !has_exact_content_type(request.headers(), JSON_MEDIA_TYPE)
        || content_length_exceeds(request.headers(), state.maximum_request_bytes)
    {
        return problem_response(PlainCode::MalformedRequest, "request-shape", &operation);
    }

    let admission_budget = match remaining(state.request_timeout, started) {
        Some(remaining) => remaining,
        None => return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation),
    };
    let request_slot = match tokio::time::timeout(
        admission_budget,
        Arc::clone(&state.request_slots).acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) | Err(_) => {
            return problem_response(PlainCode::ServiceUnavailable, "admission", &operation)
        }
    };

    let body_budget = match remaining(state.request_timeout, started) {
        Some(remaining) => remaining,
        None => return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation),
    };
    let headers = call_context_headers(request.headers());
    let body = match tokio::time::timeout(
        body_budget,
        to_bytes(request.into_body(), state.maximum_request_bytes),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => {
            return problem_response(PlainCode::MalformedRequest, "request-shape", &operation)
        }
        Err(_) => {
            return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation)
        }
    };
    let batch = match parse_evidence_request_batch(&body) {
        Ok(batch) => batch,
        Err(code) => return problem_response(code, "request-shape", &operation),
    };

    // As on the singular route, the detached evaluation owns its request slot
    // and its complete fail-closed audit section even if the client leaves.
    let evaluation_operation = operation.clone();
    let runtime = Arc::clone(&state.runtime);
    let evaluations = state.evaluations.clone();
    let evaluation_time = state.evaluation_time;
    let evaluation = evaluations.spawn(async move {
        let _request_slot = request_slot;
        runtime
            .evaluate_request_batch_at(
                &evaluation_operation,
                &access_token,
                Some((headers, evaluation_operation.trace_id())),
                &batch,
                evaluation_time,
            )
            .await
    });
    let result = match evaluation.await {
        Ok(result) => result,
        Err(_) => {
            return problem_response(PlainCode::ServiceUnavailable, "evaluation-task", &operation)
        }
    };

    match result {
        Ok(released) => {
            let media_type = released.media_type();
            bytes_response(StatusCode::OK, media_type, released.into_bytes())
        }
        Err(failure) => runtime_failure_response(failure, &operation),
    }
}

/// Answer one public certificate check, on a route that takes no credential
/// and reads registry data.
///
/// The handler reads one request header, `Content-Type`, and the body.
/// Credentials, cookies, forwarding headers, and trace context a caller sends
/// are never read here and never reach the runtime, and the body bound is
/// enforced while the body is collected rather than trusted from a declared
/// length. Admission, body collection, and the evaluation hand-off are those
/// of the relying routes, so the check shares their concurrency slots and
/// request timeout. Evidence admits no rate here: a deployment limits its rate
/// at the proxy.
async fn public_check(State(state): State<Arc<ServerState>>, request: Request<Body>) -> Response {
    let operation = operation_id(request.extensions());
    let started = Instant::now();

    if !has_exact_content_type(request.headers(), JSON_MEDIA_TYPE) {
        return problem_response(PlainCode::MalformedRequest, "request-shape", &operation);
    }

    let admission_budget = match remaining(state.request_timeout, started) {
        Some(remaining) => remaining,
        None => return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation),
    };
    let request_slot = match tokio::time::timeout(
        admission_budget,
        Arc::clone(&state.request_slots).acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) | Err(_) => {
            return problem_response(PlainCode::ServiceUnavailable, "admission", &operation)
        }
    };

    let body_budget = match remaining(state.request_timeout, started) {
        Some(remaining) => remaining,
        None => return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation),
    };
    let body = match tokio::time::timeout(
        body_budget,
        to_bytes(request.into_body(), state.maximum_request_bytes),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => {
            return problem_response(PlainCode::MalformedRequest, "request-shape", &operation)
        }
        Err(_) => {
            return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation)
        }
    };
    let check = match parse_public_check_request(&body) {
        Ok(check) => check,
        Err(_) => {
            return problem_response(PlainCode::MalformedRequest, "request-shape", &operation)
        }
    };

    // As on the relying routes, the tracker-owned task holds the admitted
    // permit and the audited evaluation, so a client disconnect detaches it
    // instead of cancelling an audit write.
    let evaluation_operation = operation.clone();
    let runtime = Arc::clone(&state.runtime);
    let evaluation_time = state.evaluation_time;
    let evaluation = state.evaluations.spawn(async move {
        let _request_slot = request_slot;
        runtime
            .evaluate_public_check_at(
                &evaluation_operation,
                Some(evaluation_operation.trace_id()),
                &check,
                evaluation_time,
            )
            .await
    });
    let result = match evaluation.await {
        Ok(result) => result,
        Err(_) => {
            return problem_response(PlainCode::ServiceUnavailable, "evaluation-task", &operation)
        }
    };

    match result {
        // The answer bytes were serialized before the durable release record
        // and are returned unchanged.
        Ok(answer) => bytes_response(StatusCode::OK, JSON_MEDIA_TYPE, answer),
        Err(failure) => runtime_failure_response(failure, &operation),
    }
}

/// The cross-origin policy of the public check route alone.
///
/// Any origin may read every response of the route, including its problems,
/// so a static verification page on another origin can show a miss as well as
/// a hit. A preflight allows exactly `POST` with `Content-Type` and
/// `Registry-Client` (the header the client library sends from a page), and
/// credentials are never allowed. No other route carries a CORS header.
fn public_check_cors() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Method::POST)
        .allow_headers([CONTENT_TYPE, HeaderName::from_static("registry-client")])
        .max_age(Duration::from_secs(PUBLIC_CHECK_PREFLIGHT_MAX_AGE_SECONDS))
}

/// Resolve the closed Version 1 `Accept` matrix. Missing, `*/*`, and the exact
/// signed media type select signed JWS; only the exact unsigned vendor media
/// type selects the unsigned envelope, only the exact SD-JWT VC media type
/// selects that serialization, and only the exact batch vendor media type
/// selects the batch container. Duplicate, combined, parameterized, weighted,
/// or unknown negotiation is not acceptable.
fn resolve_response_format(headers: &HeaderMap) -> Result<ResponseFormat, PlainCode> {
    let mut values = headers.get_all(ACCEPT).iter();
    let Some(value) = values.next() else {
        return Ok(ResponseFormat::SignedJws);
    };
    if values.next().is_some() {
        return Err(PlainCode::ResponseFormatNotAcceptable);
    }
    match value.as_bytes() {
        b"*/*" => Ok(ResponseFormat::SignedJws),
        value if value == EVIDENCE_JWS_MEDIA_TYPE.as_bytes() => Ok(ResponseFormat::SignedJws),
        value if value == EVIDENCE_UNSIGNED_MEDIA_TYPE.as_bytes() => {
            Ok(ResponseFormat::UnsignedJson)
        }
        value if value == EVIDENCE_SD_JWT_VC_MEDIA_TYPE.as_bytes() => Ok(ResponseFormat::SdJwtVc),
        value if value == EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE.as_bytes() => {
            Ok(ResponseFormat::SdJwtVcBatch)
        }
        _ => Err(PlainCode::ResponseFormatNotAcceptable),
    }
}

fn has_exact_accept(headers: &HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(ACCEPT).iter();
    let Some(value) = values.next() else {
        return false;
    };
    values.next().is_none() && value.as_bytes() == expected.as_bytes()
}

async fn discover_evidence(
    State(state): State<Arc<ServerState>>,
    request: Request<Body>,
) -> Response {
    let operation = operation_id(request.extensions());
    let started = Instant::now();
    let access_token = match bearer_token(request.headers()) {
        Ok(token) => token.to_owned(),
        Err(check) => {
            return refusal_response(
                RefusalCode::AuthenticationFailed,
                "authentication",
                check,
                &operation,
            )
        }
    };
    if request.uri().query().is_some() || content_length_exceeds(request.headers(), 0) {
        return problem_response(PlainCode::MalformedRequest, "request-shape", &operation);
    }
    let admission_budget = match remaining(state.request_timeout, started) {
        Some(remaining) => remaining,
        None => return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation),
    };
    let _request_slot = match tokio::time::timeout(
        admission_budget,
        Arc::clone(&state.request_slots).acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) | Err(_) => {
            return problem_response(PlainCode::ServiceUnavailable, "admission", &operation)
        }
    };
    let body_budget = match remaining(state.request_timeout, started) {
        Some(remaining) => remaining,
        None => return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation),
    };
    let headers = call_context_headers(request.headers());
    match tokio::time::timeout(body_budget, to_bytes(request.into_body(), 0)).await {
        Ok(Ok(body)) if body.is_empty() => {}
        Ok(Ok(_)) | Ok(Err(_)) => {
            return problem_response(PlainCode::MalformedRequest, "request-shape", &operation)
        }
        Err(_) => {
            return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation)
        }
    }
    let discovery_budget = match remaining(state.request_timeout, started) {
        Some(remaining) => remaining,
        None => return problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation),
    };
    match tokio::time::timeout(
        discovery_budget,
        state
            .runtime
            .discover_with_headers(&access_token, Some(headers)),
    )
    .await
    {
        Ok(Ok(definitions)) => {
            match serialize_response(StatusCode::OK, JSON_MEDIA_TYPE, &definitions) {
                Some(response) => response,
                None => problem_response(
                    PlainCode::ServiceUnavailable,
                    "release-serialization",
                    &operation,
                ),
            }
        }
        Ok(Err(failure)) => runtime_failure_response(failure, &operation),
        Err(_) => problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation),
    }
}

async fn health() -> Response {
    static_json_response(StatusCode::OK, r#"{"status":"ok"}"#)
}

/// Serve only the immutable provider-publication bytes compiled from the
/// governed bundle. This path performs no authentication, source access,
/// assertion evaluation, signing, or Evidence audit write.
async fn discovery_description(State(state): State<Arc<ServerState>>) -> Response {
    match state.runtime.bundle().discovery_description() {
        Some(description) => bytes_response(
            StatusCode::OK,
            registry_discovery_profile::MEDIA_TYPE,
            description.to_vec(),
        ),
        None => empty_response(StatusCode::NOT_FOUND),
    }
}

/// Publish the generated public contract. The document is static release
/// material, so this route takes no credential and reaches no dependency.
async fn openapi(request: Request<Body>) -> Response {
    match served_openapi_document() {
        Some(document) => bytes_response(
            StatusCode::OK,
            JSON_MEDIA_TYPE,
            document.as_bytes().to_vec(),
        ),
        None => problem_response(
            PlainCode::ServiceUnavailable,
            "openapi-document",
            &operation_id(request.extensions()),
        ),
    }
}

async fn ready(State(state): State<Arc<ServerState>>, request: Request<Body>) -> Response {
    let operation = operation_id(request.extensions());
    match tokio::time::timeout(state.request_timeout, state.runtime.ready()).await {
        Ok(true) => {
            let mut body = state.runtime.posture().ready_member();
            body.insert("status".to_owned(), serde_json::Value::from("ready"));
            if let Some(publisher) = state.runtime.status_lists() {
                let freshness = if publisher.is_stale(state.now()) {
                    "stale"
                } else {
                    "current"
                };
                body.insert(
                    "credentialStatus".to_owned(),
                    serde_json::Value::from(freshness),
                );
            }
            axum::Json(body).into_response()
        }
        Ok(false) | Err(_) => {
            problem_response(PlainCode::ServiceUnavailable, "not-ready", &operation)
        }
    }
}

/// Serve one signed status list (status-list-profile.yaml, route).
///
/// The route takes no credential and reads no request header. It serves only
/// the token the publisher holds in memory, never reaching the ledger, and
/// writes no audit record: a list carries no subject.
async fn status_list(State(state): State<Arc<ServerState>>, request: Request<Body>) -> Response {
    let operation = operation_id(request.extensions());
    match state
        .status_list_limiter
        .check(STATUS_LIST_LIMITER_KEY, 1)
        .await
    {
        Ok(()) => {}
        Err(TokenBucketError::Exceeded { .. }) => {
            return refusal_response(
                RefusalCode::RateLimited,
                "rate-limit",
                FailedCheck::RateLimit,
                &operation,
            )
        }
        Err(_) => return problem_response(PlainCode::ServiceUnavailable, "rate-limit", &operation),
    }
    if request.uri().query().is_some() {
        return empty_response(StatusCode::NOT_IMPLEMENTED);
    }
    let Some(list_id) = request
        .uri()
        .path()
        .strip_prefix(STATUS_LIST_PATH_PREFIX)
        .and_then(|segment| StatusListId::parse(segment).ok())
    else {
        return problem_response(PlainCode::ResourceNotFound, "status-list", &operation);
    };
    let Some(publisher) = state.runtime.status_lists() else {
        return problem_response(PlainCode::ResourceNotFound, "status-list", &operation);
    };
    match publisher.served(&list_id, state.now()) {
        ServedList::Token {
            token,
            max_age_seconds,
        } => {
            let mut response = (StatusCode::OK, Body::from(token)).into_response();
            response.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static(STATUS_LIST_MEDIA_TYPE),
            );
            response.headers_mut().insert(
                CACHE_CONTROL,
                HeaderValue::from_str(&format!("public, max-age={max_age_seconds}"))
                    .expect("a decimal max-age is a valid header value"),
            );
            response
        }
        ServedList::Unknown => {
            problem_response(PlainCode::ResourceNotFound, "status-list", &operation)
        }
        ServedList::Unavailable => {
            problem_response(PlainCode::ServiceUnavailable, "status-list", &operation)
        }
    }
}

/// Every method but GET on the status list route.
async fn status_list_method_not_allowed() -> Response {
    let mut response = empty_response(StatusCode::METHOD_NOT_ALLOWED);
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static("GET"));
    response
}

/// Signed source changes from a configured hook source. Verification,
/// mapping and the ledger write are the intake's; this answers 204 for an
/// applied, unchanged or ignored change, 401 or 400 for a refused delivery,
/// and 503 when the ledger or the audit could not take it.
async fn source_change(State(state): State<Arc<ServerState>>, request: Request<Body>) -> Response {
    let operation = operation_id(request.extensions());
    let (Some(intake), Some(status)) = (
        state.runtime.source_change_intake(),
        state.runtime.credential_status(),
    ) else {
        return problem_response(PlainCode::ResourceNotFound, "unknown-route", &operation);
    };
    let (parts, body) = request.into_parts();
    let Ok(body) = axum::body::to_bytes(body, state.maximum_request_bytes).await else {
        return problem_response(
            PlainCode::MalformedRequest,
            "source-change-envelope",
            &operation,
        );
    };
    let headers = parts
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes()))
        .collect::<Vec<_>>();
    match intake
        .receive(
            &headers,
            &body,
            std::time::SystemTime::now(),
            status,
            state.runtime.audit(),
        )
        .await
    {
        IntakeAnswer::Accepted => empty_response(StatusCode::NO_CONTENT),
        IntakeAnswer::Unauthenticated(check) => refusal_response(
            RefusalCode::AuthenticationFailed,
            "source-change",
            check,
            &operation,
        ),
        IntakeAnswer::Malformed(category) => {
            problem_response(PlainCode::MalformedRequest, category, &operation)
        }
        IntakeAnswer::Unavailable => {
            problem_response(PlainCode::ServiceUnavailable, "source-change", &operation)
        }
    }
}

/// Every method but POST on the source-change route.
async fn source_change_method_not_allowed() -> Response {
    let mut response = empty_response(StatusCode::METHOD_NOT_ALLOWED);
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static("POST"));
    response
}

async fn jwks(State(state): State<Arc<ServerState>>, request: Request<Body>) -> Response {
    let operation = operation_id(request.extensions());
    match cacheable_serialized_response(JWKS_MEDIA_TYPE, state.runtime.jwks(), request.headers()) {
        Some(response) => response,
        None => problem_response(
            PlainCode::ServiceUnavailable,
            "release-serialization",
            &operation,
        ),
    }
}

/// RFC 9728 protected-resource metadata. The document is public routing and
/// trust-discovery material only: it contains no requester, entitlement,
/// selector, source, or operator configuration.
async fn protected_resource_metadata(
    State(state): State<Arc<ServerState>>,
    request: Request<Body>,
) -> Response {
    let operation = operation_id(request.extensions());
    let public_origin = &state.runtime.bundle().config.service.public_origin;
    let metadata = ProtectedResourceMetadata {
        resource: public_origin,
        authorization_servers: state
            .runtime
            .bundle()
            .config
            .authentication
            .oidc
            .issuers
            .iter()
            .map(|(_, entry)| entry.issuer())
            .collect(),
        jwks_uri: format!(
            "{}{}",
            public_origin,
            state.runtime.bundle().config.signing.jwks_path
        ),
        bearer_methods_supported: ["header"],
    };
    match cacheable_serialized_response(JSON_MEDIA_TYPE, &metadata, request.headers()) {
        Some(response) => response,
        None => problem_response(
            PlainCode::ServiceUnavailable,
            "release-serialization",
            &operation,
        ),
    }
}

#[derive(Serialize)]
struct ProtectedResourceMetadata<'a> {
    resource: &'a str,
    authorization_servers: Vec<&'a str>,
    jwks_uri: String,
    bearer_methods_supported: [&'static str; 1],
}

/// JWT VC Issuer Metadata. Discovery is not a trust anchor: it republishes the
/// provider identity and the exact governed JWKS URI.
/// Resolution is meaningful only when that identity is the HTTPS origin of the
/// deployment; a URN provider identity simply has no resolution path.
async fn jwt_vc_issuer_metadata(
    State(state): State<Arc<ServerState>>,
    request: Request<Body>,
) -> Response {
    let operation = operation_id(request.extensions());
    let metadata = JwtVcIssuerMetadata {
        issuer: &state.runtime.bundle().config.service.provider_id,
        jwks_uri: format!(
            "{}{}",
            state.runtime.bundle().config.service.provider_id,
            state.runtime.bundle().config.signing.jwks_path
        ),
    };
    match cacheable_serialized_response(JSON_MEDIA_TYPE, &metadata, request.headers()) {
        Some(response) => response,
        None => problem_response(
            PlainCode::ServiceUnavailable,
            "release-serialization",
            &operation,
        ),
    }
}

#[derive(Serialize)]
struct JwtVcIssuerMetadata<'a> {
    issuer: &'a str,
    jwks_uri: String,
}

pub(crate) async fn unknown_route(request: Request<Body>) -> Response {
    problem_response(
        PlainCode::ResourceNotFound,
        "unknown-route",
        &operation_id(request.extensions()),
    )
}

async fn add_no_store(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    if !response.headers().contains_key(CACHE_CONTROL) {
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

/// Whether a request object carries one canonical `requestNonce` member.
///
/// The nonce is judged before the transport schema so a caller whose only
/// mistake is the nonce learns the expected format from the static problem
/// detail. The member value itself never reaches the problem.
fn request_nonce_member_is_canonical(object: &Value) -> bool {
    object
        .get("requestNonce")
        .and_then(Value::as_str)
        .is_some_and(request_nonce_is_canonical)
}

fn parse_evidence_request(bytes: &[u8]) -> Result<EvidenceRequest, PlainCode> {
    let value = parse_json_strict(bytes).map_err(|_| PlainCode::MalformedRequest)?;
    if value.is_object() && !request_nonce_member_is_canonical(&value) {
        return Err(PlainCode::InvalidRequestNonce);
    }
    match request_contract_accepts(&value) {
        Ok(true) => {}
        Ok(false) => return Err(PlainCode::MalformedRequest),
        Err(_) => return Err(PlainCode::ServiceUnavailable),
    }
    let request: EvidenceRequest =
        serde_json::from_value(value).map_err(|_| PlainCode::MalformedRequest)?;
    // The transport schema pins length and alphabet; canonicality of the
    // final base64url symbol is checked here, before authentication.
    if !request_nonce_is_canonical(&request.request_nonce) {
        return Err(PlainCode::InvalidRequestNonce);
    }
    Ok(request)
}

fn parse_evidence_request_batch(bytes: &[u8]) -> Result<EvidenceRequestBatch, PlainCode> {
    let value = parse_json_strict(bytes).map_err(|_| PlainCode::MalformedRequest)?;
    if let Some(items) = value.get("items").and_then(Value::as_array) {
        let mut nonces = BTreeSet::new();
        if items.iter().filter(|item| item.is_object()).any(|item| {
            !request_nonce_member_is_canonical(item)
                || !nonces.insert(item["requestNonce"].as_str().unwrap_or_default())
        }) {
            return Err(PlainCode::InvalidRequestNonce);
        }
    }
    match request_batch_contract_accepts(&value) {
        Ok(true) => {}
        Ok(false) => return Err(PlainCode::MalformedRequest),
        Err(_) => return Err(PlainCode::ServiceUnavailable),
    }
    let request: EvidenceRequestBatch =
        serde_json::from_value(value).map_err(|_| PlainCode::MalformedRequest)?;
    if !(1..=EVIDENCE_REQUEST_BATCH_MAX_ITEMS).contains(&request.items.len()) {
        return Err(PlainCode::MalformedRequest);
    }
    let mut nonces = BTreeSet::new();
    if request.items.iter().any(|item| {
        !request_nonce_is_canonical(&item.request_nonce)
            || !nonces.insert(item.request_nonce.as_str())
    }) {
        return Err(PlainCode::InvalidRequestNonce);
    }
    Ok(request)
}

/// The bearer token the request carries, or the check its header failed: no
/// header, or one that is not a bearer credential, is a missing credential. A
/// repeated, unreadable or misshapen one is a malformed credential. A value too
/// short to carry the scheme is misshapen only when it is the start of
/// `Bearer`, and otherwise names some other scheme.
pub(crate) fn bearer_token(headers: &HeaderMap) -> Result<&str, FailedCheck> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values.next().ok_or(FailedCheck::CredentialMissing)?;
    if values.next().is_some() {
        return Err(FailedCheck::CredentialMalformed);
    }
    let value = value
        .to_str()
        .map_err(|_| FailedCheck::CredentialMalformed)?;
    parse_bearer_token(value).map_err(|error| {
        if matches!(error, BearerParseError::Malformed) && !is_scheme_prefix(value) {
            FailedCheck::CredentialMissing
        } else {
            error.failed_check()
        }
    })
}

/// Whether the value is the start of the `Bearer` scheme name, compared ASCII
/// case-insensitively.
fn is_scheme_prefix(value: &str) -> bool {
    const SCHEME: &[u8] = b"Bearer";
    value.len() <= SCHEME.len() && SCHEME[..value.len()].eq_ignore_ascii_case(value.as_bytes())
}

/// Retain only the headers the receiver needs after body collection, including
/// repeated fields so a duplicate token cannot become a single valid token.
fn call_context_headers(headers: &HeaderMap) -> HeaderMap {
    let mut retained = HeaderMap::new();
    for name in [TXN_TOKEN_HEADER, ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
        for value in headers.get_all(name) {
            retained.append(name, value.clone());
        }
    }
    retained
}

fn has_exact_content_type(headers: &HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(value) = values.next() else {
        return false;
    };
    values.next().is_none() && value.as_bytes() == expected.as_bytes()
}

fn content_length_exceeds(headers: &HeaderMap, maximum: usize) -> bool {
    let mut values = headers.get_all(CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return true;
    }
    value
        .to_str()
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .is_none_or(|length| length > maximum as u64)
}

fn remaining(limit: Duration, started: Instant) -> Option<Duration> {
    limit.checked_sub(started.elapsed())
}

pub(crate) fn runtime_failure_response(
    failure: RuntimeFailure,
    operation: &OperationId,
) -> Response {
    let mut response = answer(failure.kind, failure.category(), operation);
    if let Some(scope) = failure.declared_scope {
        response.extensions_mut().insert(scope);
    }
    response
}

#[cfg(test)]
pub(crate) fn corpus_refusal(
    failure: RuntimeFailure,
    extensions: &axum::http::Extensions,
) -> Response {
    vary_accept(runtime_failure_response(
        failure,
        &observability::operation_id(extensions),
    ))
}

#[cfg(test)]
pub(crate) fn corpus_response_layers(
    router: Router,
    public_origin: &str,
    posture: registry_platform_config::Posture,
) -> Router {
    response_layers(
        router.layer(from_fn_with_state(
            authentication_challenge(public_origin),
            attach_authentication_challenge,
        )),
        Arc::new(Metrics::default()),
        posture,
    )
}

/// Build one problem response, recording the internal category that caused it.
///
/// The category is an argument rather than something a caller may add
/// afterwards so that the compiler, not reviewer discipline, keeps the
/// operational log's placeholder meaning exactly one thing: a request that
/// raised no failure. It matters most under the coarse public codes, where
/// several unrelated internal steps share `service.unavailable` and the
/// category is the only field that separates them.
pub(crate) fn problem_response(
    code: PlainCode,
    category: &'static str,
    operation: &OperationId,
) -> Response {
    answer(FailureProblem::Plain(code), category, operation)
}

/// Build the answer to an authentication, authorization or rate-limit refusal.
///
/// The check rides in the response extensions with the code and category. The
/// observation layer counts and logs it. Only the development layer can add it
/// to the public problem body.
pub(crate) fn refusal_response(
    code: RefusalCode,
    category: &'static str,
    check: FailedCheck,
    operation: &OperationId,
) -> Response {
    answer(
        FailureProblem::Refused {
            code,
            note: RefusalNote::new(check),
        },
        category,
        operation,
    )
}

fn answer(problem: FailureProblem, category: &'static str, operation: &OperationId) -> Response {
    let code = problem.code();
    let body = code.body(operation.trace_id());
    let mut response = serialize_response(code.status(), PROBLEM_MEDIA_TYPE, &body)
        .unwrap_or_else(|| empty_response(StatusCode::INTERNAL_SERVER_ERROR));
    // The observation layer reads the code and the category from here rather
    // than from the response body, so the operational record names the same
    // reviewed error category the caller was given without reparsing public
    // bytes.
    response.extensions_mut().insert(code);
    response
        .extensions_mut()
        .insert(observability::FailureCategory(category));
    if let Some(note) = problem.note() {
        response.extensions_mut().insert(note);
    }
    if code.status() == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            axum::http::header::WWW_AUTHENTICATE,
            HeaderValue::from_static(BEARER_AUTH_CHALLENGE),
        );
    }
    if code == ProblemCode::RateLimited {
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static(RETRY_AFTER_SECONDS));
    }
    response
}

fn serialize_response<T: Serialize>(
    status: StatusCode,
    media_type: &'static str,
    value: &T,
) -> Option<Response> {
    let bytes = serde_json::to_vec(value).ok()?;
    Some(bytes_response(status, media_type, bytes))
}

fn cacheable_serialized_response<T: Serialize>(
    media_type: &'static str,
    value: &T,
    request_headers: &HeaderMap,
) -> Option<Response> {
    let bytes = serde_json::to_vec(value).ok()?;
    let digest = Sha256::digest(&bytes);
    let mut encoded = String::with_capacity(66);
    encoded.push('"');
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut encoded, "{byte:02x}").expect("writing to a string cannot fail");
    }
    encoded.push('"');
    let etag = HeaderValue::from_str(&encoded).ok()?;

    let not_modified = {
        let mut values = request_headers.get_all(IF_NONE_MATCH).iter();
        matches!(values.next(), Some(value) if value == etag) && values.next().is_none()
    };
    let mut response = if not_modified {
        empty_response(StatusCode::NOT_MODIFIED)
    } else {
        bytes_response(StatusCode::OK, media_type, bytes)
    };
    response.headers_mut().insert(ETAG, etag);
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static(PUBLIC_METADATA_CACHE_CONTROL),
    );
    Some(response)
}

fn static_json_response(status: StatusCode, body: &'static str) -> Response {
    bytes_response(status, JSON_MEDIA_TYPE, body.as_bytes().to_vec())
}

pub(crate) fn bytes_response(
    status: StatusCode,
    media_type: &'static str,
    bytes: Vec<u8>,
) -> Response {
    let mut response = (status, Body::from(bytes)).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(media_type));
    response
}

fn empty_response(status: StatusCode) -> Response {
    (status, Body::empty()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    /// A port this service did not get is the one failure whose symptom is
    /// another service answering correctly in its place. The refusal has to
    /// carry the address, because an operator reading it is deciding whether
    /// the configuration is wrong or a previous instance is still running.
    #[tokio::test]
    async fn a_taken_port_is_refused_by_address() {
        let held = bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("an ephemeral port binds");
        let taken = held.local_addr().expect("the held listener has an address");

        let refused = bind(taken)
            .await
            .expect_err("a held port cannot be bound twice");
        assert_eq!(refused.kind(), io::ErrorKind::AddrInUse);
        assert!(
            refused
                .to_string()
                .starts_with(&format!("could not bind 127.0.0.1:{}: ", taken.port())),
            "the refusal names the address it failed on: {refused}"
        );
    }

    #[test]
    fn authorization_requires_one_unambiguous_bearer_value() {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer three.parts.value"),
        );
        assert_eq!(
            bearer_token(&headers).expect("single bearer accepted"),
            "three.parts.value"
        );

        // The authentication scheme is case-insensitive per the HTTP grammar.
        for scheme in ["bearer", "BEARER", "BeArEr"] {
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("{scheme} three.parts.value"))
                    .expect("test header is valid"),
            );
            assert_eq!(
                bearer_token(&headers).expect("case-insensitive scheme accepted"),
                "three.parts.value"
            );
        }

        for (invalid, check) in [
            ("Basic three.parts.value", FailedCheck::CredentialMissing),
            ("Basic", FailedCheck::CredentialMissing),
            ("Bear", FailedCheck::CredentialMalformed),
            ("bearer", FailedCheck::CredentialMalformed),
            ("Bearer", FailedCheck::CredentialMalformed),
            (
                "Bearer  three.parts.value",
                FailedCheck::CredentialMalformed,
            ),
            (
                "Bearer three.parts.value ",
                FailedCheck::CredentialMalformed,
            ),
            (
                "Bearer three.parts.value,other",
                FailedCheck::CredentialMalformed,
            ),
        ] {
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(invalid).expect("test header is valid"),
            );
            assert_eq!(bearer_token(&headers), Err(check), "{invalid}");
        }
        headers.clear();
        assert_eq!(bearer_token(&headers), Err(FailedCheck::CredentialMissing));

        headers.clear();
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer first"));
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer second"));
        assert_eq!(
            bearer_token(&headers),
            Err(FailedCheck::CredentialMalformed)
        );
    }

    const TEST_NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn request_json_is_strict_and_closed() {
        let valid = br#"{
            "requestNonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "requirement":"urn:example:requirement:v1",
            "purpose":"review",
            "subjects":[{
                "role":"subject",
                "selector":{"profile":"opaque-v1","values":{"opaque":"value"}}
            }]
        }"#;
        assert!(parse_evidence_request(valid).is_ok());
        for number in ["1.0", "1e0"] {
            let request = r#"{"requestNonce":"NONCE","requirement":"urn:example:requirement:v1","purpose":"p","subjects":[{"role":"subject","selector":{"profile":"opaque-v1","values":{"opaque":NUMBER}}}]}"#
                .replace("NONCE", TEST_NONCE)
                .replace("NUMBER", number);
            let parsed = parse_evidence_request(request.as_bytes())
                .expect("schema-valid integral JSON number is accepted");
            assert_eq!(
                parsed.subjects[0]
                    .selector
                    .values
                    .as_ref()
                    .and_then(|values| values.get("opaque")),
                Some(&crate::model::SelectorValue::Integer(1))
            );
        }
        assert_eq!(
            parse_evidence_request(
                br#"{"requestNonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","requirement":"a","requirement":"b","purpose":"p","subjects":[]}"#
            ),
            Err(PlainCode::MalformedRequest)
        );
        assert_eq!(
            parse_evidence_request(
                br#"{"requestNonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","requirement":"a","purpose":"p","subjects":[],"query":"hidden"}"#
            ),
            Err(PlainCode::MalformedRequest)
        );

        let base = r#"{"requestNonce":"NONCE","requirement":"urn:example:requirement:v1","purpose":"p","subjects":[{"role":"subject","selector":{"profile":"opaque-v1","values":{"opaque":"value"}}}]}"#;
        for invalid in [
            base.replace("\"requestNonce\":\"NONCE\",", ""),
            base.replace("NONCE", ""),
            base.replace("NONCE", &"A".repeat(42)),
            base.replace("NONCE", &"A".repeat(44)),
            base.replace("NONCE", &format!("{}=", "A".repeat(42))),
            base.replace("NONCE", &format!("{}+", "A".repeat(42))),
            base.replace("NONCE", &format!("{}B", "A".repeat(42))),
            base.replace("NONCE", "6f1c2e0a-4b7d-4c1e-9f3a-2d8b5e7c9a10"),
            base.replace("\"NONCE\"", "42"),
        ] {
            assert_eq!(
                parse_evidence_request(invalid.as_bytes()),
                Err(PlainCode::InvalidRequestNonce),
                "{invalid}"
            );
        }
        // A repeated member is a malformed document before any member is read.
        assert_eq!(
            parse_evidence_request(
                format!(
                    r#"{{"requestNonce":"{TEST_NONCE}","requestNonce":"{TEST_NONCE}","requirement":"urn:example:requirement:v1","purpose":"p","subjects":[{{"role":"subject","selector":{{"profile":"opaque-v1","values":{{"opaque":"value"}}}}}}]}}"#
                )
                .as_bytes()
            ),
            Err(PlainCode::MalformedRequest)
        );

        for invalid in [
            br#"{"requestNonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","requirement":"not a URI","purpose":"p","subjects":[{"role":"subject","selector":{"profile":"opaque-v1","values":{"opaque":"value"}}}]}"#.as_slice(),
            br#"{"requestNonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","requirement":"urn:example:requirement:v1","purpose":"Uppercase","subjects":[{"role":"subject","selector":{"profile":"opaque-v1","values":{"opaque":"value"}}}]}"#.as_slice(),
            br#"{"requestNonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","requirement":"urn:example:requirement:v1","purpose":"p","subjects":[]}"#.as_slice(),
            br#"{"requestNonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","requirement":"urn:example:requirement:v1","purpose":"p","subjects":[{"role":"Uppercase","selector":{"profile":"opaque-v1","values":{"opaque":"value"}}}]}"#.as_slice(),
            br#"{"requestNonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","requirement":"urn:example:requirement:v1","purpose":"p","subjects":[{"role":"subject","selector":{"profile":"opaque-v1","values":{}}}]}"#.as_slice(),
            br#"{"requestNonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","requirement":"urn:example:requirement:v1","purpose":"p","subjects":[{"role":"subject","selector":{"profile":"opaque-v1","values":{"opaque":9007199254740992}}}]}"#.as_slice(),
        ] {
            assert_eq!(
                parse_evidence_request(invalid),
                Err(PlainCode::MalformedRequest)
            );
        }
    }

    #[test]
    fn accept_negotiation_matrix_is_closed_and_exact() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            resolve_response_format(&headers),
            Ok(ResponseFormat::SignedJws)
        );

        for (value, expected) in [
            ("*/*", ResponseFormat::SignedJws),
            ("application/jose+json", ResponseFormat::SignedJws),
            (
                "application/vnd.registrystack.evidence-unsigned+json",
                ResponseFormat::UnsignedJson,
            ),
        ] {
            headers.insert(ACCEPT, HeaderValue::from_static(value));
            assert_eq!(resolve_response_format(&headers), Ok(expected), "{value}");
        }

        for invalid in [
            "application/json",
            "application/jose+json, application/json",
            "application/jose+json;q=0.9",
            "application/vnd.registrystack.evidence-unsigned+json; charset=utf-8",
            "application/*",
            "*/*;q=1",
            " application/jose+json",
            "APPLICATION/JOSE+JSON",
        ] {
            headers.insert(
                ACCEPT,
                HeaderValue::from_str(invalid).expect("test header is valid"),
            );
            assert_eq!(
                resolve_response_format(&headers),
                Err(PlainCode::ResponseFormatNotAcceptable),
                "{invalid}"
            );
        }

        headers.clear();
        headers.append(ACCEPT, HeaderValue::from_static("application/jose+json"));
        headers.append(ACCEPT, HeaderValue::from_static("application/jose+json"));
        assert_eq!(
            resolve_response_format(&headers),
            Err(PlainCode::ResponseFormatNotAcceptable)
        );
    }

    #[tokio::test]
    async fn problem_responses_have_closed_media_and_challenge_headers() {
        let operation = operation_id(&axum::http::Extensions::new());
        let authentication = refusal_response(
            RefusalCode::AuthenticationFailed,
            "authentication",
            FailedCheck::CredentialMissing,
            &operation,
        );
        assert_eq!(authentication.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            authentication.headers().get(CONTENT_TYPE),
            Some(&HeaderValue::from_static(PROBLEM_MEDIA_TYPE))
        );
        assert_eq!(
            authentication
                .headers()
                .get(axum::http::header::WWW_AUTHENTICATE),
            Some(&HeaderValue::from_static(
                "Bearer realm=\"registry-evidence\""
            ))
        );

        let rate = refusal_response(
            RefusalCode::RateLimited,
            "rate-limit",
            FailedCheck::RateLimit,
            &operation,
        );
        assert_eq!(rate.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            rate.headers().get(RETRY_AFTER),
            Some(&HeaderValue::from_static(RETRY_AFTER_SECONDS))
        );
    }

    /// Every refused request names an internal category, not just the runtime's.
    ///
    /// The operational log reserves its placeholder for a request that raised no
    /// failure, so an operator reads a present category as "this failed here".
    /// A boundary rejection that left the placeholder in place would make the
    /// same string mean two opposite things, and the coarse public codes are
    /// exactly where the category is the only signal that separates causes.
    #[tokio::test]
    async fn every_refusal_carries_an_internal_category() {
        let operation = operation_id(&axum::http::Extensions::new());
        let boundary = problem_response(PlainCode::ServiceUnavailable, "time-budget", &operation);
        assert_eq!(
            boundary
                .extensions()
                .get::<observability::FailureCategory>()
                .map(|category| category.0),
            Some("time-budget")
        );
    }

    #[tokio::test]
    async fn the_development_body_names_the_failed_check_and_production_does_not() {
        use registry_platform_config::Posture;

        for (posture, expected) in [
            (Posture::Production, None),
            (Posture::Development, Some("credential-missing")),
        ] {
            let app = response_layers(
                Router::new().route(
                    "/probe",
                    axum::routing::get(|request: Request<Body>| async move {
                        refusal_response(
                            RefusalCode::AuthenticationFailed,
                            "authentication",
                            FailedCheck::CredentialMissing,
                            &operation_id(request.extensions()),
                        )
                    }),
                ),
                Arc::new(Metrics::default()),
                posture,
            );
            let response = app
                .oneshot(
                    Request::builder()
                        .uri("/probe")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            let body = axum::body::to_bytes(response.into_body(), 16_384)
                .await
                .unwrap();
            let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(problem["failedCheck"].as_str(), expected);
        }
    }

    #[test]
    fn operation_ids_meet_the_audit_contract() {
        // Operation remains a server-minted 26-character Crockford Base32 ULID
        // for audit correlation even though the public boundary exposes W3C
        // trace context instead.
        let operation = operation_id(&axum::http::Extensions::new());
        assert_operation_contract(&operation);
    }

    fn assert_operation_contract(operation: &str) {
        const CROCKFORD_UPPER: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        assert_eq!(operation.len(), 26, "operation id is a 26-character ULID");
        assert!(
            operation
                .bytes()
                .all(|byte| CROCKFORD_UPPER.contains(&byte)),
            "operation id uses only Crockford Base32 uppercase symbols"
        );
        // 26 lies inside the frozen 16..=128 audit-operation length range.
        assert!(!operation.bytes().any(|byte| byte.is_ascii_whitespace()));
    }

    #[tokio::test]
    async fn response_layers_apply_no_store_and_security_headers_without_hsts() {
        let app = response_layers(
            Router::new().route("/probe", get(|| async { StatusCode::NO_CONTENT })),
            Arc::new(Metrics::default()),
            registry_platform_config::Posture::Production,
        );
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/probe")
                    .body(Body::empty())
                    .expect("test request builds"),
            )
            .await
            .expect("infallible router responds");

        assert_eq!(
            response.headers().get(CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(
            response.headers().get("x-content-type-options"),
            Some(&HeaderValue::from_static("nosniff"))
        );
        assert_eq!(
            response.headers().get("x-frame-options"),
            Some(&HeaderValue::from_static("DENY"))
        );
        assert!(response
            .headers()
            .get("strict-transport-security")
            .is_none());
        let traceparent = response
            .headers()
            .get(crate::observability::CORRELATION_HEADER)
            .expect("every response carries W3C trace context")
            .to_str()
            .expect("the traceparent header is ASCII");
        assert_eq!(traceparent.len(), 55);
        assert!(traceparent.starts_with("00-"));
    }

    #[tokio::test]
    async fn response_layers_preserve_only_valid_trace_context_and_keep_operation_internal() {
        async fn problem_probe(request: Request<Body>) -> Response {
            let operation = operation_id(request.extensions());
            problem_response(PlainCode::MalformedRequest, "trace-probe", &operation)
        }

        async fn assert_problem_trace(
            app: Router,
            request: Request<Body>,
            expected: Option<&str>,
            replaced: Option<&str>,
        ) {
            let response = app
                .oneshot(request)
                .await
                .expect("infallible router responds");
            assert!(response.headers().get("x-request-id").is_none());
            assert!(response.headers().get("tracestate").is_none());
            let traceparent = response
                .headers()
                .get("traceparent")
                .expect("response carries traceparent")
                .to_str()
                .expect("traceparent is ASCII")
                .to_owned();
            if let Some(expected) = expected {
                assert_eq!(&traceparent[3..35], expected);
            }
            if let Some(replaced) = replaced {
                assert_ne!(&traceparent[3..35], replaced);
            }
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .expect("problem body reads");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("problem is JSON");
            assert_eq!(
                &traceparent[3..35],
                body["traceId"].as_str().expect("trace ID is text")
            );
            assert!(body.get("operation").is_none());
        }

        let valid = "0123456789abcdef0123456789abcdef";
        let base = || {
            response_layers(
                Router::new().route("/", get(problem_probe)),
                Arc::new(Metrics::default()),
                registry_platform_config::Posture::Production,
            )
        };
        assert_problem_trace(
            base(),
            Request::builder()
                .uri("/")
                .header("traceparent", format!("00-{valid}-0123456789abcdef-01"))
                .header("tracestate", "vendor=caller-controlled")
                .body(Body::empty())
                .expect("request builds"),
            Some(valid),
            None,
        )
        .await;
        assert_problem_trace(
            base(),
            Request::builder()
                .uri("/")
                .header(
                    "traceparent",
                    "00-0123456789abcdef0123456789abcdeF-0123456789abcdef-01",
                )
                .body(Body::empty())
                .expect("request builds"),
            None,
            Some(valid),
        )
        .await;
        assert_problem_trace(
            base(),
            Request::builder()
                .uri("/")
                .header("traceparent", format!("00-{valid}-0123456789abcdef-01"))
                .header("traceparent", format!("00-{valid}-fedcba9876543210-01"))
                .body(Body::empty())
                .expect("request builds"),
            None,
            Some(valid),
        )
        .await;

        let first = operation_id(&axum::http::Extensions::new());
        let second = operation_id(&axum::http::Extensions::new());
        assert_ne!(first.as_str(), second.as_str());
    }

    #[tokio::test]
    async fn evaluation_tracker_drains_a_detached_task_without_a_missed_wakeup() {
        let tracker = EvaluationTracker::default();
        let (release, blocked) = tokio::sync::oneshot::channel();
        let detached = tracker.spawn(async move {
            let _ = blocked.await;
        });
        drop(detached);

        let waiter = tokio::spawn({
            let tracker = tracker.clone();
            async move { tracker.wait_idle().await }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        release.send(()).expect("detached task is still running");
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("detached task drains")
            .expect("drain waiter does not panic");
    }
}
