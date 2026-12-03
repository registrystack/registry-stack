//! Privacy-safe operational telemetry for the wallet-delivery boundary.
//!
//! Every label is selected from a closed vocabulary in this module. Request
//! paths, issuer identifiers, audiences, credential configuration identifiers,
//! client identifiers, and protocol material are never labels or log fields.

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    extract::{MatchedPath, State},
    http::{header::CONTENT_TYPE, HeaderValue, Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};

use registry_platform_authcommon::{DeclaredScope, RefusalNote, RefusalRecorder};
use registry_platform_metrics::{
    Exposition, HistogramSnapshot, MetricKind, SumCountOrder, CONTENT_TYPE as METRICS_MEDIA_TYPE,
};

use crate::service::{
    AUTHORIZATION_SERVER_METADATA_PATH, CREDENTIAL_PATH, HEALTH_PATH, ISSUER_METADATA_PATH,
    NONCE_PATH, OFFERS_PATH, READY_PATH, TOKEN_PATH,
};

const REQUESTS_FAMILY: &str = "evidence_oid4vci_http_requests_total";
const DURATION_FAMILY: &str = "evidence_oid4vci_http_request_duration_seconds";
/// The metric names and label names in this module are fixed here, so a
/// refusal by the writer is a programming error, not a runtime condition.
const DECLARATION: &str = "the metric declarations are valid";
const DURATION_BUCKETS: [f64; 8] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0, 5.0];
const NO_ERROR: &str = "none";

/// Closed operational outcome vocabulary. Adding a variant is a privacy and
/// cardinality review because every variant becomes a metric series.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Outcome {
    OfferCreated,
    OfferAuthorizationRefused,
    StoreSaturated,
    StoreFault,
    CodeRedeemed,
    CodeClaimRefused,
    TokenClaimed,
    TokenClaimRefused,
    NonceMinted,
    NonceInvalid,
    NonceTampered,
    NonceExpired,
    ProofRefused,
    CredentialIssued,
    EvidenceRefused,
    EvidenceNotAvailable,
    EvidenceUnavailable,
    CleanupExpired,
}

impl Outcome {
    const ALL: [Self; 18] = [
        Self::OfferCreated,
        Self::OfferAuthorizationRefused,
        Self::StoreSaturated,
        Self::StoreFault,
        Self::CodeRedeemed,
        Self::CodeClaimRefused,
        Self::TokenClaimed,
        Self::TokenClaimRefused,
        Self::NonceMinted,
        Self::NonceInvalid,
        Self::NonceTampered,
        Self::NonceExpired,
        Self::ProofRefused,
        Self::CredentialIssued,
        Self::EvidenceRefused,
        Self::EvidenceNotAvailable,
        Self::EvidenceUnavailable,
        Self::CleanupExpired,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::OfferCreated => "offer-created",
            Self::OfferAuthorizationRefused => "offer-authorization-refused",
            Self::StoreSaturated => "store-saturated",
            Self::StoreFault => "store-fault",
            Self::CodeRedeemed => "code-redeemed",
            Self::CodeClaimRefused => "code-claim-refused",
            Self::TokenClaimed => "token-claimed",
            Self::TokenClaimRefused => "token-claim-refused",
            Self::NonceMinted => "nonce-minted",
            Self::NonceInvalid => "nonce-invalid",
            Self::NonceTampered => "nonce-tampered",
            Self::NonceExpired => "nonce-expired",
            Self::ProofRefused => "proof-refused",
            Self::CredentialIssued => "credential-issued",
            Self::EvidenceRefused => "evidence-refused",
            Self::EvidenceNotAvailable => "evidence-not-available",
            Self::EvidenceUnavailable => "evidence-unavailable",
            Self::CleanupExpired => "cleanup-expired",
        }
    }
}

/// Static problem-code marker attached to a response for observation without
/// reparsing or retaining its body.
#[derive(Clone, Copy)]
pub(crate) struct ProblemCode(pub(crate) &'static str);

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct RequestSeriesKey {
    route: &'static str,
    method: &'static str,
    status: &'static str,
    error: &'static str,
}

#[derive(Default)]
struct RequestSeries {
    requests: u64,
    duration_sum: f64,
    buckets: [u64; DURATION_BUCKETS.len()],
}

/// Bounded in-process counters. The registry is created whether or not the
/// listener is enabled so enabling metrics changes observation only, never
/// protocol behavior.
pub(crate) struct Metrics {
    requests: Mutex<BTreeMap<RequestSeriesKey, RequestSeries>>,
    outcomes: Mutex<BTreeMap<Outcome, u64>>,
    store_entries: AtomicUsize,
    store_capacity: usize,
    cleanup_expired: AtomicU64,
    refusals: RefusalRecorder,
    /// The configured values a scope refusal's log line names.
    declared_scope: Option<DeclaredScope>,
}

impl Metrics {
    pub(crate) fn new(store_capacity: usize) -> Self {
        Self {
            requests: Mutex::new(BTreeMap::new()),
            outcomes: Mutex::new(BTreeMap::new()),
            store_entries: AtomicUsize::new(0),
            store_capacity,
            cleanup_expired: AtomicU64::new(0),
            refusals: RefusalRecorder::new("evidence_oid4vci").expect(DECLARATION),
            declared_scope: None,
        }
    }

    /// Name the configured values a scope refusal's log line carries.
    pub(crate) fn with_declared_scope(mut self, declared_scope: Option<DeclaredScope>) -> Self {
        self.declared_scope = declared_scope;
        self
    }

    /// Count a refused request under its check and write the admitted log
    /// line.
    fn record_refusal(&self, note: RefusalNote, scope: Option<&DeclaredScope>) {
        registry_platform_authcommon::record_refusal!(
            self.refusals,
            note,
            declared = scope.or(self.declared_scope.as_ref())
        );
    }

    /// The recorder that counts each refused request under its check.
    #[cfg(test)]
    pub(crate) fn refusal_recorder(&self) -> &RefusalRecorder {
        &self.refusals
    }

    pub(crate) fn record_outcome(&self, outcome: Outcome) {
        let mut outcomes = self
            .outcomes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *outcomes.entry(outcome).or_default() += 1;
    }

    pub(crate) fn record_store_entries(&self, entries: Option<usize>) {
        if let Some(entries) = entries {
            self.store_entries.store(entries, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_cleanup(&self, expired: usize) {
        if expired == 0 {
            return;
        }
        self.cleanup_expired
            .fetch_add(expired as u64, Ordering::Relaxed);
        let mut outcomes = self
            .outcomes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *outcomes.entry(Outcome::CleanupExpired).or_default() += expired as u64;
    }

    fn record_request(
        &self,
        route: &'static str,
        method: &'static str,
        status: &'static str,
        error: &'static str,
        elapsed: Duration,
    ) {
        let mut requests = self
            .requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let series = requests.entry(RequestSeriesKey {
            route,
            method,
            status,
            error,
        });
        let series = series.or_default();
        series.requests += 1;
        let seconds = elapsed.as_secs_f64();
        series.duration_sum += seconds;
        for (count, bound) in series.buckets.iter_mut().zip(DURATION_BUCKETS) {
            if seconds <= bound {
                *count += 1;
            }
        }
    }

    pub(crate) fn render(&self) -> String {
        let requests = self
            .requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let outcomes = self
            .outcomes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut out = Exposition::new();
        out.header(
            REQUESTS_FAMILY,
            Some("Delivery requests by closed outcome class."),
            MetricKind::Counter,
        )
        .expect(DECLARATION);
        for (key, series) in requests.iter() {
            out.sample(REQUESTS_FAMILY, &request_labels(key), series.requests)
                .expect(DECLARATION);
        }
        out.header(
            DURATION_FAMILY,
            Some("Delivery request latency."),
            MetricKind::Histogram,
        )
        .expect(DECLARATION);
        for (key, series) in requests.iter() {
            let snapshot = HistogramSnapshot {
                cumulative: series.buckets.to_vec(),
                count: series.requests,
                sum: series.duration_sum,
            };
            out.histogram(
                DURATION_FAMILY,
                &request_labels(key),
                &DURATION_BUCKETS,
                &snapshot,
                SumCountOrder::SumThenCount,
            )
            .expect(DECLARATION);
        }
        out.header(
            "evidence_oid4vci_outcomes_total",
            Some("Closed protocol and upstream outcome classes."),
            MetricKind::Counter,
        )
        .expect(DECLARATION);
        for outcome in Outcome::ALL {
            out.sample(
                "evidence_oid4vci_outcomes_total",
                &[("outcome", outcome.label())],
                outcomes.get(&outcome).copied().unwrap_or(0),
            )
            .expect(DECLARATION);
        }
        out.header(
            "evidence_oid4vci_store_entries",
            Some("Entries in the fullest independently bounded offer, ledger, or token keyspace."),
            MetricKind::Gauge,
        )
        .expect(DECLARATION);
        out.sample(
            "evidence_oid4vci_store_entries",
            &[],
            self.store_entries.load(Ordering::Relaxed),
        )
        .expect(DECLARATION);
        out.header(
            "evidence_oid4vci_store_capacity",
            Some("Refusal threshold for each independently bounded offer, ledger, or token keyspace."),
            MetricKind::Gauge,
        )
        .expect(DECLARATION);
        out.sample("evidence_oid4vci_store_capacity", &[], self.store_capacity)
            .expect(DECLARATION);
        out.header(
            "evidence_oid4vci_cleanup_expired_total",
            Some("Expired in-memory entries released by cleanup."),
            MetricKind::Counter,
        )
        .expect(DECLARATION);
        out.sample(
            "evidence_oid4vci_cleanup_expired_total",
            &[],
            self.cleanup_expired.load(Ordering::Relaxed),
        )
        .expect(DECLARATION);
        self.refusals.counter().write(&mut out).expect(DECLARATION);
        out.finish()
    }
}

fn request_labels(key: &RequestSeriesKey) -> [(&'static str, &'static str); 4] {
    [
        ("route", key.route),
        ("method", key.method),
        ("status", key.status),
        ("error", key.error),
    ]
}

pub(crate) async fn observe(
    State(metrics): State<Arc<Metrics>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let route = normalized_route(&request);
    let method = normalized_method(request.method());
    let started = Instant::now();
    let response = next.run(request).await;
    let status = normalized_status(response.status());
    let error = response
        .extensions()
        .get::<ProblemCode>()
        .map_or(NO_ERROR, |problem| normalized_problem(problem.0));
    metrics.record_request(route, method, status, error, started.elapsed());
    log_request(route, method, status, error);
    if let Some(note) = response.extensions().get::<RefusalNote>() {
        metrics.record_refusal(*note, response.extensions().get::<DeclaredScope>());
    }
    response
}

fn log_request(
    route: &'static str,
    method: &'static str,
    status: &'static str,
    error: &'static str,
) {
    if (route == HEALTH_PATH || route == READY_PATH) && status == "success" {
        tracing::debug!(
            target: "registry_evidence_oid4vci::request",
            route,
            method,
            status,
            error,
            "delivery probe served"
        );
    } else {
        tracing::info!(
            target: "registry_evidence_oid4vci::request",
            route,
            method,
            status,
            error,
            "delivery request served"
        );
    }
}

fn normalized_route(request: &Request<Body>) -> &'static str {
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);
    match path {
        Some(HEALTH_PATH) => HEALTH_PATH,
        Some(READY_PATH) => READY_PATH,
        Some(ISSUER_METADATA_PATH) => ISSUER_METADATA_PATH,
        Some(AUTHORIZATION_SERVER_METADATA_PATH) => AUTHORIZATION_SERVER_METADATA_PATH,
        Some(OFFERS_PATH) => OFFERS_PATH,
        Some(TOKEN_PATH) => TOKEN_PATH,
        Some(NONCE_PATH) => NONCE_PATH,
        Some(CREDENTIAL_PATH) => CREDENTIAL_PATH,
        Some(crate::draft13::ISSUER_METADATA_PATH) => crate::draft13::ISSUER_METADATA_PATH,
        Some(crate::draft13::OFFERS_PATH) => crate::draft13::OFFERS_PATH,
        Some(crate::draft13::TOKEN_PATH) => crate::draft13::TOKEN_PATH,
        Some(crate::draft13::CREDENTIAL_PATH) => crate::draft13::CREDENTIAL_PATH,
        _ => "unmatched",
    }
}

fn normalized_method(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        _ => "other",
    }
}

fn normalized_status(status: StatusCode) -> &'static str {
    if status.is_server_error() {
        "server-error"
    } else if status.is_client_error() {
        "client-error"
    } else {
        "success"
    }
}

fn normalized_problem(problem: &str) -> &'static str {
    match problem {
        "access_denied" => "access_denied",
        "invalid_request" => "invalid_request",
        "invalid_token" => "invalid_token",
        "unsupported_grant_type" => "unsupported_grant_type",
        "invalid_grant" => "invalid_grant",
        "invalid_credential_request" => "invalid_credential_request",
        "credential_request_denied" => "credential_request_denied",
        "unsupported_credential_format" => "unsupported_credential_format",
        "unsupported_credential_type" => "unsupported_credential_type",
        "invalid_proof" => "invalid_proof",
        "invalid_nonce" => "invalid_nonce",
        "temporarily_unavailable" => "temporarily_unavailable",
        "server_error" => "server_error",
        _ => "other",
    }
}

pub(crate) fn metrics_app(
    metrics: Arc<Metrics>,
    posture: registry_platform_config::Posture,
) -> Router {
    Router::new()
        // Axum otherwise dispatches HEAD through the GET handler before
        // removing the response body, which would still render the metrics.
        .route("/metrics", get(render_metrics).head(metrics_route_absent))
        .fallback(metrics_route_absent)
        .with_state(metrics)
        .layer(registry_platform_httpsec::posture_mark(posture))
}

async fn render_metrics(State(metrics): State<Arc<Metrics>>) -> Response {
    let mut response = (StatusCode::OK, metrics.render()).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(METRICS_MEDIA_TYPE));
    response
}

async fn metrics_route_absent() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[derive(Clone, Default)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("log buffer lock")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for LogBuffer {
        type Writer = Self;

        fn make_writer(&'writer self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn every_outcome_and_status_class_is_kebab_case() {
        for outcome in Outcome::ALL {
            let label = outcome.label();
            assert!(
                label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-'),
                "outcome label {label} is not kebab-case"
            );
        }
        assert_eq!(Outcome::NonceTampered.label(), "nonce-tampered");
        assert_eq!(
            Outcome::EvidenceNotAvailable.label(),
            "evidence-not-available"
        );
        assert_eq!(normalized_status(StatusCode::OK), "success");
        assert_eq!(normalized_status(StatusCode::BAD_REQUEST), "client-error");
        assert_eq!(
            normalized_status(StatusCode::INTERNAL_SERVER_ERROR),
            "server-error"
        );
        // The `error` label passes the protocol's own error codes through,
        // so the OAuth `server_error` code keeps the spelling its standard
        // gives it.
        assert_eq!(normalized_problem("server_error"), "server_error");
        assert_eq!(normalized_problem("invalid_nonce"), "invalid_nonce");
    }

    #[test]
    fn rendered_metrics_use_only_closed_labels_and_never_render_canaries() {
        let metrics = Metrics::new(256);
        metrics.record_request(
            "unmatched",
            "other",
            "client-error",
            "other",
            Duration::from_millis(20),
        );
        metrics.record_outcome(Outcome::NonceTampered);
        metrics.record_store_entries(Some(7));
        metrics.record_store_entries(None);
        let rendered = metrics.render();
        for canary in [
            "https://issuer.private.example",
            "https://audience.private.example",
            "holder-key-canary",
            "selector-canary",
            "access-token-canary",
            "nonce-canary",
        ] {
            assert!(!rendered.contains(canary), "metrics rendered {canary}");
        }
        assert!(rendered.contains("outcome=\"nonce-tampered\"} 1"));
        assert!(rendered.contains("outcome=\"store-fault\"} 0"));
        assert!(rendered.contains("evidence_oid4vci_store_entries 7"));
        assert!(rendered.contains("evidence_oid4vci_store_capacity 256"));
    }

    /// A registry that has seen every kind of series the scrape can carry,
    /// recorded with fixed durations so its text is reproducible.
    fn populated_registry() -> Metrics {
        let metrics = Metrics::new(256);
        for (route, method, status, error, millis) in [
            (HEALTH_PATH, "GET", "success", NO_ERROR, 3),
            (HEALTH_PATH, "GET", "success", NO_ERROR, 30),
            (TOKEN_PATH, "POST", "success", NO_ERROR, 120),
            (TOKEN_PATH, "POST", "client-error", "invalid_grant", 1),
            (CREDENTIAL_PATH, "POST", "client-error", "invalid_nonce", 9),
            (
                CREDENTIAL_PATH,
                "POST",
                "server-error",
                "server_error",
                6_000,
            ),
            ("unmatched", "other", "client-error", NO_ERROR, 7),
        ] {
            metrics.record_request(route, method, status, error, Duration::from_millis(millis));
        }
        for outcome in [
            Outcome::OfferCreated,
            Outcome::OfferCreated,
            Outcome::NonceTampered,
            Outcome::CredentialIssued,
        ] {
            metrics.record_outcome(outcome);
        }
        metrics.record_store_entries(Some(7));
        metrics.record_cleanup(3);
        metrics
    }

    /// The text a scrape of [`populated_registry`] returned before the
    /// exposition was written by the shared metrics primitive. Dashboards and
    /// alerts read these bytes, so they must not move.
    #[test]
    fn a_populated_scrape_is_byte_identical_to_the_recorded_one() {
        assert_eq!(
            populated_registry().render(),
            include_str!("observability/golden-scrape.txt")
        );
    }

    #[test]
    fn operational_request_logs_do_not_render_request_or_deployment_canaries() {
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(buffer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            log_request(CREDENTIAL_PATH, "POST", "client-error", "invalid_nonce");
        });
        let rendered = String::from_utf8(buffer.0.lock().expect("log buffer lock").clone())
            .expect("logs are UTF-8");
        assert!(rendered.contains("route=\"/credential\""));
        for canary in [
            "https://issuer.private.example",
            "https://audience.private.example",
            "client-canary",
            "configuration-canary",
            "holder-key-canary",
            "selector-canary",
            "access-token-canary",
            "nonce-canary",
        ] {
            assert!(!rendered.contains(canary), "logs rendered {canary}");
        }
    }

    #[test]
    fn successful_probes_log_at_debug_while_probe_failures_stay_visible() {
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(buffer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            log_request(HEALTH_PATH, "GET", "success", NO_ERROR);
            log_request(READY_PATH, "GET", "server-error", "server_error");
        });
        let rendered = String::from_utf8(buffer.0.lock().expect("log buffer lock").clone())
            .expect("logs are UTF-8");
        assert!(rendered.contains("DEBUG"), "logs: {rendered}");
        assert!(
            rendered.contains("delivery probe served"),
            "logs: {rendered}"
        );
        assert!(rendered.contains(" INFO "), "logs: {rendered}");
        assert!(
            rendered.contains("delivery request served"),
            "logs: {rendered}"
        );
        assert_eq!(
            normalized_problem("credential_request_denied"),
            "credential_request_denied"
        );
    }

    #[tokio::test]
    async fn the_metrics_listener_serves_metrics_for_get_only() {
        let server = axum_test::TestServer::new(metrics_app(
            Arc::new(Metrics::new(256)),
            registry_platform_config::Posture::Production,
        ));
        let response = server.get("/metrics").await;
        response.assert_status_ok();
        response.assert_header(CONTENT_TYPE, METRICS_MEDIA_TYPE);
        response.assert_text_contains("evidence_oid4vci_store_capacity 256");
    }

    #[test]
    fn startup_exposition_keeps_the_shared_refusal_series() {
        let rendered = Metrics::new(256).render();
        let series: Vec<_> = rendered
            .lines()
            .filter(|line| line.starts_with("evidence_oid4vci_request_refusals_total{"))
            .collect();
        assert!(series.contains(&"evidence_oid4vci_request_refusals_total{check=\"scope\"} 0"));
        assert!(!series
            .iter()
            .any(|line| line.contains("check=\"membership\"")));
        assert_eq!(series.len(), 45);
    }

    #[tokio::test]
    async fn metrics_mark_matches_the_declared_posture() {
        use registry_platform_config::Posture;

        for posture in [Posture::Development, Posture::Production] {
            let server =
                axum_test::TestServer::new(metrics_app(Arc::new(Metrics::new(256)), posture));
            let response = server.get("/metrics").await;
            if posture == Posture::Development {
                response.assert_header("registry-posture", "development");
            } else {
                assert!(response.maybe_header("registry-posture").is_none());
            }
        }
    }

    #[tokio::test]
    async fn the_metrics_listener_refuses_head_without_rendering_metrics() {
        let server = axum_test::TestServer::new(metrics_app(
            Arc::new(Metrics::new(256)),
            registry_platform_config::Posture::Production,
        ));
        server
            .method(Method::HEAD, "/metrics")
            .await
            .assert_status_not_found();
    }

    #[tokio::test]
    async fn the_metrics_listener_refuses_other_methods() {
        let server = axum_test::TestServer::new(metrics_app(
            Arc::new(Metrics::new(256)),
            registry_platform_config::Posture::Production,
        ));
        server
            .post("/metrics")
            .await
            .assert_status(StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn the_metrics_listener_refuses_other_paths() {
        let server = axum_test::TestServer::new(metrics_app(
            Arc::new(Metrics::new(256)),
            registry_platform_config::Posture::Production,
        ));
        server
            .get(ISSUER_METADATA_PATH)
            .await
            .assert_status_not_found();
    }
}
