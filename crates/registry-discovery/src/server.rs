// SPDX-License-Identifier: Apache-2.0
//! Fixed read-only Registry Discovery HTTP service.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{RawQuery, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, Request, Response};
use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_config::PostureReport;
use registry_platform_httpsec::{security_headers, CspBuilder};
use serde::de::DeserializeOwned;
use serde::Serialize;
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower_http::trace::TraceLayer;

use crate::model::{
    EvidenceTypeResolveRequest, MAXIMUM_HTTP_BODY_BYTES, MINIMUM_HTTP_RESPONSE_BYTES,
};
pub use crate::openapi::{
    CATALOG_ROUTE, DCAT_ROUTE, EVIDENCE_TYPES_ROUTE, HEALTH_ROUTE, OPENAPI_BYTES, OPENAPI_ROUTE,
    OPERATIONS_ROUTE, PARTICIPANTS_ROUTE, READY_ROUTE, SERVICES_ROUTE,
};
use crate::problem::ProblemCode;
use crate::query::{parse_service_filters, Directory};

const JSON: &str = "application/json";
const HEALTH_BYTES: &[u8] = br#"{"status":"ok"}"#;
const BLOCKING_QUERY_CAPACITY: usize = 4;
const BUFFERED_BODY_CAPACITY: usize = 4;

pub struct DiscoveryService {
    directory: Directory,
    maximum_response_bytes: usize,
    blocking_queries: BlockingQueryExecutor,
    posture: PostureReport,
}

#[derive(Clone)]
struct BlockingQueryExecutor {
    permits: Arc<Semaphore>,
}

impl BlockingQueryExecutor {
    fn new(capacity: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(capacity)),
        }
    }

    async fn run<T, F>(&self, operation: F) -> Result<T, ProblemCode>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, ProblemCode> + Send + 'static,
    {
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|_| ProblemCode::Unavailable)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            operation()
        })
        .await
        .map_err(|_| ProblemCode::Unavailable)?
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("the Discovery HTTP limits are invalid")]
pub struct ServiceConfigError;

impl DiscoveryService {
    pub fn new(
        directory: Directory,
        maximum_response_bytes: usize,
    ) -> Result<Self, ServiceConfigError> {
        use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
        Self::new_with_posture(
            directory,
            maximum_response_bytes,
            PostureReport::new(DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Default,
            }),
        )
    }

    pub fn new_with_posture(
        directory: Directory,
        maximum_response_bytes: usize,
        posture: PostureReport,
    ) -> Result<Self, ServiceConfigError> {
        if !(MINIMUM_HTTP_RESPONSE_BYTES..=MAXIMUM_HTTP_BODY_BYTES)
            .contains(&maximum_response_bytes)
        {
            return Err(ServiceConfigError);
        }
        Ok(Self {
            directory,
            maximum_response_bytes,
            posture,
            blocking_queries: BlockingQueryExecutor::new(BLOCKING_QUERY_CAPACITY),
        })
    }
}

#[derive(Clone)]
struct HttpLimits {
    maximum_request_bytes: usize,
    request_timeout: Duration,
    buffered_bodies: BufferedBodyExecutor,
}

#[derive(Clone)]
struct BufferedBodyExecutor {
    permits: Arc<Semaphore>,
}

struct BufferedBody {
    bytes: Bytes,
    permit: OwnedSemaphorePermit,
}

impl BufferedBodyExecutor {
    fn new(capacity: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(capacity)),
        }
    }

    async fn buffer(&self, body: Body, maximum_bytes: usize) -> Result<BufferedBody, ProblemCode> {
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|_| ProblemCode::Unavailable)?;
        let bytes = to_bytes(body, maximum_bytes)
            .await
            .map_err(|_| ProblemCode::InvalidRequest)?;
        Ok(BufferedBody { bytes, permit })
    }
}

pub fn router(
    service: Arc<DiscoveryService>,
    maximum_request_bytes: usize,
    request_timeout: Duration,
) -> Result<Router, ServiceConfigError> {
    if maximum_request_bytes == 0
        || maximum_request_bytes > MAXIMUM_HTTP_BODY_BYTES
        || request_timeout.is_zero()
        || request_timeout > Duration::from_secs(300)
    {
        return Err(ServiceConfigError);
    }
    let posture = service.posture.posture();
    Ok(Router::new()
        .route(HEALTH_ROUTE, get(health).head(not_found))
        .route(READY_ROUTE, get(ready).head(not_found))
        .route(OPENAPI_ROUTE, get(openapi).head(not_found))
        .route(SERVICES_ROUTE, get(search_services).head(not_found))
        .route(
            CATALOG_ROUTE,
            get(|state, query| read_directory(state, query, DirectoryRead::Catalog)).head(not_found),
        )
        .route(
            DCAT_ROUTE,
            get(|state, query| read_directory(state, query, DirectoryRead::Dcat)).head(not_found),
        )
        .route(
            PARTICIPANTS_ROUTE,
            get(|state, query| read_directory(state, query, DirectoryRead::Participants)).head(not_found),
        )
        .route(
            OPERATIONS_ROUTE,
            get(|state, query| read_directory(state, query, DirectoryRead::Operations)).head(not_found),
        )
        .route(EVIDENCE_TYPES_ROUTE, post(resolve_evidence_types))
        .fallback(not_found)
        .method_not_allowed_fallback(not_found)
        .with_state(service)
        .layer(middleware::from_fn_with_state(
            HttpLimits {
                maximum_request_bytes,
                request_timeout,
                buffered_bodies: BufferedBodyExecutor::new(BUFFERED_BODY_CAPACITY),
            },
            enforce_http_limits,
        ))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(|request: &Request<Body>| {
                    tracing::info_span!(
                        target: "registry_discovery::http",
                        "http.request",
                        method = operational_method(request.method()),
                        route = operational_route(request.uri().path()),
                    )
                })
                .on_response(
                    |response: &Response<Body>, latency: Duration, span: &tracing::Span| {
                        tracing::info!(
                            parent: span,
                            status = response.status().as_u16(),
                            latency_milliseconds = latency.as_millis().min(u128::from(u32::MAX)) as u32,
                            "request completed"
                        );
                    },
                ),
        )
        .layer(security_headers(CspBuilder::restrictive(), posture)))
}

async fn enforce_http_limits(
    State(limits): State<HttpLimits>,
    request: Request<Body>,
    next: middleware::Next,
) -> Response<Body> {
    let exchange = async move {
        let (parts, body) = request.into_parts();
        let BufferedBody { bytes, permit } = match limits
            .buffered_bodies
            .buffer(body, limits.maximum_request_bytes)
            .await
        {
            Ok(buffered) => buffered,
            Err(error) => return error.response(),
        };
        let response = next
            .run(Request::from_parts(parts, Body::from(bytes)))
            .await;
        drop(permit);
        response
    };
    match tokio::time::timeout(limits.request_timeout, exchange).await {
        Ok(response) => response,
        Err(_) => ProblemCode::Unavailable.response(),
    }
}

async fn health() -> Response<Body> {
    static_json(HEALTH_BYTES, JSON)
}

async fn ready(State(service): State<Arc<DiscoveryService>>) -> Response<Body> {
    let mut members = service.posture.ready_member();
    members.insert("status".to_owned(), "ready".into());
    let bytes = serde_json::to_vec(&members).expect("readiness serializes");
    static_json(&bytes, JSON)
}

async fn openapi() -> Response<Body> {
    cacheable_static_json(OPENAPI_BYTES, crate::openapi::OPENAPI_JSON)
}

async fn search_services(
    State(service): State<Arc<DiscoveryService>>,
    RawQuery(query): RawQuery,
) -> Response<Body> {
    let directory = service.directory.clone();
    let maximum_response_bytes = service.maximum_response_bytes;
    let operation = move || {
        let filters =
            parse_service_filters(query.as_deref().unwrap_or("")).map_err(ProblemCode::from)?;
        let response = directory
            .search_services(&filters)
            .map_err(ProblemCode::from)?;
        bounded_json_bytes(maximum_response_bytes, &response)
    };
    match service.blocking_queries.run(operation).await {
        Ok(bytes) => static_json(&bytes, JSON),
        Err(error) => error.response(),
    }
}

enum DirectoryRead {
    Catalog,
    Dcat,
    Participants,
    Operations,
}

async fn read_directory(
    State(service): State<Arc<DiscoveryService>>,
    RawQuery(query): RawQuery,
    read: DirectoryRead,
) -> Response<Body> {
    let directory = service.directory.clone();
    let maximum_response_bytes = service.maximum_response_bytes;
    let operation = move || {
        let query = query.as_deref().unwrap_or("");
        let bytes = match read {
            DirectoryRead::Catalog => {
                bounded_json_bytes(maximum_response_bytes, &directory.catalog_services(query)?)?
            }
            DirectoryRead::Dcat => {
                let catalog = directory.search_catalog(query)?;
                return Ok((
                    bounded_json_bytes(maximum_response_bytes, &catalog.to_dcat())?,
                    crate::openapi::JSON_LD,
                ));
            }
            DirectoryRead::Participants => {
                bounded_json_bytes(maximum_response_bytes, &directory.participants(query)?)?
            }
            DirectoryRead::Operations => {
                let response = directory.operations(query)?.ok_or(ProblemCode::NotFound)?;
                bounded_json_bytes(maximum_response_bytes, &response)?
            }
        };
        Ok((bytes, JSON))
    };
    match service.blocking_queries.run(operation).await {
        Ok((bytes, media)) => static_json(&bytes, media),
        Err(error) => error.response(),
    }
}

async fn resolve_evidence_types(
    State(service): State<Arc<DiscoveryService>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response<Body> {
    if !json_media_type(&headers) {
        return ProblemCode::InvalidRequest.response();
    }
    let directory = service.directory.clone();
    let maximum_response_bytes = service.maximum_response_bytes;
    let operation = move || {
        let request = strict_body::<EvidenceTypeResolveRequest>(&body)?;
        let response = directory
            .resolve_evidence_types(&request)
            .map_err(ProblemCode::from)?;
        bounded_json_bytes(maximum_response_bytes, &response)
    };
    match service.blocking_queries.run(operation).await {
        Ok(bytes) => static_json(&bytes, JSON),
        Err(error) => error.response(),
    }
}

async fn not_found() -> Response<Body> {
    ProblemCode::NotFound.response()
}

fn strict_body<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ProblemCode> {
    let value = parse_json_strict(bytes).map_err(|_| ProblemCode::InvalidRequest)?;
    serde_json::from_value(value).map_err(|_| ProblemCode::InvalidRequest)
}

fn json_media_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(value) = value.to_str() else {
        return false;
    };
    let mut parts = value.split(';');
    let Some(media_type) = parts.next() else {
        return false;
    };
    if !media_type.trim().eq_ignore_ascii_case(JSON) {
        return false;
    }
    let Some(parameter) = parts.next() else {
        return true;
    };
    if parts.next().is_some() {
        return false;
    }
    let Some((name, value)) = parameter.split_once('=') else {
        return false;
    };
    name.trim().eq_ignore_ascii_case("charset") && value.trim().eq_ignore_ascii_case("utf-8")
}

fn bounded_json_bytes<T: Serialize>(
    maximum_response_bytes: usize,
    value: &T,
) -> Result<Vec<u8>, ProblemCode> {
    crate::dcat::write_bounded_json(maximum_response_bytes, value).map_err(|error| match error {
        crate::dcat::BoundedJsonError::ExceedsLimit => ProblemCode::ResultBoundExceeded,
        crate::dcat::BoundedJsonError::Serialize => ProblemCode::Unavailable,
    })
}

fn static_json(bytes: &[u8], content_type: &'static str) -> Response<Body> {
    let mut response = Response::new(Body::from(bytes.to_vec()));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn cacheable_static_json(bytes: &[u8], content_type: &'static str) -> Response<Body> {
    let mut response = static_json(bytes, content_type);
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    response
}

fn operational_method(method: &http::Method) -> &'static str {
    match method.as_str() {
        "GET" => "GET",
        "POST" => "POST",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    }
}

fn operational_route(path: &str) -> &'static str {
    match path {
        HEALTH_ROUTE => HEALTH_ROUTE,
        READY_ROUTE => READY_ROUTE,
        OPENAPI_ROUTE => OPENAPI_ROUTE,
        SERVICES_ROUTE => SERVICES_ROUTE,
        CATALOG_ROUTE => CATALOG_ROUTE,
        DCAT_ROUTE => DCAT_ROUTE,
        PARTICIPANTS_ROUTE => PARTICIPANTS_ROUTE,
        OPERATIONS_ROUTE => OPERATIONS_ROUTE,
        EVIDENCE_TYPES_ROUTE => EVIDENCE_TYPES_ROUTE,
        _ => "unmatched",
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{mpsc, Mutex};

    use axum::body::to_bytes;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;
    use crate::model::tests::example_index;

    const GET_ROUTES: [&str; 8] = [
        HEALTH_ROUTE,
        READY_ROUTE,
        OPENAPI_ROUTE,
        SERVICES_ROUTE,
        CATALOG_ROUTE,
        DCAT_ROUTE,
        PARTICIPANTS_ROUTE,
        "/v1/operations?recordId=record-a",
    ];

    #[derive(Clone, Default)]
    struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

    struct CapturedLogWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedLogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log capture").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> MakeWriter<'writer> for CapturedLogs {
        type Writer = CapturedLogWriter;

        fn make_writer(&'writer self) -> Self::Writer {
            CapturedLogWriter(Arc::clone(&self.0))
        }
    }

    impl CapturedLogs {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().expect("log capture").clone())
                .expect("JSON logs are UTF-8")
        }
    }

    fn app(maximum_result_records: usize) -> Router {
        let directory = Directory::new(example_index(), maximum_result_records, 10).unwrap();
        let service = Arc::new(DiscoveryService::new(directory, 1024 * 1024).unwrap());
        router(service, 64 * 1024, Duration::from_secs(5)).unwrap()
    }

    #[test]
    fn response_bound_stops_serialization_before_reading_later_records() {
        struct Rows;
        impl Serialize for Rows {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_seq((0..2).map(|index| {
                    assert_eq!(index, 0, "the first record already exceeds the limit");
                    "oversize"
                }))
            }
        }
        assert_eq!(
            bounded_json_bytes(3, &Rows),
            Err(ProblemCode::ResultBoundExceeded)
        );
        assert_eq!(bounded_json_bytes(3, &"x").unwrap(), br#""x""#);
    }

    #[tokio::test]
    async fn catalog_and_dcat_export_share_exact_filters_and_response_limits() {
        let mut index = example_index();
        let mut second = index.services[0].clone();
        second.record_id = "record-b".into();
        index.services.push(second);
        index.catalog_revision = crate::model::catalog_revision(&index.services).unwrap();
        let directory = Directory::new(index, 1, 10).unwrap();
        let service = Arc::new(DiscoveryService::new(directory, 1024 * 1024).unwrap());
        let app = router(service, 64 * 1024, Duration::from_secs(5)).unwrap();

        for (route, media) in [
            ("/v1/catalog", "application/json"),
            ("/v1/catalog.jsonld", "application/ld+json"),
        ] {
            let response = app
                .clone()
                .oneshot(Request::get(route).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "{route}"
            );
            assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("{route}?recordId=record-a&serviceKind=evidence"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{route}");
            assert_eq!(response.headers()[CONTENT_TYPE], media);
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            if media == JSON {
                assert_eq!(value["items"][0]["recordId"], "record-a");
            } else {
                let graph = value["@graph"].as_array().unwrap();
                assert_eq!(graph.len(), 2);
                assert_eq!(graph[0]["@type"], "dcat:Catalog");
                assert_eq!(graph[0]["dcat:record"][0]["dct:identifier"], "record-a");
                assert_eq!(graph[1]["@graph"][0]["@type"], "dcat:DataService");
            }
        }
    }

    #[tokio::test]
    async fn catalog_refuses_oversized_serialized_results_in_both_formats() {
        let mut index = example_index();
        index.services[0].title = "\u{1f4c4}".repeat(crate::model::MAXIMUM_TEXT_CHARACTERS);
        index.catalog_revision = crate::model::catalog_revision(&index.services).unwrap();
        let directory = Directory::new(index, 1, 10).unwrap();
        let service =
            Arc::new(DiscoveryService::new(directory, MINIMUM_HTTP_RESPONSE_BYTES).unwrap());
        let app = router(service, 64 * 1024, Duration::from_secs(5)).unwrap();
        for route in [CATALOG_ROUTE, DCAT_ROUTE] {
            let response = app
                .clone()
                .oneshot(Request::get(route).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "{route}"
            );
            let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
            let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(problem["code"], "request.result-bound-exceeded");
        }
    }

    async fn directory_json(app: &Router, uri: &str, status: StatusCode) -> serde_json::Value {
        let response = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{uri}");
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        let media = if status.is_success() {
            JSON
        } else {
            "application/problem+json"
        };
        assert_eq!(response.headers()[CONTENT_TYPE], media);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn public_directory_refuses_oversized_responses_without_sending_partial_results() {
        use crate::model::{
            index_catalog_revision, DataServiceKind, DataServiceRecord, OperationSet, OriginKind,
            PublicOperation, PublisherClaim, MAXIMUM_TEXT_CHARACTERS,
        };

        let mut index = example_index();
        index.services.clear();
        let origin = &mut index.origins[0];
        let publisher = "\u{1f4c4}".repeat(MAXIMUM_TEXT_CHARACTERS);
        origin.source_kind = Some(OriginKind::Dcat);
        origin.publisher = Some(PublisherClaim {
            id: None,
            name: Some(publisher.clone()),
            name_language: None,
        });
        index.data_services.push(DataServiceRecord {
            record_id: "record-b".into(),
            service_id: "urn:example:service:b".into(),
            service_kind: DataServiceKind::DataService,
            title: "Public directory".into(),
            title_language: None,
            description: None,
            description_language: None,
            publisher: Some(publisher),
            publisher_id: None,
            publisher_language: None,
            participant_id: None,
            endpoint_url: Some("https://provider.example/api".into()),
            endpoint_description: Some("https://provider.example/openapi.json".into()),
            conforms_to: Vec::new(),
            serves_datasets: Vec::new(),
            origin_id: origin.origin_id.clone(),
            origin_url: origin.catalog_url.clone(),
            origin_content_digest: origin.content_digest.clone(),
            origin_fetched_at: origin.fetched_at.clone(),
        });
        index.operation_sets.push(OperationSet {
            record_id: "record-b".into(),
            contract_url: "https://provider.example/openapi.json".into(),
            openapi_digest: format!("sha256:{}", "2".repeat(64)),
            operations: (0..128)
                .map(|i| PublicOperation {
                    operation_id: Some(format!("get{i:03}")),
                    method: "GET".into(),
                    path: format!("/items/{i:03}"),
                    summary: Some("x".repeat(512)),
                })
                .collect(),
        });
        index.catalog_revision = index_catalog_revision(
            &index.services,
            &index.data_services,
            &index.dsp_datasets,
            &index.origins,
            &index.operation_sets,
        )
        .unwrap();
        let directory = Directory::new(index, 128, 10).unwrap();
        let service =
            Arc::new(DiscoveryService::new(directory, MINIMUM_HTTP_RESPONSE_BYTES).unwrap());
        let app = router(service, 64 * 1024, Duration::from_secs(5)).unwrap();
        for uri in [PARTICIPANTS_ROUTE, "/v1/operations?recordId=record-b"] {
            let problem = directory_json(&app, uri, StatusCode::UNPROCESSABLE_ENTITY).await;
            assert_eq!(problem["code"], "request.result-bound-exceeded");
            assert!(problem.get("items").is_none());
        }
    }

    #[tokio::test]
    async fn public_directory_distinguishes_empty_metadata_missing_records_and_invalid_queries() {
        let app = app(10);
        let index = example_index();
        let record = &index.services[0];
        for (uri, expected) in [
            (
                "/v1/participants?originId=origin-a&participantId=urn:example:publisher",
                serde_json::json!({"catalogRevision": index.catalog_revision, "builtAt": index.built_at, "items": []}),
            ),
            (
                "/v1/operations?recordId=record-a",
                serde_json::json!({
                    "catalogRevision": index.catalog_revision,
                    "builtAt": index.built_at,
                    "originContentDigest": record.origin_content_digest,
                    "recordId": record.record_id,
                    "serviceId": record.service_id,
                    "items": []
                }),
            ),
        ] {
            assert_eq!(directory_json(&app, uri, StatusCode::OK).await, expected);
        }

        for (uri, problem) in [
            (
                "/v1/participants?recordId=record-a",
                ProblemCode::InvalidRequest,
            ),
            (OPERATIONS_ROUTE, ProblemCode::InvalidRequest),
            (
                "/v1/operations?recordId=record-a&recordId=record-a",
                ProblemCode::InvalidRequest,
            ),
            (
                "/v1/operations?recordId=missing-canary",
                ProblemCode::NotFound,
            ),
        ] {
            let body = directory_json(&app, uri, problem.status()).await;
            assert!(!body.to_string().contains("missing-canary"));
            assert_eq!(body["code"], problem.code());
        }
    }

    #[tokio::test]
    async fn real_router_exposes_only_the_fixed_read_only_surface() {
        let app = app(10);
        for route in GET_ROUTES {
            let response = app
                .clone()
                .oneshot(Request::get(route).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{route}");
        }
        let response = app
            .clone()
            .oneshot(
                Request::post(EVIDENCE_TYPES_ROUTE)
                    .header(CONTENT_TYPE, JSON)
                    .body(Body::from(
                        br#"{"requirementId":"urn:example:requirement","jurisdiction":"urn:example:jurisdiction"}"#
                            .as_slice(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        for (method, route) in [
            ("GET", "/v1/services/record-a"),
            ("POST", "/v1/services"),
            ("POST", CATALOG_ROUTE),
            ("POST", DCAT_ROUTE),
            ("POST", PARTICIPANTS_ROUTE),
            ("POST", OPERATIONS_ROUTE),
            ("POST", "/v1/evidence-providers/resolve"),
            ("POST", "/reload"),
            ("GET", "/metrics"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(route)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {route}");
        }
    }

    #[tokio::test]
    async fn head_is_explicitly_concealed_on_every_get_route() {
        let app = app(10);
        for route in GET_ROUTES {
            let response = app
                .clone()
                .oneshot(Request::head(route).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "HEAD {route}");
            assert_eq!(
                response.headers()[CONTENT_TYPE],
                "application/problem+json",
                "HEAD {route}"
            );
            assert_eq!(
                response.headers()[CACHE_CONTROL],
                "no-store",
                "HEAD {route}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timed_out_blocking_query_keeps_its_permit_and_capacity_recovers() {
        let executor = BlockingQueryExecutor::new(1);
        let (first_started_tx, first_started_rx) = tokio::sync::oneshot::channel();
        let (release_first_tx, release_first_rx) = mpsc::channel();
        let first_executor = executor.clone();
        let first = tokio::spawn(async move {
            tokio::time::timeout(
                Duration::from_millis(25),
                first_executor.run(move || {
                    let _ = first_started_tx.send(());
                    release_first_rx
                        .recv()
                        .map_err(|_| ProblemCode::Unavailable)?;
                    Ok::<_, ProblemCode>(())
                }),
            )
            .await
        });
        first_started_rx.await.expect("the first worker started");
        assert!(first.await.expect("the first caller joined").is_err());

        let (second_started_tx, mut second_started_rx) = tokio::sync::oneshot::channel();
        let second_executor = executor.clone();
        let second = tokio::spawn(async move {
            second_executor
                .run(move || {
                    let _ = second_started_tx.send(());
                    Ok::<_, ProblemCode>(7usize)
                })
                .await
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(25), &mut second_started_rx)
                .await
                .is_err(),
            "the detached first worker must retain the only permit"
        );

        release_first_tx
            .send(())
            .expect("the detached worker can be released");
        tokio::time::timeout(Duration::from_secs(60), &mut second_started_rx)
            .await
            .expect("the second worker starts after capacity returns")
            .expect("the second worker reports startup");
        assert_eq!(second.await.expect("the second caller joined"), Ok(7));
        assert_eq!(
            executor
                .run(|| Ok::<_, ProblemCode>(8usize))
                .await
                .expect("the executor remains available"),
            8
        );
    }

    #[tokio::test]
    async fn request_body_capacity_is_acquired_before_buffering_and_recovers() {
        let executor = BufferedBodyExecutor::new(1);
        let held = Arc::clone(&executor.permits)
            .acquire_owned()
            .await
            .expect("the first request holds the only body permit");
        let (body_polled_tx, mut body_polled_rx) = tokio::sync::oneshot::channel();
        let body = Body::from_stream(futures::stream::once(async move {
            let _ = body_polled_tx.send(());
            Ok::<_, std::convert::Infallible>(Bytes::from_static(b"second-body"))
        }));
        let second_executor = executor.clone();
        let second = tokio::spawn(async move { second_executor.buffer(body, 1024).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(25), &mut body_polled_rx)
                .await
                .is_err(),
            "the second body must not be polled before capacity is available"
        );

        drop(held);
        tokio::time::timeout(Duration::from_secs(60), &mut body_polled_rx)
            .await
            .expect("the body is polled after admission")
            .expect("the body reports its first poll");
        let buffered = tokio::time::timeout(Duration::from_secs(60), second)
            .await
            .expect("body capacity returns")
            .expect("buffer task joins")
            .expect("body buffers");
        assert_eq!(buffered.bytes.as_ref(), b"second-body");
        drop(buffered);

        let recovered = executor
            .buffer(Body::from("third-body"), 1024)
            .await
            .expect("the body executor remains available");
        assert_eq!(recovered.bytes.as_ref(), b"third-body");
    }

    #[tokio::test]
    async fn openapi_route_serves_the_exact_embedded_bytes() {
        let response = app(10)
            .oneshot(Request::get(OPENAPI_ROUTE).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let contract: serde_json::Value = serde_json::from_slice(OPENAPI_BYTES).unwrap();
        let media = response.headers()[CONTENT_TYPE].to_str().unwrap();
        assert!(
            contract["paths"][OPENAPI_ROUTE]["get"]["responses"]["200"]["content"]
                .get(media)
                .is_some()
        );
        assert_eq!(response.headers()[CACHE_CONTROL], "public, max-age=60");
        let bytes = to_bytes(response.into_body(), OPENAPI_BYTES.len() + 1)
            .await
            .unwrap();
        assert_eq!(bytes.as_ref(), OPENAPI_BYTES);
    }

    #[tokio::test]
    async fn probes_and_dynamic_query_results_are_never_cacheable() {
        let app = app(10);
        let contract: serde_json::Value = serde_json::from_slice(OPENAPI_BYTES).unwrap();
        for route in [
            HEALTH_ROUTE,
            READY_ROUTE,
            SERVICES_ROUTE,
            CATALOG_ROUTE,
            DCAT_ROUTE,
        ] {
            let response = app
                .clone()
                .oneshot(Request::get(route).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let media = response.headers()[CONTENT_TYPE].to_str().unwrap();
            assert!(
                contract["paths"][route]["get"]["responses"]["200"]["content"]
                    .get(media)
                    .is_some(),
                "{route}"
            );
            assert_eq!(response.status(), StatusCode::OK, "{route}");
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store", "{route}");
        }
        let response = app
            .oneshot(
                Request::post(EVIDENCE_TYPES_ROUTE)
                    .header(CONTENT_TYPE, JSON)
                    .body(Body::from(
                        br#"{"requirementId":"urn:example:requirement","jurisdiction":"urn:example:jurisdiction"}"#
                            .as_slice(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    }

    #[test]
    fn openapi_contract_matches_the_fixed_surface_and_repeated_filter_semantics() {
        let value = registry_platform_canonical_json::parse_json_strict(OPENAPI_BYTES).unwrap();
        registry_platform_testing::assert_routes_match_openapi(&app(10), &value);
        registry_platform_testing::assert_problems_match_openapi(
            ProblemCode::ALL
                .iter()
                .map(|problem| (problem.code(), problem.status().as_u16())),
            &[],
            &value,
        );
        let paths = value["paths"].as_object().unwrap();
        assert_eq!(
            paths.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                HEALTH_ROUTE,
                OPENAPI_ROUTE,
                READY_ROUTE,
                CATALOG_ROUTE,
                DCAT_ROUTE,
                EVIDENCE_TYPES_ROUTE,
                OPERATIONS_ROUTE,
                PARTICIPANTS_ROUTE,
                SERVICES_ROUTE,
            ]
        );
        for (path, method) in [
            (HEALTH_ROUTE, "get"),
            (OPENAPI_ROUTE, "get"),
            (READY_ROUTE, "get"),
            (CATALOG_ROUTE, "get"),
            (DCAT_ROUTE, "get"),
            (EVIDENCE_TYPES_ROUTE, "post"),
            (OPERATIONS_ROUTE, "get"),
            (PARTICIPANTS_ROUTE, "get"),
            (SERVICES_ROUTE, "get"),
        ] {
            let operations = paths[path].as_object().unwrap();
            assert_eq!(
                operations.keys().map(String::as_str).collect::<Vec<_>>(),
                [method]
            );
            assert!(operations[method]["responses"].get("400").is_some());
            assert!(operations[method]["responses"].get("503").is_some());
        }

        let parameters = paths[SERVICES_ROUTE]["get"]["parameters"]
            .as_array()
            .unwrap();
        assert_eq!(parameters.len(), 6);
        let expected = [
            "recordId",
            "serviceId",
            "serviceKind",
            "jurisdiction",
            "conformsTo",
            "evidenceType",
        ];
        assert_eq!(
            parameters
                .iter()
                .map(|parameter| parameter["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            expected
        );
        for parameter in parameters {
            assert_eq!(parameter["style"], "form");
            assert_eq!(parameter["explode"], true);
            assert_eq!(parameter["schema"]["type"], "array");
            assert!(parameter["schema"]["items"]["type"].is_string());
        }
        for removed in [
            "/v1/services/{recordId}",
            "/v1/evidence-providers/resolve",
            "/reload",
            "/federation",
            "/metrics",
        ] {
            assert!(paths.get(removed).is_none(), "{removed}");
        }
    }

    #[tokio::test]
    async fn retired_relay_service_kind_is_an_invalid_request_on_the_real_router() {
        let response = app(10)
            .oneshot(
                Request::get(format!("{SERVICES_ROUTE}?serviceKind=relay"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");
        let traceparent = response.headers()["traceparent"]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(response.headers().get("retry-after").is_none());
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(problem["type"], ProblemCode::InvalidRequest.type_uri());
        assert_eq!(problem["status"], 400);
        assert_eq!(problem["code"], "request.invalid");
        assert!(problem["detail"].as_str().is_some());
        assert_eq!(problem["traceId"].as_str().unwrap().len(), 32);
        assert_eq!(
            problem["traceId"].as_str().unwrap(),
            traceparent.split('-').nth(1).unwrap()
        );
    }

    #[tokio::test]
    async fn duplicate_request_members_are_refused_by_the_real_router() {
        let response = app(10)
            .oneshot(
                Request::post(EVIDENCE_TYPES_ROUTE)
                    .header(CONTENT_TYPE, JSON)
                    .body(Body::from(
                        br#"{"requirementId":"urn:a","requirementId":"urn:b"}"#.as_slice(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn duplicate_request_media_type_headers_are_refused_by_the_real_router() {
        let response = app(10)
            .oneshot(
                Request::post(EVIDENCE_TYPES_ROUTE)
                    .header(CONTENT_TYPE, JSON)
                    .header(CONTENT_TYPE, JSON)
                    .body(Body::from(
                        br#"{"requirementId":"urn:example:requirement"}"#.as_slice(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn request_media_type_accepts_only_bare_or_utf8_json() {
        for accepted in [
            "application/json",
            "application/json; charset=utf-8",
            "Application/JSON ; CHARSET = UTF-8",
        ] {
            let response = app(10)
                .oneshot(
                    Request::post(EVIDENCE_TYPES_ROUTE)
                        .header(CONTENT_TYPE, accepted)
                        .body(Body::from(
                            br#"{"requirementId":"urn:example:requirement"}"#.as_slice(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{accepted}");
        }

        for rejected in [
            "application/json; garbage",
            "application/json; charset",
            "application/json; charset=us-ascii",
            "application/json; charset=utf-8; profile=example",
            "application/json; =utf-8",
            "application/json;",
        ] {
            let response = app(10)
                .oneshot(
                    Request::post(EVIDENCE_TYPES_ROUTE)
                        .header(CONTENT_TYPE, rejected)
                        .body(Body::from(
                            br#"{"requirementId":"urn:example:requirement"}"#.as_slice(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{rejected}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn real_trace_and_problem_output_exclude_request_canaries() {
        let query_canary = "secret-query-canary";
        let body_canary = "secret-requirement-canary";
        let logs = CapturedLogs::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .with_writer(logs.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("the Discovery unit-test process installs one tracing subscriber");

        for route in [
            SERVICES_ROUTE,
            CATALOG_ROUTE,
            DCAT_ROUTE,
            PARTICIPANTS_ROUTE,
            OPERATIONS_ROUTE,
        ] {
            let response = app(10)
                .oneshot(
                    Request::get(format!("{route}?unknown={query_canary}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = to_bytes(response.into_body(), 4096).await.unwrap();
            assert!(!String::from_utf8_lossy(&body).contains(query_canary));
        }

        let response = app(10)
            .oneshot(
                Request::post(EVIDENCE_TYPES_ROUTE)
                    .header(CONTENT_TYPE, JSON)
                    .body(Body::from(format!(
                        r#"{{"requirementId":"urn:example:requirement","unexpected":"{body_canary}"}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        assert!(!String::from_utf8_lossy(&body).contains(body_canary));

        let rendered = logs.text();
        assert!(rendered.contains(SERVICES_ROUTE), "{rendered}");
        assert!(rendered.contains(CATALOG_ROUTE), "{rendered}");
        assert!(rendered.contains(DCAT_ROUTE), "{rendered}");
        assert!(rendered.contains(PARTICIPANTS_ROUTE), "{rendered}");
        assert!(rendered.contains(OPERATIONS_ROUTE), "{rendered}");
        assert!(rendered.contains(EVIDENCE_TYPES_ROUTE), "{rendered}");
        assert!(rendered.contains("request completed"), "{rendered}");
        assert!(rendered.contains("latency_milliseconds"), "{rendered}");
        for canary in [query_canary, body_canary] {
            assert!(!rendered.contains(canary));
        }
    }
}
