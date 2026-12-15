// SPDX-License-Identifier: Apache-2.0

use std::net::Ipv4Addr;

use axum::{
    http::{HeaderMap, HeaderValue, StatusCode, Uri},
    routing::get,
    Json, Router,
};
use registry_coordinator_client::{
    BearerToken, CoordinatorClient, CoordinatorClientConfig, CoordinatorClientError,
    StartRunRequest,
};
use registry_platform_httpsec::TraceContext;
use serde_json::json;
use tokio::{net::TcpListener, sync::mpsc};

const PARENT: &str = "00-11111111111111111111111111111111-2222222222222222-00";
const RESPONSE: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";

fn check_headers(headers: &HeaderMap, parent: Option<&str>) {
    assert_eq!(headers["authorization"], "Bearer fixture");
    assert!(!headers.contains_key("tracestate"));
    let mut parents = headers.get_all("traceparent").iter();
    assert_eq!(parents.next().map(|v| v.to_str().unwrap()), parent);
    assert!(parents.next().is_none());
}

#[tokio::test]
async fn trace_context_is_scoped_to_concurrent_reads_and_survives_admission_retry() {
    let (send, mut attempts) = mpsc::unbounded_channel();
    let list = get(|uri: Uri, headers: HeaderMap| async move {
        let parent = match uri.query() {
            Some("limit=1") => Some(PARENT),
            Some("limit=2" | "limit=3") => None,
            _ => panic!("unexpected list query"),
        };
        check_headers(&headers, parent);
        ([("traceparent", RESPONSE)], Json(json!({"runs": []})))
    });
    let runs = list.post(move |headers: HeaderMap| async move {
        send.send(headers).unwrap();
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [("content-type", "application/problem+json"), ("traceparent", RESPONSE)],
            json!({
                "type": "https://id.registrystack.org/problems/registry-coordinator/service/unavailable",
                "title": "Unavailable",
                "status": 503,
                "detail": "Try again",
                "code": "service.unavailable",
                "traceId": "0123456789abcdef0123456789abcdef",
            }).to_string(),
        )
    });
    let app = Router::new().route("/deployment/v1/runs", runs);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}/deployment", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = CoordinatorClient::new(
        CoordinatorClientConfig::new_without_peer_policy(base.parse().unwrap())
            .with_maximum_mutation_retries(1),
    )
    .unwrap();
    let token = BearerToken::new("fixture").unwrap();
    let mut inbound = HeaderMap::new();
    inbound.insert("traceparent", HeaderValue::from_static(PARENT));
    inbound.insert("tracestate", HeaderValue::from_static("vendor=fixture"));
    let trace = TraceContext::from_inbound(&inbound).unwrap();
    let scoped = client.with_trace_context(Some(&trace));
    let cleared = scoped.with_trace_context(None);
    tokio::try_join!(
        scoped.list(&token, 1),
        client.list(&token, 2),
        cleared.list(&token, 3),
    )
    .unwrap();

    let request = StartRunRequest {
        workflow: "nursing-notice".into(),
        workflow_revision: format!("sha256:{}", "0".repeat(64)),
        input: json!({"requestId": "one"}),
    };
    assert!(matches!(
        scoped.start(&token, "original-admission", &request).await,
        Err(CoordinatorClientError::Problem { status: 503, .. })
    ));
    for _ in 0..2 {
        let headers = attempts.try_recv().unwrap();
        check_headers(&headers, Some(PARENT));
        assert_eq!(headers["idempotency-key"], "original-admission");
    }
    assert!(attempts.try_recv().is_err());
    server.abort();
}
