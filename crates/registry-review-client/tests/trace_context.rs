// SPDX-License-Identifier: Apache-2.0

use std::net::Ipv4Addr;

use axum::{
    http::{HeaderMap, HeaderValue, Uri},
    routing::get,
    Json, Router,
};
use registry_platform_httpsec::TraceContext;
use registry_review_client::{
    BearerToken, ReviewAuth, ReviewClient, ReviewClientConfig, ReviewResultsQuery,
};
use serde_json::json;
use tokio::net::TcpListener;

const PARENT: &str = "00-11111111111111111111111111111111-2222222222222222-00";
const RESPONSE: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";

async fn feed(uri: Uri, headers: HeaderMap) -> impl axum::response::IntoResponse {
    let mut parents = headers.get_all("traceparent").iter();
    match uri.query() {
        Some("accessProfile=producer") => assert_eq!(parents.next().unwrap(), PARENT),
        Some("accessProfile=other") => assert!(parents.next().is_none()),
        _ => panic!("unexpected profile"),
    }
    assert!(parents.next().is_none());
    assert!(!headers.contains_key("tracestate"));
    ([("traceparent", RESPONSE)], Json(json!({"items": []})))
}

#[tokio::test]
async fn trace_context_is_isolated_across_concurrent_producer_reads() {
    let app = Router::new().route("/v1/review-results", get(feed));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = ReviewClient::new(ReviewClientConfig::new_without_peer_policy(
        base.parse().unwrap(),
    ))
    .unwrap();
    let token = BearerToken::new("fixture").unwrap();
    let mut inbound = HeaderMap::new();
    inbound.insert("traceparent", HeaderValue::from_static(PARENT));
    inbound.insert("tracestate", HeaderValue::from_static("vendor=fixture"));
    let trace = TraceContext::from_inbound(&inbound).unwrap();
    let scoped = client.with_trace_context(Some(&trace));
    let query = ReviewResultsQuery::default();
    let (traced, plain) = tokio::join!(
        scoped.requester_results(ReviewAuth::new(&token, "producer"), &query),
        client.requester_results(ReviewAuth::new(&token, "other"), &query),
    );
    for response in [traced, plain] {
        assert_eq!(
            response.unwrap().trace_id,
            "0123456789abcdef0123456789abcdef"
        );
    }
    server.abort();
}
