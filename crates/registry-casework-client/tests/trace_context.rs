// SPDX-License-Identifier: Apache-2.0

use std::net::Ipv4Addr;

use axum::{
    http::{HeaderMap, HeaderValue, Uri},
    routing::get,
    Json, Router,
};
use registry_casework_client::{BearerToken, CaseworkAuth, CaseworkClient, CaseworkClientConfig};
use registry_platform_httpsec::TraceContext;
use serde_json::json;
use tokio::{net::TcpListener, sync::mpsc};

const FIRST: &str = "00-11111111111111111111111111111111-2222222222222222-00";
const SECOND: &str = "00-33333333333333333333333333333333-4444444444444444-01";
const RESPONSE: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";

fn inbound(parent: &'static str) -> TraceContext {
    let mut headers = HeaderMap::new();
    headers.insert("traceparent", HeaderValue::from_static(parent));
    headers.insert("tracestate", HeaderValue::from_static("vendor=fixture"));
    TraceContext::from_inbound(&headers).unwrap()
}

#[tokio::test]
async fn trace_context_is_scoped_to_casework_and_delegated_review_reads() {
    let (send, mut received) = mpsc::unbounded_channel();
    let read = get(move |uri: Uri, headers: HeaderMap| async move {
        let body = match uri.path() {
            "/v1/review-policies" => json!([]),
            "/v1/review-results" => json!({"items": []}),
            _ => panic!("unexpected read"),
        };
        assert!(!headers.contains_key("tracestate"));
        let parents: Vec<_> = headers.get_all("traceparent").iter().cloned().collect();
        send.send(parents).unwrap();
        ([("traceparent", RESPONSE)], Json(body))
    });
    let app = Router::new()
        .route("/v1/review-policies", read.clone())
        .route("/v1/review-results", read);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        base.parse().unwrap(),
    ))
    .unwrap();
    let token = BearerToken::new("fixture").unwrap();
    let first = client.with_trace_context(Some(&inbound(FIRST)));
    let second = client.with_trace_context(Some(&inbound(SECOND)));
    let cleared = second.with_trace_context(None);

    for (scope, expected) in [
        (&first, Some(FIRST)),
        (&client, None),
        (&second, Some(SECOND)),
        (&cleared, None),
    ] {
        let expected: Vec<_> = expected.into_iter().map(HeaderValue::from_static).collect();
        scope
            .review_policies(CaseworkAuth::new(&token, "staff"))
            .await
            .unwrap();
        assert_eq!(received.try_recv().unwrap(), expected);
        scope
            .review_results(CaseworkAuth::new(&token, "producer"), &Default::default())
            .await
            .unwrap();
        assert_eq!(received.try_recv().unwrap(), expected);
    }
    server.abort();
}
