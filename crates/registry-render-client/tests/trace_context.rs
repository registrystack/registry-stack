// SPDX-License-Identifier: Apache-2.0

use axum::{
    http::{HeaderMap, HeaderValue, StatusCode, Uri},
    routing::post,
    Router,
};
use registry_platform_httpsec::TraceContext;
use registry_render_client::{BearerToken, RenderClient, RenderClientConfig};
use serde_json::json;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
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
async fn trace_context_is_isolated_across_render_and_seal_calls() {
    let (send, mut received) = mpsc::unbounded_channel();
    let handler = post(move |uri: Uri, headers: HeaderMap| async move {
        send.send((uri, headers)).unwrap();
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [
                ("content-type", "application/problem+json"),
                ("traceparent", RESPONSE),
            ],
            json!({
                "type": "https://render.registrystack.org/problems/audit-failed",
                "title": "audit-failed",
                "status": 503,
                "detail": "refused",
                "code": "render.audit-failed",
                "traceId": "0123456789abcdef0123456789abcdef",
                "pointers": []
            })
            .to_string(),
        )
    });
    let app = Router::new()
        .route("/v1/render/receipt", handler.clone())
        .route("/v1/seal/receipt", handler);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = RenderClient::new_without_peer_policy(RenderClientConfig::new(base)).unwrap();
    let token = BearerToken::new("fixture").unwrap();
    let request = json!({"issuedAt":"2026-10-23T00:00:00Z","data":{"number":"R-1"}});
    let first = client.with_trace_context(Some(&inbound(FIRST)));
    let second = client.with_trace_context(Some(&inbound(SECOND)));
    let cleared = second.with_trace_context(None);

    let (render, seal, default_render, cleared_seal) = tokio::join!(
        first.render(&token, "receipt", &request, Some("first")),
        second.seal(&token, "receipt", &request, Some("second")),
        client.render(&token, "receipt", &request, Some("default")),
        cleared.seal(&token, "receipt", &request, Some("cleared")),
    );
    for error in [
        render.unwrap_err(),
        seal.unwrap_err(),
        default_render.unwrap_err(),
        cleared_seal.unwrap_err(),
    ] {
        assert_eq!(error.code.as_deref(), Some("render.audit-failed"));
        assert_eq!(
            error.trace_id.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
    }

    let mut pending = BTreeMap::from([
        ("first", ("/v1/render/receipt", Some(FIRST))),
        ("second", ("/v1/seal/receipt", Some(SECOND))),
        ("default", ("/v1/render/receipt", None)),
        ("cleared", ("/v1/seal/receipt", None)),
    ]);
    while let Ok((uri, headers)) = received.try_recv() {
        let key = headers["idempotency-key"].to_str().unwrap();
        let (path, expected) = pending
            .remove(key)
            .expect("one exchange per correlation key");
        assert_eq!(uri.path(), path);
        assert!(!headers.contains_key("tracestate"));
        let mut parents = headers.get_all("traceparent").iter();
        assert_eq!(
            parents.next().map(|value| value.to_str().unwrap()),
            expected
        );
        assert!(parents.next().is_none());
    }
    assert!(pending.is_empty());
    server.abort();
}
