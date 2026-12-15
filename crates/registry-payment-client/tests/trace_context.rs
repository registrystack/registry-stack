// SPDX-License-Identifier: Apache-2.0

use axum::{
    http::{HeaderMap, HeaderValue, StatusCode},
    routing::post,
    Router,
};
use registry_payment_client::{BearerToken, PaymentClient, PaymentClientConfig, RequestCollection};
use registry_platform_httpsec::TraceContext;
use serde_json::json;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::{net::TcpListener, sync::mpsc};
use uuid::Uuid;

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
async fn trace_context_is_scoped_and_survives_collection_retry() {
    let bill_id = Uuid::new_v4();
    let collection_id = Uuid::new_v4();
    let (send, mut received) = mpsc::unbounded_channel();
    let fail_once = Arc::new(AtomicBool::new(true));
    let handler = post(move |headers: HeaderMap| async move {
        send.send(headers).unwrap();
        let (status, body) = if fail_once.swap(false, Ordering::Relaxed) {
            (StatusCode::BAD_GATEWAY, json!({"edge":true}))
        } else {
            (
                StatusCode::ACCEPTED,
                json!({
                    "collectionId": collection_id,
                    "billId": bill_id,
                    "billVersion": 3,
                    "bindingRevision": "sha256:synthetic-binding",
                    "simulation": true
                }),
            )
        };
        (status, [("traceparent", RESPONSE)], axum::Json(body))
    });
    let app = Router::new().route("/adapter/v1/payments/bill-payments/collections", handler);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}/adapter", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = PaymentClient::new(PaymentClientConfig::new_without_peer_policy(
        base.parse().unwrap(),
        "bill-payments",
    ))
    .unwrap();
    let token = BearerToken::new("fixture").unwrap();
    let request = RequestCollection {
        bill_id,
        bill_version: 3,
    };
    let first = client.with_trace_context(Some(&inbound(FIRST)));
    let second = client.with_trace_context(Some(&inbound(SECOND)));
    let cleared = second.with_trace_context(None);

    for (scope, key, expected, attempts) in [
        (&first, "first", Some(FIRST), 2),
        (&client, "default", None, 1),
        (&second, "second", Some(SECOND), 1),
        (&cleared, "cleared", None, 1),
    ] {
        let complete = scope
            .request_collection(&token, key, &request)
            .await
            .unwrap();
        assert_eq!(complete.trace_id, "0123456789abcdef0123456789abcdef");
        for _ in 0..attempts {
            let headers = received.try_recv().unwrap();
            assert_eq!(headers["idempotency-key"], key);
            assert!(!headers.contains_key("tracestate"));
            let mut parents = headers.get_all("traceparent").iter();
            assert_eq!(
                parents.next().map(|value| value.to_str().unwrap()),
                expected
            );
            assert!(parents.next().is_none());
        }
        assert!(received.try_recv().is_err());
    }
    server.abort();
}
