// SPDX-License-Identifier: Apache-2.0

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::{
    http::{HeaderMap, HeaderValue, StatusCode},
    routing::post,
    Router,
};
use registry_notifications_client::{
    BearerToken, NotificationsClient, NotificationsClientConfig, Recipient, SubmitMessageRequest,
    TemplateReference, MESSAGES_PATH,
};
use registry_platform_httpsec::TraceContext;
use tokio::{net::TcpListener, sync::mpsc};

const FIRST: &str = "00-11111111111111111111111111111111-2222222222222222-00";
const SECOND: &str = "00-33333333333333333333333333333333-4444444444444444-01";
const RESPONSE: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";

const RECEIPT: &str = concat!(
    r#"{"id":"0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d","status":"queued","links":"#,
    r#"{"self":"/v1/messages/0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d","#,
    r#""cancel":"/v1/messages/0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d/cancel"}}"#
);

fn submission() -> SubmitMessageRequest {
    SubmitMessageRequest {
        sender_profile: "reminders-sms".to_owned(),
        to: Recipient::Phone("+15550100".to_owned()),
        template: Some(TemplateReference {
            id: "appointment-reminder".to_owned(),
            version: "1".to_owned(),
        }),
        locale: Some("en".to_owned()),
        data: Some(serde_json::json!({"time": "10:00"})),
        content: None,
        not_before: None,
        expires_at: None,
        correlation_id: Some("case-42".to_owned()),
        fixed_recipient: false,
    }
}

fn inbound(parent: &'static str) -> TraceContext {
    let mut headers = HeaderMap::new();
    headers.insert("traceparent", HeaderValue::from_static(parent));
    headers.insert("tracestate", HeaderValue::from_static("vendor=fixture"));
    TraceContext::from_inbound(&headers).unwrap()
}

#[tokio::test]
async fn trace_context_is_scoped_and_survives_submission_retry() {
    let (send, mut received) = mpsc::unbounded_channel();
    let fail_once = Arc::new(AtomicBool::new(true));
    let handler = post(move |headers: HeaderMap| async move {
        send.send(headers).unwrap();
        let (status, body) = if fail_once.swap(false, Ordering::Relaxed) {
            (StatusCode::BAD_GATEWAY, r#"{"edge":true}"#)
        } else {
            (StatusCode::ACCEPTED, RECEIPT)
        };
        (
            status,
            [
                ("content-type", "application/json"),
                ("traceparent", RESPONSE),
            ],
            body,
        )
    });
    let app = Router::new().route(MESSAGES_PATH, handler);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = NotificationsClient::new(NotificationsClientConfig::new_without_peer_policy(
        base.parse().unwrap(),
    ))
    .unwrap();
    let token = BearerToken::new("fixture").unwrap();
    let request = submission();
    let first = client.with_trace_context(Some(&inbound(FIRST)));
    let second = client.with_trace_context(Some(&inbound(SECOND)));
    let cleared = second.with_trace_context(None);

    for (scope, key, expected, attempts) in [
        (&first, "first", Some(FIRST), 2),
        (&client, "default", None, 1),
        (&second, "second", Some(SECOND), 1),
        (&cleared, "cleared", None, 1),
    ] {
        let complete = scope.submit(&token, key, &request).await.unwrap();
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
