// SPDX-License-Identifier: Apache-2.0

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::{
    http::{HeaderMap, HeaderValue, StatusCode},
    routing::post,
    Router,
};
use registry_platform_httpsec::TraceContext;
use registry_scheduling_client::{
    BearerToken, CreateAppointmentRequest, SchedulingAuth, SchedulingClient,
    SchedulingClientConfig, APPOINTMENTS_PATH,
};
use tokio::{net::TcpListener, sync::mpsc};

const FIRST: &str = "00-11111111111111111111111111111111-2222222222222222-00";
const SECOND: &str = "00-33333333333333333333333333333333-4444444444444444-01";
const RESPONSE: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";

const APPOINTMENT_DOCUMENT: &str = concat!(
    r#"{"appointmentId":"appt-1","offering":"registry-update-30","#,
    r#""start":"2026-10-05T02:00:00Z","end":"2026-10-05T02:30:00Z","#,
    r#""resource":"station-1","units":1,"channel":null,"revision":2,"state":"confirmed","#,
    r#""policyRevision":4,"createdAt":"2026-10-04T09:00:00Z","cancelledAt":null,"externalReferences":[]}"#
);

fn inbound(parent: &'static str) -> TraceContext {
    let mut headers = HeaderMap::new();
    headers.insert("traceparent", HeaderValue::from_static(parent));
    headers.insert("tracestate", HeaderValue::from_static("vendor=fixture"));
    TraceContext::from_inbound(&headers).unwrap()
}

#[tokio::test]
async fn trace_context_is_scoped_and_survives_appointment_retry() {
    let (send, mut received) = mpsc::unbounded_channel();
    let fail_once = Arc::new(AtomicBool::new(true));
    let handler = post(move |headers: HeaderMap| async move {
        send.send(headers).unwrap();
        let (status, body) = if fail_once.swap(false, Ordering::Relaxed) {
            (StatusCode::BAD_GATEWAY, r#"{"edge":true}"#)
        } else {
            (StatusCode::CREATED, APPOINTMENT_DOCUMENT)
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
    let app = Router::new().route(APPOINTMENTS_PATH, handler);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = SchedulingClient::new(SchedulingClientConfig::new_without_peer_policy(
        base.parse().unwrap(),
    ))
    .unwrap();
    let token = BearerToken::new("fixture").unwrap();
    let request = CreateAppointmentRequest {
        hold: Some("hold-7".to_owned()),
        admission: None,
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
            .create_appointment(SchedulingAuth::new(&token), key, &request)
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
