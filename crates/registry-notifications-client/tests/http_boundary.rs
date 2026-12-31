// SPDX-License-Identifier: Apache-2.0

//! The client against an in-process HTTP fixture: the typed answers it
//! surfaces, and every way a response can fall outside the pinned contract.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use registry_notifications_client::{
    type_uri, BearerToken, MessageDispatch, MessageReport, MessageStatus, NotificationsClient,
    NotificationsClientConfig, NotificationsClientError, NotificationsProtocolFailure, ProblemCode,
    Recipient, SmsEncoding, SubmitMessageRequest, TemplatePreviewRequest, TemplateReference,
    TransportKind, HEALTH_PATH, IDEMPOTENCY_KEY_HEADER, MAXIMUM_RETRY_AFTER_SECONDS, MESSAGES_PATH,
    MESSAGE_CANCEL_PATH, MESSAGE_PATH, READY_PATH, TEMPLATE_PREVIEW_PATH,
};
use registry_platform_testing::RefusingPort;
use url::Url;

const TRACEPARENT: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";
const TRACE_ID: &str = "0123456789abcdef0123456789abcdef";
const MESSAGE_ID: &str = "0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d";
const TOKEN: &str = "fixture-bearer-token";
const IDEMPOTENCY_KEY: &str = "reminder-2026-09-25-0001";

/// One route's canned answer, plus the record of every request it received:
/// its path, its headers, and its body.
#[derive(Clone)]
struct Fixture {
    seen: Arc<Mutex<Vec<(String, HeaderMap, String)>>>,
    status: StatusCode,
    content_type: Option<&'static str>,
    body: String,
    traced: bool,
    retry_after: Option<&'static str>,
}

impl Fixture {
    fn new(status: StatusCode, content_type: Option<&'static str>, body: &str) -> Self {
        Self {
            seen: Arc::default(),
            status,
            content_type,
            body: body.to_owned(),
            traced: true,
            retry_after: None,
        }
    }

    fn empty_ok() -> Self {
        Self::new(StatusCode::OK, None, "")
    }

    fn problem(code: ProblemCode) -> Self {
        Self::new(
            StatusCode::from_u16(code.http_status()).expect("a pinned status"),
            Some("application/problem+json"),
            &problem_body(code.code(), code.http_status()),
        )
    }

    fn untraced(mut self) -> Self {
        self.traced = false;
        self
    }

    fn retry_after(mut self, value: &'static str) -> Self {
        self.retry_after = Some(value);
        self
    }
}

/// A message view as the runtime serves it: a submitted SMS the provider
/// reported delivered.
fn message_view() -> String {
    format!(
        r#"{{"id":"{MESSAGE_ID}","status":"delivered","dispatch":"submitted","report":"delivered","reportedAt":"2026-09-25T10:00:02Z","channel":"sms","senderProfile":"reminders-sms","to":{{"phone":"redacted"}},"acceptedAt":"2026-09-25T10:00:00Z","expiresAt":"2026-09-26T10:00:00Z","updatedAt":"2026-09-25T10:00:01Z","attempts":[{{"generation":1,"attempt":1,"outcome":"accepted","startedAt":"2026-09-25T10:00:00Z","finishedAt":"2026-09-25T10:00:01Z","providerReference":true}}],"links":{{"self":"/v1/messages/{MESSAGE_ID}","cancel":"/v1/messages/{MESSAGE_ID}/cancel"}}}}"#
    )
}

/// A message view as the runtime answers a cancellation: withdrawn before
/// any dispatch, so no attempt and no report.
fn cancelled_view() -> String {
    format!(
        r#"{{"id":"{MESSAGE_ID}","status":"cancelled","dispatch":"cancelled","report":"none","channel":"sms","senderProfile":"reminders-sms","to":{{"phone":"redacted"}},"acceptedAt":"2026-09-25T10:00:00Z","expiresAt":"2026-09-26T10:00:00Z","updatedAt":"2026-09-25T10:00:01Z","attempts":[],"links":{{"self":"/v1/messages/{MESSAGE_ID}","cancel":"/v1/messages/{MESSAGE_ID}/cancel"}}}}"#
    )
}

/// A rendered SMS template version, as the preview route answers it.
fn template_preview() -> String {
    r#"{"template":{"id":"appointment-reminder","version":"1"},"locale":"en","channel":"sms","packageDigest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","parts":{"text":"Your appointment is at 10:00."},"sms":{"encoding":"gsm7","units":29,"segments":1}}"#.to_owned()
}

/// The preview request a caller builds.
fn preview_request() -> TemplatePreviewRequest {
    TemplatePreviewRequest {
        locale: "en".to_owned(),
        data: serde_json::json!({"time": "10:00"}),
    }
}

/// The receipt an accepted submission answers.
fn message_receipt() -> String {
    format!(
        r#"{{"id":"{MESSAGE_ID}","status":"queued","links":{{"self":"/v1/messages/{MESSAGE_ID}","cancel":"/v1/messages/{MESSAGE_ID}/cancel"}}}}"#
    )
}

/// A templated SMS submission, as a caller builds it.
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

fn message_route(prefix: &str) -> String {
    format!("{prefix}{MESSAGE_PATH}").replace("{message_id}", "{id}")
}

fn token() -> BearerToken {
    BearerToken::new(TOKEN).expect("fixture token")
}

/// A limit refusal's code, named as the published catalogue names it.
fn limit_code(name: &str) -> ProblemCode {
    ProblemCode::from_code(name)
        .unwrap_or_else(|| panic!("{name} is not in the core's closed problem vocabulary"))
}

fn problem_body(code: &str, status: u16) -> String {
    let pinned = ProblemCode::from_code(code);
    format!(
        r#"{{"type":"{}","title":"{}","status":{status},"detail":"{}","code":"{code}","traceId":"{TRACE_ID}"}}"#,
        type_uri(code),
        pinned.map_or("Unknown", ProblemCode::title),
        pinned.map_or("Unknown.", ProblemCode::detail),
    )
}

async fn answer(
    State(fixture): State<Fixture>,
    uri: Uri,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    fixture
        .seen
        .lock()
        .expect("observations")
        .push((uri.to_string(), headers, body));
    let mut response = HeaderMap::new();
    if let Some(content_type) = fixture.content_type {
        response.insert("content-type", HeaderValue::from_static(content_type));
    }
    if fixture.traced {
        response.insert("traceparent", HeaderValue::from_static(TRACEPARENT));
    }
    if let Some(retry_after) = fixture.retry_after {
        response.insert("retry-after", HeaderValue::from_static(retry_after));
    }
    (fixture.status, response, fixture.body)
}

async fn serve(
    prefix: &str,
    fixture: &Fixture,
) -> (NotificationsClient, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(&format!("{prefix}/v1/messages/receipt"), post(answer))
        .route(&format!("{prefix}/v1/messages/settle"), post(answer))
        .route(&format!("{prefix}{HEALTH_PATH}"), get(answer))
        .route(&format!("{prefix}{READY_PATH}"), get(answer))
        .route(&message_route(prefix), get(answer))
        .route(&format!("{prefix}{MESSAGES_PATH}"), post(answer))
        .route(&format!("{prefix}{MESSAGE_CANCEL_PATH}"), post(answer))
        .route(&format!("{prefix}{TEMPLATE_PREVIEW_PATH}"), post(answer))
        .with_state(fixture.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = NotificationsClient::new(NotificationsClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}{prefix}/")).expect("fixture URL"),
    ))
    .expect("client");
    (client, server)
}

#[tokio::test]
async fn health_and_ready_answer_with_the_trace_and_send_no_credential() {
    let fixture = Fixture::empty_ok();
    let (client, server) = serve("", &fixture).await;

    let health = client.health().await.expect("health");
    assert_eq!(health.trace_id, TRACE_ID);
    let ready = client.ready().await.expect("ready");
    assert_eq!(ready.trace_id, TRACE_ID);

    let seen = fixture.seen.lock().expect("observations");
    let paths: Vec<&str> = seen.iter().map(|(path, _, _)| path.as_str()).collect();
    assert_eq!(paths, [HEALTH_PATH, READY_PATH]);
    assert!(seen
        .iter()
        .all(|(_, headers, _)| !headers.contains_key("authorization")));
    server.abort();
}

#[tokio::test]
async fn a_message_is_read_with_its_derived_status_dispatch_state_and_report() {
    let fixture = Fixture::new(StatusCode::OK, Some("application/json"), &message_view());
    let (client, server) = serve("/notifications", &fixture).await;

    let read = client
        .message(&token(), MESSAGE_ID)
        .await
        .expect("the message view");
    assert_eq!(read.trace_id, TRACE_ID);
    assert_eq!(read.value.id, MESSAGE_ID);
    assert_eq!(read.value.status, MessageStatus::Delivered);
    assert_eq!(read.value.dispatch, MessageDispatch::Submitted);
    assert_eq!(read.value.report, MessageReport::Delivered);
    assert_eq!(
        read.value.reported_at.as_deref(),
        Some("2026-09-25T10:00:02Z")
    );
    assert_eq!(read.value.attempts.len(), 1);

    let seen = fixture.seen.lock().expect("observations");
    assert_eq!(
        seen[0].0,
        format!("/notifications/v1/messages/{MESSAGE_ID}")
    );
    assert_eq!(
        seen[0].1["authorization"],
        format!("Bearer {TOKEN}").as_str()
    );
    assert_eq!(seen[0].1["accept"], "application/json");
    server.abort();
}

#[tokio::test]
async fn a_submission_carries_its_idempotency_key_and_answers_the_receipt() {
    let fixture = Fixture::new(
        StatusCode::ACCEPTED,
        Some("application/json"),
        &message_receipt(),
    );
    let (client, server) = serve("/notifications", &fixture).await;

    let accepted = client
        .submit(&token(), IDEMPOTENCY_KEY, &submission())
        .await
        .expect("the receipt");
    assert_eq!(accepted.trace_id, TRACE_ID);
    assert_eq!(accepted.value.id, MESSAGE_ID);
    assert_eq!(accepted.value.status, MessageStatus::Queued);
    assert_eq!(
        accepted.value.links.self_link,
        format!("/v1/messages/{MESSAGE_ID}")
    );

    let seen = fixture.seen.lock().expect("observations");
    assert_eq!(seen.len(), 1);
    let (path, headers, body) = &seen[0];
    assert_eq!(path, "/notifications/v1/messages");
    assert_eq!(headers["authorization"], format!("Bearer {TOKEN}").as_str());
    assert_eq!(headers[IDEMPOTENCY_KEY_HEADER], IDEMPOTENCY_KEY);
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(headers["accept"], "application/json");
    let sent: SubmitMessageRequest = serde_json::from_str(body).expect("a submission body");
    assert_eq!(sent, submission());
    server.abort();
}

#[tokio::test]
async fn an_idempotency_key_outside_the_header_grammar_is_refused_before_any_request() {
    let fixture = Fixture::new(
        StatusCode::ACCEPTED,
        Some("application/json"),
        &message_receipt(),
    );
    let (client, server) = serve("", &fixture).await;
    let oversized = "k".repeat(257);
    for key in [
        "",
        "two words",
        "caf\u{e9}",
        "line\nbreak",
        oversized.as_str(),
    ] {
        assert!(
            matches!(
                client.submit(&token(), key, &submission()).await,
                Err(NotificationsClientError::InvalidRequest { .. })
            ),
            "{key:?}"
        );
    }
    assert!(fixture.seen.lock().expect("observations").is_empty());
    client
        .submit(&token(), &"k".repeat(256), &submission())
        .await
        .expect("the longest key the header allows");
    server.abort();
}

#[tokio::test]
async fn a_submission_template_name_outside_the_package_grammar_is_refused_before_any_request() {
    let fixture = Fixture::new(
        StatusCode::ACCEPTED,
        Some("application/json"),
        &message_receipt(),
    );
    let (client, server) = serve("", &fixture).await;
    for (template_id, version) in [("../ready", "1"), ("appointment-reminder", "1/preview")] {
        let mut request = submission();
        request.template = Some(TemplateReference {
            id: template_id.to_owned(),
            version: version.to_owned(),
        });
        assert!(
            matches!(
                client.submit(&token(), IDEMPOTENCY_KEY, &request).await,
                Err(NotificationsClientError::InvalidRequest { .. })
            ),
            "{template_id} {version}"
        );
    }
    assert!(fixture.seen.lock().expect("observations").is_empty());
    server.abort();
}

#[tokio::test]
async fn a_reused_idempotency_key_is_the_typed_key_reused_problem() {
    let (client, server) = serve("", &Fixture::problem(ProblemCode::IdempotencyKeyReused)).await;
    match client
        .submit(&token(), IDEMPOTENCY_KEY, &submission())
        .await
    {
        Err(NotificationsClientError::Problem {
            status: 409,
            code: ProblemCode::IdempotencyKeyReused,
            trace_id,
            retry_after_seconds: None,
        }) => assert_eq!(trace_id.as_deref(), Some(TRACE_ID)),
        other => panic!("expected the typed idempotency.key-reused problem, got {other:?}"),
    }
    server.abort();
}

#[tokio::test]
async fn a_submission_over_the_request_rate_is_the_typed_rate_limit_problem_with_its_wait() {
    let code = limit_code("rate-limit.exceeded");
    let (client, server) = serve("", &Fixture::problem(code).retry_after("2")).await;
    match client
        .submit(&token(), IDEMPOTENCY_KEY, &submission())
        .await
    {
        Err(NotificationsClientError::Problem {
            status: 429,
            code: answered,
            trace_id,
            retry_after_seconds: Some(2),
        }) => {
            assert_eq!(answered, code);
            assert_eq!(trace_id.as_deref(), Some(TRACE_ID));
        }
        other => panic!("expected the typed rate-limit.exceeded problem, got {other:?}"),
    }
    server.abort();
}

#[tokio::test]
async fn a_submission_over_the_daily_limit_is_the_typed_quota_problem_with_its_wait() {
    let code = limit_code("quota.exceeded");
    let (client, server) = serve("", &Fixture::problem(code).retry_after("3600")).await;
    match client
        .submit(&token(), IDEMPOTENCY_KEY, &submission())
        .await
    {
        Err(NotificationsClientError::Problem {
            status: 429,
            code: answered,
            trace_id,
            retry_after_seconds: Some(3600),
        }) => {
            assert_eq!(answered, code);
            assert_eq!(trace_id.as_deref(), Some(TRACE_ID));
        }
        other => panic!("expected the typed quota.exceeded problem, got {other:?}"),
    }
    server.abort();
}

/// The daily limit is the longest wait the runtime can honestly ask for, so
/// a full day is reported and anything past it, or outside the delta-seconds
/// grammar, is reported as no wait while the refusal stays typed.
#[tokio::test]
async fn a_limit_wait_outside_the_bound_or_the_grammar_is_not_reported() {
    assert_eq!(MAXIMUM_RETRY_AFTER_SECONDS, 86_400);
    let code = limit_code("quota.exceeded");
    let answers: [(Option<&'static str>, Option<u64>); 7] = [
        (Some("86400"), Some(86_400)),
        (Some("86401"), None),
        (Some("0"), None),
        (Some("1.5"), None),
        (Some("-1"), None),
        (Some("Wed, 21 Oct 2026 07:28:00 GMT"), None),
        (None, None),
    ];
    for (header, expected) in answers {
        let mut fixture = Fixture::problem(code);
        if let Some(value) = header {
            fixture = fixture.retry_after(value);
        }
        let (client, server) = serve("", &fixture).await;
        match client
            .submit(&token(), IDEMPOTENCY_KEY, &submission())
            .await
        {
            Err(NotificationsClientError::Problem {
                status: 429,
                code: answered,
                retry_after_seconds,
                ..
            }) => {
                assert_eq!(answered, code);
                assert_eq!(retry_after_seconds, expected, "Retry-After {header:?}");
            }
            other => panic!("expected the typed quota.exceeded problem, got {other:?}"),
        }
        server.abort();
    }
}

#[tokio::test]
async fn a_wait_on_a_refusal_that_is_not_a_limit_is_not_reported() {
    let fixture = Fixture::problem(ProblemCode::IdempotencyKeyReused).retry_after("5");
    let (client, server) = serve("", &fixture).await;
    assert!(matches!(
        client
            .submit(&token(), IDEMPOTENCY_KEY, &submission())
            .await,
        Err(NotificationsClientError::Problem {
            status: 409,
            code: ProblemCode::IdempotencyKeyReused,
            retry_after_seconds: None,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn a_submission_answered_outside_202_is_a_protocol_failure() {
    let fixture = Fixture::new(StatusCode::OK, Some("application/json"), &message_receipt());
    let (client, server) = serve("", &fixture).await;
    assert!(matches!(
        client
            .submit(&token(), IDEMPOTENCY_KEY, &submission())
            .await,
        Err(NotificationsClientError::Protocol {
            status: 200,
            failure: NotificationsProtocolFailure::Status,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn a_message_the_caller_may_not_see_is_the_typed_not_visible_problem() {
    let (client, server) = serve("", &Fixture::problem(ProblemCode::MessageNotVisible)).await;
    assert!(matches!(
        client.message(&token(), MESSAGE_ID).await,
        Err(NotificationsClientError::Problem {
            status: 404,
            code: ProblemCode::MessageNotVisible,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn a_message_view_outside_the_pinned_shape_is_a_protocol_failure() {
    let missing_id = message_view().replacen(r#""id":"#, r#""identifier":"#, 1);
    let unknown_report = message_view().replace(r#""report":"delivered""#, r#""report":"read""#);
    for body in [missing_id, unknown_report, "{}".to_owned()] {
        let fixture = Fixture::new(StatusCode::OK, Some("application/json"), &body);
        let (client, server) = serve("", &fixture).await;
        assert!(
            matches!(
                client.message(&token(), MESSAGE_ID).await,
                Err(NotificationsClientError::Protocol {
                    status: 200,
                    failure: NotificationsProtocolFailure::Body,
                    ..
                })
            ),
            "{body}"
        );
        server.abort();
    }
    let fixture = Fixture::new(StatusCode::OK, Some("text/plain"), &message_view());
    let (client, server) = serve("", &fixture).await;
    assert!(matches!(
        client.message(&token(), MESSAGE_ID).await,
        Err(NotificationsClientError::Protocol {
            status: 200,
            failure: NotificationsProtocolFailure::MediaType,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn a_message_id_that_is_not_a_message_identifier_is_refused_before_any_request() {
    let fixture = Fixture::new(StatusCode::OK, Some("application/json"), &message_view());
    let (client, server) = serve("", &fixture).await;
    for id in [
        "",
        "../ready",
        "0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d/cancel",
        "0F8C2A51-6D3E-4B7A-9C10-2E5F7A8B9C0D",
        "0f8c2a516d3e4b7a9c102e5f7a8b9c0d",
    ] {
        assert!(
            matches!(
                client.message(&token(), id).await,
                Err(NotificationsClientError::InvalidRequest { .. })
            ),
            "{id}"
        );
    }
    assert!(fixture.seen.lock().expect("observations").is_empty());
    server.abort();
}

#[tokio::test]
async fn a_deployment_prefix_is_kept() {
    let fixture = Fixture::empty_ok();
    let (client, server) = serve("/notifications", &fixture).await;
    client.ready().await.expect("ready under a prefix");
    assert_eq!(
        fixture.seen.lock().expect("observations")[0].0,
        format!("/notifications{READY_PATH}")
    );
    server.abort();
}

#[tokio::test]
async fn a_runtime_that_is_not_ready_is_the_typed_service_unavailable() {
    let (client, server) = serve("", &Fixture::problem(ProblemCode::ServiceUnavailable)).await;
    match client.ready().await {
        Err(NotificationsClientError::Problem {
            status: 503,
            code: ProblemCode::ServiceUnavailable,
            trace_id,
            retry_after_seconds: None,
        }) => assert_eq!(trace_id.as_deref(), Some(TRACE_ID)),
        other => panic!("expected the typed service.unavailable problem, got {other:?}"),
    }
    server.abort();
}

#[tokio::test]
async fn a_problem_outside_the_closed_vocabulary_is_a_protocol_failure() {
    let fixture = Fixture::new(
        StatusCode::SERVICE_UNAVAILABLE,
        Some("application/problem+json"),
        &problem_body("service.overloaded", 503),
    );
    let (client, server) = serve("", &fixture).await;
    assert!(matches!(
        client.ready().await,
        Err(NotificationsClientError::Protocol {
            status: 503,
            failure: NotificationsProtocolFailure::Problem,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn a_failure_that_is_not_a_problem_document_is_a_protocol_failure() {
    let fixture = Fixture::new(
        StatusCode::BAD_GATEWAY,
        Some("text/html"),
        "<html>bad gateway</html>",
    );
    let (client, server) = serve("", &fixture).await;
    assert!(matches!(
        client.health().await,
        Err(NotificationsClientError::Protocol {
            status: 502,
            failure: NotificationsProtocolFailure::Status,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn a_success_with_a_body_that_is_not_json_is_a_protocol_failure() {
    let (client, server) = serve("", &Fixture::new(StatusCode::OK, None, "x")).await;
    assert!(matches!(
        client.health().await,
        Err(NotificationsClientError::Protocol {
            status: 200,
            failure: NotificationsProtocolFailure::MediaType,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn health_and_ready_accept_the_json_status_body() {
    let health = Fixture::new(
        StatusCode::OK,
        Some("application/json"),
        r#"{"status":"ok"}"#,
    );
    let (client, server) = serve("", &health).await;
    assert_eq!(client.health().await.expect("health").trace_id, TRACE_ID);
    server.abort();

    let ready = Fixture::new(
        StatusCode::OK,
        Some("application/json"),
        r#"{"status":"ready","extra":[1,2]}"#,
    );
    let (client, server) = serve("", &ready).await;
    assert_eq!(client.ready().await.expect("ready").trace_id, TRACE_ID);
    server.abort();
}

#[tokio::test]
async fn a_probe_body_over_the_bound_is_refused_as_too_large() {
    let body = format!(r#"{{"status":"ok","padding":"{}"}}"#, "x".repeat(8 * 1024));
    let fixture = Fixture::new(StatusCode::OK, Some("application/json"), &body);
    let (client, server) = serve("", &fixture).await;
    assert!(matches!(
        client.health().await,
        Err(NotificationsClientError::Transport {
            kind: TransportKind::ResponseTooLarge,
        })
    ));
    server.abort();
}

#[tokio::test]
async fn a_probe_body_that_is_not_a_json_object_is_a_protocol_failure() {
    for body in ["[]", "\"ok\"", "{"] {
        let fixture = Fixture::new(StatusCode::OK, Some("application/json"), body);
        let (client, server) = serve("", &fixture).await;
        assert!(
            matches!(
                client.ready().await,
                Err(NotificationsClientError::Protocol {
                    status: 200,
                    failure: NotificationsProtocolFailure::Body,
                    ..
                })
            ),
            "body {body}"
        );
        server.abort();
    }
}

#[tokio::test]
async fn a_probe_body_under_another_media_type_is_a_protocol_failure() {
    let fixture = Fixture::new(StatusCode::OK, Some("text/plain"), r#"{"status":"ok"}"#);
    let (client, server) = serve("", &fixture).await;
    assert!(matches!(
        client.health().await,
        Err(NotificationsClientError::Protocol {
            status: 200,
            failure: NotificationsProtocolFailure::MediaType,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn a_success_without_trace_context_is_a_protocol_failure() {
    let (client, server) = serve("", &Fixture::empty_ok().untraced()).await;
    assert!(matches!(
        client.health().await,
        Err(NotificationsClientError::Protocol {
            status: 200,
            failure: NotificationsProtocolFailure::TraceContext,
            trace_id: None,
        })
    ));
    server.abort();
}

#[tokio::test]
async fn an_oversized_problem_stays_bounded() {
    let fixture = Fixture::new(
        StatusCode::SERVICE_UNAVAILABLE,
        Some("application/problem+json"),
        &"x".repeat(64 * 1024),
    );
    let (client, server) = serve("", &fixture).await;
    assert!(matches!(
        client.ready().await,
        Err(NotificationsClientError::Transport {
            kind: TransportKind::ResponseTooLarge,
        })
    ));
    server.abort();
}

#[tokio::test]
async fn an_unreachable_service_is_a_transport_failure() {
    let unreachable = RefusingPort::new();
    let client = NotificationsClient::new(NotificationsClientConfig::new_without_peer_policy(
        Url::parse(&unreachable.origin()).expect("fixture URL"),
    ))
    .expect("client");
    assert!(matches!(
        client.health().await,
        Err(NotificationsClientError::Transport { .. })
    ));
}

#[test]
fn an_unprotected_remote_base_url_is_refused_before_any_client_exists() {
    let refused = NotificationsClient::new(NotificationsClientConfig::new_without_peer_policy(
        Url::parse("http://notifications.example.invalid/").expect("fixture URL"),
    ));
    assert!(matches!(
        refused,
        Err(NotificationsClientError::Configuration { .. })
    ));
}

#[tokio::test]
async fn a_cancellation_posts_no_body_and_answers_the_withdrawn_message() {
    let fixture = Fixture::new(StatusCode::OK, Some("application/json"), &cancelled_view());
    let (client, server) = serve("/notifications", &fixture).await;

    let cancelled = client
        .cancel(&token(), MESSAGE_ID)
        .await
        .expect("the cancelled message view");
    assert_eq!(cancelled.trace_id, TRACE_ID);
    assert_eq!(cancelled.value.id, MESSAGE_ID);
    assert_eq!(cancelled.value.status, MessageStatus::Cancelled);
    assert_eq!(cancelled.value.dispatch, MessageDispatch::Cancelled);
    assert!(cancelled.value.attempts.is_empty());

    let seen = fixture.seen.lock().expect("observations");
    assert_eq!(seen.len(), 1);
    let (path, headers, body) = &seen[0];
    assert_eq!(
        path,
        &format!("/notifications/v1/messages/{MESSAGE_ID}/cancel")
    );
    assert_eq!(headers["authorization"], format!("Bearer {TOKEN}").as_str());
    assert_eq!(headers["accept"], "application/json");
    assert!(!headers.contains_key(IDEMPOTENCY_KEY_HEADER));
    assert!(body.is_empty());
    server.abort();
}

#[tokio::test]
async fn a_cancellation_that_lost_the_race_is_its_typed_conflict() {
    for code in [
        ProblemCode::MessageDispatchStarted,
        ProblemCode::MessageTerminal,
    ] {
        let (client, server) = serve("", &Fixture::problem(code)).await;
        match client.cancel(&token(), MESSAGE_ID).await {
            Err(NotificationsClientError::Problem {
                status: 409,
                code: answered,
                trace_id,
                retry_after_seconds: None,
            }) => {
                assert_eq!(answered, code);
                assert_eq!(trace_id.as_deref(), Some(TRACE_ID));
            }
            other => panic!("expected the typed {} problem, got {other:?}", code.code()),
        }
        server.abort();
    }
}

#[tokio::test]
async fn a_cancellation_of_a_message_the_caller_may_not_see_is_not_visible() {
    let (client, server) = serve("", &Fixture::problem(ProblemCode::MessageNotVisible)).await;
    assert!(matches!(
        client.cancel(&token(), MESSAGE_ID).await,
        Err(NotificationsClientError::Problem {
            status: 404,
            code: ProblemCode::MessageNotVisible,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn a_cancellation_answered_outside_200_is_a_protocol_failure() {
    let fixture = Fixture::new(
        StatusCode::ACCEPTED,
        Some("application/json"),
        &cancelled_view(),
    );
    let (client, server) = serve("", &fixture).await;
    assert!(matches!(
        client.cancel(&token(), MESSAGE_ID).await,
        Err(NotificationsClientError::Protocol {
            status: 202,
            failure: NotificationsProtocolFailure::Status,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn a_cancellation_naming_no_message_identifier_is_refused_before_any_request() {
    let fixture = Fixture::new(StatusCode::OK, Some("application/json"), &cancelled_view());
    let (client, server) = serve("", &fixture).await;
    for id in [
        "",
        "../ready",
        "0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d/cancel",
        "0F8C2A51-6D3E-4B7A-9C10-2E5F7A8B9C0D",
    ] {
        assert!(
            matches!(
                client.cancel(&token(), id).await,
                Err(NotificationsClientError::InvalidRequest { .. })
            ),
            "{id}"
        );
    }
    assert!(fixture.seen.lock().expect("observations").is_empty());
    server.abort();
}

#[tokio::test]
async fn a_preview_posts_the_locale_and_data_and_answers_the_rendered_parts() {
    let fixture = Fixture::new(
        StatusCode::OK,
        Some("application/json"),
        &template_preview(),
    );
    let (client, server) = serve("/notifications", &fixture).await;

    let preview = client
        .preview(&token(), "appointment-reminder", "1", &preview_request())
        .await
        .expect("the rendered preview");
    assert_eq!(preview.trace_id, TRACE_ID);
    assert_eq!(
        preview.value.template,
        TemplateReference {
            id: "appointment-reminder".to_owned(),
            version: "1".to_owned(),
        }
    );
    assert_eq!(preview.value.locale, "en");
    assert_eq!(preview.value.parts.text, "Your appointment is at 10:00.");
    let sms = preview.value.sms.expect("an SMS segment count");
    assert_eq!(sms.encoding, SmsEncoding::Gsm7);
    assert_eq!(sms.segments, 1);

    let seen = fixture.seen.lock().expect("observations");
    assert_eq!(seen.len(), 1);
    let (path, headers, body) = &seen[0];
    assert_eq!(
        path,
        "/notifications/v1/templates/appointment-reminder/versions/1/preview"
    );
    assert_eq!(headers["authorization"], format!("Bearer {TOKEN}").as_str());
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(headers["accept"], "application/json");
    let sent: TemplatePreviewRequest = serde_json::from_str(body).expect("a preview body");
    assert_eq!(sent, preview_request());
    server.abort();
}

#[tokio::test]
async fn a_template_refusal_is_its_typed_problem() {
    for code in [
        ProblemCode::TemplateNotFound,
        ProblemCode::TemplateDataInvalid,
        ProblemCode::TemplateLocaleUnavailable,
        ProblemCode::TemplateRenderRefused,
    ] {
        let (client, server) = serve("", &Fixture::problem(code)).await;
        match client
            .preview(&token(), "appointment-reminder", "1", &preview_request())
            .await
        {
            Err(NotificationsClientError::Problem {
                status,
                code: answered,
                trace_id,
                retry_after_seconds: None,
            }) => {
                assert_eq!(answered, code);
                assert_eq!(status, code.http_status());
                assert_eq!(trace_id.as_deref(), Some(TRACE_ID));
            }
            other => panic!("expected the typed {} problem, got {other:?}", code.code()),
        }
        server.abort();
    }
}

#[tokio::test]
async fn a_preview_outside_the_pinned_shape_is_a_protocol_failure() {
    let missing_locale = template_preview().replacen(r#""locale":"#, r#""language":"#, 1);
    let fixture = Fixture::new(StatusCode::OK, Some("application/json"), &missing_locale);
    let (client, server) = serve("", &fixture).await;
    assert!(matches!(
        client
            .preview(&token(), "appointment-reminder", "1", &preview_request())
            .await,
        Err(NotificationsClientError::Protocol {
            status: 200,
            failure: NotificationsProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn a_template_name_outside_the_package_grammar_is_refused_before_any_request() {
    let fixture = Fixture::new(
        StatusCode::OK,
        Some("application/json"),
        &template_preview(),
    );
    let (client, server) = serve("", &fixture).await;
    for (template_id, version) in [
        ("", "1"),
        ("../ready", "1"),
        ("Appointment-Reminder", "1"),
        ("appointment reminder", "1"),
        ("appointment-reminder", ""),
        ("appointment-reminder", "../1"),
        ("appointment-reminder", "1..2"),
        ("appointment-reminder", "1/preview"),
    ] {
        assert!(
            matches!(
                client
                    .preview(&token(), template_id, version, &preview_request())
                    .await,
                Err(NotificationsClientError::InvalidRequest { .. })
            ),
            "{template_id} {version}"
        );
    }
    assert!(fixture.seen.lock().expect("observations").is_empty());
    server.abort();
}

#[tokio::test]
async fn a_receipt_template_name_outside_the_package_grammar_is_refused_before_any_request() {
    let fixture = Fixture::new(StatusCode::OK, Some("application/json"), &message_receipt());
    let (client, server) = serve("", &fixture).await;
    for (template_id, version) in [("../ready", "1"), ("appointment-reminder", "1/preview")] {
        let mut request = submission();
        request.template = Some(TemplateReference {
            id: template_id.to_owned(),
            version: version.to_owned(),
        });
        assert!(
            matches!(
                client
                    .message_receipt(&token(), IDEMPOTENCY_KEY, &request)
                    .await,
                Err(NotificationsClientError::InvalidRequest { .. })
            ),
            "{template_id} {version}"
        );
    }
    assert!(fixture.seen.lock().expect("observations").is_empty());
    server.abort();
}

#[tokio::test]
async fn original_receipt_lookup_is_one_read_with_the_exact_key_and_body() {
    let fixture = Fixture::new(StatusCode::OK, Some("application/json"), &message_receipt());
    let (client, server) = serve("/institution", &fixture).await;
    let request = submission();
    let answer = client
        .message_receipt(&token(), IDEMPOTENCY_KEY, &request)
        .await
        .unwrap();
    assert_eq!(answer.value.id, MESSAGE_ID);
    let seen = fixture.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "/institution/v1/messages/receipt");
    assert_eq!(seen[0].1[IDEMPOTENCY_KEY_HEADER], IDEMPOTENCY_KEY);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&seen[0].2).unwrap(),
        serde_json::to_value(request).unwrap()
    );
    server.abort();
}

#[tokio::test]
async fn unresolved_or_unavailable_receipt_lookup_never_retries() {
    for code in [
        ProblemCode::ReceiptUnresolved,
        ProblemCode::ServiceUnavailable,
    ] {
        let fixture = Fixture::problem(code);
        let (client, server) = serve("", &fixture).await;
        let error = client
            .message_receipt(&token(), IDEMPOTENCY_KEY, &submission())
            .await
            .unwrap_err();
        assert!(
            matches!(error, NotificationsClientError::Problem { code: actual, .. } if actual == code)
        );
        assert_eq!(fixture.seen.lock().unwrap().len(), 1);
        server.abort();
    }
}

#[tokio::test]
async fn message_settlement_checks_the_original_key_body_and_closed_owner_outcome() {
    use registry_notifications_client::{settlement_binding, MessageSettlement};
    use serde_json::json;

    let request = submission();
    let body = serde_json::to_vec(&request).unwrap();
    let binding = settlement_binding(IDEMPOTENCY_KEY, &body);
    let receipt: serde_json::Value = serde_json::from_str(&message_receipt()).unwrap();
    for (reply, valid) in [
        (
            json!({"outcome":"accepted","binding": binding,"receipt":receipt}),
            true,
        ),
        (json!({"outcome":"prevented","binding": binding}), true),
        (
            json!({"outcome":"prevented","binding": settlement_binding("other-key",&body)}),
            false,
        ),
        (
            json!({"outcome":"prevented","binding": settlement_binding(IDEMPOTENCY_KEY,b"{}")}),
            false,
        ),
        (
            json!({"outcome":"prevented","binding": binding,"receipt":receipt}),
            false,
        ),
        (json!({"outcome":"accepted","binding": binding}), false),
        (json!({"outcome":"absent","binding": binding}), false),
    ] {
        let fixture = Fixture::new(StatusCode::OK, Some("application/json"), &reply.to_string());
        let (client, server) = serve("/institution", &fixture).await;
        let result = client
            .settle_message(&token(), IDEMPOTENCY_KEY, &request)
            .await;
        if valid {
            match result.unwrap().value {
                MessageSettlement::Accepted { receipt, .. } => {
                    assert_eq!(reply["outcome"], "accepted");
                    assert_eq!(receipt.id, MESSAGE_ID);
                }
                MessageSettlement::Prevented { .. } => assert_eq!(reply["outcome"], "prevented"),
            }
        } else {
            assert!(matches!(
                result,
                Err(NotificationsClientError::Protocol { .. })
            ));
        }
        let seen = fixture.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "/institution/v1/messages/settle");
        assert_eq!(seen[0].1[IDEMPOTENCY_KEY_HEADER], IDEMPOTENCY_KEY);
        assert_eq!(seen[0].2.as_bytes(), body);
        server.abort();
    }
}

#[tokio::test]
async fn message_settlement_never_retries_or_treats_uncertainty_as_prevention() {
    for code in [
        ProblemCode::ReceiptUnresolved,
        ProblemCode::ServiceUnavailable,
    ] {
        let fixture = Fixture::problem(code);
        let (client, server) = serve("", &fixture).await;
        let error = client
            .settle_message(&token(), IDEMPOTENCY_KEY, &submission())
            .await
            .unwrap_err();
        assert!(
            matches!(error, NotificationsClientError::Problem {code: actual, ..} if actual == code)
        );
        assert_eq!(fixture.seen.lock().unwrap().len(), 1);
        server.abort();
    }
}
