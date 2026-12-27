// SPDX-License-Identifier: Apache-2.0

//! The webhook door: Session verifies each delivery's exact bytes before any
//! function runs, journals only verified deliveries, and gives the function
//! a pass that reaches its `asService` authority alone.

mod support;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use registry_platform_crypto::delivery_signature::{self, DeliveryKey, DeliveryKeys};
use registry_platform_oidc::call_context::{CallVia, WebhookDelivery, TXN_TOKEN_HEADER};
use registry_session::clock::Clock;
use registry_session::wire::{CALL_HEADERS, CALL_WEBHOOK_HEADERS};
use serde_json::{json, Value};
use support::{
    page, AuditSink, Harness, Options, Page, TestClock, WEBHOOK_KEY, WEBHOOK_PATH_TOKEN,
};

const DECLARATION_HEX: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

/// Bytes no UTF-8 decoder accepts, so a lossy decode anywhere fails the
/// signature.
const BODY: &[u8] = b"{\"amount\":\"12.50\"}\xff\xfe\x00\x80";

async fn webhooks(sink: Option<AuditSink>) -> Harness {
    Harness::start_with(Options {
        functions: true,
        webhook: true,
        audit_sink: sink,
        ..Options::default()
    })
    .await
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
}

fn signature(id: &str, timestamp: u64, body: &[u8]) -> String {
    let keys = DeliveryKeys::new(DeliveryKey::new(&WEBHOOK_KEY).expect("key"), None).expect("keys");
    delivery_signature::sign(&keys, id, timestamp, body).expect("signature")
}

/// A delivery's headers, signed over `body` at `timestamp`.
fn signed(id: &str, timestamp: u64, body: &[u8]) -> Vec<(&'static str, String)> {
    vec![
        ("webhook-id", id.to_owned()),
        ("webhook-timestamp", timestamp.to_string()),
        ("webhook-signature", signature(id, timestamp, body)),
    ]
}

async fn deliver(
    harness: &Harness,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: Vec<u8>,
) -> Page {
    let base = harness.webhook.as_deref().expect("a webhook listener");
    let mut request = harness
        .http
        .request(
            method.parse().expect("method"),
            format!("{base}/webhook{path}"),
        )
        .body(body);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    page(request.send().await.expect("webhook check")).await
}

async fn receive(harness: &Harness, headers: &[(&str, String)], body: &[u8]) -> Page {
    deliver(
        harness,
        "POST",
        "/api/webhooks/functions/receive",
        headers,
        body.to_vec(),
    )
    .await
}

/// The journal's answered records for `action`.
fn answered(sink: &AuditSink, action: &str) -> Vec<Value> {
    sink.text()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry["phase"] == "response")
        .map(|entry| entry["record"].clone())
        .filter(|record| record["action"] == action)
        .collect()
}

fn webhook_admissions(sink: &AuditSink) -> Vec<Value> {
    answered(sink, "webhook-admit")
}

fn assert_refused(label: &str, answer: &Page) {
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{label}");
    assert_eq!(answer.json()["code"], "session.refused", "{label}");
    assert_eq!(answer.header("www-authenticate"), None, "{label}");
    for name in CALL_HEADERS.iter().chain(&CALL_WEBHOOK_HEADERS) {
        assert_eq!(answer.header(name), None, "{label}: {name}");
    }
}

#[tokio::test]
async fn a_signed_delivery_is_admitted_with_its_event_and_exact_bytes() {
    let sink = AuditSink::default();
    let harness = webhooks(Some(sink.clone())).await;
    let answer = receive(&harness, &signed("msg_2Lc7", now(), BODY), BODY).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    let call_id = answer.header("registry-call-id").expect("call id");
    assert!(call_id.len() == 32 && call_id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(answer.header("registry-call-pass").is_some());
    assert_eq!(answer.header("authorization"), None);
    assert_eq!(answer.header("registry-call-key"), Some("webhook:msg_2Lc7"));
    assert_eq!(
        answer.header("registry-call-webhook-event"),
        Some("msg_2Lc7")
    );
    let received_at = answer
        .header("registry-call-webhook-received-at")
        .expect("received at");
    assert!(
        received_at.len() == 24
            && received_at.ends_with('Z')
            && time::OffsetDateTime::parse(
                received_at,
                &time::format_description::well_known::Rfc3339
            )
            .is_ok(),
        "{received_at}"
    );
    let caller: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(answer.header("registry-call-caller").expect("caller"))
            .expect("base64url"),
    )
    .expect("caller JSON");
    assert_eq!(
        caller,
        json!({"kind": "service", "via": "webhook", "role": null, "clientId": "webhook"})
    );
    // A webhook-only function keeps the function's own timeout, not the
    // page cap.
    let timeout: u64 = answer
        .header("registry-call-timeout")
        .expect("timeout")
        .parse()
        .expect("milliseconds");
    assert!((60_001..=120_000).contains(&timeout), "{timeout}");
    assert_eq!(
        answer.header("x-envoy-auth-headers-to-remove"),
        Some("authorization,cookie,registry-run-id,registry-run-step,registry-run-attempt,registry-run-timeout,registry-acting-for,registry-acting-for-actor,txn-token")
    );

    let admissions = webhook_admissions(&sink);
    assert_eq!(admissions.len(), 1, "{admissions:?}");
    let record = &admissions[0];
    for (field, value) in [
        ("door", "webhook"),
        ("via", "webhook"),
        ("delivery", "inline"),
        ("callerKind", "service"),
        ("function", "receive"),
        ("webhookEvent", "msg_2Lc7"),
        ("callId", call_id),
    ] {
        assert_eq!(record[field], value, "{field}: {record}");
    }
    assert!(!sink.text().contains("clientPseudonym"));
}

#[tokio::test]
async fn an_unverified_delivery_is_refused_and_never_journaled() {
    let sink = AuditSink::default();
    let harness = webhooks(Some(sink.clone())).await;
    let at = now();
    let good = signed("msg_1", at, BODY);
    let mut changed = BODY.to_vec();
    changed[3] ^= 1;
    let without = |name: &str| -> Vec<(&'static str, String)> {
        good.iter()
            .filter(|(header, _)| *header != name)
            .cloned()
            .collect()
    };
    let repeated = |name: &'static str| -> Vec<(&'static str, String)> {
        let mut headers = good.clone();
        let value = good
            .iter()
            .find(|(header, _)| *header == name)
            .expect("header")
            .1
            .clone();
        headers.push((name, value));
        headers
    };
    let other_key = {
        let keys =
            DeliveryKeys::new(DeliveryKey::new(&[0x33; 32]).expect("key"), None).expect("keys");
        let mut headers = good.clone();
        headers[2].1 = delivery_signature::sign(&keys, "msg_1", at, BODY).expect("signature");
        headers
    };
    type Headers = Vec<(&'static str, String)>;
    let cases: Vec<(&str, Headers, Vec<u8>)> = vec![
        ("a changed byte", good.clone(), changed),
        (
            "301 seconds old",
            signed("msg_1", at - 301, BODY),
            BODY.to_vec(),
        ),
        // The service reads its own clock after `at`, so a later second only
        // brings a future delivery closer. The exact boundary is pinned with an
        // injected clock in registry-platform-crypto.
        (
            "360 seconds ahead",
            signed("msg_1", at + 360, BODY),
            BODY.to_vec(),
        ),
        ("absent webhook-id", without("webhook-id"), BODY.to_vec()),
        (
            "absent webhook-timestamp",
            without("webhook-timestamp"),
            BODY.to_vec(),
        ),
        (
            "absent webhook-signature",
            without("webhook-signature"),
            BODY.to_vec(),
        ),
        ("repeated webhook-id", repeated("webhook-id"), BODY.to_vec()),
        (
            "repeated webhook-timestamp",
            repeated("webhook-timestamp"),
            BODY.to_vec(),
        ),
        (
            "repeated webhook-signature",
            repeated("webhook-signature"),
            BODY.to_vec(),
        ),
        ("another key", other_key, BODY.to_vec()),
        ("no headers", Vec::new(), BODY.to_vec()),
    ];
    for (label, headers, body) in cases {
        assert_refused(label, &receive(&harness, &headers, &body).await);
    }
    assert!(webhook_admissions(&sink).is_empty());
    assert!(!sink.text().contains("msg_1"));

    // Inside the window it is the same delivery.
    let fresh = receive(&harness, &signed("msg_1", at - 290, BODY), BODY).await;
    assert_eq!(fresh.status, StatusCode::OK, "{}", fresh.body);
    assert_eq!(webhook_admissions(&sink).len(), 1);
}

#[tokio::test]
async fn a_repeated_delivery_is_admitted_again_under_the_same_call_key() {
    let sink = AuditSink::default();
    let harness = webhooks(Some(sink.clone())).await;
    let headers = signed("msg_repeat", now(), BODY);
    let first = receive(&harness, &headers, BODY).await;
    let second = receive(&harness, &headers, BODY).await;
    for answer in [&first, &second] {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(
            answer.header("registry-call-key"),
            Some("webhook:msg_repeat")
        );
    }
    assert_ne!(
        first.header("registry-call-id"),
        second.header("registry-call-id")
    );
    assert_eq!(webhook_admissions(&sink).len(), 2);
}

#[tokio::test]
async fn a_path_token_delivery_is_keyed_on_its_call_id() {
    let sink = AuditSink::default();
    let harness = webhooks(Some(sink.clone())).await;
    let path = |token: &str| format!("/api/webhooks/functions/notify/{token}");
    let answer = deliver(
        &harness,
        "POST",
        &path(WEBHOOK_PATH_TOKEN),
        &[],
        BODY.to_vec(),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let call_id = answer.header("registry-call-id").expect("call id");
    assert_eq!(answer.header("registry-call-webhook-event"), Some(call_id));
    assert_eq!(
        answer.header("registry-call-key"),
        Some(format!("webhook:{call_id}").as_str())
    );
    // A function with a page caller keeps the page cap.
    let timeout: u64 = answer
        .header("registry-call-timeout")
        .expect("timeout")
        .parse()
        .expect("milliseconds");
    assert!(timeout <= 60_000, "{timeout}");

    let mut flipped = WEBHOOK_PATH_TOKEN.to_owned();
    flipped.replace_range(0..1, "d");
    for (label, token) in [
        ("another token", flipped.as_str()),
        ("a malformed token", "not-a-token"),
        ("a shorter token", &WEBHOOK_PATH_TOKEN[..42]),
        ("a longer token", &format!("{WEBHOOK_PATH_TOKEN}A")),
    ] {
        assert_refused(
            label,
            &deliver(&harness, "POST", &path(token), &[], BODY.to_vec()).await,
        );
    }
    assert_eq!(webhook_admissions(&sink).len(), 1);
    let audit = sink.text();
    assert!(!audit.contains(WEBHOOK_PATH_TOKEN));
}

#[tokio::test]
async fn unknown_and_malformed_paths_are_not_found_and_other_methods_not_allowed() {
    let sink = AuditSink::default();
    let harness = webhooks(Some(sink.clone())).await;
    let headers = signed("msg_path", now(), BODY);
    for path in [
        "/api/webhooks/functions",
        "/api/webhooks/functions/",
        "/api/webhooks/functions/absent",
        "/api/webhooks/functions/renew",
        "/api/webhooks/functions/receive/extra",
        "/api/webhooks/functions/receive/",
        "/api/webhooks/functions/notify",
        "/api/webhooks/functions/notify/",
        &format!("/api/webhooks/functions/notify/{WEBHOOK_PATH_TOKEN}/extra"),
        "/api/webhooks/functions/receive/..",
        "/api/webhooks/functions/rec%2feive",
        "/api/functions/receive",
    ] {
        let answer = deliver(&harness, "POST", path, &headers, BODY.to_vec()).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(answer.json()["code"], "session.not-found", "{path}");
        // Not found comes before method.
        let answer = deliver(&harness, "GET", path, &[], Vec::new()).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "GET {path}");
    }
    for (method, path) in [
        ("GET", "/api/webhooks/functions/receive".to_owned()),
        ("PUT", "/api/webhooks/functions/receive".to_owned()),
        (
            "DELETE",
            format!("/api/webhooks/functions/notify/{WEBHOOK_PATH_TOKEN}"),
        ),
    ] {
        let answer = deliver(&harness, method, &path, &headers, BODY.to_vec()).await;
        assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert_eq!(answer.header("allow"), Some("POST"), "{method}");
        assert_eq!(
            answer.json()["code"],
            "session.method-not-allowed",
            "{method}"
        );
    }
    let root = harness.webhook.as_deref().expect("webhook listener");
    let outside = page(
        harness
            .http
            .post(format!("{root}/api/webhooks/functions/receive"))
            .send()
            .await
            .expect("webhook check"),
    )
    .await;
    assert_eq!(outside.status, StatusCode::NOT_FOUND);
    assert!(webhook_admissions(&sink).is_empty());
}

#[tokio::test]
async fn a_body_over_the_limit_is_too_large_and_never_journaled() {
    let sink = AuditSink::default();
    let harness = webhooks(Some(sink.clone())).await;
    let body = vec![b'a'; 1_048_577];
    let answer = receive(&harness, &signed("msg_large", now(), BODY), &body).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(answer.json()["code"], "function.body-too-large");
    assert!(webhook_admissions(&sink).is_empty());

    let limit = vec![b'a'; 1_048_576];
    let answer = receive(&harness, &signed("msg_limit", now(), &limit), &limit).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

#[tokio::test]
async fn a_verified_delivery_fails_closed_when_the_journal_cannot_record_it() {
    let sink = AuditSink::default();
    let harness = webhooks(Some(sink.clone())).await;
    sink.fail_after(0);
    let answer = receive(&harness, &signed("msg_down", now(), BODY), BODY).await;
    assert_eq!(answer.status, StatusCode::FAILED_DEPENDENCY);
    assert_eq!(answer.header("registry-session-status"), Some("503"));
    assert_eq!(answer.header("retry-after"), Some("1"));
    assert_eq!(answer.json()["code"], "session.unavailable");
    assert_eq!(answer.header("registry-call-pass"), None);
}

#[tokio::test]
async fn a_verified_delivery_without_a_pass_slot_is_busy() {
    let sink = AuditSink::default();
    let harness = Harness::start_with(Options {
        functions: true,
        webhook: true,
        audit_sink: Some(sink.clone()),
        edit: Box::new(|text| {
            text.replace("  entries:\n", "  passes: {perFunction: 1}\n  entries:\n")
        }),
        ..Options::default()
    })
    .await;
    let first = receive(&harness, &signed("msg_a", now(), BODY), BODY).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let busy = receive(&harness, &signed("msg_b", now(), BODY), BODY).await;
    assert_eq!(busy.status, StatusCode::FAILED_DEPENDENCY);
    assert_eq!(busy.header("registry-session-status"), Some("503"));
    assert_eq!(busy.header("retry-after"), Some("1"));
    assert_eq!(busy.json()["code"], "session.busy");
    assert!(busy.header("registry-call-id").is_some());
    assert_eq!(busy.header("registry-call-pass"), None);
    let admissions = webhook_admissions(&sink);
    assert_eq!(admissions.len(), 2);
    assert_eq!(admissions[1]["outcome"], "busy", "{}", admissions[1]);
}

#[tokio::test]
async fn a_webhook_pass_swaps_only_as_the_service_and_signs_the_inline_delivery() {
    let sink = AuditSink::default();
    let harness = Harness::start_with(Options {
        functions: true,
        webhook: true,
        service_identity: true,
        audit_sink: Some(sink.clone()),
        edit: Box::new(|text| {
            text.replace(
                "functions:\n  serviceId: permits\n",
                "functions:\n  serviceId: permits\n  serviceIdentities:\n    - {role: lookup, clientId: permits-functions-lookup, signingKeyRef: secret:file/lookup-key}\n",
            )
            .replace(
                "    receive:\n      prefix: /api/functions/receive\n",
                "    receive:\n      prefix: /api/functions/receive\n      asService:\n        role: lookup\n        products: [{product: permits, module: breg}]\n",
            )
        }),
        ..Options::default()
    })
    .await;
    let admitted = receive(&harness, &signed("msg_swap", now(), BODY), BODY).await;
    assert_eq!(admitted.status, StatusCode::OK, "{}", admitted.body);
    let pass = admitted.header("registry-call-pass").expect("pass");
    let call_id = admitted.header("registry-call-id").expect("call id");
    let pass_door = harness.pass.as_deref().expect("pass listener");
    let swap = |authority: &'static str| {
        harness
            .http
            .get(format!("{pass_door}/pass/products/permits/records"))
            .bearer_auth(pass)
            .header("registry-function-authority", authority)
            .header("registry-declaration-digest", DECLARATION_HEX)
            .send()
    };

    let refused = page(swap("caller").await.expect("pass check")).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.header("authorization"), None);

    let swapped = page(swap("service").await.expect("pass check")).await;
    assert_eq!(swapped.status, StatusCode::OK, "{}", swapped.body);
    let bearer = swapped
        .header("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .expect("service bearer");
    let verifier = harness
        .call_context_verifier
        .as_ref()
        .expect("call context verifier");
    let verified = verifier
        .verify_token_at(
            swapped.header(TXN_TOKEN_HEADER).expect("txn-token"),
            support::PERSON_AUDIENCE,
            bearer,
            support::unix_now(),
        )
        .expect("signed call context");
    assert_eq!(verified.call_id, call_id);
    assert_eq!(verified.service_role.as_deref(), Some("lookup"));
    let service = verified.service().expect("a service caller");
    assert_eq!(service.via, CallVia::Webhook);
    assert_eq!(
        service.client,
        "urn:registry:service:permits:function:receive"
    );
    assert_eq!(service.caller_role, None);
    assert_eq!(service.run, None);
    let webhook = service.webhook.as_ref().expect("webhook context");
    assert_eq!(webhook.event_id, "msg_swap");
    assert_eq!(webhook.delivery, WebhookDelivery::Inline);

    let swaps = answered(&sink, "function-swap");
    assert_eq!(swaps.len(), 2, "{swaps:?}");
    for record in swaps {
        assert_eq!(record["callerKind"], "service", "{record}");
        assert_eq!(record["via"], "webhook", "{record}");
        assert_eq!(record["webhookEvent"], "msg_swap", "{record}");
    }
}

/// The `function-end` records once `count` of them are written: an end is
/// written in its own task.
async fn ends(sink: &AuditSink, count: usize) -> Vec<Value> {
    for _ in 0..6000 {
        let ends = answered(sink, "function-end");
        if ends.len() >= count {
            return ends;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{count} function ends were not written: {}", sink.text());
}

/// A deadline in the journal means no release reached Session in time. The
/// host's release just inside `receive`'s 120 seconds ends the call
/// `released` with the status and answer end the host sent. The same release
/// just past it arrives after the call already ended at its `deadline`, so
/// Session answers it alike and records none of what it sent. The clock
/// moves only when the test moves it, so each side of the deadline is one
/// millisecond wide and no wait can make it flaky.
#[tokio::test]
async fn a_webhook_release_on_either_side_of_the_deadline_names_how_the_call_ended() {
    let sink = AuditSink::default();
    let clock = TestClock::new();
    let harness = Harness::start_with(Options {
        functions: true,
        webhook: true,
        audit_sink: Some(sink.clone()),
        clock: Some(clock.clone()),
        ..Options::default()
    })
    .await;
    let base = harness.pass.as_deref().expect("a pass listener");
    let deadline = Duration::from_secs(120);
    let millisecond = Duration::from_millis(1);
    let mut calls = Vec::new();
    for (event, released_after) in [
        ("msg_inside", deadline - millisecond),
        ("msg_past", deadline + millisecond),
    ] {
        let signed_at = u64::try_from(clock.wall_now().unix_timestamp()).expect("after the epoch");
        let admitted = receive(&harness, &signed(event, signed_at, BODY), BODY).await;
        assert_eq!(
            admitted.status,
            StatusCode::OK,
            "{event}: {}",
            admitted.body
        );
        let pass = admitted.header("registry-call-pass").expect("a pass");
        calls.push(
            admitted
                .header("registry-call-id")
                .expect("a call id")
                .to_owned(),
        );
        clock.advance(released_after);
        let released = harness
            .http
            .delete(format!("{base}/pass/registry-call-pass"))
            .bearer_auth(pass)
            .header("registry-function-status", "200")
            .header("registry-function-answer-ended", "completed")
            .send()
            .await
            .expect("the release");
        // Session answers a release the same way on both sides of the deadline.
        assert_eq!(released.status(), StatusCode::NO_CONTENT, "{event}");
    }
    // A released pass stays known until its deadline, then the sweep lets it go.
    clock.advance(deadline);
    harness.store.reap().await;
    let ends = ends(&sink, 2).await;
    let end = |call_id: &str| {
        let found: Vec<_> = ends.iter().filter(|end| end["callId"] == call_id).collect();
        assert_eq!(found.len(), 1, "{call_id}: {ends:#?}");
        found[0].clone()
    };
    let facts = |end: &Value| {
        [
            "function",
            "door",
            "callerKind",
            "ended",
            "swaps",
            "status",
            "answerEnded",
        ]
        .into_iter()
        .filter_map(|key| end.get(key).map(|value| (key, value.clone())))
        .collect::<Vec<_>>()
    };
    let inside = end(&calls[0]);
    assert_eq!(
        facts(&inside),
        [
            ("function", json!("receive")),
            ("door", json!("webhook")),
            ("callerKind", json!("service")),
            ("ended", json!("released")),
            ("swaps", json!({})),
            ("status", json!(200)),
            ("answerEnded", json!("completed")),
        ],
        "{inside}"
    );
    let past = end(&calls[1]);
    assert_eq!(
        facts(&past),
        [
            ("function", json!("receive")),
            ("door", json!("webhook")),
            ("callerKind", json!("service")),
            ("ended", json!("deadline")),
            ("swaps", json!({})),
        ],
        "{past}"
    );
}
