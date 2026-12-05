// SPDX-License-Identifier: Apache-2.0

mod support;

use axum::http::StatusCode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use support::{page, AuditSink, Harness, Options, Page, CITIZEN_CLIENT};

const AUDIENCE: &str = "urn:registry:service:permits:functions";

async fn machine(sink: Option<AuditSink>) -> Harness {
    Harness::start_with(Options {
        functions: true,
        machine: true,
        audit_sink: sink,
        ..Options::default()
    })
    .await
}

fn claims(harness: &Harness, client: &str, function: &str) -> Value {
    let now = support::unix_now();
    json!({
        "iss": harness.issuer.origin(),
        "sub": client,
        "aud": AUDIENCE,
        "client_id": client,
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "registry_actor_kind": "service",
        "scope": format!("function:{function}"),
    })
}

async fn call(harness: &Harness, function: &str, token: &str, headers: &[(&str, &str)]) -> Page {
    let base = harness.machine.as_ref().expect("a machine listener");
    let mut call = harness
        .http
        .post(format!("{base}/machine/api/machine/functions/{function}"))
        .bearer_auth(token);
    for (name, value) in headers {
        call = call.header(*name, *value);
    }
    page(call.send().await.expect("machine check")).await
}

fn assert_refused(reply: &Page) {
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.header("www-authenticate"), Some("Bearer"));
    assert_eq!(reply.header("registry-session-answer"), Some("1"));
    assert!(reply.header("registry-call-pass").is_none());
    let body: Value = serde_json::from_str(&reply.body).expect("problem");
    assert_eq!(body["code"], "session.refused");
    assert!(body.get("detail").is_none());
}

async fn rejects(typ: &str, edit: impl FnOnce(&mut Value)) {
    let sink = AuditSink::default();
    let harness = machine(Some(sink.clone())).await;
    let mut claims = claims(&harness, "scheduler-client", "renew");
    edit(&mut claims);
    let token = harness.issuer.machine_jwt(typ, claims);
    assert_refused(&call(&harness, "renew", &token, &[]).await);
    assert!(!sink.text().contains("function-admit"));
}

#[tokio::test]
async fn machine_requires_the_access_token_type() {
    rejects("JWT", |_| {}).await;
}

#[tokio::test]
async fn machine_requires_its_exact_single_audience() {
    rejects("at+jwt", |claims| {
        claims["aud"] = json!([AUDIENCE, "urn:other"])
    })
    .await;
    rejects("at+jwt", |claims| claims["aud"] = json!("urn:other")).await;
}

#[tokio::test]
async fn machine_requires_a_listed_client() {
    rejects("at+jwt", |claims| {
        claims["client_id"] = json!("unknown-client")
    })
    .await;
}

#[tokio::test]
async fn machine_requires_agreement_between_client_claims() {
    rejects("at+jwt", |claims| {
        claims["azp"] = json!("permits-functions-caller")
    })
    .await;
}

#[tokio::test]
async fn machine_requires_a_service_actor() {
    rejects("at+jwt", |claims| {
        claims["registry_actor_kind"] = json!("person")
    })
    .await;
}

#[tokio::test]
async fn machine_refuses_even_a_listed_sign_in_client() {
    rejects("at+jwt", |claims| {
        claims["client_id"] = json!(CITIZEN_CLIENT)
    })
    .await;
}

#[tokio::test]
async fn machine_requires_the_target_functions_scope() {
    rejects("at+jwt", |claims| {
        claims["scope"] = json!("function:preview")
    })
    .await;
}

#[tokio::test]
async fn machine_refuses_delegation_and_grant_claims() {
    for name in ["act", "may_act", "registry_grant_example"] {
        rejects("at+jwt", |claims| claims[name] = json!({"sub": "fixture"})).await;
    }
}

#[tokio::test]
async fn machine_bounds_the_lifetime() {
    rejects("at+jwt", |claims| {
        claims["exp"] = json!(claims["iat"].as_i64().unwrap() + 331)
    })
    .await;
}

#[tokio::test]
async fn machine_verifies_issuer_expiry_and_not_before() {
    rejects("at+jwt", |claims| {
        claims["iss"] = json!("https://other.example")
    })
    .await;
    rejects("at+jwt", |claims| {
        claims["iat"] = json!(support::unix_now() - 300);
        claims["nbf"] = claims["iat"].clone();
        claims["exp"] = json!(support::unix_now() - 60);
    })
    .await;
    rejects("at+jwt", |claims| {
        claims["nbf"] = json!(support::unix_now() + 60)
    })
    .await;
}

#[tokio::test]
async fn coordinator_needs_an_explicit_caller_slot_on_the_function() {
    let harness = machine(None).await;
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "coordinator-client", "preview"));
    assert_refused(&call(&harness, "preview", &token, &[]).await);
}

#[tokio::test]
async fn machine_admission_uses_the_declared_role_and_audits_the_caller() {
    let sink = AuditSink::default();
    let harness = machine(Some(sink.clone())).await;
    let mut claims = claims(&harness, "scheduler-client", "renew");
    claims["role"] = json!("unselected-role");
    let token = harness.issuer.machine_jwt("at+jwt", claims);
    let answer = call(
        &harness,
        "renew",
        &token,
        &[("registry-role", "another-role")],
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.header("authorization").is_none());
    assert!(answer.header("registry-call-pass").is_some());
    let caller = URL_SAFE_NO_PAD
        .decode(answer.header("registry-call-caller").expect("caller"))
        .expect("encoded caller");
    assert_eq!(
        serde_json::from_slice::<Value>(&caller).unwrap(),
        json!({
            "kind": "service", "via": "machine", "role": "scheduler"
        })
    );
    let audit = sink.text();
    for value in [
        "\"action\":\"function-admit\"",
        "\"door\":\"machine\"",
        "\"callerKind\":\"service\"",
        "\"via\":\"machine\"",
        "\"serviceRole\":\"scheduler\"",
    ] {
        assert!(audit.contains(value));
    }
    assert!(!audit.contains("scheduler-client"));
}

#[tokio::test]
async fn coordinator_gets_verified_run_headers_and_a_shorter_deadline() {
    let harness = machine(None).await;
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "coordinator-client", "renew"));
    let headers = [
        ("registry-run-id", "00000000-0000-4000-8000-000000000001"),
        ("registry-run-step", "review"),
        ("registry-run-attempt", "2"),
        ("registry-run-timeout", "1200"),
    ];
    let answer = call(&harness, "renew", &token, &headers).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.header("registry-call-run-id"), Some(headers[0].1));
    assert_eq!(answer.header("registry-call-run-step"), Some("review"));
    assert_eq!(answer.header("registry-call-run-attempt"), Some("2"));
    let timeout: u128 = answer
        .header("registry-call-timeout")
        .expect("timeout")
        .parse()
        .unwrap();
    assert!((1..=1000).contains(&timeout));
    assert!(answer
        .header("x-envoy-auth-headers-to-remove")
        .unwrap()
        .contains("registry-run-timeout"));
    assert_refused(&call(&harness, "renew", &token, &headers[..3]).await);
}
