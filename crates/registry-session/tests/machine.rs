// SPDX-License-Identifier: Apache-2.0

mod support;

use axum::http::StatusCode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use registry_platform_oidc::call_context::{
    CallContextCallerKind, CallContextVerificationError, CallContextVerifier, CallVia,
    VerifiedCallContext, MAX_CALL_CONTEXT_LIFETIME_SECS, TXN_TOKEN_HEADER,
};
use registry_session::wire::{
    CALL_CONTEXT_HEADERS, CALL_CONTEXT_UPSTREAM_HEADERS, CALL_HEADERS, CALL_RUN_HEADERS,
    TRACEPARENT_HEADER,
};
use serde_json::{json, Value};
use std::time::Duration;
use support::{page, AuditSink, Harness, Options, Page, TestClock, CITIZEN_CLIENT};

const AUDIENCE: &str = "urn:registry:service:permits:functions";
const DECLARATION_HEX: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const DECLARATION_DIGEST: &str =
    "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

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
    let mut with_key = vec![("idempotency-key", "function-test-key")];
    with_key.extend_from_slice(headers);
    call_method(harness, "POST", function, token, &with_key).await
}

async fn call_method(
    harness: &Harness,
    method: &str,
    function: &str,
    token: &str,
    headers: &[(&str, &str)],
) -> Page {
    let base = harness.machine.as_ref().expect("a machine listener");
    let mut call = harness
        .http
        .request(
            method.parse().expect("method"),
            format!("{base}/machine/api/machine/functions/{function}"),
        )
        .bearer_auth(token);
    for (name, value) in headers {
        call = call.header(*name, *value);
    }
    page(call.send().await.expect("machine check")).await
}

#[tokio::test]
async fn the_machine_door_answers_identically_before_authentication() {
    let harness = machine(None).await;
    let base = harness.machine.as_ref().expect("machine listener");
    let get = |function| {
        harness
            .http
            .get(format!("{base}/machine/api/machine/functions/{function}"))
    };
    let mut known = page(get("renew").send().await.expect("machine check")).await;
    assert_refused(&known);
    known.headers.remove("date");

    let mut invalid_claims = claims(&harness, "scheduler-client", "renew");
    invalid_claims["aud"] = json!("urn:other");
    let invalid = harness.issuer.machine_jwt("at+jwt", invalid_claims);
    for function in ["renew", "page-only", "absent"] {
        for request in [get(function), get(function).bearer_auth(&invalid)] {
            let mut answer = page(request.send().await.expect("machine check")).await;
            assert_refused(&answer);
            answer.headers.remove("date");
            assert!(answer.headers == known.headers, "{function}");
            assert_eq!(answer.body, known.body, "{function}");
        }
    }
}

#[tokio::test]
async fn a_machine_token_naming_its_assertion_authority_is_refused() {
    let harness = machine(None).await;
    let direct = claims(&harness, "scheduler-client", "renew");
    let mut exchanged = direct.clone();
    exchanged["registry_assertion_issuer"] = json!("https://people.example.test");
    for (claims, admitted) in [(direct, true), (exchanged, false)] {
        let token = harness.issuer.machine_jwt("at+jwt", claims);
        let answer = call_method(&harness, "GET", "renew", &token, &[]).await;
        if admitted {
            assert_eq!(answer.status, StatusCode::OK);
        } else {
            assert_refused(&answer);
        }
    }
}

/// The answer hides why a machine credential was refused, so the reason has to
/// reach the operator's log, and only the reason.
#[tokio::test]
async fn a_refused_machine_credential_logs_its_reason_and_no_token_or_claim() {
    let harness = machine(None).await;
    let refused = |edit: &dyn Fn(&mut Value)| {
        let mut claims = claims(&harness, "scheduler-client", "renew");
        claims["sub"] = json!("canary-subject");
        edit(&mut claims);
        harness.issuer.machine_jwt("at+jwt", claims)
    };
    let cases = [
        (
            "token-assertion-issuer",
            refused(&|claims| {
                claims["registry_assertion_issuer"] =
                    json!("https://canary-authority.example.test");
            }),
        ),
        (
            "token-audience",
            refused(&|claims| claims["aud"] = json!("urn:canary-audience")),
        ),
        (
            "token-client",
            refused(&|claims| claims["client_id"] = json!("canary-client")),
        ),
        ("credential-malformed", "canary-not-a-token".to_owned()),
        (
            "token-type",
            harness
                .issuer
                .machine_jwt("JWT", claims(&harness, "scheduler-client", "renew")),
        ),
        (
            "actor-kind",
            refused(&|claims| claims["registry_actor_kind"] = json!("human")),
        ),
        (
            "task-grant-claims",
            refused(&|claims| claims["registry_grant_id"] = json!("canary-grant")),
        ),
        // Verified tokens that the addressed function does not admit.
        (
            "scope",
            refused(&|claims| claims["scope"] = json!("function:canary-scope")),
        ),
        (
            "requester-client",
            refused(&|claims| claims["client_id"] = json!("permits-functions-caller")),
        ),
    ];
    for (check, token) in cases {
        let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
        let guard = tracing::dispatcher::set_default(&logs.subscriber());
        let answer = call_method(&harness, "GET", "renew", &token, &[]).await;
        drop(guard);
        assert_refused(&answer);
        assert!(!answer.body.contains(check), "{check}");
        let written = logs.text();
        let lines: Vec<Value> = written
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("JSON log line"))
            .filter(|line| line["fields"]["message"] == "request refused")
            .collect();
        let [line] = lines.as_slice() else {
            panic!("{check}: one refusal line: {written}");
        };
        assert_eq!(line["fields"]["failed_check"], check);
        assert!(!written.contains(&token), "{check}: the token was logged");
        assert!(!written.contains("canary"), "{check}: {written}");
        assert!(
            !written.contains("permits-functions-caller"),
            "{check}: {written}"
        );
    }
}

/// Session refuses these before it verifies a bearer, so there is no failed
/// check to name.
#[tokio::test]
async fn a_machine_request_refused_before_its_bearer_is_verified_logs_no_reason() {
    let harness = machine(None).await;
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    let long = "a".repeat(8193);
    let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
    let guard = tracing::dispatcher::set_default(&logs.subscriber());
    for (token, headers) in [
        (token.as_str(), &[("cookie", "a=b")][..]),
        (token.as_str(), &[("authorization", "Bearer second")][..]),
        ("two,tokens", &[][..]),
        (long.as_str(), &[][..]),
    ] {
        assert_refused(&call_method(&harness, "GET", "renew", token, headers).await);
    }
    drop(guard);
    let written = logs.text();
    assert_eq!(written.matches("machine check").count(), 4, "{written}");
    assert!(!written.contains("request refused"), "{written}");
}

/// A verified token the function does not admit shares the bound that keeps
/// callers from filling the log.
#[tokio::test]
async fn refusals_by_the_addressed_function_log_at_most_five_lines_a_minute() {
    let harness = machine(None).await;
    let mut claims = claims(&harness, "scheduler-client", "renew");
    claims["scope"] = json!("function:preview");
    let token = harness.issuer.machine_jwt("at+jwt", claims);
    let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
    let guard = tracing::dispatcher::set_default(&logs.subscriber());
    for _ in 0..7 {
        assert_refused(&call_method(&harness, "GET", "renew", &token, &[]).await);
    }
    drop(guard);
    let written = logs.text();
    assert_eq!(written.matches("request refused").count(), 5, "{written}");
}

#[tokio::test]
async fn a_verified_machine_caller_gets_not_found_for_an_unserved_function() {
    let harness = machine(None).await;
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    assert_eq!(
        call_method(&harness, "GET", "renew", &token, &[])
            .await
            .status,
        StatusCode::OK
    );
    for function in ["page-only", "absent"] {
        let answer = call_method(&harness, "GET", function, &token, &[]).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{function}");
        assert_eq!(answer.header("www-authenticate"), None, "{function}");
        assert_eq!(answer.header("registry-call-pass"), None, "{function}");
        assert_eq!(answer.json()["code"], "session.not-found", "{function}");
    }
}

#[tokio::test]
async fn machine_writes_need_an_idempotency_key_and_reads_do_not() {
    let journal = AuditSink::default();
    let harness = machine(Some(journal.clone())).await;
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    for (method, headers) in [
        ("POST", &[][..]),
        ("PATCH", &[("idempotency-key", "")][..]),
        (
            "DELETE",
            &[("idempotency-key", "one"), ("idempotency-key", "two")][..],
        ),
    ] {
        let answer = call_method(&harness, method, "renew", &token, headers).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert_eq!(answer.header("registry-session-answer"), Some("1"));
        let problem: Value = serde_json::from_str(&answer.body).expect("problem");
        assert_eq!(problem["code"], "session.refused");
        assert!(problem["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("idempotency-key")));
    }
    assert!(!journal.text().contains("function-admit"));
    for method in ["GET", "HEAD"] {
        assert_eq!(
            call_method(&harness, method, "renew", &token, &[])
                .await
                .status,
            StatusCode::OK
        );
    }
    assert_eq!(
        call(&harness, "renew", &token, &[]).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_default_machine_client_is_admitted_only_without_named_roles() {
    let harness = machine(None).await;
    let default_client = "permits-functions-caller";
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, default_client, "renew"));
    assert_refused(&call(&harness, "renew", &token, &[]).await);
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, default_client, "preview"));
    let answer = call(&harness, "preview", &token, &[]).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_caller_golden(&answer, "machineDefault");
    let named = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    assert_eq!(
        call(&harness, "renew", &named, &[]).await.status,
        StatusCode::OK
    );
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
async fn machine_refuses_a_sign_in_client() {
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
async fn machine_refuses_an_invalid_signature() {
    let harness = machine(None).await;
    let signed = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    let (message, _) = signed
        .rsplit_once('.')
        .expect("the fixture has a JWT signature");
    assert_refused(&call(&harness, "renew", &format!("{message}.AA"), &[]).await);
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
    let forged = URL_SAFE_NO_PAD.encode(
        json!({
            "kind": "service", "via": "machine", "role": "scheduler", "clientId": "another-client"
        })
        .to_string(),
    );
    let answer = call(
        &harness,
        "renew",
        &token,
        &[
            ("registry-role", "another-role"),
            ("registry-call-caller", &forged),
        ],
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.header("authorization").is_none());
    assert!(answer.header("registry-call-pass").is_some());
    assert_caller_golden(&answer, "machineNamed");
    let audit = sink.text();
    for value in [
        "\"action\":\"function-admit\"",
        "\"door\":\"machine\"",
        "\"callerKind\":\"service\"",
        "\"via\":\"machine\"",
        "\"callerRole\":\"scheduler\"",
    ] {
        assert!(audit.contains(value));
    }
    assert!(!audit.contains("scheduler-client"));
    assert!(!audit.contains("\"serviceRole\""));
}

fn assert_caller_golden(answer: &Page, variant: &str) {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/caller-headers.json")).unwrap();
    let expected = &fixture[variant];
    let header = answer.header("registry-call-caller").expect("caller");
    assert_eq!(Some(header), expected["header"].as_str(), "{variant}");
    let decoded: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).expect("encoded caller"))
            .expect("caller JSON");
    assert_eq!(decoded, expected["decoded"], "{variant}");
}

#[tokio::test]
async fn coordinator_gets_verified_run_headers_and_a_shorter_deadline() {
    let journal = AuditSink::default();
    let harness = Harness::start_with(Options {
        functions: true,
        machine: true,
        audit_sink: Some(journal.clone()),
        clock: Some(TestClock::new()),
        ..Options::default()
    })
    .await;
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
    assert_caller_golden(&answer, "coordinator");
    assert_eq!(answer.header("registry-call-run-id"), Some(headers[0].1));
    assert_eq!(answer.header("registry-call-run-step"), Some("review"));
    assert_eq!(answer.header("registry-call-run-attempt"), Some("2"));
    let timeout: u128 = answer
        .header("registry-call-timeout")
        .expect("timeout")
        .parse()
        .unwrap();
    assert_eq!(timeout, 1000);
    assert!(answer
        .header("x-envoy-auth-headers-to-remove")
        .unwrap()
        .contains("registry-run-timeout"));
    harness
        .calls
        .end_all(std::time::Duration::from_secs(5))
        .await;
    let audit = journal.text();
    let end = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|line| line["phase"] == "response" && line["record"]["action"] == "function-end")
        .expect("machine admission has an end");
    let record = &end["record"];
    assert_eq!(record["callId"], answer.header("registry-call-id").unwrap());
    assert_eq!(record["via"], "coordinator");
    assert_eq!(record["runId"], headers[0].1);
    assert_eq!(record["runStep"], headers[1].1);
    assert_eq!(record["runAttempt"], 2);
    assert!(record.get("serviceRole").is_none());
}

const RUN_WITHOUT_BUDGET: [(&str, &str); 4] = [
    ("registry-run-id", "00000000-0000-4000-8000-000000000001"),
    ("registry-run-step", "review"),
    ("registry-run-attempt", "2"),
    ("registry-run-timeout", "200"),
];

#[tokio::test]
async fn verified_coordinator_run_refusals_are_audited_and_keep_their_problem() {
    let journal = AuditSink::default();
    let harness = machine(Some(journal.clone())).await;
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "coordinator-client", "renew"));
    for (headers, status, code) in [
        (
            &RUN_WITHOUT_BUDGET[..3],
            StatusCode::BAD_REQUEST,
            "session.coordinator-run-headers",
        ),
        (
            &RUN_WITHOUT_BUDGET[..],
            StatusCode::GATEWAY_TIMEOUT,
            "session.coordinator-timeout",
        ),
    ] {
        let denied = call(&harness, "renew", &token, headers).await;
        let effective = denied
            .header("registry-session-status")
            .map_or_else(|| denied.status, |carried| carried.parse().unwrap());
        assert_eq!(effective, status);
        assert_eq!(denied.header("registry-session-answer"), Some("1"));
        assert_eq!(denied.header("www-authenticate"), None);
        assert_eq!(denied.header("registry-call-pass"), None);
        let problem: Value = serde_json::from_str(&denied.body).unwrap();
        assert_eq!(problem["status"], status.as_u16());
        assert_eq!(problem["code"], code);

        let call_id = denied.header("registry-call-id").expect("call id");
        let audit = journal.text();
        let entry = audit
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|line| line["phase"] == "response" && line["record"]["callId"] == call_id)
            .expect("refusal audited before answering");
        let record = &entry["record"];
        assert_eq!(record["action"], "function-admit");
        assert_eq!(record["outcome"], "refused");
        assert_eq!(record["reason"], code.strip_prefix("session.").unwrap());
        assert_eq!(record["callerKind"], "service");
        assert_eq!(record["via"], "coordinator");
        assert!(record["clientPseudonym"]
            .as_str()
            .is_some_and(|id| !id.is_empty()));
        assert!(!audit.contains("coordinator-client"));
        if status == StatusCode::GATEWAY_TIMEOUT {
            assert_eq!(denied.status, StatusCode::FAILED_DEPENDENCY);
            assert_eq!(record["runId"], RUN_WITHOUT_BUDGET[0].1);
            assert_eq!(record["runStep"], RUN_WITHOUT_BUDGET[1].1);
            assert_eq!(record["runAttempt"], 2);
        }
    }
}

#[tokio::test]
async fn unverified_coordinator_claims_get_no_run_refusal_or_admission_entry() {
    let journal = AuditSink::default();
    let harness = machine(Some(journal.clone())).await;
    for client in ["coordinator-client", "unknown-coordinator"] {
        let signed = harness
            .issuer
            .machine_jwt("at+jwt", claims(&harness, client, "renew"));
        let (message, _) = signed.rsplit_once('.').expect("JWT signature");
        let unverified = format!("{message}.AA");
        for run in [&RUN_WITHOUT_BUDGET[..3], &RUN_WITHOUT_BUDGET[..]] {
            let denied = call(&harness, "renew", &unverified, run).await;
            assert_refused(&denied);
            assert_eq!(denied.header("registry-call-id"), None);
            assert_eq!(denied.header("registry-session-status"), None);
        }
    }
    assert!(!journal.text().contains("function-admit"));
}

#[tokio::test]
async fn a_machine_caller_may_use_a_single_element_audience_array() {
    let harness = machine(None).await;
    let mut claims = claims(&harness, "scheduler-client", "renew");
    claims["aud"] = json!([AUDIENCE]);
    let token = harness.issuer.machine_jwt("at+jwt", claims);
    let answer = call(&harness, "renew", &token, &[]).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_caller_golden(&answer, "machineNamed");
}

#[tokio::test]
async fn a_machine_caller_cannot_supply_run_context() {
    let journal = AuditSink::default();
    let harness = machine(Some(journal.clone())).await;
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    let run = [
        ("registry-run-id", "untrusted-run"),
        ("registry-run-step", "untrusted-step"),
        ("registry-run-attempt", "7"),
        ("registry-run-timeout", "1"),
    ];
    let answer = call(&harness, "renew", &token, &run).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_caller_golden(&answer, "machineNamed");
    for name in [
        "registry-call-run-id",
        "registry-call-run-step",
        "registry-call-run-attempt",
    ] {
        assert_eq!(answer.header(name), None);
    }
    let removed = answer.header("x-envoy-auth-headers-to-remove").unwrap();
    for (name, _) in run {
        assert!(removed.split(',').any(|header| header == name));
    }
    assert!(!journal.text().contains("untrusted-run"));
}

#[tokio::test]
async fn a_machine_pass_cannot_swap_under_caller_authority() {
    let journal = AuditSink::default();
    let harness = machine(Some(journal.clone())).await;
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    let admitted = call(&harness, "renew", &token, &[]).await;
    assert_eq!(admitted.status, StatusCode::OK);
    let pass = admitted.header("registry-call-pass").expect("machine pass");
    let pass_door = harness.pass.as_deref().expect("pass listener");
    let refused = page(
        harness
            .http
            .get(format!("{pass_door}/pass/products/permits/records"))
            .bearer_auth(pass)
            .header("registry-function-authority", "caller")
            .header("registry-declaration-digest", "d".repeat(64))
            .send()
            .await
            .expect("pass check"),
    )
    .await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.header("authorization"), None);
    assert_eq!(refused.json()["code"], "session.refused");

    let swap = journal
        .text()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit entry"))
        .find(|entry| entry["phase"] == "response" && entry["record"]["action"] == "function-swap")
        .expect("audited swap refusal");
    let record = &swap["record"];
    assert_eq!(
        record["callId"].as_str(),
        admitted.header("registry-call-id")
    );
    assert_eq!(record["callerKind"], "service");
    assert_eq!(record["authority"], "caller");
    assert_eq!(record["outcome"], "refused");
    assert_eq!(record["reason"], "refused");
}

#[tokio::test]
async fn a_machine_admission_without_a_pass_slot_is_rate_limited() {
    let harness = Harness::start_with(Options {
        functions: true,
        machine: true,
        edit: Box::new(|text| {
            text.replace("  entries:\n", "  passes: {perFunction: 1}\n  entries:\n")
        }),
        ..Options::default()
    })
    .await;
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    let first = call(&harness, "renew", &token, &[]).await;
    assert_eq!(first.status, StatusCode::OK);
    assert!(first.header("registry-call-pass").is_some());
    let refused = call(&harness, "renew", &token, &[]).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(refused.body.contains("session.rate-limited"));
    assert_eq!(refused.header("retry-after"), Some("1"));
    assert_eq!(refused.header("registry-call-pass"), None);
}

#[tokio::test]
async fn a_machine_admission_fails_closed_when_the_journal_cannot_record_it() {
    let journal = AuditSink::default();
    let harness = machine(Some(journal.clone())).await;
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    journal.fail_after(0);
    let refused = call(&harness, "renew", &token, &[]).await;
    assert_eq!(refused.status, StatusCode::FAILED_DEPENDENCY);
    assert_eq!(refused.header("registry-session-status"), Some("503"));
    assert!(refused.body.contains("session.unavailable"));
    assert_eq!(refused.header("registry-call-pass"), None);
}

#[tokio::test]
async fn coordinator_admission_subtracts_time_spent_auditing() {
    coordinator_admission_with_audit_delay(300, Some("700")).await;
}

#[tokio::test]
async fn coordinator_admission_ends_the_pass_when_auditing_spends_its_budget() {
    coordinator_admission_with_audit_delay(2000, None).await;
}

/// A machine call to a streaming function is told the time to its first
/// byte, and Session holds the call past it: one stopped meanwhile ends as
/// stopped, not at a deadline.
#[tokio::test]
async fn machine_stream_call_timeout_is_the_first_byte_budget_and_the_call_is_held() {
    let journal = AuditSink::default();
    let clock = TestClock::new();
    let preview = "          - {clientId: permits-functions-caller}\n    page-only:";
    let harness = Harness::start_with(Options {
        functions: true,
        machine: true,
        audit_sink: Some(journal.clone()),
        clock: Some(clock.clone()),
        edit: Box::new(move |text| {
            assert!(text.contains(preview), "the machine fixture holds preview");
            text.replace(
                preview,
                "          - {clientId: permits-functions-caller}\n      \
                 stream: {maximumSeconds: 30}\n    page-only:",
            )
        }),
        ..Options::default()
    })
    .await;
    let token = harness.issuer.machine_jwt(
        "at+jwt",
        claims(&harness, "permits-functions-caller", "preview"),
    );
    let answer = call(&harness, "preview", &token, &[]).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.header("registry-call-timeout"), Some("10000"));
    clock.advance(Duration::from_secs(11));
    harness.calls.end_all(Duration::from_secs(5)).await;
    let end = journal
        .text()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|line| line["phase"] == "response" && line["record"]["action"] == "function-end")
        .expect("the machine call ends");
    assert_eq!(end["record"]["ended"], "stopped");
}

async fn coordinator_admission_with_audit_delay(audit_time: u64, remaining: Option<&str>) {
    let journal = AuditSink::default();
    let clock = TestClock::new();
    let harness = Harness::start_with(Options {
        functions: true,
        machine: true,
        audit_sink: Some(journal.clone()),
        clock: Some(clock.clone()),
        ..Options::default()
    })
    .await;
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "coordinator-client", "renew"));
    let run = [
        ("registry-run-id", "00000000-0000-4000-8000-000000000001"),
        ("registry-run-step", "review"),
        ("registry-run-attempt", "2"),
        ("registry-run-timeout", "1200"),
    ];
    journal.advance_clock_on_next_write(clock, Duration::from_millis(audit_time));
    let answer = call(&harness, "renew", &token, &run).await;
    let call_id = answer.header("registry-call-id").expect("call id");
    assert_eq!(
        answer.header("registry-call-timeout"),
        remaining,
        "{audit_time} ms"
    );
    if remaining.is_some() {
        assert_eq!(answer.status, StatusCode::OK);
        assert!(answer.header("registry-call-pass").is_some());
    } else {
        assert_eq!(answer.status, StatusCode::FAILED_DEPENDENCY);
        assert_eq!(answer.header("registry-session-status"), Some("504"));
        assert_eq!(answer.header("registry-call-pass"), None);
        let problem: Value = serde_json::from_str(&answer.body).unwrap();
        assert_eq!(problem["code"], "session.coordinator-timeout");
        journal
            .wait_for(|audit| {
                audit.lines().any(|line| {
                    let entry: Value = serde_json::from_str(line).unwrap();
                    entry["phase"] == "response"
                        && entry["record"]["action"] == "function-end"
                        && entry["record"]["callId"] == call_id
                })
            })
            .await;
    }
    let records: Vec<_> = journal
        .text()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|line| line["phase"] == "response" && line["record"]["callId"] == call_id)
        .map(|line| line["record"].clone())
        .collect();
    assert_eq!(records[0]["action"], "function-admit");
    assert_eq!(records[0]["outcome"], "ok");
    if remaining.is_some() {
        assert_eq!(records.len(), 1);
    } else {
        assert_eq!(records.len(), 2);
        assert_eq!(records[1]["action"], "function-end");
        assert_eq!(records[1]["ended"], "deadline");
    }
}

#[tokio::test]
async fn verified_machine_call_times_out_when_verification_spends_its_budget() {
    let journal = AuditSink::default();
    let clock = TestClock::new();
    let harness = Harness::start_with(Options {
        functions: true,
        machine: true,
        audit_sink: Some(journal.clone()),
        clock: Some(clock.clone()),
        edit: Box::new(|text| {
            text.replace(
                "      prefix: /api/functions/renew\n",
                "      prefix: /api/functions/renew\n      timeoutSeconds: 1\n",
            )
        }),
        ..Options::default()
    })
    .await;
    let token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    harness
        .issuer
        .advance_clock_on_next_jwks(clock, Duration::from_secs(1));
    let calls = harness.calls.clone();
    let runtime = tokio::runtime::Handle::current();
    journal.on_next_write(move || {
        runtime.block_on(calls.end_all(Duration::ZERO));
    });
    let answer = call(&harness, "renew", &token, &[]).await;
    assert_eq!(answer.header("registry-session-status"), Some("504"));
    assert_eq!(answer.status, StatusCode::FAILED_DEPENDENCY);
    assert_eq!(answer.header("www-authenticate"), None);
    assert_eq!(answer.header("registry-call-pass"), None);
    let problem: Value = serde_json::from_str(&answer.body).unwrap();
    assert_eq!(problem["code"], "session.coordinator-timeout");
    let call_id = answer.header("registry-call-id").expect("audited call id");
    let entry = journal
        .text()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|line| line["phase"] == "response" && line["record"]["callId"] == call_id)
        .expect("refusal audited before answering");
    let record = &entry["record"];
    assert_eq!(record["action"], "function-admit");
    assert_eq!(record["outcome"], "refused");
    assert_eq!(record["reason"], "coordinator-timeout");
    assert_eq!(record["via"], "machine");
    assert_eq!(record["callerRole"], "scheduler");
    assert!(record["clientPseudonym"]
        .as_str()
        .is_some_and(|id| !id.is_empty()));
    harness.calls.end_all(Duration::from_secs(5)).await;
    assert!(
        !journal.text().contains("\"action\":\"function-end\""),
        "cleanup during the refusal audit must find no pass to end"
    );
}

#[tokio::test]
async fn a_delegated_token_is_refused() {
    let harness = machine(None).await;
    let direct = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    assert_eq!(
        call_method(&harness, "GET", "renew", &direct, &[])
            .await
            .status,
        StatusCode::OK
    );
    for (claim, value) in [
        ("act", json!({"sub": "assistant-actor"})),
        ("may_act", json!({"sub": "assistant-actor"})),
        ("cnf", json!({"jkt": "thumbprint"})),
    ] {
        let mut delegated = claims(&harness, "scheduler-client", "renew");
        delegated[claim] = value;
        let token = harness.issuer.machine_jwt("at+jwt", delegated);
        let answer = call_method(&harness, "GET", "renew", &token, &[]).await;
        assert_refused(&answer);
    }
}

const RUN_HEADERS: [(&str, &str); 4] = [
    ("registry-run-id", "00000000-0000-4000-8000-000000000001"),
    ("registry-run-step", "review"),
    ("registry-run-attempt", "2"),
    ("registry-run-timeout", "5000"),
];

async fn swap_pass(harness: &Harness, pass: &str, authority: &str, path: &str) -> Page {
    let pass_door = harness.pass.as_deref().expect("pass listener");
    page(
        harness
            .http
            .get(format!("{pass_door}/pass/products/{path}"))
            .bearer_auth(pass)
            .header("registry-function-authority", authority)
            .header("registry-declaration-digest", DECLARATION_HEX)
            .send()
            .await
            .expect("pass check"),
    )
    .await
}

async fn machine_with_service_identity(sink: Option<AuditSink>) -> Harness {
    Harness::start_with(Options {
        functions: true,
        machine: true,
        service_identity: true,
        audit_sink: sink,
        edit: Box::new(|text| {
            let service_id = "functions:\n  serviceId: permits\n";
            assert!(
                text.contains(service_id),
                "fixture must declare functions.serviceId"
            );
            text.replace(
                service_id,
                "functions:\n  serviceId: permits\n  serviceIdentities:\n    - {role: lookup, clientId: permits-functions-lookup, signingKeyRef: secret:file/lookup-key}\n",
            )
            .replacen(
                "      callers:\n",
                "      asService:\n        role: lookup\n        products: [{product: permits, module: breg}, {product: casework, module: casework}]\n      callers:\n",
                1,
            )
        }),
        ..Options::default()
    })
    .await
}

enum ExpectedCaller<'a> {
    Service {
        via: CallVia,
        client: &'a str,
        caller_role: Option<&'a str>,
        run: Option<(&'a str, &'a str, u32)>,
    },
    Person {
        subject: &'a str,
        sign_in: &'a str,
    },
}

struct ExpectedSwap<'a> {
    label: &'static str,
    pass: &'a str,
    call_id: &'a str,
    authority: &'static str,
    path: &'static str,
    audience: &'static str,
    bearer_claim: &'static str,
    bearer_subject: &'static str,
    service_role: Option<&'static str>,
    max_lifetime_secs: i64,
    caller: ExpectedCaller<'a>,
}

async fn admit_person_renew(harness: &Harness, subject: &str) -> Page {
    let citizen = harness.sign_in("/apply/", subject).await;
    page(
        harness
            .http
            .post(format!("{}/check/api/functions/renew", harness.check))
            .header("cookie", &citizen.cookie)
            .header("registry-client", "page")
            .header("origin", &harness.public)
            .send()
            .await
            .expect("person function admission"),
    )
    .await
}

fn assert_admission_has_no_context_or_bearer(label: &str, headers: &axum::http::HeaderMap) {
    assert_eq!(
        headers.get_all(TXN_TOKEN_HEADER).iter().count(),
        0,
        "{label}: admission must not set {TXN_TOKEN_HEADER}"
    );
    assert_eq!(
        headers
            .get_all(axum::http::header::AUTHORIZATION)
            .iter()
            .count(),
        0,
        "{label}: admission must not set authorization"
    );
}

fn verify_signed_swap_token(
    verifier: &CallContextVerifier,
    label: &str,
    txn_token: &str,
    audience: &str,
    bearer: &str,
    now: i64,
) -> VerifiedCallContext {
    let verified = verifier
        .verify_token_at(txn_token, audience, bearer, now)
        .unwrap_or_else(|err| panic!("{label}: txn-token verification failed ({})", err.reason()));
    assert_eq!(
        verifier
            .verify_token_at(txn_token, audience, "other-bearer", now)
            .err(),
        Some(CallContextVerificationError::AccessTokenHashMismatch),
        "{label}: ath must bind to selected bearer"
    );
    let other_audience = if audience == support::PERSON_AUDIENCE {
        support::CASEWORK_AUDIENCE
    } else {
        support::PERSON_AUDIENCE
    };
    assert_eq!(
        verifier
            .verify_token_at(txn_token, other_audience, bearer, now)
            .err(),
        Some(CallContextVerificationError::TargetAudienceMismatch),
        "{label}: tctx.audience must bind to destination audience"
    );
    verified
}

#[tokio::test]
async fn machine_coordinator_and_person_swaps_preserve_caller_kind_audience_and_role_independence()
{
    let journal = AuditSink::default();
    let harness = machine_with_service_identity(Some(journal.clone())).await;
    let verifier = harness
        .call_context_verifier
        .as_ref()
        .expect("functions harness exposes call context verifier");
    assert!(
        verifier.trust_domain() == harness.public,
        "verifier trust domain must match public origin"
    );

    let admitted_pass = |label: &str, reply: &Page| -> (String, String) {
        assert_eq!(reply.status, StatusCode::OK, "{label}");
        assert_admission_has_no_context_or_bearer(label, &reply.headers);
        (
            reply
                .header("registry-call-id")
                .expect("call id")
                .to_owned(),
            reply.header("registry-call-pass").expect("pass").to_owned(),
        )
    };

    let machine_token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    let (machine_call_id, machine_pass) = admitted_pass(
        "machine admission",
        &call(&harness, "renew", &machine_token, &[]).await,
    );

    let coordinator_token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "coordinator-client", "renew"));
    let (coordinator_call_id, coordinator_pass) = admitted_pass(
        "coordinator admission",
        &call(&harness, "renew", &coordinator_token, &RUN_HEADERS).await,
    );

    let person_reply = admit_person_renew(&harness, "citizen-a").await;
    let (person_call_id, person_pass) = admitted_pass("person admission", &person_reply);

    let rows = [
        ExpectedSwap {
            label: "machine permits asService",
            pass: &machine_pass,
            call_id: &machine_call_id,
            authority: "service",
            path: "permits/records",
            audience: support::PERSON_AUDIENCE,
            bearer_claim: "client_id",
            bearer_subject: support::SERVICE_CLIENT,
            service_role: Some("lookup"),
            max_lifetime_secs: 11,
            caller: ExpectedCaller::Service {
                via: CallVia::Machine,
                client: "scheduler-client",
                caller_role: Some("scheduler"),
                run: None,
            },
        },
        ExpectedSwap {
            label: "machine casework asService",
            pass: &machine_pass,
            call_id: &machine_call_id,
            authority: "service",
            path: "casework/tasks",
            audience: support::CASEWORK_AUDIENCE,
            bearer_claim: "client_id",
            bearer_subject: support::SERVICE_CLIENT,
            service_role: Some("lookup"),
            max_lifetime_secs: 11,
            caller: ExpectedCaller::Service {
                via: CallVia::Machine,
                client: "scheduler-client",
                caller_role: Some("scheduler"),
                run: None,
            },
        },
        ExpectedSwap {
            label: "coordinator permits asService",
            pass: &coordinator_pass,
            call_id: &coordinator_call_id,
            authority: "service",
            path: "permits/records",
            audience: support::PERSON_AUDIENCE,
            bearer_claim: "client_id",
            bearer_subject: support::SERVICE_CLIENT,
            service_role: Some("lookup"),
            max_lifetime_secs: 6,
            caller: ExpectedCaller::Service {
                via: CallVia::Coordinator,
                client: "coordinator-client",
                caller_role: None,
                run: Some((RUN_HEADERS[0].1, RUN_HEADERS[1].1, 2)),
            },
        },
        ExpectedSwap {
            label: "person permits asCaller",
            pass: &person_pass,
            call_id: &person_call_id,
            authority: "caller",
            path: "permits/records",
            audience: support::PERSON_AUDIENCE,
            bearer_claim: "sub",
            bearer_subject: "citizen-a",
            service_role: None,
            max_lifetime_secs: 11,
            caller: ExpectedCaller::Person {
                subject: "citizen-a",
                sign_in: "citizen",
            },
        },
        ExpectedSwap {
            label: "person casework asService",
            pass: &person_pass,
            call_id: &person_call_id,
            authority: "service",
            path: "casework/tasks",
            audience: support::CASEWORK_AUDIENCE,
            bearer_claim: "client_id",
            bearer_subject: support::SERVICE_CLIENT,
            service_role: Some("lookup"),
            max_lifetime_secs: 11,
            caller: ExpectedCaller::Person {
                subject: "citizen-a",
                sign_in: "citizen",
            },
        },
    ];

    let mut emitted_txn_tokens = Vec::with_capacity(rows.len());
    for row in &rows {
        let label = row.label;
        let before = support::unix_now();
        let reply = swap_pass(&harness, row.pass, row.authority, row.path).await;
        let after = support::unix_now();
        assert_eq!(reply.status, StatusCode::OK, "{label}");
        assert!(
            reply
                .header(TRACEPARENT_HEADER)
                .is_some_and(|trace| trace.starts_with(&format!("00-{}-", row.call_id))),
            "{label}: traceparent mismatch"
        );
        assert_eq!(
            reply
                .headers
                .get_all(axum::http::header::AUTHORIZATION)
                .iter()
                .count(),
            1,
            "{label}: expected one authorization header"
        );
        let bearer = reply
            .header("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            .unwrap_or_else(|| panic!("{label}: missing bearer token"));
        let payload = bearer
            .split('.')
            .nth(1)
            .unwrap_or_else(|| panic!("{label}: missing JWT payload"));
        let jwt: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap_or_else(|_| panic!("{label}: invalid JWT payload encoding")),
        )
        .unwrap_or_else(|_| panic!("{label}: invalid JWT claims JSON"));
        assert!(
            jwt["aud"].as_str() == Some(row.audience),
            "{label}: bearer audience mismatch"
        );
        assert!(
            jwt[row.bearer_claim].as_str() == Some(row.bearer_subject),
            "{label}: bearer subject mismatch"
        );

        assert_signed_allow_context_headers(label, &reply.headers, ORDINARY_SWAP_UNRELATED_REMOVES);
        let txn_token = reply
            .headers
            .get(TXN_TOKEN_HEADER)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_else(|| panic!("{label}: {TXN_TOKEN_HEADER} must be ASCII"));
        let verified =
            verify_signed_swap_token(verifier, label, txn_token, row.audience, bearer, after);
        assert!(
            verified.issued_at >= before && verified.issued_at <= after,
            "{label}: iat outside swap window"
        );
        let lifetime = verified.expires_at - verified.issued_at;
        assert!(
            (1..=row.max_lifetime_secs).contains(&lifetime)
                && lifetime <= MAX_CALL_CONTEXT_LIFETIME_SECS,
            "{label}: unexpected txn-token lifetime ({lifetime}s)"
        );
        assert!(verified.call_id == row.call_id, "{label}: txn mismatch");
        assert!(
            verified.trust_domain == harness.public,
            "{label}: aud mismatch"
        );
        assert!(
            verified.audience == row.audience,
            "{label}: tctx.audience mismatch"
        );
        assert!(
            verified.acting_for.is_none(),
            "{label}: unexpected tctx.actingFor"
        );
        assert!(
            verified.service_role.as_deref() == row.service_role,
            "{label}: tctx.serviceRole mismatch"
        );

        let function = verified
            .function
            .as_ref()
            .unwrap_or_else(|| panic!("{label}: missing function claims"));
        assert!(function.service == "permits", "{label}: req_wl mismatch");
        assert!(function.function == "renew", "{label}: scope mismatch");
        assert!(
            function.declaration_digest == DECLARATION_DIGEST,
            "{label}: tctx.declarationDigest must carry full sha256: digest"
        );

        match row.caller {
            ExpectedCaller::Service {
                via,
                client,
                caller_role,
                run,
            } => {
                assert_eq!(
                    verified.caller_kind(),
                    CallContextCallerKind::Service,
                    "{label}"
                );
                assert_eq!(verified.via(), via, "{label}: via");
                assert!(
                    verified.person().is_none(),
                    "{label}: unexpected person subject"
                );
                let service = verified
                    .service()
                    .unwrap_or_else(|| panic!("{label}: missing service subject"));
                assert!(service.client == client, "{label}: service sub mismatch");
                assert!(
                    service.client != row.bearer_subject,
                    "{label}: service sub must be original caller, not service identity"
                );
                assert!(
                    service.caller_role.as_deref() == caller_role,
                    "{label}: rctx.callerRole mismatch"
                );
                match run {
                    Some((id, step, attempt)) => {
                        let actual = service
                            .run
                            .as_ref()
                            .unwrap_or_else(|| panic!("{label}: missing tctx.run"));
                        assert!(
                            actual.id == id && actual.step == step && actual.attempt == attempt,
                            "{label}: tctx.run mismatch"
                        );
                    }
                    None => assert!(service.run.is_none(), "{label}: unexpected tctx.run"),
                }
                assert!(
                    service.schedule.is_none(),
                    "{label}: unexpected tctx.schedule"
                );
                assert!(
                    service.webhook.is_none(),
                    "{label}: unexpected tctx.webhook"
                );
            }
            ExpectedCaller::Person { subject, sign_in } => {
                assert_eq!(
                    verified.caller_kind(),
                    CallContextCallerKind::Person,
                    "{label}"
                );
                assert_eq!(verified.via(), CallVia::Page, "{label}: via");
                assert!(
                    verified.service().is_none(),
                    "{label}: unexpected service subject"
                );
                let person = verified
                    .person()
                    .unwrap_or_else(|| panic!("{label}: missing person subject"));
                assert!(person.subject == subject, "{label}: person sub mismatch");
                assert!(person.sign_in == sign_in, "{label}: rctx.signIn mismatch");
                assert!(
                    person.sign_in_issuer == harness.issuer.origin(),
                    "{label}: rctx.signInIssuer mismatch"
                );
            }
        }
        emitted_txn_tokens.push(txn_token.to_owned());
    }
    assert!(
        emitted_txn_tokens[0] != emitted_txn_tokens[1],
        "distinct product swaps on one machine pass must sign distinct txn-tokens"
    );
    assert!(
        emitted_txn_tokens[3] != emitted_txn_tokens[4],
        "distinct product swaps on one person pass must sign distinct txn-tokens"
    );

    let audit = journal.text();
    let records: Vec<Value> = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit entry"))
        .filter(|entry| entry["phase"] == "response")
        .map(|entry| entry["record"].clone())
        .collect();

    type SwapAuditRow = (
        &'static str,
        &'static str,
        Option<&'static str>,
        &'static str,
    );
    let expected_swaps: [(&'static str, &str, &[SwapAuditRow]); 3] = [
        (
            "machine",
            &machine_call_id,
            &[
                ("service", "service", Some("lookup"), "breg"),
                ("service", "service", Some("lookup"), "casework"),
            ],
        ),
        (
            "coordinator",
            &coordinator_call_id,
            &[("service", "service", Some("lookup"), "breg")],
        ),
        (
            "person",
            &person_call_id,
            &[
                ("person", "caller", None, "breg"),
                ("person", "service", Some("lookup"), "casework"),
            ],
        ),
    ];
    for (label, call_id, expected_rows) in expected_swaps {
        let swaps: Vec<&Value> = records
            .iter()
            .filter(|record| record["action"] == "function-swap" && record["callId"] == call_id)
            .collect();
        assert_eq!(swaps.len(), expected_rows.len(), "{label}");
        for (record, (caller_kind, authority, service_role, module)) in
            swaps.iter().zip(expected_rows)
        {
            assert_eq!(record["callerKind"], *caller_kind, "{label}");
            assert_eq!(record["authority"], *authority, "{label}");
            assert_eq!(
                record.get("serviceRole").and_then(Value::as_str),
                *service_role,
                "{label}"
            );
            assert_eq!(record["module"], *module, "{label}");
            assert_eq!(record["outcome"], "ok", "{label}");
            assert!(record.get("callerRole").is_none(), "{label}");
        }
    }

    for secret in ["scheduler-client", "coordinator-client", "citizen-a"] {
        assert!(!audit.contains(secret), "audit leaked raw caller subject");
    }
    for token in &emitted_txn_tokens {
        assert!(!audit.contains(token.as_str()), "audit leaked txn-token");
    }
}

#[tokio::test]
async fn machine_door_refuses_a_caller_context_header() {
    support::captured_logs();
    let journal = AuditSink::default();
    let clock = TestClock::new();
    let harness = Harness::start_with(Options {
        functions: true,
        machine: true,
        audit_sink: Some(journal.clone()),
        clock: Some(clock.clone()),
        ..Options::default()
    })
    .await;
    let before_jwks = registry_session::clock::Clock::now(clock.as_ref());
    harness
        .issuer
        .advance_clock_on_next_jwks(clock.clone(), Duration::from_secs(1));

    let machine_token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    let coordinator_token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "coordinator-client", "renew"));
    let run_headers = [
        ("registry-run-id", "00000000-0000-4000-8000-000000000001"),
        ("registry-run-step", "review"),
        ("registry-run-attempt", "2"),
        ("registry-run-timeout", "5000"),
    ];

    let callers = [
        ("machine", machine_token.as_str(), &[][..]),
        ("coordinator", coordinator_token.as_str(), &run_headers[..]),
    ];
    let canaries: Vec<(&str, String)> = registry_session::wire::CALL_CONTEXT_HEADERS
        .into_iter()
        .map(|name| {
            (
                name,
                format!("machine-context-canary-{}", support::random(16)),
            )
        })
        .collect();

    for (caller_label, token, base_headers) in callers {
        for (header_name, canary) in &canaries {
            for (value_kind, header_value) in [("non-empty", canary.as_str()), ("empty", "")] {
                let mut headers = base_headers.to_vec();
                headers.push((*header_name, header_value));
                let answer = call(&harness, "renew", token, &headers).await;
                assert_eq!(
                    answer.status,
                    StatusCode::UNAUTHORIZED,
                    "{caller_label} {header_name} ({value_kind})"
                );
                assert_refused(&answer);
                assert!(
                    answer.header("registry-call-id").is_none(),
                    "{caller_label} {header_name} ({value_kind})"
                );
                assert_eq!(
                    answer.header("cache-control"),
                    Some("no-store"),
                    "{caller_label} {header_name} ({value_kind})"
                );
                if !header_value.is_empty() {
                    assert!(
                        !answer.body.contains(header_value),
                        "response body leaked {caller_label} {header_name}"
                    );
                }
            }
        }
    }

    // Refusals happen before JWKS/bearer verification, pass issuance, or admission journaling.
    assert_eq!(
        registry_session::clock::Clock::now(clock.as_ref()),
        before_jwks,
        "refused machine/coordinator calls must not trigger JWKS verification"
    );
    assert!(!journal.text().contains("function-admit"));
    assert!(!journal.text().contains("function-end"));
    assert_eq!(harness.issuer.service_calls(), 0);
    assert_eq!(harness.issuer.token_calls(), 0);
    assert_eq!(harness.issuer.refresh_calls(), 0);

    let logs = support::captured_logs();
    let audit_before_controls = journal.text();
    for (header_name, canary) in &canaries {
        assert!(
            !logs.contains(canary.as_str()),
            "logs leaked caller context header {header_name}"
        );
        assert!(
            !audit_before_controls.contains(canary.as_str()),
            "audit leaked caller context header {header_name}"
        );
    }

    // Control calls without those headers succeed for both ordinary machine and Coordinator callers.
    let machine_ok = call(&harness, "renew", &machine_token, &[]).await;
    assert_eq!(machine_ok.status, StatusCode::OK);
    assert!(machine_ok.header("registry-call-pass").is_some());
    assert!(machine_ok.header("registry-call-id").is_some());
    assert_eq!(
        registry_session::clock::Clock::now(clock.as_ref()),
        before_jwks + Duration::from_secs(1),
        "control call must trigger the armed JWKS hook"
    );

    let coordinator_ok = call(&harness, "renew", &coordinator_token, &run_headers).await;
    assert_eq!(coordinator_ok.status, StatusCode::OK);
    assert!(coordinator_ok.header("registry-call-pass").is_some());
    assert!(coordinator_ok.header("registry-call-id").is_some());
    assert_eq!(
        coordinator_ok.header("registry-call-run-id"),
        Some(run_headers[0].1)
    );

    harness.calls.end_all(Duration::from_secs(5)).await;
    let response_actions: Vec<String> = journal
        .text()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit entry"))
        .filter(|entry| entry["phase"] == "response")
        .filter_map(|entry| entry["record"]["action"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(
        response_actions
            .iter()
            .filter(|action| action.as_str() == "function-admit")
            .count(),
        2
    );
    assert_eq!(
        response_actions
            .iter()
            .filter(|action| action.as_str() == "function-end")
            .count(),
        2
    );
}

fn assert_allow_context_headers(
    label: &str,
    headers: &axum::http::HeaderMap,
    expected_set: &[&str],
    expected_unrelated_removed: &[&str],
) {
    for name in CALL_CONTEXT_HEADERS {
        let want = usize::from(expected_set.contains(&name));
        assert_eq!(
            headers.get_all(name).iter().count(),
            want,
            "{label}: expected {want} {name} header(s)"
        );
    }
    assert_eq!(
        headers
            .get_all("x-envoy-auth-headers-to-remove")
            .iter()
            .count(),
        1,
        "{label}: expected one x-envoy-auth-headers-to-remove header"
    );
    let raw_removed = headers
        .get("x-envoy-auth-headers-to-remove")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_else(|| panic!("{label}: x-envoy-auth-headers-to-remove must be ASCII"));
    let mut actual: Vec<&str> = raw_removed.split(',').collect();
    actual.sort_unstable();
    let mut expected: Vec<&str> = expected_unrelated_removed
        .iter()
        .copied()
        .chain(
            CALL_CONTEXT_HEADERS
                .into_iter()
                .filter(|name| !expected_set.contains(name)),
        )
        .collect();
    expected.sort_unstable();
    debug_assert!(expected.windows(2).all(|pair| pair[0] != pair[1]));
    assert!(
        actual == expected,
        "{label}: removal list mismatch (expected {} names, got {}, missing {:?})",
        expected.len(),
        actual.len(),
        expected
            .iter()
            .copied()
            .filter(|name| !actual.contains(name))
            .collect::<Vec<_>>()
    );
}

fn assert_signed_allow_context_headers(
    label: &str,
    headers: &axum::http::HeaderMap,
    expected_unrelated_removed: &[&str],
) {
    assert_allow_context_headers(
        label,
        headers,
        &[TXN_TOKEN_HEADER],
        expected_unrelated_removed,
    );
}

const MACHINE_ADMISSION_UNRELATED_REMOVES: &[&str] = &[
    "authorization",
    "cookie",
    "registry-run-id",
    "registry-run-step",
    "registry-run-attempt",
    "registry-run-timeout",
];
const ORDINARY_SWAP_UNRELATED_REMOVES: &[&str] = &[
    "cookie",
    "registry-function-authority",
    "registry-declaration-digest",
    "registry-bundle-digest",
];
const MACHINE_ALLOWED_UPSTREAM_HEADERS: [&str; 8] = [
    CALL_HEADERS[0],
    CALL_HEADERS[1],
    CALL_HEADERS[2],
    CALL_HEADERS[3],
    CALL_HEADERS[4],
    CALL_RUN_HEADERS[0],
    CALL_RUN_HEADERS[1],
    CALL_RUN_HEADERS[2],
];
const PASS_ALLOWED_UPSTREAM_HEADERS: [&str; 4] = [
    "authorization",
    TRACEPARENT_HEADER,
    CALL_CONTEXT_UPSTREAM_HEADERS[0],
    CALL_CONTEXT_UPSTREAM_HEADERS[1],
];

struct AllowCase {
    label: &'static str,
    headers: axum::http::HeaderMap,
    expected_set: &'static [&'static str],
    expected_unrelated_removed: &'static [&'static str],
    allowed_upstream_headers: &'static [&'static str],
    inbound_bearer: String,
    expected_audience: Option<&'static str>,
    observed_at: i64,
}

fn apply_envoy_upstream_headers(
    mut upstream: axum::http::HeaderMap,
    allow_headers: &axum::http::HeaderMap,
    allowed_upstream_headers: &[&'static str],
) -> axum::http::HeaderMap {
    // Envoy applies allowed_upstream_headers (overwriting, never appending)
    // first, then removes names listed in x-envoy-auth-headers-to-remove.
    for name in allowed_upstream_headers {
        let mut values = allow_headers.get_all(*name).iter();
        if let Some(first) = values.next() {
            let header_name = axum::http::HeaderName::from_static(name);
            upstream.remove(&header_name);
            upstream.append(header_name.clone(), first.clone());
            for extra in values {
                upstream.append(header_name.clone(), extra.clone());
            }
        }
    }
    let removed = allow_headers
        .get("x-envoy-auth-headers-to-remove")
        .and_then(|value| value.to_str().ok())
        .expect("removal header checked above");
    for name in removed.split(',') {
        upstream.remove(name);
    }
    upstream
}

// Unit tests in `check.rs` and `pass_door.rs` cover pages, modules, page/public
// function admissions, person caller swaps, and public pass swaps; this helper
// covers machine/Coordinator admissions and real `asService` swaps.
async fn collect_machine_and_service_swap_allows() -> (CallContextVerifier, Vec<AllowCase>) {
    let harness = machine_with_service_identity(None).await;
    let verifier = harness
        .call_context_verifier
        .clone()
        .expect("functions harness exposes call context verifier");
    let machine_token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "scheduler-client", "renew"));
    let machine_admit = call(&harness, "renew", &machine_token, &[]).await;
    let machine_admit_at = support::unix_now();
    let coordinator_token = harness
        .issuer
        .machine_jwt("at+jwt", claims(&harness, "coordinator-client", "renew"));
    let coordinator_admit = call(&harness, "renew", &coordinator_token, &RUN_HEADERS).await;
    let coordinator_admit_at = support::unix_now();
    let person_admit = admit_person_renew(&harness, "citizen-allow").await;
    assert_eq!(person_admit.status, StatusCode::OK);
    assert_admission_has_no_context_or_bearer("person admission", &person_admit.headers);

    let pass = |reply: &Page| reply.header("registry-call-pass").expect("pass").to_owned();
    let machine_pass = pass(&machine_admit);
    let coordinator_pass = pass(&coordinator_admit);
    let person_pass = pass(&person_admit);
    let machine_swap = swap_pass(&harness, &machine_pass, "service", "permits/records").await;
    let machine_swap_at = support::unix_now();
    let coordinator_swap =
        swap_pass(&harness, &coordinator_pass, "service", "permits/records").await;
    let coordinator_swap_at = support::unix_now();
    let person_service_swap = swap_pass(&harness, &person_pass, "service", "casework/tasks").await;
    let person_swap_at = support::unix_now();

    let cases = [
        (
            "machine admission",
            machine_admit,
            &[][..],
            MACHINE_ADMISSION_UNRELATED_REMOVES,
            MACHINE_ALLOWED_UPSTREAM_HEADERS.as_slice(),
            machine_token,
            None,
            machine_admit_at,
        ),
        (
            "coordinator admission",
            coordinator_admit,
            &[][..],
            MACHINE_ADMISSION_UNRELATED_REMOVES,
            MACHINE_ALLOWED_UPSTREAM_HEADERS.as_slice(),
            coordinator_token,
            None,
            coordinator_admit_at,
        ),
        (
            "machine signed service swap",
            machine_swap,
            &[TXN_TOKEN_HEADER][..],
            ORDINARY_SWAP_UNRELATED_REMOVES,
            PASS_ALLOWED_UPSTREAM_HEADERS.as_slice(),
            machine_pass,
            Some(support::PERSON_AUDIENCE),
            machine_swap_at,
        ),
        (
            "coordinator signed service swap",
            coordinator_swap,
            &[TXN_TOKEN_HEADER][..],
            ORDINARY_SWAP_UNRELATED_REMOVES,
            PASS_ALLOWED_UPSTREAM_HEADERS.as_slice(),
            coordinator_pass,
            Some(support::PERSON_AUDIENCE),
            coordinator_swap_at,
        ),
        (
            "person signed service swap",
            person_service_swap,
            &[TXN_TOKEN_HEADER][..],
            ORDINARY_SWAP_UNRELATED_REMOVES,
            PASS_ALLOWED_UPSTREAM_HEADERS.as_slice(),
            person_pass,
            Some(support::CASEWORK_AUDIENCE),
            person_swap_at,
        ),
    ]
    .into_iter()
    .map(
        |(
            label,
            reply,
            expected_set,
            expected_unrelated_removed,
            allowed_upstream_headers,
            inbound_bearer,
            expected_audience,
            observed_at,
        )| {
            assert_eq!(reply.status, StatusCode::OK, "{label}");
            assert_eq!(
                reply
                    .headers
                    .get_all(axum::http::header::AUTHORIZATION)
                    .iter()
                    .count(),
                usize::from(expected_audience.is_some()),
                "{label}"
            );
            assert_eq!(
                reply.headers.get_all(TRACEPARENT_HEADER).iter().count(),
                1,
                "{label}"
            );
            AllowCase {
                label,
                headers: reply.headers,
                expected_set,
                expected_unrelated_removed,
                allowed_upstream_headers,
                inbound_bearer,
                expected_audience,
                observed_at,
            }
        },
    )
    .collect();
    (verifier, cases)
}

#[tokio::test]
async fn every_allow_sets_or_removes_each_context_header_never_both() {
    let (_, cases) = collect_machine_and_service_swap_allows().await;
    for case in cases {
        assert_allow_context_headers(
            case.label,
            &case.headers,
            case.expected_set,
            case.expected_unrelated_removed,
        );
    }
}

#[tokio::test]
async fn caller_sent_context_header_without_refusal_never_reaches_upstream() {
    // Requests omit CALL_CONTEXT_HEADERS (modeling a hand-written gateway that
    // failed to forward them to the doors), so each door allows and the gateway
    // applies overwrite-then-remove; no injected caller header (even duplicated)
    // or unchecked bearer may survive to upstream.
    let (verifier, cases) = collect_machine_and_service_swap_allows().await;
    let injected_a = axum::http::HeaderValue::from_static("caller-sent-1");
    let injected_b = axum::http::HeaderValue::from_static("caller-sent-2");
    for case in cases {
        assert_allow_context_headers(
            case.label,
            &case.headers,
            case.expected_set,
            case.expected_unrelated_removed,
        );
        let inbound_auth =
            axum::http::HeaderValue::from_str(&format!("Bearer {}", case.inbound_bearer))
                .expect("bearer header value");
        let injected_auth = axum::http::HeaderValue::from_static("Bearer caller-sent-duplicate");
        let mut upstream = axum::http::HeaderMap::new();
        upstream.append(axum::http::header::AUTHORIZATION, inbound_auth.clone());
        upstream.append(axum::http::header::AUTHORIZATION, injected_auth.clone());
        for name in CALL_CONTEXT_HEADERS {
            let header_name = axum::http::HeaderName::from_static(name);
            upstream.append(header_name.clone(), injected_a.clone());
            upstream.append(header_name, injected_b.clone());
        }

        let upstream =
            apply_envoy_upstream_headers(upstream, &case.headers, case.allowed_upstream_headers);

        for name in CALL_CONTEXT_HEADERS {
            let surviving: Vec<&axum::http::HeaderValue> = upstream.get_all(name).iter().collect();
            if case.expected_set.contains(&name) {
                assert_eq!(
                    surviving.len(),
                    1,
                    "{}: expected one overwritten {name} header upstream",
                    case.label
                );
                let expected_value = case
                    .headers
                    .get(name)
                    .unwrap_or_else(|| panic!("{}: allow missing {name}", case.label));
                assert!(
                    surviving[0] == expected_value,
                    "{}: upstream {name} did not match Session value",
                    case.label
                );
                assert!(
                    surviving[0] != injected_a && surviving[0] != injected_b,
                    "{}: injected {name} survived upstream",
                    case.label
                );
            } else {
                assert_eq!(
                    surviving.len(),
                    0,
                    "{}: unseen caller-sent {name} reached upstream",
                    case.label
                );
            }
        }

        let auth_values: Vec<&axum::http::HeaderValue> = upstream
            .get_all(axum::http::header::AUTHORIZATION)
            .iter()
            .collect();
        if let Some(expected_audience) = case.expected_audience {
            assert_eq!(
                auth_values.len(),
                1,
                "{}: expected one swapped authorization header upstream",
                case.label
            );
            let expected_auth = case
                .headers
                .get(axum::http::header::AUTHORIZATION)
                .unwrap_or_else(|| panic!("{}: swap allow missing authorization", case.label));
            assert!(
                auth_values[0] == expected_auth,
                "{}: upstream authorization did not match swapped bearer",
                case.label
            );
            assert!(
                auth_values[0] != inbound_auth && auth_values[0] != injected_auth,
                "{}: inbound bearer survived swap upstream",
                case.label
            );
            let upstream_bearer = auth_values[0]
                .to_str()
                .ok()
                .and_then(|value| value.strip_prefix("Bearer "))
                .unwrap_or_else(|| panic!("{}: invalid upstream authorization", case.label));
            let upstream_txn_token = upstream
                .get(TXN_TOKEN_HEADER)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_else(|| panic!("{}: missing upstream {TXN_TOKEN_HEADER}", case.label));
            let verified = verify_signed_swap_token(
                &verifier,
                case.label,
                upstream_txn_token,
                expected_audience,
                upstream_bearer,
                case.observed_at,
            );
            assert!(
                verified.acting_for.is_none(),
                "{}: unexpected tctx.actingFor upstream",
                case.label
            );
        } else {
            assert_eq!(
                auth_values.len(),
                0,
                "{}: real caller bearer reached upstream on admission",
                case.label
            );
            assert_eq!(
                upstream.get_all(TXN_TOKEN_HEADER).iter().count(),
                0,
                "{}: admission must not forward {TXN_TOKEN_HEADER}",
                case.label
            );
        }
    }
}

#[tokio::test]
async fn machine_and_coordinator_admissions_keep_client_id_out_of_journal_entries() {
    let journal = AuditSink::default();
    let harness = machine_with_service_identity(Some(journal.clone())).await;

    let cases = [
        ("machineNamed", "renew", "scheduler-client", &[][..], true),
        (
            "machineDefault",
            "preview",
            "permits-functions-caller",
            &[][..],
            false,
        ),
        (
            "coordinator",
            "renew",
            "coordinator-client",
            &RUN_HEADERS[..],
            true,
        ),
    ];

    let mut admitted = Vec::with_capacity(cases.len());
    for (variant, function, raw_client, headers, should_swap) in cases {
        let token = harness
            .issuer
            .machine_jwt("at+jwt", claims(&harness, raw_client, function));
        let reply = call(&harness, function, &token, headers).await;
        assert_eq!(reply.status, StatusCode::OK, "{variant}");
        assert_caller_golden(&reply, variant);
        let call_id = reply
            .header("registry-call-id")
            .expect("call id")
            .to_owned();
        if should_swap {
            let pass = reply.header("registry-call-pass").expect("pass");
            let swapped = swap_pass(&harness, pass, "service", "permits/records").await;
            assert_eq!(swapped.status, StatusCode::OK, "{variant}");
        }
        admitted.push((variant, raw_client, call_id, should_swap));
    }

    harness.calls.end_all(Duration::from_secs(5)).await;
    let raw_audit = journal.text();
    for (_, raw_client, _, _) in &admitted {
        assert!(
            !raw_audit.contains(*raw_client),
            "journal leaked raw client id"
        );
    }

    let entries: Vec<Value> = raw_audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit json"))
        .collect();
    let mut distinct = std::collections::HashSet::new();
    for (label, _, call_id, swapped) in &admitted {
        let actions: &[&str] = if *swapped {
            &["function-admit", "function-swap", "function-end"]
        } else {
            &["function-admit", "function-end"]
        };
        let mut pseudonym: Option<String> = None;
        for action in actions {
            let matching: Vec<&Value> = entries
                .iter()
                .filter(|e| {
                    e["record"]["action"] == *action
                        && e["record"]["callId"].as_str() == Some(call_id.as_str())
                })
                .collect();
            assert_eq!(matching.len(), 2, "{label}: {action} request/response pair");
            for entry in matching {
                let record = entry["record"].as_object().expect("record object");
                assert!(
                    !record.contains_key("clientId") && !record.contains_key("client_id"),
                    "{label}: {action} emitted raw client id key"
                );
                let current = record["clientPseudonym"].as_str().expect("clientPseudonym");
                assert!(
                    current.starts_with("hmac-sha256:"),
                    "{label}: {action} not keyed"
                );
                let expected = pseudonym.get_or_insert_with(|| current.to_owned());
                assert!(
                    expected == current,
                    "{label}: {action} clientPseudonym drifted"
                );
            }
        }
        assert!(
            distinct.insert(pseudonym.expect("call pseudonym")),
            "{label}: distinct clients must map to distinct keyed pseudonyms"
        );
    }
}
