// SPDX-License-Identifier: Apache-2.0

mod support;

use axum::http::StatusCode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use std::time::Duration;
use support::{page, AuditSink, Harness, Options, Page, TestClock, CITIZEN_CLIENT};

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
