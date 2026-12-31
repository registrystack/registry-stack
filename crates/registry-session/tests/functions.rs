// SPDX-License-Identifier: Apache-2.0
//! A service function's call over the running service's listeners: the check
//! listener gives a page's call a pass, the pass listener swaps it for the
//! person's token while the session lives, and each listener serves only its
//! own door.

mod support;

use axum::http::StatusCode;
use std::time::Duration;

use support::{
    acting_for_json, assert_acting_for_mutation_ok, assert_journal_field, assert_journal_pair,
    assert_journal_redacted, audience_of, fixture_audit_hasher, journal_reference,
    parse_journal_lines, AuditSink, ExpectedJournalPair, Harness, Options, Page, TestClock,
    ACTING_FOR_CLASS, ACTING_FOR_PATH, PERSON_AUDIENCE, PRINCIPAL_CLASS,
};

async fn service_started(sink: &AuditSink) -> Harness {
    service_started_with_rate(sink, false).await
}

async fn service_started_with_rate(sink: &AuditSink, bounded: bool) -> Harness {
    service_started_with(sink, bounded, |text| text).await
}

async fn service_started_with(
    sink: &AuditSink,
    bounded: bool,
    edit: impl Fn(String) -> String + Send + Sync + 'static,
) -> Harness {
    Harness::start_with(Options {
        audit_sink: Some(sink.clone()),
        functions: true,
        machine: bounded,
        service_identity: true,
        edit: Box::new(move |text| {
            let service_id = "functions:\n  serviceId: permits\n";
            assert!(text.contains(service_id), "fixture must declare functions.serviceId");
            let text = text.replace(
                service_id,
                "functions:\n  serviceId: permits\n  serviceIdentities:\n    - {role: lookup, clientId: permits-functions-lookup, signingKeyRef: secret:file/lookup-key}\n",
            ).replacen(
                "      callers:\n",
                "      asService:\n        role: lookup\n        products: [{product: permits, module: breg}, {product: casework, module: casework}]\n      callers:\n",
                1,
            );
            let text = edit(text);
            if bounded {
                let bounded_text = text.replace("  serviceId: permits\n", "  serviceId: permits\n  serviceCallsPerPerson: {requestsPerMinute: 1, burst: 1}\n");
                assert_ne!(bounded_text, text, "serviceCallsPerPerson must be inserted");
                bounded_text
            } else {
                text
            }
        }),
        ..Options::default()
    })
    .await
}

#[tokio::test]
async fn a_page_grants_only_the_roles_of_its_external_sign_in_or_a_verified_native_permission() {
    use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
    use registry_platform_oidc::call_context::{
        CallContextValidationError, CallContextVerificationError, VerifiedCallContextSubject,
    };
    use support::{external_kind, FLOW_AUDIENCE, SERVICE_CLIENT, STAFF_CLIENT};

    for (setting, expected, admitted) in [
        (
            "    roles: [reader, claimant]\n",
            vec!["claimant", "reader"],
            true,
        ),
        ("    roles: [reader]\n", vec!["reader"], false),
        ("", vec![], false),
    ] {
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
        let h = Harness::start_with_issuer(
            Options { functions: true, service_identity: true, edit: Box::new(|text| {
                assert!(text.contains("          roles: []"));
                text.replace("          roles: []", "          roles: [claimant]")
            }), ..Options::default() },
            |issuer, secrets, text| {
                let (_, text) = external_kind(issuer, secrets, &text, STAFF_CLIENT, &key);
                let text = text.replace("    identityProvider:\n", &format!("{setting}    identityProvider:\n"))
                    .replace("scopes: [registry:read]", "scopes: [registry:read, permits:claim]")
                    .replace("modules:\n", &format!("modules:\n  - id: flow\n    product: flow\n    prefix: /api/flow/\n    audience: {FLOW_AUDIENCE}\n    signIns: [staff]\n    pageCalls:\n      clientId: {SERVICE_CLIENT}\n      signingKeyRef: secret:file/lookup-key\n      scopes: [flow:start, flow:read-own, flow:read-result]\n"));
                format!("{text}personRoles:\n  claimant: {{audience: {PERSON_AUDIENCE}, scope: permits:claim}}\n")
            },
        ).await;
        h.issuer.set_access_lifetime(300);
        h.issuer
            .set_person_scope("resident", PERSON_AUDIENCE, "openid");
        let resident = h.sign_in("/apply/", "resident").await;
        let denied = h.function_call(&resident.cookie).await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN);
        assert!(denied.header("registry-call-pass").is_none());
        let signed = h.sign_in("/staff/", "national-id").await;
        let answer = h.function_call(&signed.cookie).await;
        assert_eq!(
            answer.status,
            if admitted {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            }
        );
        assert_eq!(answer.header("registry-call-pass").is_some(), admitted);
        let page = h
            .check("GET", "/api/flow/v1/runs", Some(&signed.cookie))
            .await;
        assert_eq!(page.status, StatusCode::OK);
        let bearer = page
            .header("authorization")
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        let verifier = h.call_context_verifier.as_ref().unwrap();
        let context = page.header("txn-token").unwrap();
        let now = support::unix_now();
        assert_eq!(
            verifier
                .verify_token_at(context, FLOW_AUDIENCE, bearer, now)
                .unwrap_err(),
            CallContextVerificationError::InvalidClaims(
                CallContextValidationError::DisallowedClaim("rctx.personRoles")
            )
        );
        let verified = verifier
            .clone()
            .accept_direct_page_with_roles()
            .verify_token_at(context, FLOW_AUDIENCE, bearer, now)
            .expect("signed for this external person");
        let VerifiedCallContextSubject::Person(subject) = verified.subject else {
            panic!("expected a person")
        };
        assert_eq!(subject.person_roles.unwrap(), expected);
        assert_eq!(subject.sign_in_external, Some(true));
        h.stop().await;
    }
}

#[tokio::test]
async fn a_resident_on_the_staff_page_gets_no_pass_for_an_officer_function() {
    let sink = AuditSink::default();
    let h = service_started_with(&sink, false, |text| {
        let text = text.replace("signIns: [citizen, staff]", "signIns: [staff]").replace("roles: []", "roles: [officer]")
            .replace("registry:read, casework:work", "registry:read, casework:work, permits:approve");
        format!("{text}personRoles:\n  officer: {{audience: {PERSON_AUDIENCE}, scope: permits:approve}}\n")
    }).await;
    h.issuer.set_access_lifetime(300);
    h.issuer
        .set_person_scope("resident", PERSON_AUDIENCE, "openid");
    h.issuer
        .set_person_scope("officer", PERSON_AUDIENCE, "openid permits:approve");
    let resident = h.sign_in("/staff/", "resident").await;
    let officer = h.sign_in("/staff/", "officer").await;
    let refused = h.function_call(&resident.cookie).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.body.contains("session.refused"));
    assert!(refused.header("registry-call-pass").is_none());
    assert!(sink
        .text()
        .lines()
        .any(|line| line.contains("\"action\":\"function-admit\"")
            && line.contains("\"outcome\":\"refused\"")));
    assert_eq!(h.issuer.service_calls(), 0);
    let allowed = h.function_call(&officer.cookie).await;
    assert_eq!(allowed.status, StatusCode::OK);
    let pass = allowed.header("registry-call-pass").expect("officer pass");
    assert_eq!(
        h.service_swap(pass, "permits/records").await.status,
        StatusCode::OK
    );
    h.stop().await;
}

#[tokio::test]
async fn a_clerk_and_a_manager_on_one_page_receive_passes_only_for_their_own_roles() {
    for (roles, allow_manager) in [("clerk, manager", true), ("clerk", false)] {
        let sink = AuditSink::default();
        let h = service_started_with(&sink, false, move |text| {
            let text = text
                .replace("signIns: [citizen, staff]", "signIns: [staff]")
                .replace("roles: []", &format!("roles: [{roles}]"))
                .replace("registry:read, casework:work",
                    "registry:read, casework:work, records:approve, flow:role:clerk");
            format!("{text}personRoles:\n  clerk: {{audience: {PERSON_AUDIENCE}, scope: flow:role:clerk}}\n  manager: {{audience: {PERSON_AUDIENCE}, scope: records:approve}}\n")
        }).await;
        h.issuer.set_access_lifetime(300);
        for (person, scopes, admitted) in [
            ("clerk", "openid registry:read flow:role:clerk", true),
            (
                "manager",
                "openid registry:read records:approve",
                allow_manager,
            ),
            ("resident", "openid", false),
        ] {
            h.issuer.set_person_scope(person, PERSON_AUDIENCE, scopes);
            let session = h.sign_in("/staff/", person).await;
            let response = h.function_call(&session.cookie).await;
            if admitted {
                assert_eq!(response.status, StatusCode::OK, "{person}, roles {roles}");
                assert!(response.header("registry-call-pass").is_some());
            } else {
                assert_eq!(
                    response.status,
                    StatusCode::FORBIDDEN,
                    "{person}, roles {roles}"
                );
                assert!(response.body.contains("session.refused"));
                assert!(response.header("registry-call-pass").is_none());
            }
        }
        h.stop().await;
    }
}

async fn started(sink: &AuditSink) -> Harness {
    Harness::start_with(Options {
        audit_sink: Some(sink.clone()),
        functions: true,
        ..Options::default()
    })
    .await
}

impl Harness {
    async fn service_swap(&self, pass: &str, path: &str) -> Page {
        let base = self.pass.as_deref().expect("a pass listener");
        support::page(
            self.http
                .get(format!("{base}/pass/products/{path}"))
                .header("authorization", format!("Bearer {pass}"))
                .header("registry-function-authority", "service")
                .header("registry-declaration-digest", "d".repeat(64))
                .send()
                .await
                .expect("swap answer"),
        )
        .await
    }

    /// What the gateway's call to the check listener gets back for a page's
    /// call to the `renew` function.
    async fn function_call(&self, cookie: &str) -> Page {
        let response = self
            .http
            .post(format!("{}/check/api/functions/renew", self.check))
            .header("cookie", cookie)
            .header("registry-client", "page")
            .header("origin", &self.public)
            .send()
            .await
            .expect("response");
        support::page(response).await
    }

    /// What the internal listener's call to the pass listener gets back. A
    /// call with a pass acts as the caller, as the binding sends it.
    async fn door(&self, method: &str, path: &str, pass: Option<&str>) -> Page {
        let base = self.pass.as_deref().expect("a pass listener");
        let mut request = self.http.request(
            reqwest::Method::from_bytes(method.as_bytes()).expect("method"),
            format!("{base}{path}"),
        );
        if let Some(pass) = pass {
            request = request
                .header("authorization", format!("Bearer {pass}"))
                .header("registry-function-authority", "caller")
                .header(
                    "registry-declaration-digest",
                    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                );
        }
        support::page(request.send().await.expect("response")).await
    }
}

fn bearer(page: &Page) -> &str {
    page.header("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .expect("a bearer")
}

#[tokio::test]
async fn a_public_get_needs_no_client_marker_and_reaches_only_its_service_identity() {
    let sink = AuditSink::default();
    let harness = service_started_with(&sink, false, |text| {
        text.replace(
            "      asService:\n        role: lookup\n        products: [{product: permits, module: breg}, {product: casework, module: casework}]\n",
            "",
        )
        .replace(
            "  entries:\n",
            "  entries:\n    browse:\n      prefix: /api/functions/browse\n      callers: {public: {}}\n      asService: {role: lookup, products: [{product: permits, module: breg}]}\n",
        )
    }).await;
    let url = format!("{}/check/api/functions/browse", harness.check);
    let response = harness.http.get(&url).send().await.expect("public GET");
    let answer = support::page(response).await;
    assert_eq!(answer.status, StatusCode::OK);
    let pass = answer.header("registry-call-pass").expect("public pass");
    assert_eq!(answer.header("authorization"), None);
    assert_eq!(
        answer.header("registry-call-caller"),
        Some("eyJraW5kIjoicHVibGljIiwidmlhIjoicHVibGljIn0")
    );
    let caller_swap = harness
        .door("GET", "/pass/products/permits/v1/records", Some(pass))
        .await;
    assert_eq!(caller_swap.status, StatusCode::FORBIDDEN);
    let unrelated = harness.service_swap(pass, "casework/v1/records").await;
    assert_eq!(unrelated.status, StatusCode::FORBIDDEN);
    let service_swap = harness.service_swap(pass, "permits/v1/records").await;
    assert_eq!(service_swap.status, StatusCode::OK);
    assert_eq!(audience_of(bearer(&service_swap)), PERSON_AUDIENCE);
    assert_eq!(service_swap.header("registry-public-pass"), Some("true"));
    assert_eq!(service_swap.header("traceparent"), None);
    for (header, value) in [
        ("origin", "https://other.example"),
        ("sec-fetch-site", "cross-site"),
        ("registry-client", "machine"),
    ] {
        let refused = harness
            .http
            .get(&url)
            .header(header, value)
            .send()
            .await
            .expect("refusal");
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        assert!(!refused.headers().contains_key("registry-call-pass"));
    }
}

#[tokio::test]
async fn an_expired_page_function_session_returns_a_problem_without_redirecting() {
    let clock = TestClock::new();
    let harness = Harness::start_with(Options {
        functions: true,
        clock: Some(clock.clone()),
        ..Options::default()
    })
    .await;
    let person = harness.sign_in("/apply/", "citizen").await;
    clock.advance(Duration::from_secs(86_400));
    let answer = harness.function_call(&person.cookie).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        answer.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(answer.header("location"), None);
    assert_eq!(answer.header("registry-call-pass"), None);
    let problem: serde_json::Value = serde_json::from_str(&answer.body).expect("Session problem");
    assert_eq!(problem["code"], "session.expired");
}

#[tokio::test]
async fn page_admission_uses_the_time_left_after_audit() {
    for (spent, remaining) in [(300, Some("700")), (1000, None)] {
        let journal = AuditSink::default();
        let clock = TestClock::new();
        let harness = Harness::start_with(Options {
            functions: true,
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
        let person = harness.sign_in("/apply/", "citizen").await;
        journal.advance_clock_on_next_write(clock, Duration::from_millis(spent));
        let call = harness.function_call(&person.cookie).await;
        let call_id = call.header("registry-call-id").expect("call id");
        assert_eq!(call.header("registry-call-timeout"), remaining);
        if remaining.is_some() {
            assert_eq!(call.status, StatusCode::OK);
            assert!(call.header("registry-call-pass").is_some());
        } else {
            assert_eq!(call.status, StatusCode::FAILED_DEPENDENCY);
            assert_eq!(call.header("registry-session-status"), Some("504"));
            assert_eq!(call.header("registry-call-pass"), None);
            journal
                .wait_for(|audit| {
                    audit.lines().any(|line| {
                        let entry: serde_json::Value = serde_json::from_str(line).unwrap();
                        entry["phase"] == "response"
                            && entry["record"]["action"] == "function-end"
                            && entry["record"]["callId"] == call_id
                            && entry["record"]["ended"] == "deadline"
                    })
                })
                .await;
        }
    }
}

#[tokio::test]
async fn a_pass_expiring_during_audit_withholds_the_product_credential() {
    let journal = AuditSink::default();
    let clock = TestClock::new();
    let harness = Harness::start_with(Options {
        functions: true,
        audit_sink: Some(journal.clone()),
        clock: Some(clock.clone()),
        ..Options::default()
    })
    .await;
    let citizen = harness.sign_in("/apply/", "citizen").await;
    let admitted = harness.function_call(&citizen.cookie).await;
    let pass = admitted.header("registry-call-pass").expect("pass");
    let budget: u64 = admitted
        .header("registry-call-timeout")
        .unwrap()
        .parse()
        .unwrap();
    journal.advance_clock_on_next_write(clock, Duration::from_millis(budget));
    let swap = harness
        .door("GET", "/pass/products/permits/records", Some(pass))
        .await;
    assert_eq!(swap.status, StatusCode::FORBIDDEN);
    assert!(swap.body.contains("session.call-ended"));
    assert_eq!(swap.header("authorization"), None);
    journal.assert_withheld("function-swap", "call-ended");
}

#[tokio::test]
async fn a_pass_released_during_audit_withholds_the_service_credential() {
    let journal = AuditSink::default();
    let harness = service_started(&journal).await;
    let citizen = harness.sign_in("/apply/", "citizen").await;
    let admitted = harness.function_call(&citizen.cookie).await;
    let pass = admitted.header("registry-call-pass").expect("pass");
    let path = "permits/records";
    assert_eq!(
        harness.service_swap(pass, path).await.status,
        StatusCode::OK
    );
    journal
        .wait_for(|audit| {
            audit.lines().any(|line| {
                let entry: serde_json::Value = serde_json::from_str(line).unwrap();
                entry["phase"] == "response" && entry["record"]["action"] == "service-token"
            })
        })
        .await;
    let runtime = tokio::runtime::Handle::current();
    let http = harness.http.clone();
    let base = harness.pass.as_deref().unwrap();
    let endpoint = format!("{base}/pass/registry-call-pass");
    let released = pass.to_owned();
    journal.on_next_write(move || {
        runtime.block_on(async {
            let answer = http
                .delete(endpoint)
                .bearer_auth(released)
                .send()
                .await
                .unwrap();
            assert_eq!(answer.status(), StatusCode::NO_CONTENT);
        });
    });
    let swap = harness.service_swap(pass, path).await;
    assert_eq!(swap.status, StatusCode::FORBIDDEN);
    assert!(swap.body.contains("session.call-ended"));
    assert_eq!(swap.header("authorization"), None);
    journal.assert_withheld("function-swap", "call-ended");
}

#[tokio::test]
async fn service_swaps_charge_each_page_call_once_per_person_and_skip_machine_calls() {
    let journal = AuditSink::default();
    let harness = service_started_with_rate(&journal, true).await;
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let call = harness.function_call(&citizen.cookie).await;
    let pass = call.header("registry-call-pass").expect("pass");
    let (left, right) = tokio::join!(
        harness.service_swap(pass, "permits/records"),
        harness.service_swap(pass, "permits/records")
    );
    assert_eq!(left.status, StatusCode::OK);
    assert_eq!(right.status, StatusCode::OK);
    for _ in 2..25 {
        assert_eq!(
            harness.service_swap(pass, "permits/records").await.status,
            StatusCode::OK
        );
    }

    let same_person = harness.sign_in("/apply/", "citizen-a").await;
    let another_call = harness.function_call(&same_person.cookie).await;
    let another_pass = another_call
        .header("registry-call-pass")
        .expect("second pass");
    for _ in 0..2 {
        let limited = harness.service_swap(another_pass, "casework/tasks").await;
        assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.header("authorization"), None);
        assert!(limited.body.contains("session.rate-limited"));
        assert!(limited
            .header("retry-after")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|value| value > 0));
    }
    assert_eq!(
        harness.issuer.service_calls(),
        1,
        "refusals happen before the token request"
    );

    let other_person = harness.sign_in("/apply/", "citizen-b").await;
    let other_call = harness.function_call(&other_person.cookie).await;
    let other_pass = other_call
        .header("registry-call-pass")
        .expect("unrelated pass");
    assert_eq!(
        harness
            .service_swap(other_pass, "casework/tasks")
            .await
            .status,
        StatusCode::OK
    );

    let now = support::unix_now();
    let token = harness.issuer.machine_jwt(
        "at+jwt",
        serde_json::json!({
            "iss": harness.issuer.origin(),
            "sub": "scheduler-client",
            "aud": "urn:registry:service:permits:functions",
            "client_id": "scheduler-client",
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "registry_actor_kind": "service",
            "scope": "function:renew"
        }),
    );
    let base = harness.machine.as_ref().expect("machine listener");
    let machine = harness
        .http
        .post(format!("{base}/machine/api/machine/functions/renew"))
        .bearer_auth(token)
        .header("idempotency-key", "machine-test-key")
        .send()
        .await
        .expect("machine check answers");
    assert_eq!(machine.status(), StatusCode::OK);
    let machine_pass = machine
        .headers()
        .get("registry-call-pass")
        .expect("pass")
        .to_str()
        .expect("text");
    let refused = harness
        .door("GET", "/pass/products/casework/tasks", Some(machine_pass))
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.body.contains("session.refused"));
    assert_eq!(refused.header("authorization"), None);
    assert_eq!(
        harness
            .service_swap(machine_pass, "casework/tasks")
            .await
            .status,
        StatusCode::OK
    );
    let entries = journal.text();
    assert_eq!(entries.matches("\"reason\":\"rate-limited\"").count(), 2);
}

#[tokio::test]
async fn service_swaps_cache_a_token_per_audience_and_audit_the_declared_role() {
    let journal = AuditSink::default();
    let harness = service_started(&journal).await;
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let call = harness.function_call(&citizen.cookie).await;
    let pass = call.header("registry-call-pass").expect("pass");

    let first = harness.service_swap(pass, "permits/records").await;
    assert_eq!(first.status, StatusCode::OK);
    let again = harness.service_swap(pass, "permits/records").await;
    assert_eq!(again.status, StatusCode::OK);
    assert!(bearer(&first) == bearer(&again));
    assert_eq!(audience_of(bearer(&first)), PERSON_AUDIENCE);
    assert_eq!(harness.issuer.service_calls(), 1);
    let other = harness.service_swap(pass, "casework/tasks").await;
    assert_eq!(other.status, StatusCode::OK);
    assert_eq!(audience_of(bearer(&other)), support::CASEWORK_AUDIENCE);
    assert_eq!(harness.issuer.service_calls(), 2);
    let undeclared = harness.service_swap(pass, "documents/objects").await;
    assert_eq!(undeclared.status, StatusCode::FORBIDDEN);
    assert_eq!(undeclared.header("authorization"), None);
    assert_eq!(harness.issuer.service_calls(), 2);
    assert_eq!(harness.issuer.service_scopes(), [None, None]);

    tokio::time::timeout(Duration::from_secs(60), async {
        while journal
            .text()
            .matches("\"action\":\"service-token\"")
            .count()
            < 4
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("two service credential acquisitions were audited");
    let entries = journal.text();
    assert_eq!(entries.matches("\"action\":\"function-swap\"").count(), 8);
    assert!(entries.contains("\"authority\":\"service\""));
    assert!(entries.contains("\"serviceRole\":\"lookup\""));
    assert!(!entries.contains(support::SERVICE_CLIENT));
    assert_eq!(entries.matches("\"action\":\"service-token\"").count(), 4);
}

async fn scoped_service_started(sink: &AuditSink) -> Harness {
    service_started_with(sink, false, |text| {
        text.replace(
            "signingKeyRef: secret:file/lookup-key}",
            "signingKeyRef: secret:file/lookup-key, requiredScopes: {permits: [records:lookup, records:claim], documents: [documents:read]}}",
        )
        .replace(
            "{product: casework, module: casework}",
            "{product: documents, module: documents}",
        )
    })
    .await
}

#[tokio::test]
async fn service_scopes_and_cache_follow_the_authored_product_at_a_shared_audience() {
    let harness = scoped_service_started(&AuditSink::default()).await;
    let citizen = harness.sign_in("/apply/", "citizen").await;
    let call = harness.function_call(&citizen.cookie).await;
    let pass = call.header("registry-call-pass").expect("pass");

    let permits = harness.service_swap(pass, "permits/records").await;
    let documents = harness.service_swap(pass, "documents/objects").await;
    assert_eq!(permits.status, StatusCode::OK);
    assert_eq!(documents.status, StatusCode::OK);
    assert_eq!(audience_of(bearer(&permits)), PERSON_AUDIENCE);
    assert_eq!(audience_of(bearer(&documents)), PERSON_AUDIENCE);
    assert!(bearer(&permits) != bearer(&documents));
    assert!(bearer(&harness.service_swap(pass, "permits/records").await) == bearer(&permits));
    assert!(bearer(&harness.service_swap(pass, "documents/objects").await) == bearer(&documents));
    assert_eq!(
        harness.issuer.service_scopes(),
        [
            Some("records:lookup records:claim".to_owned()),
            Some("documents:read".to_owned())
        ]
    );
}

fn capture_service_logs() -> (AuditSink, tracing::subscriber::DefaultGuard) {
    // Keep callsites enabled even when a parallel test reaches them first.
    let _ = support::captured_logs();
    let logs = AuditSink::default();
    let sink = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .finish();
    (logs, tracing::subscriber::set_default(subscriber))
}

#[tokio::test]
async fn rejected_service_scopes_are_never_released_audited_as_acquired_or_cached() {
    use support::Fault;

    let (logs, _guard) = capture_service_logs();

    let journal = AuditSink::default();
    let harness = scoped_service_started(&journal).await;
    let citizen = harness.sign_in("/apply/", "citizen").await;
    let call = harness.function_call(&citizen.cookie).await;
    let pass = call.header("registry-call-pass").expect("pass");
    let path = "permits/records";
    for (fault, missing) in [
        (Fault::ServiceScopeResponseNarrowed, r#"["records:claim"]"#),
        (Fault::ServiceScopeClaimNarrowed, r#"["records:claim"]"#),
        (
            Fault::ServiceScopeClaimMissing,
            r#"["records:lookup", "records:claim"]"#,
        ),
        (
            Fault::ServiceScopeClaimMalformed,
            r#"["records:lookup", "records:claim"]"#,
        ),
        (
            Fault::ServiceScopeClaimMalformedString,
            r#"["records:lookup", "records:claim"]"#,
        ),
    ] {
        harness.issuer.set_fault(Some(fault));
        let before = logs.text().len();
        let unavailable = harness.service_swap(pass, path).await;
        assert_eq!(
            unavailable.header("registry-session-status"),
            Some("503"),
            "{fault:?}"
        );
        assert_eq!(unavailable.header("authorization"), None);
        assert!(unavailable.body.contains("session.unavailable"));
        let lines = logs.text();
        let line = lines[before..]
            .lines()
            .find(|line| line.contains("missing_scopes="))
            .expect("a value-free scope diagnostic");
        assert!(line.contains("service_role=lookup"), "{line}");
        assert!(
            line.contains(&format!("audience={PERSON_AUDIENCE}")),
            "{line}"
        );
        assert!(
            line.contains(&format!("missing_scopes={missing}")),
            "{line}"
        );
        assert!(!line.contains("issuer-extra-canary"), "{line}");
        assert!(!line.contains(support::SERVICE_CLIENT), "{line}");
        assert!(!journal.text().contains("\"action\":\"service-token\""));
    }
    assert_eq!(harness.issuer.service_calls(), 5);
    harness
        .issuer
        .set_fault(Some(Fault::ServiceScopeClaimArray));
    let recovered = harness.service_swap(pass, path).await;
    assert_eq!(recovered.status, StatusCode::OK);
    assert!(bearer(&harness.service_swap(pass, path).await) == bearer(&recovered));
    assert_eq!(harness.issuer.service_calls(), 6);
}

#[tokio::test]
async fn service_token_audit_records_new_values_with_only_role_audience_and_expiry() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use serde_json::{json, Value};

    let journal = AuditSink::default();
    let harness = service_started(&journal).await;
    harness.issuer.repeat_service_credentials();
    // A short response lifetime makes every swap ask the token endpoint.
    harness.issuer.set_service_lifetime(5);
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let call = harness.function_call(&citizen.cookie).await;
    let pass = call.header("registry-call-pass").expect("pass");
    let first = harness.service_swap(pass, "permits/records").await;
    let repeat = harness.service_swap(pass, "permits/records").await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(repeat.status, StatusCode::OK);
    assert!(bearer(&first) == bearer(&repeat));
    assert_eq!(harness.issuer.service_calls(), 2);
    let claims: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(bearer(&first).split('.').nth(1).expect("payload"))
            .expect("base64url"),
    )
    .expect("JWT claims");

    // A different audience can get a new credential for the same role.
    let other = harness.service_swap(pass, "casework/tasks").await;
    assert_eq!(other.status, StatusCode::OK);
    let other_claims: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(bearer(&other).split('.').nth(1).expect("payload"))
            .expect("base64url"),
    )
    .expect("JWT claims");
    let timestamp = |claims: &Value| {
        time::OffsetDateTime::from_unix_timestamp(claims["exp"].as_i64().expect("expiry seconds"))
            .unwrap()
            .format(time::macros::format_description!(
                "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
            ))
            .unwrap()
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let audit = journal.text();
            let entries = audit.lines().map(|line| serde_json::from_str::<Value>(line).expect("audit JSON"));
            let records = entries.filter(|entry| entry["phase"] == "response")
                .map(|entry| entry["record"].clone()).collect::<Vec<_>>();
            let service = records.iter().filter(|record| record["action"] == "service-token").collect::<Vec<_>>();
            if service.len() >= 2 {
                assert_eq!(service.len(), 2);
                assert!(service.contains(&&json!({
                    "event": "session", "action": "service-token", "outcome": "ok",
                    "serviceRole": "lookup", "audience": PERSON_AUDIENCE, "expiresAt": timestamp(&claims)
                })));
                assert!(service.contains(&&json!({
                    "event": "session", "action": "service-token", "outcome": "ok",
                    "serviceRole": "lookup", "audience": support::CASEWORK_AUDIENCE, "expiresAt": timestamp(&other_claims)
                })));
                assert_eq!(records.iter().filter(|record| record["action"] == "function-swap" && record["authority"] == "service").count(), 3);
                assert!(!audit.contains(bearer(&first)));
                assert!(!audit.contains(bearer(&other)));
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("both new credentials reached the audit journal");
}

#[tokio::test]
async fn a_failed_service_acquisition_logs_its_role_and_audience_and_audits_the_swap() {
    let journal = AuditSink::default();
    let (logs, _guard) = capture_service_logs();

    let harness = service_started(&journal).await;
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let call = harness.function_call(&citizen.cookie).await;
    let pass = call.header("registry-call-pass").expect("pass");
    harness
        .issuer
        .set_fault(Some(support::Fault::ServiceEndpointUnavailable));
    let refused = harness.service_swap(pass, "casework/tasks").await;
    assert_eq!(refused.header("registry-session-status"), Some("503"));
    assert!(refused.header("authorization").is_none());
    assert!(refused.body.contains("session.unavailable"));
    assert!(logs
        .text()
        .lines()
        .any(|line| line.contains("could not acquire its token")
            && line.contains("status 503")
            && line.contains("service_role=lookup")
            && line.contains(&format!("audience={}", support::CASEWORK_AUDIENCE))));
    assert!(!logs.text().contains("token-endpoint-diagnostic-canary"));
    assert_eq!(
        journal
            .text()
            .matches("\"action\":\"function-swap\"")
            .count(),
        2
    );
    assert!(journal.text().contains("\"outcome\":\"unavailable\""));
    assert!(!journal.text().contains("\"action\":\"service-token\""));
}

#[tokio::test]
async fn service_swaps_renew_before_expiry_and_refuse_the_wrong_audience() {
    let harness = service_started(&AuditSink::default()).await;
    harness.issuer.set_service_lifetime(5);
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let call = harness.function_call(&citizen.cookie).await;
    let pass = call.header("registry-call-pass").expect("pass");
    let first = harness.service_swap(pass, "permits/records").await;
    assert_eq!(first.status, StatusCode::OK);
    harness.issuer.set_service_lifetime(600);
    let replacement = harness.service_swap(pass, "permits/records").await;
    assert_eq!(replacement.status, StatusCode::OK);
    assert!(bearer(&first) != bearer(&replacement));
    assert_eq!(harness.issuer.service_calls(), 2);

    harness
        .issuer
        .set_fault(Some(support::Fault::WrongAccessAudience));
    let unavailable = harness.service_swap(pass, "casework/tasks").await;
    assert_eq!(unavailable.header("registry-session-status"), Some("503"));
    assert_eq!(unavailable.header("authorization"), None);
    assert!(unavailable.body.contains("session.unavailable"));
    assert_eq!(harness.issuer.service_calls(), 3);
}

#[tokio::test]
async fn a_service_swap_recovers_after_the_issuer_corrects_an_unusable_token() {
    for fault in [
        support::Fault::WrongAccessAudience,
        support::Fault::ServiceTokenWithoutExpiry,
    ] {
        let harness = service_started(&AuditSink::default()).await;
        harness.issuer.set_service_lifetime(600);
        let citizen = harness.sign_in("/apply/", "citizen-a").await;
        let call = harness.function_call(&citizen.cookie).await;
        let pass = call.header("registry-call-pass").expect("pass");

        harness.issuer.set_fault(Some(fault));
        let unavailable = harness.service_swap(pass, "permits/records").await;
        assert_eq!(unavailable.header("registry-session-status"), Some("503"));
        assert_eq!(unavailable.header("authorization"), None);
        assert_eq!(harness.issuer.service_calls(), 1);

        harness.issuer.set_fault(None);
        let (recovered, cached) = tokio::join!(
            harness.service_swap(pass, "permits/records"),
            harness.service_swap(pass, "permits/records"),
        );
        assert_eq!(recovered.status, StatusCode::OK, "{fault:?}");
        assert_eq!(cached.status, StatusCode::OK, "{fault:?}");
        assert!(bearer(&recovered) == bearer(&cached));
        assert_eq!(harness.issuer.service_calls(), 2);
    }
}

#[tokio::test]
async fn a_service_token_audit_failure_identifies_the_role_and_audience() {
    let journal = AuditSink::default();
    let (logs, _guard) = capture_service_logs();

    let harness = service_started(&journal).await;
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let admitted = harness.function_call(&citizen.cookie).await;
    let pass = admitted.header("registry-call-pass").expect("pass");
    journal.fail_after(0);
    let stopped = harness.service_swap(pass, "casework/tasks").await;
    assert_eq!(stopped.header("registry-session-status"), Some("503"));
    assert_eq!(harness.issuer.service_calls(), 1);
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(line) = logs
                .text()
                .lines()
                .find(|line| line.contains("a service token acquisition could not be audited"))
            {
                assert!(line.contains("service_role=lookup"));
                assert!(line.contains(&format!("audience={}", support::CASEWORK_AUDIENCE)));
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the failed audit write was logged");
}

#[tokio::test]
async fn service_swaps_fail_closed_when_the_audit_sink_stops() {
    let journal = AuditSink::default();
    let harness = service_started(&journal).await;
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let call = harness.function_call(&citizen.cookie).await;
    let pass = call.header("registry-call-pass").expect("pass");
    assert_eq!(
        harness.service_swap(pass, "permits/records").await.status,
        StatusCode::OK
    );
    journal.fail_after(0);
    let stopped = harness.service_swap(pass, "permits/records").await;
    assert_eq!(stopped.header("registry-session-status"), Some("503"));
    assert_eq!(stopped.header("authorization"), None);
    let before = harness.issuer.service_calls();
    let unavailable = harness.service_swap(pass, "casework/tasks").await;
    assert_eq!(unavailable.header("registry-session-status"), Some("503"));
    assert_eq!(unavailable.header("authorization"), None);
    assert!(unavailable.body.contains("session.unavailable"));
    assert_eq!(harness.issuer.service_calls(), before);
}

#[tokio::test]
async fn a_module_can_refuse_direct_browser_calls_and_still_serve_the_same_caller() {
    let harness = Harness::start_with(Options {
        functions: true,
        audit_sink: Some(AuditSink::default()),
        edit: Box::new(|text| {
            text.replace(
                "    product: breg\n",
                "    product: breg\n    directBrowserAccess: false\n    signIns: [staff]\n",
            )
        }),
        ..Options::default()
    })
    .await;
    let staff = harness.sign_in("/staff/", "staff-reviewer").await;
    let unsigned = harness.check("GET", "/api/registry/records", None).await;
    assert_eq!(unsigned.status, StatusCode::FORBIDDEN);
    assert!(unsigned.body.contains("session.refused"));
    for method in [
        reqwest::Method::GET,
        reqwest::Method::HEAD,
        reqwest::Method::POST,
    ] {
        let answer = harness
            .http
            .request(
                method,
                format!("{}/check/api/registry/records", harness.check),
            )
            .header("cookie", &staff.cookie)
            .header("registry-client", "page")
            .header("origin", &harness.public)
            .send()
            .await
            .expect("check response");
        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
        assert!(!answer.headers().contains_key("authorization"));
        assert!(!answer.headers().contains_key("registry-call-pass"));
    }
    // Other modules still admit the same sign-in and shared audience directly.
    let direct = harness
        .check("GET", "/api/documents/files", Some(&staff.cookie))
        .await;
    assert_eq!(direct.status, StatusCode::OK);
    let call = harness.function_call(&staff.cookie).await;
    assert_eq!(call.status, StatusCode::OK);
    assert!(call.header("authorization").is_none());
    let path = "/pass/products/permits/records";
    let swap = harness
        .door("GET", path, call.header("registry-call-pass"))
        .await;
    assert_eq!(swap.status, StatusCode::OK);
    assert!(bearer(&swap) == bearer(&direct));

    // The function cannot extend its caller's sign-in to an excluded module.
    let citizen = harness.sign_in("/apply/", "citizen").await;
    let call = harness.function_call(&citizen.cookie).await;
    assert_eq!(call.status, StatusCode::OK);
    let refused = harness
        .door("GET", path, call.header("registry-call-pass"))
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.header("authorization").is_none());
}

#[tokio::test]
async fn a_page_call_gets_a_pass_the_pass_door_swaps_until_sign_out() {
    let sink = AuditSink::default();
    let harness = started(&sink).await;
    let citizen = harness.sign_in("/apply/", "citizen-subject-canary").await;
    let call = harness.function_call(&citizen.cookie).await;
    assert_eq!(call.status, StatusCode::OK);
    assert_eq!(call.header("authorization"), None);
    let pass = call
        .header("registry-call-pass")
        .expect("a pass")
        .to_owned();

    let swap = harness
        .door("GET", "/pass/products/permits/records", Some(&pass))
        .await;
    assert_eq!(swap.status, StatusCode::OK);
    assert_eq!(audience_of(bearer(&swap)), PERSON_AUDIENCE);
    // A product whose module the citizen may not call, and a module's own
    // public path, are refused.
    for path in [
        "/pass/products/casework/tasks",
        "/pass/api/registry/records",
    ] {
        let refused = harness.door("GET", path, Some(&pass)).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(refused.header("authorization"), None, "{path}");
    }

    harness
        .sign_out(
            Some(&citizen.cookie),
            &[("origin", harness.public.as_str())],
        )
        .await;
    let ended = harness
        .door("GET", "/pass/products/permits/records", Some(&pass))
        .await;
    assert_eq!(ended.status, StatusCode::UNAUTHORIZED);
    assert_eq!(ended.header("authorization"), None);

    let audit = sink.text();
    assert!(audit.contains("\"action\":\"function-admit\""), "{audit}");
    // The three swaps on the live pass each write a request and response,
    // including the refusal outside the product routes.
    assert_eq!(
        audit.matches("\"action\":\"function-swap\"").count(),
        6,
        "{audit}"
    );
    assert_eq!(
        audit.matches("\"outcome\":\"refused\"").count(),
        2,
        "{audit}"
    );
    for secret in [
        pass.as_str(),
        "citizen-subject-canary",
        "/api/registry",
        "/products",
    ] {
        assert!(!audit.contains(secret), "the audit carries {secret}");
    }
}

#[tokio::test]
async fn a_host_gives_its_pass_back_on_the_pass_listener() {
    let sink = AuditSink::default();
    let harness = started(&sink).await;
    let staff = harness.sign_in("/staff/", "staff-a").await;
    let call = harness.function_call(&staff.cookie).await;
    let pass = call
        .header("registry-call-pass")
        .expect("a pass")
        .to_owned();
    let released = harness
        .door("DELETE", "/pass/registry-call-pass", Some(&pass))
        .await;
    assert_eq!(released.status, StatusCode::NO_CONTENT);
    // Giving back a pass that already ended is answered alike: release is
    // best effort, and the pass no longer works.
    let again = harness
        .door("DELETE", "/pass/registry-call-pass", Some(&pass))
        .await;
    assert_eq!(again.status, StatusCode::NO_CONTENT);
    let swap = harness
        .door("GET", "/pass/products/permits/records", Some(&pass))
        .await;
    assert_eq!(swap.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn each_listener_serves_only_its_own_door() {
    let sink = AuditSink::default();
    let harness = started(&sink).await;
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let call = harness.function_call(&citizen.cookie).await;
    let pass = call
        .header("registry-call-pass")
        .expect("a pass")
        .to_owned();
    // The check listener has no pass door, and a pass is no session there.
    let response = harness
        .http
        .get(format!("{}/pass/api/registry/records", harness.check))
        .header("authorization", format!("Bearer {pass}"))
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get("authorization").is_none());
    let response = harness
        .http
        .get(format!("{}/check/api/registry/records", harness.check))
        .header("authorization", format!("Bearer {pass}"))
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // The public listener serves neither door.
    for path in ["/pass/api/registry/records", "/check/api/registry/records"] {
        let response = harness
            .http
            .get(format!("{}{path}", harness.public))
            .header("authorization", format!("Bearer {pass}"))
            .send()
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    // The pass listener has no check, no page, no session route, and no
    // function route, and a session cookie is refused there.
    for path in [
        "/check/api/registry/records",
        "/pass/apply/",
        "/pass/session/me",
        "/pass/api/functions/renew",
        "/session/me",
    ] {
        let page = harness.door("GET", path, Some(&pass)).await;
        assert_eq!(page.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(page.header("authorization"), None, "{path}");
    }
    let base = harness.pass.as_deref().expect("a pass listener");
    let response = harness
        .http
        .get(format!("{base}/pass/products/permits/records"))
        .header("cookie", &citizen.cookie)
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// Envoy's HTTP check client drops a 5xx answer whole, so the check and pass
/// listeners give their own 503s as 424 with the real status in
/// `registry-session-status`, the body and every other header as they were.
#[tokio::test]
async fn the_check_and_pass_listeners_carry_their_503s_as_424() {
    let sink = AuditSink::default();
    let harness = Harness::start_with(Options {
        audit_sink: Some(sink.clone()),
        functions: true,
        edit: Box::new(|document| {
            let edited = document.replace(
                "functions:\n  serviceId: permits\n  declarationDigest:",
                "functions:\n  serviceId: permits\n  passes:\n    perSession: 1\n  declarationDigest:",
            );
            assert_ne!(edited, document, "passes cap must be inserted");
            edited
        }),
        ..Options::default()
    })
    .await;
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let call = harness.function_call(&citizen.cookie).await;
    assert_eq!(call.status, StatusCode::OK);
    let pass = call
        .header("registry-call-pass")
        .expect("a pass")
        .to_owned();

    // The session holds its one pass: the next call is busy.
    let busy = harness.function_call(&citizen.cookie).await;
    assert_eq!(busy.status.as_u16(), 424);
    assert_eq!(busy.header("registry-session-status"), Some("503"));
    assert_eq!(busy.header("retry-after"), Some("1"));
    assert_eq!(busy.header("registry-session-answer"), Some("1"));
    assert_eq!(busy.header("cache-control"), Some("no-store"));
    assert_eq!(
        busy.header("content-type"),
        Some("application/problem+json")
    );
    let call_id = busy.header("registry-call-id").expect("a call id");
    assert_eq!(call_id.len(), 32);
    let problem: serde_json::Value = serde_json::from_str(&busy.body).expect("a problem");
    assert_eq!(problem["code"], "session.busy");
    assert_eq!(problem["status"], 503);

    // A refusal under 500 is not carried.
    let refused = harness
        .door("GET", "/pass/products/breg/records", Some(&pass))
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.header("registry-session-status"), None);

    // A pass from before a restart, at another start of the service.
    let restarted = Harness::start_with(Options {
        functions: true,
        ..Options::default()
    })
    .await
    .door("GET", "/pass/products/permits/records", Some(&pass))
    .await;
    assert_eq!(restarted.status.as_u16(), 424);
    assert_eq!(restarted.header("registry-session-status"), Some("503"));
    assert_eq!(restarted.header("retry-after"), Some("1"));
    assert_eq!(restarted.header("registry-session-answer"), Some("1"));
    let problem: serde_json::Value = serde_json::from_str(&restarted.body).expect("a problem");
    assert_eq!(problem["code"], "session.restarted");
    assert_eq!(problem["status"], 503);
}

/// A file journal whose writer stopped is opened again on the same file and
/// lock, and the next call is audited and admitted, with no restart. The
/// writer pins its active file, so one moved away stops it as a failed write
/// does.
#[tokio::test]
async fn a_file_journal_that_stopped_is_reopened_without_a_restart() {
    let harness = Harness::start_with(Options {
        functions: true,
        ..Options::default()
    })
    .await;
    let citizen = harness.sign_in("/apply/", "citizen-subject").await;
    let call = harness.function_call(&citizen.cookie).await;
    assert_eq!(call.status, StatusCode::OK);

    let moved = harness.directory.path().join("moved-audit.jsonl");
    std::fs::rename(&harness.audit_path, &moved).expect("move the active audit file");
    let call = harness.function_call(&citizen.cookie).await;
    assert_eq!(call.status, StatusCode::OK);
    assert!(call.header("registry-call-pass").is_some());

    let before = std::fs::read_to_string(&moved).expect("moved audit file");
    assert_eq!(
        before.matches("\"action\":\"function-admit\"").count(),
        2,
        "{before}"
    );
    let after = std::fs::read_to_string(&harness.audit_path).expect("reopened audit file");
    assert_eq!(
        after.matches("\"action\":\"function-admit\"").count(),
        2,
        "{after}"
    );
}

/// The response records of `action` in `sink`.
fn responses(sink: &AuditSink, action: &str) -> Vec<serde_json::Value> {
    sink.text()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("json line"))
        .filter(|entry| entry["phase"] == "response" && entry["record"]["action"] == action)
        .map(|entry| entry["record"].clone())
        .collect()
}

/// The `function-end` records once `count` of them are written: an end is
/// written in its own task.
async fn ends(sink: &AuditSink, count: usize) -> Vec<serde_json::Value> {
    for _ in 0..6000 {
        let ends = responses(sink, "function-end");
        if ends.len() >= count {
            return ends;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{count} function ends were not written: {}", sink.text());
}

/// A pass given back ends once at its deadline with the status the release
/// sent, and a live pass ends as stopped when the service stops.
#[tokio::test]
async fn each_pass_ends_once_in_the_journal() {
    let sink = AuditSink::default();
    let clock = TestClock::new();
    let harness = Harness::start_with(Options {
        audit_sink: Some(sink.clone()),
        functions: true,
        clock: Some(clock.clone()),
        ..Options::default()
    })
    .await;
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let given_back = harness.function_call(&citizen.cookie).await;
    let given_back = given_back
        .header("registry-call-pass")
        .expect("a pass")
        .to_owned();
    let base = harness.pass.as_deref().expect("a pass listener");
    let released = harness
        .http
        .delete(format!("{base}/pass/registry-call-pass"))
        .header("authorization", format!("Bearer {given_back}"))
        .header("registry-function-status", "201")
        .send()
        .await
        .expect("response");
    assert_eq!(released.status(), StatusCode::NO_CONTENT);

    // The sweep lets the given-back pass go at its deadline.
    clock.advance(Duration::from_secs(10));
    harness.store.reap().await;
    let first = ends(&sink, 1).await;
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(first[0]["ended"], "released");
    assert_eq!(first[0]["status"], 201);
    assert_eq!(first[0]["door"], "cookie");

    let live = harness.function_call(&citizen.cookie).await;
    let live = live
        .header("registry-call-pass")
        .expect("a pass")
        .to_owned();
    let swap = harness
        .door(
            "GET",
            "/pass/products/permits/records/bn-20261",
            Some(&live),
        )
        .await;
    assert_eq!(swap.status, StatusCode::OK);
    harness.calls.end_all(Duration::from_secs(5)).await;
    let both = ends(&sink, 2).await;
    assert_eq!(both.len(), 2, "{both:?}");
    assert_eq!(both[1]["ended"], "stopped");
    assert_eq!(
        both[1]["swaps"],
        serde_json::json!({"breg": {"ok": 1, "refused": 0}})
    );
    let swap = responses(&sink, "function-swap");
    assert_eq!(swap[0]["route"], "/records/{id}");
    for secret in [live.as_str(), given_back.as_str(), "bn-20261", "citizen-a"] {
        assert!(!sink.text().contains(secret), "the audit carries {secret}");
    }
}

#[test]
fn evidence_oid4vp_function_target_is_refused_before_starting_a_session() {
    use registry_platform_posture::{DeclaredPosture, Posture, PostureSource};
    use registry_session::config::{check_runtime, RuntimeConfig};

    const VERIFIER_AUDIENCE: &str = "urn:example:verifier";

    let posture = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let base = include_str!("gateway/runtime-functions.yaml").replace(
        "functions:\n",
        &format!(
            "  - id: wallet-check\n    product: evidence-oid4vp\n    prefix: /api/verifier/\n    audience: {VERIFIER_AUDIENCE}\n    signIns: [citizen]\n    upstream:\n      cluster: verifier\n      prefixRewrite: /\nfunctions:\n"
        ),
    );

    // Page-only configuration still loads and keeps admitted (`citizen`) and
    // unadmitted (`staff`) sign-in kind scoping for the verifier module.
    let page_only_path = dir.path().join("page-only.yaml");
    std::fs::write(&page_only_path, &base).expect("write page-only runtime");
    assert!(check_runtime(&page_only_path, true, posture)
        .diagnostics
        .is_empty());
    let loaded = RuntimeConfig::load(&page_only_path, posture)
        .expect("page-only evidence-oid4vp module loads")
        .config;
    let verifier = loaded
        .modules
        .iter()
        .find(|module| module.id.as_str() == "wallet-check")
        .expect("verifier module");
    assert!(verifier.admits("citizen"));
    assert!(!verifier.admits("staff"));
    assert!(loaded.audience_set("citizen").contains(&VERIFIER_AUDIENCE));
    assert!(!loaded.audience_set("staff").contains(&VERIFIER_AUDIENCE));

    let base_as_caller = "        - {product: permits, module: registry}\n        - {product: casework, module: casework}\n";
    let cases = [
        (
            "as-caller-admitted",
            base.replace(
                base_as_caller,
                "        - {product: permits, module: registry}\n        - {product: wallet, module: wallet-check}\n",
            )
            .replace("signIns: [citizen, staff]", "signIns: [citizen]"),
            "/functions/entries/renew/asCaller/1/module",
        ),
        (
            "as-caller-unadmitted",
            base.replace(
                base_as_caller,
                "        - {product: permits, module: registry}\n        - {product: casework, module: casework}\n        - {product: wallet, module: wallet-check}\n",
            )
            .replace("signIns: [citizen, staff]", "signIns: [staff]"),
            "/functions/entries/renew/asCaller/2/module",
        ),
        (
            "as-service",
            base.replace(
                "  entries:\n",
                "  serviceIdentities:\n    - role: lookup\n      clientId: permits-functions-lookup\n      signingKeyRef: secret:file/lookup-key\n  entries:\n",
            )
            .replace(
                "      callers:\n",
                "      asService:\n        role: lookup\n        products: [{product: permits, module: registry}, {product: wallet, module: wallet-check}]\n      callers:\n",
            ),
            "/functions/entries/renew/asService/products/1/module",
        ),
    ];

    for (label, text, expected_path) in cases {
        let path = dir.path().join(format!("{label}.yaml"));
        std::fs::write(&path, &text).expect("write runtime");
        let check = check_runtime(&path, true, posture);
        let [diagnostic] = check.diagnostics.as_slice() else {
            panic!(
                "{label}: expected single refusal at {expected_path}, got {:?}",
                check.diagnostics
            );
        };
        assert_eq!(
            diagnostic.code,
            "platform.session-runtime.function-product-not-callable"
        );
        assert_eq!(diagnostic.path, expected_path);
        assert!(diagnostic.message.contains("evidence-oid4vp"));
        assert!(
            RuntimeConfig::load(&path, posture).is_err(),
            "{label}: RuntimeConfig::load must refuse before starting a session"
        );
    }
}

#[test]
fn a_test_clock_wall_base_tracks_elapsed_without_moving_monotonic_time() {
    use registry_session::clock::Clock;
    use time::OffsetDateTime;

    let clock = TestClock::new();
    let start = clock.now();
    let base = OffsetDateTime::from_unix_timestamp_nanos(1_767_225_600_700_000_456)
        .expect("valid wall base");
    clock.set_wall_base(base);
    assert_eq!(clock.wall_now(), base);
    assert_eq!(clock.now(), start);

    let step_one = Duration::new(0, 400_000_123);
    clock.advance(step_one);
    assert_eq!(clock.wall_now(), base + step_one);
    assert_eq!(clock.now() - start, step_one);

    let corrected = OffsetDateTime::from_unix_timestamp_nanos(1_767_225_500_850_000_000)
        .expect("valid corrected wall base");
    clock.set_wall_base(corrected);
    assert_eq!(clock.now() - start, step_one);
    assert_eq!(clock.wall_now(), corrected + step_one);

    let step_two = Duration::from_millis(900);
    clock.advance(step_two);
    let total = step_one + step_two;
    let expected = corrected + total;
    assert_eq!(clock.now() - start, total);
    assert_eq!(clock.wall_now(), expected);
    let as_clock: &dyn Clock = clock.as_ref();
    assert_eq!(as_clock.wall_now(), expected);
}

/// Across one sign-in's full acting-for lifecycle (choose, admit, allowed
/// `asCaller` BReg swap, refused `asCaller` Casework swap, and clear), both
/// journal halves carry the keyed party reference only where required, clear
/// names the previously chosen pair with no `previousActingFor*` members, and
/// no raw party UUID appears anywhere in the serialized journal.
#[tokio::test]
async fn journal_never_holds_a_party_uuid() {
    use registry_platform_oidc::call_context::{
        ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
    };
    use registry_session::wire::ProblemKind;

    const PARTY_CANARY: &str = "7b6e1d3a-4c8f-4e2b-9a1d-3f5c7e9b2d4a";
    const SUBJECT_CANARY: &str = "staff-party-privacy-canary";

    let sink = AuditSink::default();
    let harness = started(&sink).await;
    let staff = harness.sign_in("/staff/", SUBJECT_CANARY).await;
    let origin = [("origin", harness.public.as_str())];

    let body = acting_for_json(PERSON_AUDIENCE, PARTY_CANARY);
    let chosen = harness
        .public_request(
            "PUT",
            ACTING_FOR_PATH,
            Some(&staff.cookie),
            &[
                ("content-type", "application/json"),
                ("origin", harness.public.as_str()),
            ],
            Some(&body),
        )
        .await;
    assert_acting_for_mutation_ok(&chosen, "choose synthetic party");
    assert_eq!(chosen.status, StatusCode::NO_CONTENT, "choose party status");

    let admitted = harness.function_call(&staff.cookie).await;
    assert_eq!(admitted.status, StatusCode::OK, "admit renew");
    assert!(
        admitted.header("authorization").is_none(),
        "admit must omit authorization header"
    );
    let pass = admitted
        .header("registry-call-pass")
        .expect("call pass")
        .to_owned();
    let call_id = admitted
        .header("registry-call-id")
        .expect("call id")
        .to_owned();

    let allowed = harness
        .door("GET", "/pass/products/permits/records", Some(&pass))
        .await;
    assert_eq!(allowed.status, StatusCode::OK, "asCaller BReg swap");
    let swapped_bearer = bearer(&allowed);
    assert_eq!(
        audience_of(swapped_bearer),
        PERSON_AUDIENCE,
        "asCaller BReg swap audience"
    );
    assert!(
        allowed.header(ACTING_FOR_HEADER) == Some(PARTY_CANARY),
        "asCaller BReg swap must carry chosen party header"
    );
    assert!(
        allowed.header(ACTING_FOR_ACTOR_HEADER).is_none(),
        "asCaller BReg swap must omit {ACTING_FOR_ACTOR_HEADER}"
    );
    let txn_token = allowed
        .header(TXN_TOKEN_HEADER)
        .expect("asCaller BReg swap carries txn-token");
    let verifier = harness
        .call_context_verifier
        .as_ref()
        .expect("call context verifier");
    let verified = verifier
        .verify_token_at(
            txn_token,
            PERSON_AUDIENCE,
            swapped_bearer,
            support::unix_now(),
        )
        .unwrap_or_else(|err| panic!("txn-token verification failed ({})", err.reason()));
    let signed_party = verified
        .acting_for
        .as_ref()
        .expect("asCaller BReg swap txn-token must carry actingFor");
    assert_eq!(
        signed_party.register, PERSON_AUDIENCE,
        "signed actingFor register"
    );
    assert!(
        signed_party.party == PARTY_CANARY,
        "signed actingFor party did not match chosen party"
    );

    let refused = harness
        .door("GET", "/pass/products/casework/tasks", Some(&pass))
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "refused swap status");
    assert!(refused.marked(), "refused swap must carry session marker");
    assert_eq!(
        refused.header("content-type"),
        Some("application/problem+json"),
        "refused swap content-type"
    );
    let problem: serde_json::Value =
        serde_json::from_str(&refused.body).expect("refused swap problem JSON");
    assert_eq!(
        problem["code"],
        ProblemKind::ActingForUnsupported.code(),
        "refused swap problem code"
    );
    assert_eq!(
        problem["type"],
        ProblemKind::ActingForUnsupported.type_uri(),
        "refused swap problem type"
    );
    for header in [
        "authorization",
        TXN_TOKEN_HEADER,
        ACTING_FOR_HEADER,
        ACTING_FOR_ACTOR_HEADER,
    ] {
        assert!(
            refused.header(header).is_none(),
            "refused swap must omit {header}"
        );
    }

    let cleared = harness
        .public_request(
            "DELETE",
            ACTING_FOR_PATH,
            Some(&staff.cookie),
            &origin,
            None,
        )
        .await;
    assert_acting_for_mutation_ok(&cleared, "clear synthetic party");
    assert_eq!(cleared.status, StatusCode::NO_CONTENT, "clear party status");

    let me = harness.get("/session/me", Some(&staff.cookie)).await;
    assert_eq!(me.status, StatusCode::OK, "/session/me after clear");
    let me_body: serde_json::Value =
        serde_json::from_str(&me.body).expect("/session/me JSON after clear");
    assert!(
        me_body
            .get("actingFor")
            .is_some_and(serde_json::Value::is_null),
        "/session/me actingFor must be null after clear"
    );

    let raw = sink.text();
    let cookie_val = staff.cookie.split_once('=').expect("session cookie pair").1;
    let party_compact = PARTY_CANARY.replace('-', "");
    let party_canaries = [
        ("party UUID", PARTY_CANARY),
        ("compact party UUID", party_compact.as_str()),
    ];
    assert_journal_redacted(
        &raw,
        &[
            ("synthetic subject", SUBJECT_CANARY),
            ("session cookie", cookie_val),
            ("call pass", &pass),
            ("swapped bearer", swapped_bearer),
            ("txn-token", txn_token),
        ],
    );
    assert_journal_redacted(&raw.to_ascii_lowercase(), &party_canaries);

    let hasher = fixture_audit_hasher();
    let expected_principal = journal_reference(
        &hasher,
        PRINCIPAL_CLASS,
        [harness.issuer.origin(), SUBJECT_CANARY],
    );
    let expected_party_ref =
        journal_reference(&hasher, ACTING_FOR_CLASS, [PERSON_AUDIENCE, PARTY_CANARY]);
    assert!(
        !expected_party_ref.is_empty()
            && expected_party_ref != PARTY_CANARY
            && !expected_party_ref
                .to_ascii_lowercase()
                .contains(&party_compact),
        "keyed party reference must be non-empty and distinct from raw party UUID"
    );

    let entries = parse_journal_lines(&raw, 0, "full run journal");
    for (index, entry) in entries.iter().enumerate() {
        let lowered = serde_json::to_string(entry)
            .expect("serialize journal entry")
            .to_ascii_lowercase();
        for (label, value) in party_canaries {
            assert!(
                !lowered.contains(value),
                "serialized journal entry {index} leaked {label}"
            );
        }
    }

    let client_pseudonym = entries
        .get(1)
        .and_then(|entry| entry["record"]["clientPseudonym"].as_str())
        .filter(|value| !value.is_empty())
        .expect("sign-in response missing clientPseudonym");
    let party = Some((PERSON_AUDIENCE, expected_party_ref.as_str()));
    let base = ExpectedJournalPair {
        action: "sign-in",
        outcome: "ok",
        reason: None,
        sign_in: "staff",
        client_pseudonym,
        principal_pseudonym: &expected_principal,
        party: None,
        previous: None,
    };
    let fn_call = Some(("renew", call_id.as_str()));
    let expected = [
        ("sign-in", base, None, None),
        (
            "acting-for-set",
            ExpectedJournalPair {
                action: "acting-for-set",
                party,
                ..base
            },
            None,
            None,
        ),
        (
            "function-admit",
            ExpectedJournalPair {
                action: "function-admit",
                party,
                ..base
            },
            fn_call,
            None,
        ),
        (
            "allowed BReg swap",
            ExpectedJournalPair {
                action: "function-swap",
                party,
                ..base
            },
            fn_call,
            Some(("caller", "breg", "breg")),
        ),
        (
            "refused Casework swap",
            ExpectedJournalPair {
                action: "function-swap",
                outcome: "refused",
                reason: Some(ProblemKind::ActingForUnsupported.suffix()),
                ..base
            },
            fn_call,
            Some(("caller", "casework", "casework")),
        ),
        (
            "acting-for-cleared",
            ExpectedJournalPair {
                action: "acting-for-cleared",
                party,
                ..base
            },
            None,
            None,
        ),
    ];
    assert_eq!(
        entries.len(),
        expected.len() * 2,
        "full run must write request and response halves for every step"
    );

    let mut correlations = std::collections::HashSet::new();
    for (pair, (label, common, fn_call, swap)) in entries.chunks_exact(2).zip(expected) {
        assert_journal_pair(&pair[0], &pair[1], &common, &mut correlations, label);
        let (function, call_id) = fn_call.unzip();
        for (phase, entry) in [("request", &pair[0]), ("response", &pair[1])] {
            let rec = &entry["record"];
            let phase_label = format!("{label} {phase}");
            assert_journal_field(rec, "function", function, &phase_label);
            assert_journal_field(rec, "callId", call_id, &phase_label);
            if let Some((authority, module, product)) = swap {
                assert_journal_field(rec, "authority", Some(authority), &phase_label);
                assert_journal_field(rec, "module", Some(module), &phase_label);
                assert_journal_field(rec, "product", Some(product), &phase_label);
            }
        }
    }
}
