// SPDX-License-Identifier: Apache-2.0
//! Browser sign-in and the gateway check with Session's real listeners.

mod support;

use std::time::Duration;

use axum::http::StatusCode;
use registry_platform_oidc::call_context::VerifiedCallContextSubject;
use registry_session::clock::Clock;
use support::{
    Fault, Harness, Options, Page, TestClock, FLOW_AUDIENCE, PERSON_AUDIENCE, SERVICE_CLIENT,
};

const RUNS: &str = "/api/flow/v1/runs";

async fn pages(clock: std::sync::Arc<TestClock>, extra: &str, restricted: bool) -> Harness {
    let harness = Harness::start_with(Options {
        functions: true,
        service_identity: true,
        clock: Some(clock),
        extra_document: extra.to_owned(),
        edit: Box::new(move |text| {
            let text = text.replace("modules:\n", &format!(
                "modules:\n  - id: flow\n    product: flow\n    prefix: /api/flow/\n    audience: {FLOW_AUDIENCE}\n    signIns: [staff]\n    pageCalls:\n      clientId: {SERVICE_CLIENT}\n      signingKeyRef: secret:file/lookup-key\n      scopes: [flow:start, flow:read-own, flow:read-result]\n"
            ));
            if !restricted { return text; }
            let text = text.replace("registry:read, casework:work", "registry:read, casework:work, flow:role:officer");
            format!("{text}personRoles:\n  officer: {{audience: {FLOW_AUDIENCE}, scope: flow:role:officer}}\n  reader: {{audience: {PERSON_AUDIENCE}, scope: registry:read}}\n")
        }),
        ..Options::default()
    }).await;
    harness.issuer.set_access_lifetime(300);
    harness
}

fn verify(h: &Harness, reply: &Page, now: i64, roles: &[&str]) -> String {
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let bearer = reply
        .header("authorization")
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    let proof = reply.header("txn-token").unwrap();
    assert!(reply.header("registry-acting-for").is_none());
    assert!(reply.header("registry-call-pass").is_none());
    let verified = h
        .call_context_verifier
        .as_ref()
        .unwrap()
        .clone()
        .accept_direct_page_with_roles()
        .verify_token_at(proof, FLOW_AUDIENCE, bearer, now)
        .expect("bound page proof");
    assert!(verified.function.is_none() && verified.acting_for.is_none());
    let VerifiedCallContextSubject::Person(subject) = verified.subject else {
        panic!("expected person")
    };
    assert_eq!(subject.person_roles.unwrap(), roles);
    assert_eq!(subject.sign_in, "staff");
    assert_eq!(subject.sign_in_external, Some(false));
    assert_eq!(subject.product_issuer.as_deref(), Some(h.issuer.origin()));
    verified.context_id.unwrap()
}

#[tokio::test]
async fn a_page_sends_the_service_bearer_and_a_fresh_proof_for_each_person() {
    let clock = TestClock::new();
    let h = pages(clock.clone(), "", true).await;
    h.issuer.set_person_scope(
        "officer",
        FLOW_AUDIENCE,
        "openid flow:role:officer registry:read",
    );
    h.issuer
        .set_person_scope("resident", FLOW_AUDIENCE, "openid");
    let officer = h.sign_in("/staff/", "officer").await;
    let resident = h.sign_in("/staff/", "resident").await;
    assert_eq!(officer.hops, 3);
    let start = support::page(
        h.http
            .post(format!("{}/check/api/flow/v1/flows/leave/runs", h.check))
            .header("cookie", &officer.cookie)
            .header("registry-client", "page")
            .header("origin", &h.public)
            .header("idempotency-key", "first")
            .send()
            .await
            .unwrap(),
    )
    .await;
    let first = verify(&h, &start, support::unix_now(), &["officer"]);
    let list = h.check("GET", RUNS, Some(&resident.cookie)).await;
    let second = verify(&h, &list, support::unix_now(), &[]);
    assert_ne!(first, second);
    assert!(start.header("authorization") == list.header("authorization"));
    assert_eq!(h.issuer.service_calls(), 1);
    assert_eq!(
        h.issuer.service_scopes(),
        [Some("flow:start flow:read-own flow:read-result".to_owned())]
    );
    h.issuer
        .set_person_scope("officer", FLOW_AUDIENCE, "openid");
    // The HTTP client dates the grant with the system monotonic clock.
    clock.advance(std::time::Instant::now().saturating_duration_since(clock.now()));
    clock.advance(Duration::from_secs(241));
    let read = h
        .check("GET", "/api/flow/v1/runs/run-1", Some(&officer.cookie))
        .await;
    verify(&h, &read, clock.wall_now().unix_timestamp(), &[]);
    assert_eq!(h.issuer.refresh_calls(), 1);
    h.stop().await;
}

#[tokio::test]
async fn an_unverifiable_permission_returns_unavailable_without_a_proof() {
    let h = pages(TestClock::new(), "", true).await;
    for fault in [
        Fault::OtherPersonClient,
        Fault::OtherPersonType,
        Fault::OtherPersonSigner,
        Fault::MultipleAccessAudiences,
    ] {
        h.issuer.set_fault(Some(fault));
        let person = h.sign_in("/staff/", "officer").await;
        h.issuer.set_fault(None);
        let reply = h.check("GET", RUNS, Some(&person.cookie)).await;
        assert_eq!(
            reply.header("registry-session-status"),
            Some("503"),
            "{fault:?}: {}",
            reply.status
        );
        assert!(reply.body.contains("session.unavailable"));
        assert!(reply.header("txn-token").is_none() && reply.header("authorization").is_none());
    }
    h.stop().await;
}

#[tokio::test]
async fn an_open_flow_uses_the_same_person_limit_across_sessions_and_no_person_grant() {
    let h = pages(
        TestClock::new(),
        "rateLimits:\n  perPerson: {requestsPerMinute: 1, burst: 3}\n",
        false,
    )
    .await;
    let first = h.sign_in("/staff/", "one").await;
    let second = h.sign_in("/staff/", "one").await;
    let other = h.sign_in("/staff/", "two").await;
    assert_eq!(first.hops, 2);
    verify(
        &h,
        &h.check("GET", RUNS, Some(&first.cookie)).await,
        support::unix_now(),
        &[],
    );
    let limited = h.check("GET", RUNS, Some(&second.cookie)).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.header("txn-token").is_none());
    verify(
        &h,
        &h.check("GET", RUNS, Some(&other.cookie)).await,
        support::unix_now(),
        &[],
    );
    h.stop().await;
}

#[tokio::test]
async fn a_renewal_outage_never_extends_a_permission_past_the_token_lifetime() {
    let clock = TestClock::new();
    let h = pages(clock.clone(), "", true).await;
    h.issuer
        .set_person_scope("officer", FLOW_AUDIENCE, "openid flow:role:officer");
    let officer = h.sign_in("/staff/", "officer").await;
    h.issuer.set_fault(Some(Fault::RenewalUnavailable));
    // The HTTP client dates the grant with the system monotonic clock.
    clock.advance(std::time::Instant::now().saturating_duration_since(clock.now()));
    clock.advance(Duration::from_secs(241));
    let current = h.check("GET", RUNS, Some(&officer.cookie)).await;
    verify(
        &h,
        &current,
        clock.wall_now().unix_timestamp(),
        &["officer"],
    );
    assert_eq!(h.issuer.refresh_calls(), 1);
    clock.advance(Duration::from_secs(60));
    let expired = h.check("GET", RUNS, Some(&officer.cookie)).await;
    assert_eq!(expired.header("registry-session-status"), Some("503"));
    assert!(expired.body.contains("session.unavailable"));
    assert!(expired.header("txn-token").is_none());
    h.stop().await;
}
