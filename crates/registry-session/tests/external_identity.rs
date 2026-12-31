// SPDX-License-Identifier: Apache-2.0

mod support;

use std::time::Duration;

use axum::http::StatusCode;
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use serde_json::{json, Value};
use support::{
    captured_logs, external_kind, page, AuditSink, FakeIssuer, Fault, Harness, Options, TestClock,
    CASEWORK_AUDIENCE, EXCHANGE_CLIENT, FLOW_COOKIE, PERSON_AUDIENCE, SESSION_COOKIE, STAFF_CLIENT,
};

async fn setup(options: Options) -> (Harness, FakeIssuer) {
    setup_with_product_scopes(options, "[]").await
}

async fn setup_with_product_scopes(options: Options, scopes: &str) -> (Harness, FakeIssuer) {
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("sign-in key");
    let mut provider = None;
    let harness = Harness::start_with_issuer(options, |issuer, secrets, document| {
        let (external, config) = external_kind(issuer, secrets, &document, STAFF_CLIENT, &key);
        provider = Some(external);
        config.replacen("      scopes: []", &format!("      scopes: {scopes}"), 1)
    })
    .await;
    (harness, provider.expect("external provider"))
}

/// A product token as the product issuer signs it, naming that issuer unless
/// `claims` says otherwise.
fn product_jwt(harness: &Harness, mut claims: Value) -> String {
    if claims.get("iss").is_none() {
        claims["iss"] = json!(harness.issuer.origin());
    }
    harness.issuer.machine_jwt("at+jwt", claims)
}

#[tokio::test]
async fn one_browser_hop_exchanges_the_verified_identity_for_all_audiences() {
    let (harness, provider) = setup(Options::default()).await;
    let signed = harness.sign_in("/staff/", "external-person").await;
    assert_eq!(signed.hops, 1);
    assert_eq!(harness.issuer.authorize_calls(), 0);
    assert_eq!(provider.authorize_calls(), 1);
    assert_eq!(provider.token_calls(), 1);
    assert_eq!(provider.accepted_client_assertions(), 1);
    assert!(!provider.authorize_log()[0].contains_key("resource"));
    assert!(provider.issued_refresh_tokens().is_empty());

    assert_eq!(
        harness
            .get("/session/me", Some(&signed.cookie))
            .await
            .json()["claims"]["sub"],
        "external-person"
    );
    let requests = harness.issuer.take_exchange_requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0]["subject_token"] == requests[1]["subject_token"]);
    let expected_fields = [
        "grant_type",
        "subject_token",
        "subject_token_type",
        "requested_token_type",
        "resource",
        "client_id",
        "client_assertion_type",
        "client_assertion",
    ];
    for (request, resource) in requests.iter().zip([PERSON_AUDIENCE, CASEWORK_AUDIENCE]) {
        assert_eq!(request.len(), expected_fields.len());
        assert!(expected_fields
            .iter()
            .all(|field| request.contains_key(*field)));
        assert_eq!(
            request["grant_type"],
            "urn:ietf:params:oauth:grant-type:token-exchange"
        );
        assert_eq!(
            request["subject_token_type"],
            "urn:ietf:params:oauth:token-type:id_token"
        );
        assert_eq!(
            request["requested_token_type"],
            "urn:ietf:params:oauth:token-type:access_token"
        );
        assert_eq!(request["resource"], resource);
        assert_eq!(request["client_id"], EXCHANGE_CLIENT);
    }
    assert_eq!(harness.issuer.accepted_client_assertions(), 2);
    assert!(!harness.audit_text().contains(&requests[0]["subject_token"]));

    let out = harness
        .sign_out(Some(&signed.cookie), &[("origin", &harness.public)])
        .await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert_eq!(out.location(), "/session/signed-out");
    assert!(out
        .set_cookie(SESSION_COOKIE)
        .expect("cleared cookie")
        .contains("Max-Age=0"));
    assert_eq!(harness.store.session_count().await.expect("store"), 0);
    assert_eq!(provider.token_calls(), 1);
    assert_eq!(harness.issuer.token_calls(), 2);
    assert_eq!(provider.revoke_calls(), 0);
    assert_eq!(harness.issuer.revoke_calls(), 0);
    assert!(provider.end_session_visits().is_empty());
}

#[tokio::test]
async fn a_direct_call_to_registry_documents_carries_the_sign_in_issuer() {
    let (harness, provider) = setup(Options {
        functions: true,
        ..Options::default()
    })
    .await;
    let signed = harness.sign_in("/staff/", "external-person").await;
    let answer = harness
        .check("GET", "/api/documents/v1/grants", Some(&signed.cookie))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let bearer = answer
        .header("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .expect("the bearer of the session")
        .to_owned();
    let token = answer.header("txn-token").expect("a signed context");
    assert!(answer.header("registry-acting-for").is_none());
    let context = harness
        .call_context_verifier
        .clone()
        .expect("a context key")
        .accept_direct_page_without_party()
        .verify_token(token, PERSON_AUDIENCE, &bearer)
        .expect("the context verifies");
    let person = context.person().expect("a person");
    assert_eq!(person.sign_in_issuer, provider.origin());
    assert_ne!(person.sign_in_issuer, harness.issuer.origin());
    assert_eq!(person.subject, "external-person");
    assert!(context.acting_for.is_none() && context.function.is_none());
}

#[tokio::test]
async fn a_direct_call_to_another_product_carries_no_context() {
    let (harness, _provider) = setup(Options {
        functions: true,
        ..Options::default()
    })
    .await;
    let signed = harness.sign_in("/staff/", "external-person").await;
    for path in ["/api/registry/records", "/api/casework/v1/review-tasks"] {
        let answer = harness.check("GET", path, Some(&signed.cookie)).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.body);
        assert!(answer.header("authorization").is_some(), "{path}");
        assert!(answer.header("txn-token").is_none(), "{path}");
    }
}

#[tokio::test]
async fn without_a_signing_key_a_direct_call_to_registry_documents_carries_no_context() {
    let harness = Harness::start_with(Options::default()).await;
    let signed = harness.sign_in("/staff/", "person-from-home").await;
    let answer = harness
        .check("GET", "/api/documents/v1/grants", Some(&signed.cookie))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert!(answer.header("authorization").is_some());
    assert!(answer.header("txn-token").is_none());
}

#[tokio::test]
async fn product_exchange_scopes_follow_the_requested_audience() {
    for (scopes, expected) in [
        (
            format!(
                "{{{PERSON_AUDIENCE}: [registry:review], {CASEWORK_AUDIENCE}: [casework:work]}}"
            ),
            [Some("registry:review"), Some("casework:work")],
        ),
        (
            format!("{{{PERSON_AUDIENCE}: [], {CASEWORK_AUDIENCE}: [casework:work]}}"),
            [None, Some("casework:work")],
        ),
        (
            "[registry:review, casework:work]".to_owned(),
            [Some("registry:review casework:work"); 2],
        ),
    ] {
        let (harness, _) = setup_with_product_scopes(
            Options {
                source_reads: true,
                ..Options::default()
            },
            &scopes,
        )
        .await;
        // The issuer answers each audience with exactly the scopes it was asked for.
        harness.issuer.exchange_answers(
            expected
                .iter()
                .map(|scope| scope.map_or(json!({}), |scope| json!({"scope": scope})))
                .collect(),
        );
        harness.sign_in("/staff/", "external-reviewer").await;
        let requests = harness.issuer.take_exchange_requests();
        assert_eq!(requests.len(), 2);
        for ((request, audience), scope) in requests
            .iter()
            .zip([PERSON_AUDIENCE, CASEWORK_AUDIENCE])
            .zip(expected)
        {
            assert_eq!(request["resource"], audience);
            assert_eq!(request.get("scope").map(String::as_str), scope);
        }
    }
}

#[tokio::test]
async fn the_callback_and_id_token_are_bound_to_the_kind_provider() {
    let (harness, provider) = setup(Options::default()).await;
    for issuer in [
        None,
        Some(harness.issuer.origin()),
        Some("https://another-provider.example"),
    ] {
        let start = harness.start_sign_in("/staff/").await;
        let flow = start.cookie_pair(FLOW_COOKIE).expect("flow cookie");
        let callback = harness.authorize_as(start.location(), "person").await;
        let mut callback = url::Url::parse(&callback).expect("callback URL");
        let pairs = callback
            .query_pairs()
            .into_owned()
            .filter(|(name, _)| name != "iss")
            .collect::<Vec<_>>();
        let mut query = callback.query_pairs_mut();
        query.clear().extend_pairs(pairs);
        if let Some(issuer) = issuer {
            query.append_pair("iss", issuer);
        }
        drop(query);
        let answer = harness.callback(callback.as_str(), Some(&flow)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert!(answer.cookie_pair(SESSION_COOKIE).is_none());
    }
    assert_eq!(provider.token_calls(), 0);
    for fault in [
        Fault::ProductIssuerSignature,
        Fault::WrongAudience,
        Fault::WrongNonce,
        Fault::EmptySubject,
    ] {
        provider.set_fault(Some(fault));
        let answer = harness.sign_in_attempt("/staff/", "person").await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{fault:?}");
        assert!(answer.cookie_pair(SESSION_COOKIE).is_none());
    }
    assert_eq!(provider.token_calls(), 4);
    assert_eq!(harness.issuer.token_calls(), 0);
}

#[tokio::test]
async fn refusing_the_second_exchange_keeps_even_the_first_audience_out_of_the_store() {
    let (harness, _) = setup(Options::default()).await;
    let wrong_subject = product_jwt(
        &harness,
        json!({
            "sub": "someone-else",
            "aud": CASEWORK_AUDIENCE,
        }),
    );
    let wrong_audience = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": PERSON_AUDIENCE,
        }),
    );
    for failure in [
        json!({"expires_in": null}),
        json!({"expires_in": 0}),
        json!({"expires_in": -1}),
        json!({"expires_in": 3601}),
        json!({"token_type": "Basic"}),
        json!({"access_token": "opaque"}),
        json!({"access_token": wrong_subject}),
        json!({"access_token": wrong_audience}),
    ] {
        harness.issuer.exchange_answers(vec![json!({}), failure]);
        let answer = harness.sign_in_attempt("/staff/", "person").await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert!(answer.cookie_pair(SESSION_COOKIE).is_none());
        assert_eq!(harness.store.session_count().await.expect("store"), 0);
        let requests = harness.issuer.take_exchange_requests();
        assert_eq!(requests.len(), 2);
        assert!(!harness.audit_text().contains(&requests[0]["subject_token"]));
    }
    harness.issuer.exchange_answers(vec![
        json!({"expires_in": 3600, "refresh_token": "unused-refresh"}),
    ]);
    let signed = harness.sign_in("/staff/", "person").await;
    assert_eq!(signed.hops, 1);
    assert_eq!(harness.store.session_count().await.expect("store"), 1);
    assert_eq!(harness.issuer.refresh_calls(), 0);
    assert_eq!(harness.issuer.revoke_calls(), 0);
}

#[tokio::test]
async fn an_exchanged_token_of_another_issuer_refuses_the_whole_sign_in() {
    let (harness, provider) = setup(Options::default()).await;
    let token = |issuer: Value| {
        product_jwt(
            &harness,
            json!({"iss": issuer, "sub": "person", "aud": CASEWORK_AUDIENCE}),
        )
    };
    // The sign-in provider's own name is not the product issuer's either.
    for issuer in [
        json!(provider.origin()),
        json!(format!("{}/", harness.issuer.origin())),
        Value::Null,
    ] {
        harness
            .issuer
            .exchange_answers(vec![json!({}), json!({"access_token": token(issuer)})]);
        let answer = harness.sign_in_attempt("/staff/", "person").await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert!(answer.cookie_pair(SESSION_COOKIE).is_none());
        assert_eq!(harness.store.session_count().await.expect("store"), 0);
        assert_eq!(harness.issuer.take_exchange_requests().len(), 2);
    }
    harness.issuer.exchange_answers(vec![
        json!({}),
        json!({"access_token": token(json!(harness.issuer.origin()))}),
    ]);
    harness.sign_in("/staff/", "person").await;
    assert_eq!(harness.store.session_count().await.expect("store"), 1);
}

#[tokio::test]
async fn casework_source_exchange_requires_the_source_to_be_the_only_audience() {
    let (harness, _) = setup(Options {
        source_reads: true,
        ..Options::default()
    })
    .await;
    let token = product_jwt(
        &harness,
        json!({
            "sub": "reviewer",
            "aud": [PERSON_AUDIENCE, CASEWORK_AUDIENCE],
        }),
    );
    harness
        .issuer
        .exchange_answers(vec![json!({"access_token": token})]);
    let response = harness.sign_in_attempt("/staff/", "reviewer").await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert!(response.cookie_pair(SESSION_COOKIE).is_none());
    assert_eq!(harness.store.session_count().await.expect("store"), 0);
    let requests = harness.issuer.take_exchange_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["resource"], PERSON_AUDIENCE);
}

#[tokio::test]
async fn the_external_session_still_honors_idle_and_absolute_deadlines() {
    let clock = TestClock::new();
    let (harness, _) = setup(Options {
        clock: Some(clock.clone()),
        edit: Box::new(|document| {
            document.replace(
                "\nsession:\n",
                "\nsession:\n  absoluteLifetimeSeconds: 700\n  idleLifetimeSeconds: 300\n",
            )
        }),
        ..Options::default()
    })
    .await;
    harness.issuer.set_access_lifetime(900);
    let idle = harness.sign_in("/staff/", "idle").await;
    let active = harness.sign_in("/staff/", "active").await;
    for _ in 0..3 {
        clock.advance(Duration::from_secs(200));
        assert_eq!(
            harness
                .get("/session/me", Some(&active.cookie))
                .await
                .status,
            StatusCode::OK
        );
    }
    assert_eq!(
        harness.get("/session/me", Some(&idle.cookie)).await.status,
        StatusCode::UNAUTHORIZED
    );
    clock.advance(Duration::from_secs(100));
    assert_eq!(
        harness
            .get("/session/me", Some(&active.cookie))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(harness.issuer.token_calls(), 4);
}

#[tokio::test]
async fn product_expiry_during_sign_in_audit_prevents_session_admission() {
    let clock = TestClock::new();
    let audit = AuditSink::default();
    let (harness, _) = setup(Options {
        clock: Some(clock.clone()),
        audit_sink: Some(audit.clone()),
        ..Options::default()
    })
    .await;
    harness.issuer.set_access_lifetime(1);
    audit.advance_clock_on_next_write(clock, Duration::from_secs(2));
    let refused = harness.sign_in_attempt("/staff/", "person").await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.cookie_pair(SESSION_COOKIE).is_none());
    assert_eq!(harness.store.session_count().await.expect("store"), 0);
    assert_eq!(harness.issuer.token_calls(), 2);
}

#[tokio::test]
async fn configured_exchange_scopes_are_sent_only_to_the_product_issuer() {
    let (harness, provider) = setup(Options {
        edit: Box::new(|config| {
            config.replace(
                "      scopes: []",
                "      scopes: [records:read, review:read]",
            )
        }),
        ..Options::default()
    })
    .await;
    harness
        .issuer
        .exchange_answers(vec![json!({"scope": "records:read review:read"}); 2]);
    assert_eq!(harness.sign_in("/staff/", "person").await.hops, 1);
    let requests = harness.issuer.take_exchange_requests();
    assert_eq!(requests.len(), 2);
    assert!(requests
        .iter()
        .all(|request| request["scope"] == "records:read review:read"));
    assert_eq!(
        provider.authorize_log()[0]["scope"],
        "openid registry:read casework:work"
    );
}

#[tokio::test]
async fn earliest_product_expiry_ends_the_session_at_all_doors_and_in_the_reaper() {
    let clock = TestClock::new();
    let audit = AuditSink::default();
    let (harness, provider) = setup(Options {
        audit_sink: Some(audit.clone()),
        clock: Some(clock.clone()),
        functions: true,
        source_reads: true,
        ..Options::default()
    })
    .await;
    let mut sessions = Vec::new();
    for index in 0..3 {
        harness
            .issuer
            .exchange_answers(vec![json!({"expires_in": 120}), json!({"expires_in": 2})]);
        sessions.push(harness.sign_in("/staff/", &format!("person-{index}")).await);
        assert_eq!(harness.issuer.take_exchange_requests().len(), 2);
    }
    let cookie = &sessions[0].cookie;
    let function = page(
        harness
            .http
            .post(format!("{}/check/api/functions/renew", harness.check))
            .header("cookie", cookie)
            .header("registry-client", "page")
            .header("origin", &harness.public)
            .send()
            .await
            .expect("response"),
    )
    .await;
    let pass = function.header("registry-call-pass").expect("active pass");
    let casework = page(
        harness
            .http
            .get(format!(
                "{}/check/api/casework/v1/review-tasks",
                harness.check
            ))
            .header("cookie", &sessions[1].cookie)
            .header("registry-client", "page")
            .send()
            .await
            .expect("response"),
    )
    .await;
    let bearer = casework
        .header("authorization")
        .expect("active Casework bearer");

    clock.advance(Duration::from_secs(3));
    let door = harness.pass.as_deref().expect("pass listener");
    let swap = page(
        harness
            .http
            .get(format!("{door}/pass/products/permits/records"))
            .header("authorization", format!("Bearer {pass}"))
            .header("registry-function-authority", "caller")
            .header(
                "registry-declaration-digest",
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            )
            .send()
            .await
            .expect("response"),
    )
    .await;
    assert_eq!(swap.status, StatusCode::UNAUTHORIZED);
    assert!(swap.body.contains("session.expired"));
    let review = harness.review.as_deref().expect("review listener");
    let source = page(
        harness
            .http
            .get(format!(
                "{review}/review/source/v1/registry?accessProfile=reviewer"
            ))
            .header("authorization", bearer)
            .send()
            .await
            .expect("response"),
    )
    .await;
    assert_eq!(source.status, StatusCode::UNAUTHORIZED);
    assert!(source.body.contains("session.expired"));

    let page_check = harness.check("GET", "/staff/", Some(cookie)).await;
    assert!(page_check.location().contains("/session/sign-in"));
    let me = harness.get("/session/me", Some(cookie)).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    assert_eq!(me.json()["code"], "session.expired");
    let product = harness
        .check("GET", "/api/registry/v1/records", Some(cookie))
        .await;
    assert_eq!(product.status, StatusCode::UNAUTHORIZED);
    assert_eq!(product.json()["code"], "session.expired");
    let function = page(
        harness
            .http
            .post(format!("{}/check/api/functions/renew", harness.check))
            .header("cookie", cookie)
            .header("registry-client", "page")
            .header("origin", &harness.public)
            .send()
            .await
            .expect("response"),
    )
    .await;
    assert_eq!(function.status, StatusCode::UNAUTHORIZED);
    assert_eq!(function.json()["code"], "session.expired");
    assert_eq!(harness.store.reap().await.1, 1);
    audit
        .wait_for(|text| text.matches("\"action\":\"session-ended\"").count() >= 3)
        .await;
    assert_eq!(harness.store.session_count().await.expect("store"), 0);
    assert_eq!(provider.token_calls(), 3);
    assert_eq!(harness.issuer.token_calls(), 6);
}

#[tokio::test]
async fn repeat_sign_in_uses_the_same_issuer_subject_pair_and_audit_pseudonym() {
    let (harness, provider) = setup(Options {
        extra_document: "rateLimits:\n  perPerson:\n    requestsPerMinute: 1\n    burst: 7\n"
            .to_owned(),
        ..Options::default()
    })
    .await;
    let mut sessions = Vec::new();
    for _ in 0..4 {
        sessions.push(harness.sign_in("/staff/", "repeat-person").await);
    }
    assert_eq!(harness.store.session_count().await.expect("store"), 3);
    let expired = harness.get("/session/me", Some(&sessions[0].cookie)).await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
    for session in &sessions[1..] {
        let live = harness.get("/session/me", Some(&session.cookie)).await;
        assert_eq!(live.json()["claims"]["sub"], "repeat-person");
    }
    let audit = harness.audit_text();
    let records = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit envelope"))
        .filter(|record| record["phase"] == "response" && record["record"]["action"] == "sign-in")
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 4);
    let pseudonym = &records[0]["record"]["principalPseudonym"];
    assert!(pseudonym.is_string());
    assert!(records
        .iter()
        .all(|record| record["record"]["principalPseudonym"] == *pseudonym));
    let limited = harness.get("/session/me", Some(&sessions[3].cookie)).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    let legacy = harness.sign_in("/apply/", "repeat-person").await;
    let live = harness.get("/session/me", Some(&legacy.cookie)).await;
    assert_eq!(live.json()["claims"]["sub"], "repeat-person");
    assert_eq!(harness.store.session_count().await.expect("store"), 4);
    let audit = harness.audit_text();
    let legacy_pseudonym = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit envelope"))
        .rfind(|record| record["phase"] == "response" && record["record"]["action"] == "sign-in")
        .expect("legacy sign-in");
    assert_ne!(&legacy_pseudonym["record"]["principalPseudonym"], pseudonym);
    assert_ne!(provider.origin(), harness.issuer.origin());
}

#[tokio::test]
async fn widened_exchange_response_or_claim_scope_refuses_the_whole_sign_in() {
    // S1: in a two-product sign-in, an extra scope on one audience (in the
    // response scope parameter or the token's scope claim) refuses the whole
    // sign-in and keeps no grant.
    let scopes =
        format!("{{{PERSON_AUDIENCE}: [records:read], {CASEWORK_AUDIENCE}: [casework:work]}}");
    let (harness, _) = setup_with_product_scopes(Options::default(), &scopes).await;

    let widened_jwt_string = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": CASEWORK_AUDIENCE,
            "scope": "casework:work casework:admin",
        }),
    );
    let widened_jwt_array = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": CASEWORK_AUDIENCE,
            "scope": ["casework:work", "casework:admin"],
        }),
    );
    let malformed_jwt_scope = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": CASEWORK_AUDIENCE,
            "scope": 42,
        }),
    );
    let widened_jwt_scp_string = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": CASEWORK_AUDIENCE,
            "scp": "casework:work casework:admin",
        }),
    );
    let widened_jwt_scp_array = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": CASEWORK_AUDIENCE,
            "scp": ["casework:work", "casework:admin"],
        }),
    );
    let malformed_jwt_scp = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": CASEWORK_AUDIENCE,
            "scp": 42,
        }),
    );

    for second_answer in [
        json!({"scope": "casework:work casework:admin"}),
        json!({"access_token": widened_jwt_string}),
        json!({"access_token": widened_jwt_array}),
        json!({"access_token": malformed_jwt_scope}),
        json!({"access_token": widened_jwt_scp_string}),
        json!({"access_token": widened_jwt_scp_array}),
        json!({"access_token": malformed_jwt_scp}),
    ] {
        harness
            .issuer
            .exchange_answers(vec![json!({"scope": "records:read"}), second_answer]);
        let answer = harness.sign_in_attempt("/staff/", "person").await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert!(answer.cookie_pair(SESSION_COOKIE).is_none());
        assert_eq!(harness.store.session_count().await.expect("store"), 0);
        let requests = harness.issuer.take_exchange_requests();
        assert_eq!(requests.len(), 2);
    }

    // Matching exact response and claim scopes succeeds.
    let exact_person = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": PERSON_AUDIENCE,
            "scope": "records:read",
        }),
    );
    let exact_casework = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": CASEWORK_AUDIENCE,
            "scope": "casework:work",
        }),
    );
    harness.issuer.exchange_answers(vec![
        json!({"access_token": exact_person, "scope": "records:read"}),
        json!({"access_token": exact_casework, "scope": "casework:work"}),
    ]);
    let signed = harness.sign_in("/staff/", "person").await;
    assert_eq!(signed.hops, 1);
    assert_eq!(harness.store.session_count().await.expect("store"), 1);
}

#[tokio::test]
async fn exchange_returning_fewer_scopes_than_requested_refuses_the_whole_sign_in() {
    // In a two-product sign-in, a narrowed scope set on one audience (in the
    // response scope parameter or the token's scope or scp claim) refuses
    // the whole sign-in and keeps no grant.
    let scopes = format!(
        "{{{PERSON_AUDIENCE}: [records:read], {CASEWORK_AUDIENCE}: [casework:work, casework:read]}}"
    );
    let (harness, _) = setup_with_product_scopes(Options::default(), &scopes).await;
    let narrowed_claim = product_jwt(
        &harness,
        json!({"sub": "person", "aud": CASEWORK_AUDIENCE, "scope": "casework:work"}),
    );
    let narrowed_scp = product_jwt(
        &harness,
        json!({"sub": "person", "aud": CASEWORK_AUDIENCE, "scp": ["casework:work"]}),
    );
    let narrowed_claim_exact_response = product_jwt(
        &harness,
        json!({"sub": "person", "aud": CASEWORK_AUDIENCE, "scope": "casework:read"}),
    );
    for second_answer in [
        json!({"scope": "casework:work"}),
        json!({"scope": ""}),
        json!({"access_token": narrowed_claim}),
        json!({"access_token": narrowed_scp}),
        json!({
            "access_token": narrowed_claim_exact_response,
            "scope": "casework:work casework:read",
        }),
    ] {
        harness
            .issuer
            .exchange_answers(vec![json!({"scope": "records:read"}), second_answer]);
        let answer = harness.sign_in_attempt("/staff/", "person").await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert!(answer.cookie_pair(SESSION_COOKIE).is_none());
        assert_eq!(harness.store.session_count().await.expect("store"), 0);
        assert_eq!(harness.issuer.take_exchange_requests().len(), 2);
    }

    // The same scopes in another order are the requested set.
    harness.issuer.exchange_answers(vec![
        json!({"scope": "records:read"}),
        json!({"scope": "casework:read casework:work"}),
    ]);
    assert_eq!(harness.sign_in("/staff/", "person").await.hops, 1);
    assert_eq!(harness.store.session_count().await.expect("store"), 1);
}

#[tokio::test]
async fn exchange_token_without_any_scope_when_scopes_were_requested_refuses_the_whole_sign_in() {
    // A non-empty request answered by a token that states no scope in the
    // response or in a claim refuses the whole sign-in, on either audience.
    let scopes =
        format!("{{{PERSON_AUDIENCE}: [records:read], {CASEWORK_AUDIENCE}: [casework:work]}}");
    let (harness, _) = setup_with_product_scopes(Options::default(), &scopes).await;
    // A refused first audience stops before the second exchange.
    for (answers, exchanges) in [
        (vec![json!({"scope": "records:read"}), json!({})], 2),
        (vec![json!({}), json!({"scope": "casework:work"})], 1),
    ] {
        harness.issuer.exchange_answers(answers);
        let answer = harness.sign_in_attempt("/staff/", "person").await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert!(answer.cookie_pair(SESSION_COOKIE).is_none());
        assert_eq!(harness.store.session_count().await.expect("store"), 0);
        assert_eq!(harness.issuer.take_exchange_requests().len(), exchanges);
    }
}

#[tokio::test]
async fn exchange_scope_mismatch_log_names_audience_missing_and_extra_but_no_token() {
    captured_logs();
    let scopes = format!(
        "{{{PERSON_AUDIENCE}: [records:read], {CASEWORK_AUDIENCE}: [casework:mismatch-kept, casework:mismatch-missing]}}"
    );
    let (harness, _) = setup_with_product_scopes(Options::default(), &scopes).await;
    let token = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": CASEWORK_AUDIENCE,
            "jti": "scope-mismatch-log-token",
            "scope": "casework:mismatch-kept casework:mismatch-extra",
        }),
    );
    harness.issuer.exchange_answers(vec![
        json!({"scope": "records:read"}),
        json!({"access_token": token}),
    ]);
    let answer = harness.sign_in_attempt("/staff/", "person").await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(harness.store.session_count().await.expect("store"), 0);

    let text = captured_logs();
    // The shared subscriber colours field names; compare the plain text.
    let plain = |line: &str| {
        let mut out = String::new();
        let mut escape = false;
        for character in line.chars() {
            match (escape, character) {
                (false, '\u{1b}') => escape = true,
                (false, _) => out.push(character),
                (true, 'm') => escape = false,
                (true, _) => {}
            }
        }
        out
    };
    let line = text
        .lines()
        .map(plain)
        .find(|line| {
            line.contains("the product token exchange returned scopes that differ from the request")
                && line.contains("casework:mismatch-missing")
        })
        .expect("one operator line names the scope mismatch");
    assert!(
        line.contains("sign_in_kind="),
        "the line names the sign-in kind"
    );
    assert!(
        line.contains(CASEWORK_AUDIENCE),
        "the line names the audience"
    );
    assert!(line.contains("missing="), "the line names missing scopes");
    assert!(line.contains("extra="), "the line names extra scopes");
    assert!(
        line.contains("casework:mismatch-extra"),
        "the line names the extra scope"
    );
    assert!(
        !line.contains("casework:mismatch-kept"),
        "a matching scope is not named"
    );
    let signature = token.rsplit('.').next().expect("signature");
    assert!(!text.contains(&token), "the logs carry no product token");
    assert!(
        !text.contains(signature),
        "the logs carry no token signature"
    );
    assert!(
        !text.contains("scope-mismatch-log-token"),
        "the logs carry no token claim"
    );
}

#[tokio::test]
async fn invalid_scope_from_one_audience_exchange_refuses_the_whole_sign_in() {
    // S2: invalid_scope on one audience refuses the whole sign-in and stores no grant.
    let scopes =
        format!("{{{PERSON_AUDIENCE}: [records:read], {CASEWORK_AUDIENCE}: [casework:work]}}");
    let (harness, _) = setup_with_product_scopes(Options::default(), &scopes).await;
    harness.issuer.exchange_answers(vec![
        json!({"scope": "records:read"}),
        json!({"oauth_error": "invalid_scope"}),
    ]);
    let answer = harness.sign_in_attempt("/staff/", "person").await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(answer.cookie_pair(SESSION_COOKIE).is_none());
    assert_eq!(harness.store.session_count().await.expect("store"), 0);
    let requests = harness.issuer.take_exchange_requests();
    assert_eq!(requests.len(), 2);
}

#[tokio::test]
async fn empty_exchange_scope_request_refuses_any_returned_response_or_claim_scope() {
    // S3: a token claim or response scope holding any scope with an empty request is refused.
    let (harness, _) = setup(Options::default()).await;
    let scoped_claim = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": PERSON_AUDIENCE,
            "scope": "records:read",
        }),
    );
    let scoped_array_claim = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": PERSON_AUDIENCE,
            "scope": ["records:read"],
        }),
    );
    let scoped_scp_claim = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": PERSON_AUDIENCE,
            "scp": "records:read",
        }),
    );
    let scoped_scp_array_claim = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": PERSON_AUDIENCE,
            "scp": ["records:read"],
        }),
    );
    for first_answer in [
        json!({"scope": "records:read"}),
        json!({"access_token": scoped_claim}),
        json!({"access_token": scoped_array_claim}),
        json!({"access_token": scoped_scp_claim}),
        json!({"access_token": scoped_scp_array_claim}),
    ] {
        harness.issuer.exchange_answers(vec![first_answer]);
        let answer = harness.sign_in_attempt("/staff/", "person").await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert!(answer.cookie_pair(SESSION_COOKIE).is_none());
        assert_eq!(harness.store.session_count().await.expect("store"), 0);
        let requests = harness.issuer.take_exchange_requests();
        assert_eq!(requests.len(), 1);
    }

    // Empty string scope claim or omitted scope claim is accepted for an empty request.
    let empty_scope_claim = product_jwt(
        &harness,
        json!({
            "sub": "person",
            "aud": PERSON_AUDIENCE,
            "scope": "",
        }),
    );
    harness.issuer.exchange_answers(vec![
        json!({"access_token": empty_scope_claim, "scope": ""}),
        json!({}),
    ]);
    let signed = harness.sign_in("/staff/", "person").await;
    assert_eq!(signed.hops, 1);
    assert_eq!(harness.store.session_count().await.expect("store"), 1);
}
