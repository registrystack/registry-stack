// SPDX-License-Identifier: Apache-2.0
//! Browser code redemption against an issuer that registers a signing key.

mod support;

use axum::http::StatusCode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_platform_crypto::jws::{parse_compact_jws, JwsLimits};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm, SigningAlgorithm};
use registry_platform_testing::{fixtures, sign_ed25519_compact_jwt_with_key};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use support::{
    browser, unix_now, AuditSink, Fault, Harness, Options, CITIZEN_CLIENT, PERSON_AUDIENCE,
    SESSION_COOKIE,
};

#[tokio::test]
async fn secret_client_signs_in_but_cannot_redeem_at_a_signed_client_registration() {
    let harness = Harness::start().await;
    harness.sign_in("/apply/", "citizen-a").await;
    assert_eq!(harness.issuer.token_calls(), 1);

    let (_, public) = fixtures::ed25519_pair();
    harness
        .issuer
        .register_signed_client(CITIZEN_CLIENT, public, harness.issuer.origin(), 300);

    let refused = harness.sign_in_attempt("/apply/", "citizen-b").await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.cookie_pair(SESSION_COOKIE).is_none());
    assert_eq!(harness.issuer.token_calls(), 2);
    assert_eq!(harness.issuer.accepted_client_assertions(), 0);
}

#[tokio::test]
async fn issuer_checks_the_registered_signature_claims_and_assertion_reuse() {
    let (wrong_key, _) = fixtures::ed25519_pair();
    let key = registry_platform_crypto::PrivateJwk::parse(fixtures::ED25519_ROTATED_PRIVATE_JWK)
        .expect("synthetic signing key");
    let harness = Harness::start_with_issuer(Options::default(), |issuer, _, document| {
        issuer.register_signed_client(CITIZEN_CLIENT, key.public(), issuer.origin(), 60);
        document
    })
    .await;
    let token_endpoint = format!("{}/token", harness.issuer.origin());
    let verifier = support::random(32);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let redirect = format!("{}/session/callback", harness.public);
    let http = browser();
    let authorization = http
        .get(format!("{}/authorize", harness.issuer.origin()))
        .query(&[
            ("client_id", CITIZEN_CLIENT),
            ("response_type", "code"),
            ("redirect_uri", &redirect),
            ("code_challenge_method", "S256"),
            ("code_challenge", &challenge),
            ("nonce", "test-nonce"),
            ("state", "test-state"),
            ("scope", "openid"),
            ("resource", PERSON_AUDIENCE),
        ])
        .send()
        .await
        .expect("authorize");
    assert_eq!(authorization.status(), StatusCode::FOUND);
    let callback = url::Url::parse(
        authorization.headers()["location"]
            .to_str()
            .expect("callback"),
    )
    .expect("callback URL");
    let code = callback
        .query_pairs()
        .find_map(|(name, value)| (name == "code").then(|| value.into_owned()))
        .expect("code");

    let redeem = |claims, signer: &registry_platform_crypto::PrivateJwk| {
        let assertion = sign_ed25519_compact_jwt_with_key(
            signer,
            "JWT",
            "registry-platform-testing-ed25519-2",
            claims,
        );
        http.post(&token_endpoint)
            .form(&[
                ("grant_type", "authorization_code"),
                ("client_id", CITIZEN_CLIENT),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &assertion),
                ("code", &code),
                ("code_verifier", &verifier),
                ("redirect_uri", &redirect),
                ("resource", PERSON_AUDIENCE),
            ])
            .send()
    };
    let now = unix_now();
    let claims = json!({
        "iss": CITIZEN_CLIENT,
        "sub": CITIZEN_CLIENT,
        "aud": harness.issuer.origin(),
        "exp": now + 30,
        "jti": "test-assertion",
    });

    for (claim, value) in [
        ("iss", json!("other-client")),
        ("sub", json!("other-client")),
        ("aud", json!(token_endpoint)),
        ("exp", json!(now + 120)),
        ("exp", json!(now - 1)),
        ("jti", json!("")),
    ] {
        let mut invalid = claims.clone();
        invalid[claim] = value;
        let response = redeem(invalid, &key).await.expect("token response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{claim}");
    }
    let wrong_signature = redeem(claims.clone(), &wrong_key)
        .await
        .expect("token response");
    assert_eq!(wrong_signature.status(), StatusCode::UNAUTHORIZED);
    let accepted = redeem(claims.clone(), &key).await.expect("token response");
    assert_eq!(accepted.status(), StatusCode::OK);
    let replay = redeem(claims, &key).await.expect("token response");
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(harness.issuer.accepted_client_assertions(), 1);
}

#[tokio::test]
async fn session_redeems_browser_codes_with_a_fresh_signed_client_assertion() {
    let logs = AuditSink::default();
    let writer = logs.clone();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish(),
    )
    .expect("one subscriber in this test binary");

    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("synthetic ES256 key");
    let public = key.public();
    let scalar = key.d.as_deref().expect("private scalar");
    let mut provider = None;
    let harness = Harness::start_with_issuer(Options::default(), |issuer, secrets, document| {
        let (external, signed) =
            support::external_kind(issuer, secrets, &document, CITIZEN_CLIENT, &key);
        provider = Some(external);
        signed
    })
    .await;
    let provider = provider.expect("external identity provider");

    for accepted in 1..=2 {
        let callback = harness.sign_in_attempt("/apply/", "signed-citizen").await;
        assert_eq!(provider.token_calls(), accepted);
        assert_eq!(provider.accepted_client_assertions(), accepted as usize);
        assert_eq!(callback.status, StatusCode::OK);
        let cookie = callback
            .cookie_pair(SESSION_COOKIE)
            .expect("session cookie");
        let checked = harness
            .check("GET", "/api/registry/records", Some(&cookie))
            .await;
        assert_eq!(checked.status, StatusCode::OK);
        let token = checked
            .header("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            .expect("product bearer");
        assert_eq!(support::audience_of(token), PERSON_AUDIENCE);
    }
    assert!(provider.issued_refresh_tokens().is_empty());

    provider.set_fault(Some(Fault::RejectClientAssertion));
    let refused = harness.sign_in_attempt("/apply/", "signed-citizen").await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.cookie_pair(SESSION_COOKIE).is_none());
    assert_eq!(provider.token_calls(), 3, "no retry or fallback");
    assert_eq!(provider.accepted_client_assertions(), 2);

    let audit = harness.audit_text();
    let sign_ins: Vec<_> = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit envelope"))
        .filter(|envelope| {
            envelope["phase"] == "response" && envelope["record"]["action"] == "sign-in"
        })
        .collect();
    assert_eq!(sign_ins.len(), 3, "all three callbacks were audited");
    for (record, outcome) in sign_ins.iter().zip(["ok", "ok", "refused"]) {
        assert_eq!(record["record"]["outcome"], outcome);
    }
    // The audit principal comes from the verified ID token subject. The
    // issuer-rejected callback never has a verified principal.
    assert!(sign_ins[0]["record"]["principalPseudonym"].is_string());
    assert!(sign_ins[1]["record"]["principalPseudonym"].is_string());
    assert!(sign_ins[2]["record"]["principalPseudonym"].is_null());

    let logs = logs.text();
    assert!(logs
        .lines()
        .any(|line| line.contains("invalid_client") && line.contains("citizen")));
    assert!(!logs.contains(support::ASSERTION_REJECTION_CANARY));
    assert!(!audit.contains(support::ASSERTION_REJECTION_CANARY));
    assert!(!logs.contains(scalar), "logs contain private key material");
    assert!(
        !audit.contains(scalar),
        "audit contains private key material"
    );
    let exchanges = harness.issuer.take_exchange_requests();
    assert_eq!(exchanges.len(), 2);
    for request in exchanges {
        assert!(!logs.contains(&request["subject_token"]));
        assert!(!audit.contains(&request["subject_token"]));
    }
    let requests = provider.take_signed_code_requests();
    assert_eq!(requests.len(), 3);
    let mut ids = std::collections::HashSet::new();
    let mut codes = std::collections::HashSet::new();
    for request in &requests {
        assert_eq!(request.assertion_fields, 1);
        assert_eq!(request.client_id.as_deref(), Some(CITIZEN_CLIENT));
        assert_eq!(
            request.assertion_type.as_deref(),
            Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        );
        assert!(!request.has_secret);
        assert!(!request.has_authorization_header);
        let code = request.code.as_deref().expect("authorization code");
        assert!(
            !code.is_empty() && codes.insert(code),
            "each request redeems a distinct code"
        );
        let raw = request.assertion.as_deref().expect("a signed assertion");
        let assertion =
            parse_compact_jws(raw, &JwsLimits::default()).expect("assertion compact JWS");
        let header = assertion.header();
        assert_eq!(header.len(), 3);
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"].as_str(), public.kid.as_deref());
        assert_eq!(header["typ"], "client-authentication+jwt");
        let payload = assertion
            .verify(&public, &[SigningAlgorithm::Es256])
            .expect("assertion verifies with the registered key");
        let claims: Value = serde_json::from_slice(payload).expect("assertion claims");
        assert_eq!(claims.as_object().expect("claims object").len(), 6);
        assert_eq!(claims["iss"], CITIZEN_CLIENT);
        assert_eq!(claims["sub"], CITIZEN_CLIENT);
        assert_eq!(claims["aud"], provider.origin());
        let issued = claims["iat"].as_i64().expect("numeric iat");
        let expires = claims["exp"].as_i64().expect("numeric exp");
        assert!((0..=10).contains(&(request.received_at - issued)));
        assert_eq!(expires - issued, 60);
        let jti = claims["jti"].as_str().expect("assertion ID");
        assert!(
            !jti.is_empty() && ids.insert(jti.to_owned()),
            "each code request has a fresh assertion ID"
        );
        for text in [&logs, &audit] {
            assert!(!text.contains(raw), "assertion leaked");
            assert!(!text.contains(jti), "assertion ID leaked");
        }
    }
}
