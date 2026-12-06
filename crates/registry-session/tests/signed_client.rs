// SPDX-License-Identifier: Apache-2.0
//! Browser code redemption against an issuer that registers a signing key.

mod support;

use axum::http::StatusCode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_platform_testing::{fixtures, sign_ed25519_compact_jwt_with_key};
use serde_json::json;
use sha2::{Digest, Sha256};
use support::{
    browser, unix_now, Harness, Options, CITIZEN_CLIENT, PERSON_AUDIENCE, SESSION_COOKIE,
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
    for token_endpoint_audience in [false, true] {
        assert_signed_redemption(token_endpoint_audience).await;
    }
}

async fn assert_signed_redemption(token_endpoint_audience: bool) {
    let (wrong_key, _) = fixtures::ed25519_pair();
    let key = registry_platform_crypto::PrivateJwk::parse(fixtures::ED25519_ROTATED_PRIVATE_JWK)
        .expect("synthetic signing key");
    let harness = Harness::start_with_issuer(Options::default(), |issuer, _, document| {
        let endpoint = format!("{}/token", issuer.origin());
        let (audience, _) = audiences(issuer.origin(), &endpoint, token_endpoint_audience);
        issuer.register_signed_client(CITIZEN_CLIENT, key.public(), audience, 60);
        document
    })
    .await;
    let token_endpoint = format!("{}/token", harness.issuer.origin());
    let (audience, other_audience) = audiences(
        harness.issuer.origin(),
        &token_endpoint,
        token_endpoint_audience,
    );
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
        "aud": audience,
        "exp": now + 30,
        "jti": "test-assertion",
    });

    for (claim, value) in [
        ("iss", json!("other-client")),
        ("sub", json!("other-client")),
        ("aud", json!(other_audience)),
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

// The fixture can pin either audience independently of the runtime profile.
fn audiences<'a>(
    issuer: &'a str,
    token_endpoint: &'a str,
    token_endpoint_audience: bool,
) -> (&'a str, &'a str) {
    if token_endpoint_audience {
        (token_endpoint, issuer)
    } else {
        (issuer, token_endpoint)
    }
}
