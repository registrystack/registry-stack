// SPDX-License-Identifier: Apache-2.0

//! Authorization-code callback outcomes for the shared token shapes. The
//! bearer expectations stay in the shared resource-server corpus.

use std::{collections::BTreeSet, sync::Arc};

use registry_platform_config::Posture;
use registry_platform_testing::{TokenCorpus, TokenSigner};
use serde::Deserialize;

use super::*;
use support::Callback;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Outcome {
    SignedIn,
    Refused,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PostureOutcomes {
    production: Outcome,
    development: Outcome,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    fixture: String,
    callback: Callback,
    #[serde(rename = "confirmation")]
    review: PostureOutcomes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expectations {
    schema: String,
    rows: Vec<Row>,
}

#[tokio::test]
async fn review_callback_matches_the_browser_token_corpus() {
    use support::start_callback_corpus_provider;

    let corpus = TokenCorpus::load().expect("the bearer token corpus is valid");
    let source = include_bytes!(
        "../../../../products/platform/conformance/tokens/browser-callback-expected.json"
    );
    let strict = registry_platform_canonical_json::parse_json_strict(source)
        .expect("the callback table is unique-member JSON");
    let expectations: Expectations =
        serde_json::from_value(strict).expect("the callback table is well formed");
    assert_eq!(
        expectations.schema,
        "registry.browser-callback-expectations/v1"
    );
    let mut keys = BTreeSet::new();
    for row in &expectations.rows {
        assert!(
            keys.insert((row.fixture.as_str(), row.callback)),
            "duplicate callback row"
        );
        let fixture = corpus
            .fixture(&row.fixture)
            .expect("unknown callback fixture");
        if fixture.token_use != "id" {
            assert_eq!(row.review.production, Outcome::Refused);
            assert_eq!(row.review.development, Outcome::Refused);
        }
    }
    for fixture in corpus
        .fixtures()
        .iter()
        .filter(|fixture| fixture.token_use == "id")
    {
        assert!(
            keys.iter().any(|(id, _)| *id == fixture.id),
            "missing callback row for {}",
            fixture.id
        );
    }

    let signer = Arc::new(TokenSigner::new());
    for posture in [Posture::Production, Posture::Development] {
        let mut signed_in = 0;
        let mut refused = 0;
        for row in &expectations.rows {
            let fixture = corpus.fixture(&row.fixture).unwrap().clone();
            let provider =
                start_callback_corpus_provider(Arc::clone(&signer), fixture, row.callback).await;
            let page = build_custom_issuer_page(&provider.issuer, posture, false)
                .await
                .unwrap();
            let response = redeem_corpus_callback(&page, &provider).await;
            let expected = match posture {
                Posture::Production => row.review.production,
                Posture::Development => row.review.development,
            };
            let context = format!("{posture:?} / {} / {:?}", row.fixture, row.callback);
            assert_eq!(provider.token_calls(), 1, "{context}");
            let session_cookie_name = match posture {
                Posture::Production => "__Host-confirmation-session",
                Posture::Development => "confirmation-session",
            };
            let cookie = response.set_cookie(session_cookie_name);
            let audit = std::fs::read_to_string(&page.audit_path).unwrap();
            let terminal: serde_json::Value =
                serde_json::from_str(audit.lines().last().expect("terminal callback audit"))
                    .unwrap();
            assert_eq!(terminal["phase"], "response", "{context}");
            assert_eq!(terminal["record"]["action"], "sign-in", "{context}");
            match expected {
                Outcome::SignedIn => {
                    signed_in += 1;
                    assert_eq!(response.status, StatusCode::OK, "{context}");
                    let cookie = cookie.expect("successful callback issues a session cookie");
                    assert!(cookie.contains("HttpOnly"), "{context}");
                    assert_eq!(
                        cookie.contains("; Secure"),
                        posture == Posture::Production,
                        "{context}"
                    );
                    assert_eq!(terminal["record"]["outcome"], "ok", "{context}");
                }
                Outcome::Refused => {
                    refused += 1;
                    assert_eq!(response.status, StatusCode::BAD_REQUEST, "{context}");
                    assert_eq!(response.error_code(), Some("sign-in-refused"), "{context}");
                    assert!(cookie.is_none(), "{context}");
                    assert_eq!(terminal["record"]["outcome"], "refused", "{context}");
                }
            }
        }
        assert!(signed_in > 0 && refused > 0);
        println!("confirmation callback {posture:?}: {signed_in} signed in, {refused} refused");
    }
}

async fn redeem_corpus_callback(
    page: &CustomIssuerPage,
    provider: &support::NarrowScopeProvider,
) -> support::Page {
    let sign_in = page
        .http
        .get(format!("{}{}", page.origin, sign_in_location()))
        .send()
        .await
        .unwrap();
    assert_eq!(sign_in.status(), StatusCode::SEE_OTHER);
    let cookie = cookie_pair(
        sign_in.headers()[reqwest::header::SET_COOKIE]
            .to_str()
            .unwrap(),
    );
    // The test provider gives the browser a local authorization code. In
    // production-shaped runtime config its advertised redirect is HTTPS.
    let redirect = url::Url::parse(
        sign_in.headers()[reqwest::header::LOCATION]
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let state = redirect
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1;
    let nonce = redirect
        .query_pairs()
        .find(|(key, _)| key == "nonce")
        .unwrap()
        .1;
    let code = provider.issue_code(&nonce);
    let callback = page
        .http
        .get(format!("{}/signin/callback", page.origin))
        .query(&[("state", state.as_ref()), ("code", &code)])
        .header(reqwest::header::COOKIE, cookie)
        .send()
        .await
        .unwrap();
    support::page(callback).await
}
