//! A fetched key set may carry keys this crate cannot use: an `AKP` ML-DSA
//! key (RFC 9964), an `OKP` X25519 encryption key, or a key with a required
//! member missing. RFC 7517 section 5 asks a consumer to ignore those. These
//! tests pin that the usable keys still verify, at a cold start and at a
//! refresh, and that nothing a skipped key says widens what verifies.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::{routing::get, Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use registry_platform_httputil::FetchUrlPolicy;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use crate::{
    JwksFetcher, JwksFetcherConfig, OidcError, TokenVerifier, TokenVerifierConfig,
    DEFAULT_DOC_BYTES,
};

const ISSUER: &str = "https://issuer.example.org";
const SECRET: &[u8] = b"usable-secret-usable-secret-usable-secret";

/// The keys a fetched set may carry beside the ones we use, by case name.
fn unusable_keys(kid: &str) -> Vec<(&'static str, Value)> {
    vec![
        (
            "AKP ML-DSA-65",
            json!({
                "kty": "AKP",
                "alg": "ML-DSA-65",
                "use": "sig",
                "kid": kid,
                // An ML-DSA-65 public key is 1952 bytes. The bytes are not
                // checked by anything here, so any value of that size will do.
                "pub": URL_SAFE_NO_PAD.encode([7_u8; 1952]),
            }),
        ),
        (
            "OKP X25519",
            json!({
                "kty": "OKP",
                "crv": "X25519",
                "use": "enc",
                "kid": kid,
                "x": URL_SAFE_NO_PAD.encode([9_u8; 32]),
            }),
        ),
        (
            "RSA missing e",
            json!({
                "kty": "RSA",
                "alg": "RS256",
                "kid": kid,
                "n": URL_SAFE_NO_PAD.encode([0xff_u8; 256]),
            }),
        ),
        ("not an object", json!(kid)),
    ]
}

fn usable_key(kid: &str) -> Value {
    json!({
        "kty": "oct",
        "kid": kid,
        "alg": "HS256",
        "k": URL_SAFE_NO_PAD.encode(SECRET),
    })
}

async fn serve(document: Arc<RwLock<Value>>, requests: Arc<AtomicUsize>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let app = Router::new().route(
        "/jwks",
        get(move || {
            let document = Arc::clone(&document);
            let requests = Arc::clone(&requests);
            async move {
                requests.fetch_add(1, Ordering::SeqCst);
                Json(document.read().await.clone())
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    format!("http://{address}/jwks")
}

fn config() -> JwksFetcherConfig {
    JwksFetcherConfig {
        cache_ttl: Duration::from_secs(3600),
        negative_cache_ttl: Duration::from_secs(3600),
        refresh_cooldown: Duration::from_secs(3600),
        max_doc_bytes: DEFAULT_DOC_BYTES,
        request_timeout: Duration::from_secs(1),
        outage_tolerance: Duration::from_secs(3600),
    }
}

/// A fetcher whose cache ages out almost at once, so the next lookup refreshes,
/// while a failed refresh would still be tolerated for an hour.
fn short_lived_config() -> JwksFetcherConfig {
    JwksFetcherConfig {
        cache_ttl: Duration::from_millis(50),
        refresh_cooldown: Duration::from_millis(0),
        ..config()
    }
}

struct Issuer {
    document: Arc<RwLock<Value>>,
    fetcher: Arc<JwksFetcher>,
    verifier: TokenVerifier,
}

async fn issuer(keys: Vec<Value>, fetcher_config: JwksFetcherConfig) -> Issuer {
    let document = Arc::new(RwLock::new(json!({ "keys": keys })));
    let uri = serve(Arc::clone(&document), Arc::new(AtomicUsize::new(0))).await;
    let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        uri,
        fetcher_config,
        FetchUrlPolicy::https_or_loopback(),
    ));
    let verifier = TokenVerifier::new(
        TokenVerifierConfig::access_token_profile(
            ISSUER,
            vec!["registry-api".to_owned()],
            vec![Algorithm::HS256],
            crate::access_token_typ_set("at+jwt"),
        ),
        Arc::clone(&fetcher),
    );
    Issuer {
        document,
        fetcher,
        verifier,
    }
}

fn token(kid: Option<&str>) -> String {
    let mut header = Header::new(Algorithm::HS256);
    header.kid = kid.map(ToOwned::to_owned);
    header.typ = Some("at+jwt".to_owned());
    let claims = json!({
        "iss": ISSUER, "aud": "registry-api", "sub": "user-1", "client_id": "case-portal",
        "exp": 4_102_444_800_i64, "iat": 1_700_000_000_i64, "scope": "records.read",
    });
    encode(&header, &claims, &EncodingKey::from_secret(SECRET)).expect("sign")
}

/// Assert that every case passed, naming each one that failed, so one run
/// records the behavior of all of them.
fn assert_every_case(outcomes: Vec<(&'static str, Result<(), String>)>) {
    let failed: Vec<String> = outcomes
        .into_iter()
        .filter_map(|(case, outcome)| outcome.err().map(|error| format!("{case}: {error}")))
        .collect();
    assert!(failed.is_empty(), "cases that failed: {failed:#?}");
}

#[tokio::test]
async fn a_cold_start_verifies_with_the_usable_key_beside_one_we_cannot_use() {
    let mut outcomes = Vec::new();
    for (case, extra) in unusable_keys("extra") {
        let issuer = issuer(vec![extra, usable_key("usable")], config()).await;
        let outcome = async {
            issuer
                .fetcher
                .ensure_key_set()
                .await
                .map_err(|error| format!("ensure_key_set: {error:?}"))?;
            issuer
                .verifier
                .verify(&token(Some("usable")))
                .await
                .map(drop)
                .map_err(|error| format!("verify: {error:?}"))
        }
        .await;
        outcomes.push((case, outcome));
    }
    assert_every_case(outcomes);
}

#[tokio::test]
async fn a_refresh_takes_a_key_set_that_adds_a_key_we_cannot_use() {
    let mut outcomes = Vec::new();
    for (case, extra) in unusable_keys("extra") {
        let issuer = issuer(vec![usable_key("old")], short_lived_config()).await;
        issuer
            .verifier
            .verify(&token(Some("old")))
            .await
            .expect("the first key set verifies");
        *issuer.document.write().await = json!({ "keys": [usable_key("new"), extra] });
        tokio::time::sleep(Duration::from_millis(100)).await;

        let outcome = async {
            issuer
                .verifier
                .verify(&token(Some("new")))
                .await
                .map_err(|error| format!("new key: {error:?}"))?;
            // The refresh replaced the set rather than being tolerated as an
            // outage, so the withdrawn key no longer verifies.
            match issuer.verifier.verify(&token(Some("old"))).await {
                Err(OidcError::UnknownKid) => {}
                other => return Err(format!("withdrawn key: {other:?}")),
            }
            match issuer.fetcher.outage_duration().await {
                None => Ok(()),
                Some(_) => Err("the refresh was tolerated as an outage".to_owned()),
            }
        }
        .await;
        outcomes.push((case, outcome));
    }
    assert_every_case(outcomes);
}

#[tokio::test]
async fn a_token_naming_a_skipped_key_or_no_key_fails_closed() {
    let mut outcomes = Vec::new();
    for (case, extra) in unusable_keys("extra") {
        let issuer = issuer(vec![usable_key("usable"), extra], config()).await;
        let outcome = async {
            match issuer.verifier.verify(&token(Some("extra"))).await {
                Err(OidcError::UnknownKid) => {}
                other => return Err(format!("skipped kid: {other:?}")),
            }
            match issuer.verifier.verify(&token(None)).await {
                Err(OidcError::MissingKid) => Ok(()),
                other => Err(format!("absent kid: {other:?}")),
            }
        }
        .await;
        outcomes.push((case, outcome));
    }
    assert_every_case(outcomes);
}

#[tokio::test]
async fn a_key_set_with_no_usable_key_stays_an_error() {
    let mut outcomes = Vec::new();
    for (case, extra) in unusable_keys("extra") {
        let issuer = issuer(vec![extra], config()).await;
        let outcome = async {
            match issuer.fetcher.ensure_key_set().await {
                Err(OidcError::EmptyKeySet) => {}
                other => return Err(format!("ensure_key_set: {other:?}")),
            }
            match issuer.verifier.verify(&token(Some("extra"))).await {
                Err(OidcError::EmptyKeySet) => Ok(()),
                other => Err(format!("verify: {other:?}")),
            }
        }
        .await;
        outcomes.push((case, outcome));
    }
    assert_every_case(outcomes);
}

/// A refresh that yields no usable key is a failed refresh: the key set
/// already held keeps being served within the outage allowance, exactly as
/// when the issuer is unreachable.
#[tokio::test]
async fn a_refresh_to_only_unusable_keys_keeps_the_held_set_as_an_outage() {
    let issuer = issuer(vec![usable_key("held")], short_lived_config()).await;
    issuer
        .verifier
        .verify(&token(Some("held")))
        .await
        .expect("the first key set verifies");
    let only_unusable: Vec<Value> = unusable_keys("extra")
        .into_iter()
        .map(|(_, key)| key)
        .collect();
    *issuer.document.write().await = json!({ "keys": only_unusable });
    tokio::time::sleep(Duration::from_millis(100)).await;

    issuer
        .verifier
        .verify(&token(Some("held")))
        .await
        .expect("the held key is tolerated through a refresh with no usable key");
    assert!(issuer.fetcher.outage_duration().await.is_some());
}

/// A skipped key never enters the key set, so it can neither shadow nor
/// replace a usable key that shares its `kid`, in either order.
#[tokio::test]
async fn a_skipped_key_never_shadows_a_usable_key_with_the_same_kid() {
    let mut outcomes = Vec::new();
    for (case, extra) in unusable_keys("shared") {
        for (order, keys) in [
            ("skipped first", vec![extra.clone(), usable_key("shared")]),
            ("skipped last", vec![usable_key("shared"), extra.clone()]),
        ] {
            let issuer = issuer(keys, config()).await;
            let outcome = issuer
                .verifier
                .verify(&token(Some("shared")))
                .await
                .map(drop)
                .map_err(|error| format!("{order}: {error:?}"));
            outcomes.push((case, outcome));
        }
    }
    assert_every_case(outcomes);
}

/// Skipping is decided per key by whether it parses. A key that parses but
/// breaks a rule, such as an RSA modulus below the minimum, is still refused
/// when a token selects it, as before.
#[tokio::test]
async fn a_short_rsa_key_beside_a_skipped_key_is_still_refused_when_selected() {
    let short_rsa = json!({
        "kty": "RSA",
        "alg": "RS256",
        "kid": "short",
        "n": URL_SAFE_NO_PAD.encode([0xff_u8; 128]),
        "e": "AQAB",
    });
    let (_, akp) = unusable_keys("extra").remove(0);
    let issuer = issuer(vec![short_rsa, akp, usable_key("usable")], config()).await;

    assert!(matches!(
        issuer.fetcher.key_for_kid("short").await,
        Err(OidcError::InvalidJwk)
    ));
    issuer
        .verifier
        .verify(&token(Some("usable")))
        .await
        .expect("the usable key still verifies");
}

#[tokio::test]
async fn the_document_size_bound_applies_before_any_key_is_parsed() {
    let mut keys = vec![usable_key("usable")];
    keys.extend(unusable_keys("extra").into_iter().map(|(_, key)| key));
    let issuer = issuer(
        keys,
        JwksFetcherConfig {
            max_doc_bytes: 1024,
            ..config()
        },
    )
    .await;

    match issuer.fetcher.ensure_key_set().await {
        Err(OidcError::BoundedRead(_)) => {}
        other => panic!("an oversized key set is refused before parsing: {other:?}"),
    }
}

/// Each skip is counted without naming the key, and the count follows the
/// key set last accepted.
#[tokio::test]
async fn skipped_keys_are_counted_for_the_last_accepted_key_set() {
    let mut keys = vec![usable_key("usable")];
    keys.extend(unusable_keys("extra").into_iter().map(|(_, key)| key));
    let issuer = issuer(keys, short_lived_config()).await;
    assert_eq!(issuer.fetcher.skipped_key_count().await, 0);

    issuer.fetcher.ensure_key_set().await.expect("a usable key");
    assert_eq!(issuer.fetcher.skipped_key_count().await, 4);

    *issuer.document.write().await = json!({ "keys": [usable_key("usable")] });
    tokio::time::sleep(Duration::from_millis(100)).await;
    issuer.fetcher.ensure_key_set().await.expect("a usable key");
    assert_eq!(issuer.fetcher.skipped_key_count().await, 0);
}
