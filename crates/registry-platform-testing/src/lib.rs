// SPDX-License-Identifier: Apache-2.0
//! Test fixtures and assertions for Registry Platform consumers.

#[cfg(not(feature = "test-utils"))]
compile_error!(
    "registry-platform-testing is a test-only crate; enable feature \"test-utils\" from dev-dependencies"
);

mod commit_proxy;
pub use commit_proxy::CommitProxy;

mod diagnostic_capture;
pub use diagnostic_capture::{
    assert_resource_audience_and_token_type_rules, malformed_access_token_fixtures,
    CapturedDiagnosticLogs,
};

mod http_contract;
pub use http_contract::{assert_problems_match_openapi, assert_routes_match_openapi};

#[cfg(feature = "openapi-examples")]
mod openapi_examples;
#[cfg(feature = "openapi-examples")]
pub use openapi_examples::{
    assert_client_decodes_openapi, openapi_response_examples, ClientDecoder, ClientReads,
};

mod loopback;
pub use loopback::{RefusingPort, ReservedPort};

#[cfg(feature = "test-authorization-server")]
mod authorization_server;

#[cfg(feature = "migration-pins")]
mod migration_pins;

#[cfg(feature = "migration-pins")]
pub use migration_pins::{assert_migration_pins, verify_migration_pins, MIGRATION_PIN_RULE};

#[cfg(feature = "postgres-catalog")]
mod postgres_catalog;

#[cfg(feature = "postgres-logins")]
mod postgres_logins;

#[cfg(feature = "refusal-parity")]
mod refusal_parity;
#[cfg(feature = "refusal-parity")]
pub use refusal_parity::{
    assert_check_matches_startup, assert_plan_names_refusal, example_document, refusals,
    write_document, Expressions, PlanRule, Planned, Refusals,
};

#[cfg(feature = "token-fixtures")]
mod token_fixtures;

#[cfg(feature = "token-fixtures")]
pub use token_fixtures::{
    assert_token_refusal, assert_token_refusal_parts, golden_with_request_trace,
    request_token_route, Admission, Against, Basis, BindTarget, Binding, ClaimValue, Comparison,
    Configuration, Expectations, ExpectedCell, ExpectedRow, FixtureCase, FixtureClass,
    FixtureHeader, Observation, Outcome, ProductReport, RowConfiguration, RowReport, SignedToken,
    Stage, TokenCorpus, TokenFixture, TokenFixtureError, TokenSigner,
};

#[cfg(feature = "postgres-catalog")]
pub use postgres_catalog::verify_postgres_schema_equivalence;

#[cfg(feature = "postgres-logins")]
pub use postgres_logins::SplitLogins;

#[cfg(feature = "test-authorization-server")]
pub use authorization_server::{
    ExchangeProfile, TestActorKind, TestAuthorizationServer, TestAuthorizationServerBuilder,
    TestClient, TestExchangeObservation,
};

use std::{
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{extract::State, response::IntoResponse, routing::get, Json, Router};
use futures::executor::block_on;
use jsonwebtoken::Algorithm;
use registry_platform_crypto::jws::sign_compact_jws;
use registry_platform_crypto::{LocalJwkSigner, PrivateJwk, PublicJwk, SigningAlgorithm};
use serde_json::{json, Map, Value};
use thiserror::Error;
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};
#[cfg(any(test, feature = "mock-http-upstream"))]
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

const TOKEN_LIFETIME: Duration = Duration::from_secs(3600);

#[derive(Debug)]
pub struct MockIdp {
    issuer: String,
    state: Arc<RwLock<MockIdpState>>,
    shutdown: Option<oneshot::Sender<()>>,
    server: Option<JoinHandle<()>>,
}

#[derive(Debug)]
struct MockIdpState {
    keys: Vec<SigningKeyFixture>,
    current: usize,
}

#[derive(Debug, Clone)]
struct SigningKeyFixture {
    private: PrivateJwk,
    public: PublicJwk,
}

impl MockIdp {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock IdP binds to a random local port");
        let addr = listener
            .local_addr()
            .expect("mock IdP local address is available");
        let issuer = format!("http://{addr}");
        let state = Arc::new(RwLock::new(MockIdpState {
            keys: vec![
                SigningKeyFixture::from_jwk(fixtures::ED25519_PRIVATE_JWK),
                SigningKeyFixture::from_jwk(fixtures::ED25519_ROTATED_PRIVATE_JWK),
            ],
            current: 0,
        }));
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks.json", get(jwks))
            .with_state(MockIdpAppState {
                issuer: issuer.clone(),
                state: Arc::clone(&state),
            });
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let shutdown = async {
                let _ = rx.await;
            };
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(shutdown)
                .await;
        });

        Self {
            issuer,
            state,
            shutdown: Some(tx),
            server: Some(server),
        }
    }

    #[must_use]
    pub fn issuer(&self) -> String {
        self.issuer.clone()
    }

    #[must_use]
    pub fn discovery_url(&self) -> String {
        format!("{}/.well-known/openid-configuration", self.issuer)
    }

    #[must_use]
    pub fn jwks_uri(&self) -> String {
        format!("{}/jwks.json", self.issuer)
    }

    #[must_use]
    pub fn mint_token(&self, claims: Value) -> String {
        let key = {
            let state = self.state.read().expect("mock IdP state lock is healthy");
            state.keys[state.current].clone()
        };
        mint_ed25519_jwt(&self.issuer, claims, &key.private)
    }

    pub fn rotate_key(&self) {
        let mut state = self.state.write().expect("mock IdP state lock is healthy");
        state.current = (state.current + 1) % state.keys.len();
    }

    pub async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(server) = self.server.take() {
            let _ = server.await;
        }
    }
}

impl Drop for MockIdp {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(server) = &self.server {
            server.abort();
        }
    }
}

impl SigningKeyFixture {
    fn from_jwk(jwk: &str) -> Self {
        let private = PrivateJwk::parse(jwk).expect("fixture private JWK parses");
        let public = private.public();
        Self { private, public }
    }
}

#[derive(Clone)]
struct MockIdpAppState {
    issuer: String,
    state: Arc<RwLock<MockIdpState>>,
}

async fn discovery(State(state): State<MockIdpAppState>) -> impl IntoResponse {
    Json(json!({
        "issuer": state.issuer,
        "jwks_uri": format!("{}/jwks.json", state.issuer),
        "id_token_signing_alg_values_supported": ["EdDSA"],
    }))
}

async fn jwks(State(state): State<MockIdpAppState>) -> impl IntoResponse {
    let key = {
        let state = state.state.read().expect("mock IdP state lock is healthy");
        state.keys[state.current].public.clone()
    };
    Json(json!({ "keys": [key] }))
}

fn mint_ed25519_jwt(issuer: &str, claims: Value, private: &PrivateJwk) -> String {
    let kid = private
        .kid
        .clone()
        .unwrap_or_else(|| "registry-platform-testing-ed25519-1".to_string());
    let claims = normalize_claims(issuer, claims);
    sign_ed25519_compact_jwt_with_key(private, "JWT", &kid, claims)
}

#[must_use]
pub fn sign_ed25519_compact_jwt(private_jwk: &str, typ: &str, kid: &str, claims: Value) -> String {
    let private = PrivateJwk::parse(private_jwk).expect("fixture private JWK parses");
    sign_ed25519_compact_jwt_with_key(&private, typ, kid, claims)
}

#[must_use]
pub fn sign_ed25519_compact_jwt_with_key(
    private: &PrivateJwk,
    typ: &str,
    kid: &str,
    claims: Value,
) -> String {
    assert_eq!(
        private
            .algorithm()
            .expect("fixture signing algorithm is supported"),
        SigningAlgorithm::EdDsa,
        "the Ed25519 helper signs with an Ed25519 key"
    );
    sign_compact_jwt(private, typ, kid, claims)
}

/// Sign a fixture JWT using the supplied key's shared crypto algorithm.
///
/// # Panics
///
/// Panics if the fixture key cannot determine an algorithm or sign.
#[must_use]
pub fn sign_compact_jwt_with_key(
    private: &PrivateJwk,
    typ: &str,
    kid: &str,
    claims: Value,
) -> String {
    sign_compact_jwt(private, typ, kid, claims)
}

/// Ephemeral asymmetric key for resource-server interoperability tests. No
/// private fixture bytes are retained or printed.
#[must_use]
pub fn access_token_test_key(algorithm: jsonwebtoken::Algorithm) -> PrivateJwk {
    use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
    let mut key = generate_private_jwk(match algorithm {
        jsonwebtoken::Algorithm::ES256 => GeneratedKeyAlgorithm::Es256,
        jsonwebtoken::Algorithm::RS256 => GeneratedKeyAlgorithm::Rs384,
        _ => panic!("the baseline fixture admits only RS256 and ES256"),
    })
    .expect("ephemeral test key generates");
    key.alg = Some(format!("{algorithm:?}"));
    key.kid = Some("canary-resource-key".to_owned());
    key
}

/// Sign `claims` as a compact JWS whose header is `alg` (from the key), `typ`,
/// and `kid`, through the shared JWS signer.
fn sign_compact_jwt(private: &PrivateJwk, typ: &str, kid: &str, claims: Value) -> String {
    let mut keyed = private.clone();
    keyed.kid = Some(kid.to_owned());
    let signer = LocalJwkSigner::new(keyed).expect("fixture key is a valid signing key");
    let mut header = Map::new();
    header.insert("typ".to_owned(), Value::String(typ.to_owned()));
    let payload = serde_json::to_vec(&claims).expect("JWT JSON serializes");
    // The signer is local, so its future completes without waiting on anything.
    block_on(sign_compact_jws(header, &payload, &signer)).expect("fixture key signs JWT")
}

#[must_use]
pub fn jwks_from_private_jwk(private: &PrivateJwk) -> Value {
    json!({ "keys": [private.public()] })
}

fn normalize_claims(issuer: &str, claims: Value) -> Value {
    let now = now_unix_seconds();
    let mut claims = match claims {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    claims
        .entry("iss")
        .or_insert_with(|| Value::String(issuer.to_string()));
    claims.entry("iat").or_insert_with(|| json!(now));
    claims.entry("nbf").or_insert_with(|| json!(now));
    claims
        .entry("exp")
        .or_insert_with(|| json!(now + TOKEN_LIFETIME.as_secs() as i64));
    Value::Object(claims)
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after Unix epoch")
        .as_secs() as i64
}

#[cfg(any(test, feature = "mock-http-upstream"))]
#[derive(Debug)]
pub struct MockHttpUpstream {
    server: MockServer,
}

#[cfg(any(test, feature = "mock-http-upstream"))]
impl MockHttpUpstream {
    pub async fn start() -> Self {
        Self {
            server: MockServer::start().await,
        }
    }

    #[must_use]
    pub fn url(&self) -> String {
        self.server.uri()
    }

    #[must_use]
    pub fn expect<'a>(&'a self, method_name: &str, request_path: &str) -> MockExpectation<'a> {
        MockExpectation {
            server: &self.server,
            method: method_name.to_string(),
            path: request_path.to_string(),
        }
    }

    #[must_use]
    pub fn wiremock_server(&self) -> &MockServer {
        &self.server
    }
}

#[cfg(any(test, feature = "mock-http-upstream"))]
#[derive(Debug)]
pub struct MockExpectation<'a> {
    server: &'a MockServer,
    method: String,
    path: String,
}

#[cfg(any(test, feature = "mock-http-upstream"))]
impl MockExpectation<'_> {
    pub async fn respond(self, response: ResponseTemplate) {
        Mock::given(method(self.method.as_str()))
            .and(path(self.path.as_str()))
            .respond_with(response)
            .mount(self.server)
            .await;
    }

    pub async fn respond_status(self, status: u16) {
        self.respond(ResponseTemplate::new(status)).await;
    }

    pub async fn respond_json(self, status: u16, body: Value) {
        self.respond(ResponseTemplate::new(status).set_body_json(body))
            .await;
    }
}

pub mod fixtures {
    use super::*;

    pub const ED25519_PRIVATE_JWK: &str = r#"{"kty":"OKP","crv":"Ed25519","d":"2oPoxdKuO7Kpd-3JLfNW_4xwpFxItbS-fxe03ZybYEw","x":"1aj_rLJsGFgw-5v925EMmeZj5JqP44xegafEKfZbdxc","alg":"EdDSA","kid":"registry-platform-testing-ed25519-1"}"#;
    pub const ED25519_ROTATED_PRIVATE_JWK: &str = r#"{"crv":"Ed25519","d":"f4QIxnAyRWzhuBOmNRgvBTE56mWePdsPL0mvCtl8Gys","x":"pv4e_hXHBLN27rcs6VDFV1ED0TiU8M3xy9vsuWFEsec","kty":"OKP","alg":"EdDSA","kid":"registry-platform-testing-ed25519-2"}"#;

    pub fn ed25519_pair() -> (PrivateJwk, PublicJwk) {
        pair(ED25519_PRIVATE_JWK)
    }

    fn pair(jwk: &str) -> (PrivateJwk, PublicJwk) {
        let private = PrivateJwk::parse(jwk).expect("fixture private JWK parses");
        let public = private.public();
        (private, public)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("audit JSON contains forbidden raw value: {needle}")]
pub struct AuditJsonLeakError {
    needle: String,
}

impl AuditJsonLeakError {
    #[must_use]
    pub fn needle(&self) -> &str {
        &self.needle
    }
}

pub fn assert_json_absent_strings<I, S>(
    value: &Value,
    forbidden: I,
) -> Result<(), AuditJsonLeakError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for needle in forbidden {
        let needle = needle.as_ref();
        if !needle.is_empty() && json_value_contains(value, needle) {
            return Err(AuditJsonLeakError {
                needle: needle.to_string(),
            });
        }
    }
    Ok(())
}

fn json_value_contains(value: &Value, needle: &str) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => (if *value { "true" } else { "false" }).contains(needle),
        Value::Number(value) => value.to_string().contains(needle),
        Value::String(value) => value.contains(needle),
        Value::Array(values) => values
            .iter()
            .any(|value| json_value_contains(value, needle)),
        Value::Object(map) => map
            .iter()
            .any(|(key, value)| key.contains(needle) || json_value_contains(value, needle)),
    }
}

#[must_use]
pub fn oidc_verifier_config(
    issuer: String,
    audiences: Vec<String>,
) -> registry_platform_oidc::TokenVerifierConfig {
    registry_platform_oidc::TokenVerifierConfig {
        issuer,
        audiences,
        allowed_algorithms: vec![Algorithm::EdDSA],
        allowed_typ: vec!["JWT".to_string()],
        allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
        allowed_userinfo_typ: vec!["JWT".to_string()],
        userinfo_requires_exp: true,
        scope_claim: "scope".to_string(),
        scope_separator: ' ',
        scope_map: None,
        allowed_clients: Vec::new(),
        assertion_issuers: std::collections::BTreeMap::new(),
        denied_kids: std::collections::HashSet::new(),
        max_token_lifetime: None,
        leeway: Duration::from_secs(60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use registry_platform_crypto::{sign, verify};
    use registry_platform_httputil::FetchUrlPolicy;
    use registry_platform_oidc::{
        fetch_discovery_with_policy, JwksFetcher, JwksFetcherConfig, OidcDiscoveryConfig,
        TokenVerifier,
    };

    #[test]
    fn ed25519_fixture_signs_and_verifies() {
        let (private, public) = fixtures::ed25519_pair();
        let payload = b"registry-platform-testing";
        let signature = sign(payload, &private).expect("fixture signs");
        verify(payload, &signature, &public).expect("fixture verifies");
    }

    #[test]
    fn fixture_jwts_verify_through_the_shared_jws_verifier() {
        use registry_platform_crypto::jws::{parse_compact_jws, JwsLimits};

        let (private, public) = fixtures::ed25519_pair();
        let claims = json!({"sub": "subject-1"});
        for token in [
            sign_ed25519_compact_jwt_with_key(&private, "JWT", "kid-1", claims.clone()),
            sign_compact_jwt_with_key(&private, "JWT", "kid-1", claims.clone()),
        ] {
            let parsed = parse_compact_jws(&token, &JwsLimits::default()).expect("parses");
            assert_eq!(
                parsed.header(),
                json!({"alg": "EdDSA", "typ": "JWT", "kid": "kid-1"})
                    .as_object()
                    .expect("object")
            );
            let payload = parsed
                .verify(&public, &[SigningAlgorithm::EdDsa])
                .expect("verifies under the fixture key");
            assert_eq!(
                serde_json::from_slice::<Value>(payload).expect("claims are JSON"),
                claims
            );
            let header_segment = token.split('.').next().expect("header segment");
            assert_eq!(
                URL_SAFE_NO_PAD.decode(header_segment).expect("base64url"),
                br#"{"alg":"EdDSA","kid":"kid-1","typ":"JWT"}"#,
                "header member order is stable"
            );
        }
    }

    #[test]
    fn rotated_ed25519_fixture_uses_distinct_key_material() {
        let first: Value =
            serde_json::from_str(fixtures::ED25519_PRIVATE_JWK).expect("primary fixture parses");
        let rotated: Value = serde_json::from_str(fixtures::ED25519_ROTATED_PRIVATE_JWK)
            .expect("rotated fixture parses");
        assert_ne!(first["d"], rotated["d"]);
        assert_ne!(first["x"], rotated["x"]);
    }

    #[tokio::test]
    async fn mock_idp_serves_discovery_jwks_and_mints_verifiable_tokens() {
        let idp = MockIdp::start().await;
        let discovery = fetch_discovery_with_policy(
            &OidcDiscoveryConfig {
                issuer: idp.issuer(),
                jwks_uri_override: None,
                discovery_timeout: Duration::from_secs(5),
                max_doc_bytes: 16 * 1024,
            },
            &FetchUrlPolicy::https_or_loopback(),
        )
        .await
        .expect("discovery fetch succeeds");
        assert_eq!(discovery.jwks_uri, idp.jwks_uri());

        let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
            discovery.jwks_uri,
            JwksFetcherConfig {
                cache_ttl: Duration::from_secs(60),
                negative_cache_ttl: Duration::from_millis(1),
                refresh_cooldown: Duration::from_millis(1),
                max_doc_bytes: 16 * 1024,
                request_timeout: Duration::from_secs(5),
                outage_tolerance: Duration::from_secs(900),
            },
            FetchUrlPolicy::https_or_loopback(),
        ));
        let mut config = oidc_verifier_config(idp.issuer(), vec!["registry-api".to_string()]);
        config.allowed_clients = vec!["client-a".to_string()];
        let verifier = TokenVerifier::new(config, fetcher);

        let token = idp.mint_token(json!({
            "aud": "registry-api",
            "sub": "subject-1",
            "client_id": "client-a",
            "scope": "claims:read claims:write",
        }));
        let verified = verifier.verify(&token).await.expect("token verifies");
        assert_eq!(
            verified.matched_client.as_deref(),
            Some("client_id:client-a")
        );
        assert_eq!(verified.scopes, vec!["claims:read", "claims:write"]);

        idp.stop().await;
    }

    #[tokio::test]
    async fn mock_idp_rotation_serves_new_kid() {
        let idp = MockIdp::start().await;
        let before = registry_platform_httputil::reqwest_client()
            .get(idp.jwks_uri())
            .send()
            .await
            .expect("jwks response")
            .json::<Value>()
            .await
            .expect("jwks json");
        idp.rotate_key();
        let after = registry_platform_httputil::reqwest_client()
            .get(idp.jwks_uri())
            .send()
            .await
            .expect("jwks response")
            .json::<Value>()
            .await
            .expect("jwks json");
        assert_ne!(before, after);
        idp.stop().await;
    }

    #[tokio::test]
    async fn mock_http_upstream_mounts_expectations() {
        let upstream = MockHttpUpstream::start().await;
        upstream
            .expect("POST", "/claims")
            .respond_json(200, json!({ "ok": true }))
            .await;

        let response = registry_platform_httputil::reqwest_client()
            .post(format!("{}/claims", upstream.url()))
            .body("abc")
            .send()
            .await
            .expect("request succeeds");
        assert!(response.status().is_success());
    }

    #[test]
    fn audit_json_leak_assertion_reports_raw_values() {
        let record = json!({
            "event": "evaluation",
            "target_ref_hash": "hmac-sha256:abc",
            "safe": ["no raw subject here"],
        });

        assert_json_absent_strings(&record, ["Amina", "1984-02-10"]).expect("no leak");
        let err = assert_json_absent_strings(&record, ["raw subject"])
            .expect_err("raw substring is reported");
        assert_eq!(err.needle(), "raw subject");

        let escaped = json!({
            "A\nB": "safe wrapper",
            "nested": { "value": "subject \"quoted\" value" },
        });
        let err = assert_json_absent_strings(&escaped, ["A\nB"])
            .expect_err("escaped object-key leak is reported");
        assert_eq!(err.needle(), "A\nB");
        let err = assert_json_absent_strings(&escaped, ["subject \"quoted\""])
            .expect_err("escaped string-value leak is reported");
        assert_eq!(err.needle(), "subject \"quoted\"");

        let boolean = json!({
            "contains_bool": true,
        });
        let err =
            assert_json_absent_strings(&boolean, ["true"]).expect_err("boolean leak is reported");
        assert_eq!(err.needle(), "true");
    }
}
