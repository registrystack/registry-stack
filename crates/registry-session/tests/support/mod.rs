// SPDX-License-Identifier: Apache-2.0
//! A session service wired to an in-process OpenID provider, driven over
//! loopback HTTP the way a browser and a gateway would drive it.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use registry_platform_crypto::jws::{parse_compact_jws, JwsLimits};
use registry_platform_crypto::{PrivateJwk, PublicJwk};
use registry_platform_oidc::call_context::CallContextVerifier;
use registry_platform_oidc::POSTURE_CLAIM;
use registry_platform_posture::{DeclaredPosture, Posture, PostureSource};
use registry_platform_testing::fixtures;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::sync::watch;

pub const PERSON_AUDIENCE: &str = "https://api.example/person";
pub const CASEWORK_AUDIENCE: &str = "https://casework.example/api";
pub const FLOW_AUDIENCE: &str = "https://flow.example/api";
pub const DOCUMENTS_AUDIENCE: &str = "https://documents.example/api";
pub const CITIZEN_CLIENT: &str = "citizen-app";
pub const STAFF_CLIENT: &str = "staff-app";
pub const ASSERTION_REJECTION_CANARY: &str = "synthetic-assertion-rejection-detail";
pub const SERVICE_CLIENT: &str = "permits-functions-lookup";
/// The subject a faulty token names in place of the signed-in person.
pub const ANOTHER_SUBJECT: &str = "synthetic-subject-of-another-person";

/// A random value for a test to use as a secret, never printed.
pub fn random(bytes: usize) -> String {
    registry_platform_crypto::random_base64url(bytes).expect("random")
}

pub fn unix_now() -> i64 {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs();
    i64::try_from(seconds).expect("fits")
}

fn form(body: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn oauth_error(code: &str) -> Response {
    json_response(StatusCode::BAD_REQUEST, &json!({ "error": code }))
}

struct Code {
    client: String,
    subject: String,
    nonce: String,
    challenge: String,
    resource: String,
    redirect_uri: String,
}

struct RefreshRecord {
    family: u64,
    client: String,
    resource: String,
    subject: String,
    used: bool,
}

#[derive(Default)]
struct Inner {
    codes: HashMap<String, Code>,
    refresh: HashMap<String, RefreshRecord>,
    revoked_families: HashSet<u64>,
    /// Every refresh token issued, in order, with its client.
    issued: Vec<(String, String)>,
    next_family: u64,
    authorize_log: Vec<HashMap<String, String>>,
    end_session_visits: Vec<Vec<String>>,
    signed_client: Option<SignedClient>,
    signed_code_requests: Vec<SignedCodeRequest>,
    exchange_requests: Vec<HashMap<String, String>>,
    exchange_provider: Option<FakeIssuer>,
    exchange_answers: Vec<Value>,
}

/// Synthetic credentials captured only for the signed browser proof.
pub struct SignedCodeRequest {
    pub assertion: Option<String>,
    pub assertion_fields: usize,
    pub assertion_type: Option<String>,
    pub client_id: Option<String>,
    pub code: Option<String>,
    pub has_secret: bool,
    pub has_authorization_header: bool,
    pub received_at: i64,
}

struct SignedClient {
    id: String,
    key: PublicJwk,
    audience: String,
    max_lifetime_seconds: i64,
    used_assertions: HashSet<String>,
}

pub const EXCHANGE_CLIENT: &str = "session-exchange";

fn write_private_jwk(secrets: &Path, name: &str, key: &PrivateJwk) {
    let mut private = serde_json::to_value(key.public()).expect("public key document");
    private["d"] = json!(key.d.as_deref().expect("private fixture scalar"));
    write_secret(
        secrets,
        name,
        &serde_json::to_vec(&private).expect("key document"),
    );
}

pub fn external_kind(
    issuer: &FakeIssuer,
    secrets: &Path,
    document: &str,
    client: &str,
    key: &PrivateJwk,
) -> (FakeIssuer, String) {
    let provider = issuer.identity_provider(client, key.public());
    let origin = provider.origin().to_owned();
    let exchange_key = registry_platform_crypto::generate_private_jwk(
        registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
    )
    .expect("exchange key");
    issuer.register_signed_client(EXCHANGE_CLIENT, exchange_key.public(), issuer.origin(), 60);
    for (name, key) in [
        ("external-sign-in-key", key),
        ("external-exchange-key", &exchange_key),
    ] {
        write_private_jwk(secrets, name, key);
    }
    let member = if client == STAFF_CLIENT {
        "staff"
    } else {
        "citizen"
    };
    let original = format!("    clientSecretRef: secret:file/{member}-secret");
    assert!(document.contains(&original));
    (provider, document.replace(
        &original,
        &format!("    clientSigningKeyRef: secret:file/external-sign-in-key\n    identityProvider:\n      id: {origin}\n      authorization: {origin}/authorize\n      token: {origin}/token\n      jwks: {origin}/jwks\n    productTokens:\n      clientId: {EXCHANGE_CLIENT}\n      signingKeyRef: secret:file/external-exchange-key\n      scopes: []"),
    ))
}

/// What the fake gets wrong, for tests that need a bad token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    WrongNonce,
    EmptySubject,
    ProductIssuerSignature,
    WrongIssuer,
    WrongAudience,
    TwoAudiencesWithoutAuthorizedParty,
    WrongAuthorizedParty,
    Expired,
    UnlistedAlgorithm,
    BadSignature,
    AccessTokenType,
    UnknownKey,
    NoIdToken,
    NoExpiresIn,
    DevelopmentIdToken,
    DevelopmentAccessToken,
    /// The access token names another audience than the `resource` asked for.
    WrongAccessAudience,
    OtherPersonClient,
    OtherPersonType,
    OtherPersonSigner,
    RenewalUnavailable,
    /// The access token includes the requested resource and another audience.
    MultipleAccessAudiences,
    /// The access token is opaque: it has no readable audience.
    OpaqueAccessToken,
    /// The access token names another subject than the ID token.
    OtherAccessSubject,
    /// The access token carries no `sub`.
    NoAccessSubject,
    /// A renewal also returns an ID token naming another subject.
    OtherRenewedIdSubject,
    RejectClientAssertion,
    ServiceEndpointUnavailable,
    ServiceTokenWithoutExpiry,
    ServiceScopeResponseNarrowed,
    ServiceScopeClaimNarrowed,
    ServiceScopeClaimMissing,
    ServiceScopeClaimMalformed,
    ServiceScopeClaimMalformedString,
    ServiceScopeClaimArray,
}

/// A point the fake can hold a request at until a test opens it.
struct Gate(watch::Sender<bool>);

impl Gate {
    fn open() -> Self {
        Self(watch::channel(true).0)
    }

    fn set(&self, open: bool) {
        self.0.send_replace(open);
    }

    async fn pass(&self) {
        let mut receiver = self.0.subscribe();
        receiver.wait_for(|open| *open).await.expect("gate");
    }
}

struct Shared {
    origin: String,
    redirect_uri: String,
    key: PrivateJwk,
    client_secrets: HashMap<String, String>,
    inner: Mutex<Inner>,
    authorize_calls: AtomicU64,
    token_calls: AtomicU64,
    refresh_calls: AtomicU64,
    service_calls: AtomicU64,
    service_lifetime: AtomicU64,
    service_scopes: Mutex<Vec<Option<String>>>,
    person_scopes: Mutex<HashMap<(String, String), String>>,
    service_reissues: Mutex<Option<HashMap<String, String>>>,
    revoke_calls: AtomicU64,
    /// The lifetime in seconds of the next access tokens.
    access_lifetime: AtomicU64,
    omit_refresh_token: AtomicBool,
    identity_only: bool,
    fault: Mutex<Option<Fault>>,
    advance_on_jwks: Mutex<PendingClockAdvance>,
    /// Holds the token endpoint before it redeems a code.
    code_gate: Gate,
    /// Holds the token endpoint after it rotated a refresh token and before
    /// it answers.
    refresh_response_gate: Gate,
    /// Holds the revocation endpoint before it revokes.
    revoke_gate: Gate,
}

/// An OpenID provider that behaves like the real one where it matters:
/// single-use codes, PKCE, one audience per access token chosen by
/// `resource`, rotating refresh tokens whose reuse revokes the family.
#[derive(Clone)]
pub struct FakeIssuer {
    shared: Arc<Shared>,
}

impl FakeIssuer {
    pub fn advance_clock_on_next_jwks(&self, clock: Arc<TestClock>, by: std::time::Duration) {
        *self.shared.advance_on_jwks.lock().expect("lock") = Some((clock, by));
    }

    pub async fn start(redirect_uri: &str, client_secrets: &[(&str, &str)]) -> Self {
        let (key, _) = fixtures::ed25519_pair();
        Self::start_at(redirect_uri, client_secrets, key, false)
    }

    fn start_at(
        redirect_uri: &str,
        client_secrets: &[(&str, &str)],
        key: PrivateJwk,
        identity_only: bool,
    ) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
        let origin = format!("http://{}", listener.local_addr().expect("address"));
        let shared = Arc::new(Shared {
            origin,
            redirect_uri: redirect_uri.to_owned(),
            key,
            client_secrets: client_secrets
                .iter()
                .map(|(id, secret)| ((*id).to_owned(), (*secret).to_owned()))
                .collect(),
            inner: Mutex::new(Inner::default()),
            authorize_calls: AtomicU64::new(0),
            token_calls: AtomicU64::new(0),
            refresh_calls: AtomicU64::new(0),
            service_calls: AtomicU64::new(0),
            service_lifetime: AtomicU64::new(600),
            service_scopes: Mutex::default(),
            person_scopes: Mutex::default(),
            service_reissues: Mutex::new(None),
            revoke_calls: AtomicU64::new(0),
            access_lifetime: AtomicU64::new(600),
            omit_refresh_token: AtomicBool::new(identity_only),
            identity_only,
            fault: Mutex::new(None),
            advance_on_jwks: Mutex::new(None),
            code_gate: Gate::open(),
            refresh_response_gate: Gate::open(),
            revoke_gate: Gate::open(),
        });
        let app = Router::new()
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .route("/revoke", post(revoke))
            .route("/jwks", get(jwks))
            .route("/logout", get(logout))
            .with_state(shared.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("issuer serves");
        });
        Self { shared }
    }

    pub fn identity_provider(&self, client: &str, signing_key: PublicJwk) -> Self {
        let key = PrivateJwk::parse(fixtures::ED25519_ROTATED_PRIVATE_JWK).expect("test key");
        let provider = Self::start_at(&self.shared.redirect_uri, &[(client, "")], key, true);
        provider.register_signed_client(client, signing_key, provider.origin(), 60);
        self.shared.inner.lock().expect("lock").exchange_provider = Some(provider.clone());
        provider
    }

    pub fn exchange_answers(&self, answers: Vec<Value>) {
        self.shared.inner.lock().expect("lock").exchange_answers = answers;
    }

    pub fn take_exchange_requests(&self) -> Vec<HashMap<String, String>> {
        std::mem::take(&mut self.shared.inner.lock().expect("lock").exchange_requests)
    }

    /// Register a key in place of secret authentication for one browser client.
    pub fn register_signed_client(
        &self,
        id: &str,
        key: PublicJwk,
        audience: &str,
        max_lifetime_seconds: i64,
    ) {
        assert!(max_lifetime_seconds > 0);
        let mut inner = self.shared.inner.lock().expect("lock");
        assert!(inner.signed_client.is_none());
        inner.signed_client = Some(SignedClient {
            id: id.to_owned(),
            key,
            audience: audience.to_owned(),
            max_lifetime_seconds,
            used_assertions: HashSet::new(),
        });
    }

    pub fn accepted_client_assertions(&self) -> usize {
        self.shared
            .inner
            .lock()
            .expect("lock")
            .signed_client
            .as_ref()
            .expect("signed client registration")
            .used_assertions
            .len()
    }

    pub fn take_signed_code_requests(&self) -> Vec<SignedCodeRequest> {
        std::mem::take(&mut self.shared.inner.lock().expect("lock").signed_code_requests)
    }

    pub fn origin(&self) -> &str {
        &self.shared.origin
    }

    pub fn machine_jwt(&self, typ: &str, claims: Value) -> String {
        registry_platform_testing::sign_ed25519_compact_jwt_with_key(
            &self.shared.key,
            typ,
            "registry-platform-testing-ed25519-1",
            claims,
        )
    }

    pub fn authorize_calls(&self) -> u64 {
        self.shared.authorize_calls.load(Ordering::Acquire)
    }

    pub fn token_calls(&self) -> u64 {
        self.shared.token_calls.load(Ordering::Acquire)
    }

    pub fn refresh_calls(&self) -> u64 {
        self.shared.refresh_calls.load(Ordering::Acquire)
    }

    pub fn service_calls(&self) -> u64 {
        self.shared.service_calls.load(Ordering::Acquire)
    }

    pub fn service_scopes(&self) -> Vec<Option<String>> {
        self.shared.service_scopes.lock().expect("lock").clone()
    }

    pub fn set_person_scope(&self, subject: &str, audience: &str, scope: &str) {
        self.shared
            .person_scopes
            .lock()
            .expect("lock")
            .insert((subject.to_owned(), audience.to_owned()), scope.to_owned());
    }

    pub fn set_service_lifetime(&self, lifetime: u64) {
        self.shared
            .service_lifetime
            .store(lifetime, Ordering::Release);
    }

    pub fn repeat_service_credentials(&self) {
        *self
            .shared
            .service_reissues
            .lock()
            .expect("service reissues") = Some(HashMap::new());
    }

    pub fn revoke_calls(&self) -> u64 {
        self.shared.revoke_calls.load(Ordering::Acquire)
    }

    pub fn set_access_lifetime(&self, seconds: u64) {
        self.shared
            .access_lifetime
            .store(seconds, Ordering::Release);
    }

    pub fn omit_refresh_tokens(&self, omit: bool) {
        self.shared
            .omit_refresh_token
            .store(omit, Ordering::Release);
    }

    pub fn set_fault(&self, fault: Option<Fault>) {
        *self.shared.fault.lock().expect("lock") = fault;
    }

    /// Hold every redemption of a code until [`FakeIssuer::release_codes`].
    pub fn hold_codes(&self) {
        self.shared.code_gate.set(false);
    }

    pub fn release_codes(&self) {
        self.shared.code_gate.set(true);
    }

    /// Hold every refresh answer, after the token rotated, until released.
    pub fn hold_refresh_answers(&self) {
        self.shared.refresh_response_gate.set(false);
    }

    pub fn release_refresh_answers(&self) {
        self.shared.refresh_response_gate.set(true);
    }

    /// Hold every revocation until [`FakeIssuer::release_revocations`].
    pub fn hold_revocations(&self) {
        self.shared.revoke_gate.set(false);
    }

    pub fn release_revocations(&self) {
        self.shared.revoke_gate.set(true);
    }

    /// Wait until exactly `count` refresh token families are live. Revocation
    /// runs off the request path, so a test waits for it.
    pub async fn wait_live_families(&self, count: usize) {
        let waited = tokio::time::timeout(std::time::Duration::from_secs(60), async {
            while self.live_families() != count {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(
            waited.is_ok(),
            "{} refresh token families stayed live, expected {count}",
            self.live_families()
        );
    }

    /// The query parameters of each authorization request, in order.
    pub fn authorize_log(&self) -> Vec<HashMap<String, String>> {
        self.shared
            .inner
            .lock()
            .expect("lock")
            .authorize_log
            .clone()
    }

    /// The query parameter names of each visit to the end-session endpoint.
    pub fn end_session_visits(&self) -> Vec<Vec<String>> {
        self.shared
            .inner
            .lock()
            .expect("lock")
            .end_session_visits
            .clone()
    }

    /// How many refresh token families are live.
    pub fn live_families(&self) -> usize {
        let inner = self.shared.inner.lock().expect("lock");
        let families: HashSet<u64> = inner.refresh.values().map(|record| record.family).collect();
        families.difference(&inner.revoked_families).count()
    }

    /// Every refresh token issued so far, oldest first, with its client.
    pub fn issued_refresh_tokens(&self) -> Vec<(String, String)> {
        self.shared.inner.lock().expect("lock").issued.clone()
    }

    /// The status a refresh request with `token` for `client` gets, as a copy
    /// of the token in another hand would see it.
    pub async fn try_refresh(&self, client: &str, token: &str) -> StatusCode {
        let secret = self.shared.client_secrets.get(client).expect("client");
        let response = registry_platform_httputil::reqwest_client()
            .post(format!("{}/token", self.shared.origin))
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", token),
                ("client_id", client),
                ("client_secret", secret),
            ])
            .send()
            .await
            .expect("token request");
        StatusCode::from_u16(response.status().as_u16()).expect("status")
    }
}

fn issuer_error_redirect(shared: &Shared, redirect_uri: &str, state: &str, code: &str) -> Response {
    let mut location = url::Url::parse(redirect_uri).expect("redirect uri");
    location
        .query_pairs_mut()
        .append_pair("error", code)
        .append_pair("state", state)
        .append_pair("iss", &shared.origin);
    (
        StatusCode::FOUND,
        [(axum::http::header::LOCATION, location.to_string())],
    )
        .into_response()
}

async fn authorize(State(shared): State<Arc<Shared>>, RawQuery(query): RawQuery) -> Response {
    shared.authorize_calls.fetch_add(1, Ordering::AcqRel);
    let pairs: HashMap<String, String> = query
        .as_deref()
        .map(|query| form(query.as_bytes()))
        .unwrap_or_default();
    shared
        .inner
        .lock()
        .expect("lock")
        .authorize_log
        .push(pairs.clone());
    let get = |name: &str| pairs.get(name).map(String::as_str).unwrap_or_default();
    let client = get("client_id");
    let valid = shared.client_secrets.contains_key(client)
        && get("response_type") == "code"
        && get("redirect_uri") == shared.redirect_uri
        && get("code_challenge_method") == "S256"
        && !get("code_challenge").is_empty()
        && !get("state").is_empty()
        && !get("nonce").is_empty()
        && get("scope").split(' ').any(|scope| scope == "openid")
        && !pairs.contains_key("prompt");
    if !valid {
        return (StatusCode::BAD_REQUEST, "invalid authorization request").into_response();
    }
    let resource = get("resource");
    if (shared.identity_only && pairs.contains_key("resource"))
        || (!shared.identity_only && url::Url::parse(resource).is_err())
    {
        return issuer_error_redirect(&shared, get("redirect_uri"), get("state"), "invalid_target");
    }
    let code = random(24);
    let subject = pairs
        .get("login_hint")
        .cloned()
        .unwrap_or_else(|| "citizen-a".to_owned());
    shared.inner.lock().expect("lock").codes.insert(
        code.clone(),
        Code {
            client: client.to_owned(),
            subject,
            nonce: get("nonce").to_owned(),
            challenge: get("code_challenge").to_owned(),
            resource: resource.to_owned(),
            redirect_uri: get("redirect_uri").to_owned(),
        },
    );
    let mut location = url::Url::parse(get("redirect_uri")).expect("redirect uri");
    location
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", get("state"))
        .append_pair("iss", &shared.origin);
    (
        StatusCode::FOUND,
        [(axum::http::header::LOCATION, location.to_string())],
    )
        .into_response()
}

fn access_token(shared: &Shared, client: &str, subject: &str, resource: &str) -> String {
    let scope = shared
        .person_scopes
        .lock()
        .expect("lock")
        .get(&(subject.to_owned(), resource.to_owned()))
        .cloned()
        .map(Value::String);
    access_token_with_scope(shared, client, subject, resource, scope)
}

fn access_token_with_scope(
    shared: &Shared,
    client: &str,
    subject: &str,
    resource: &str,
    scope: Option<Value>,
) -> String {
    let fault = *shared.fault.lock().expect("lock");
    if fault == Some(Fault::OpaqueAccessToken) {
        return random(24);
    }
    let now = unix_now();
    let resource = if fault == Some(Fault::WrongAccessAudience) {
        "https://other.example/api"
    } else {
        resource
    };
    let lifetime = i64::try_from(shared.access_lifetime.load(Ordering::Acquire)).expect("fits");
    let mut claims = json!({
        "iss": shared.origin,
        "sub": subject,
        "aud": resource,
        "client_id": client,
        "iat": now,
        "exp": now + lifetime,
        "jti": random(16),
    });
    if fault == Some(Fault::MultipleAccessAudiences) {
        claims["aud"] = json!([resource, "urn:session:test:another-audience"]);
    }
    if fault == Some(Fault::OtherAccessSubject) {
        claims["sub"] = json!(ANOTHER_SUBJECT);
    }
    if fault == Some(Fault::NoAccessSubject) {
        claims.as_object_mut().expect("claims").remove("sub");
    }
    if fault == Some(Fault::DevelopmentAccessToken) {
        claims[POSTURE_CLAIM] = json!(Posture::Development.as_str());
    }
    if fault == Some(Fault::ServiceTokenWithoutExpiry) {
        claims.as_object_mut().expect("claims").remove("exp");
    }
    if let Some(scope) = scope {
        claims["scope"] = scope;
    }
    let mut typ = "at+jwt";
    let mut key = &shared.key;
    let other;
    if subject != client {
        if claims.get("scope").is_some() {
            // Profile attributes are independent of granted permissions.
            claims["roles"] = json!(["officer"]);
            claims["registry_role"] = json!("officer");
        }
        match fault {
            Some(Fault::OtherPersonClient) => claims["client_id"] = json!("another-client"),
            Some(Fault::OtherPersonType) => typ = "JWT",
            Some(Fault::OtherPersonSigner) => {
                other =
                    PrivateJwk::parse(fixtures::ED25519_ROTATED_PRIVATE_JWK).expect("other key");
                key = &other;
            }
            _ => {}
        }
    }
    registry_platform_testing::sign_ed25519_compact_jwt_with_key(
        key,
        typ,
        "registry-platform-testing-ed25519-1",
        claims,
    )
}

fn id_token(shared: &Shared, client: &str, subject: &str, nonce: &str) -> String {
    let now = unix_now();
    let fault = *shared.fault.lock().expect("lock");
    let mut claims = json!({
        "iss": shared.origin,
        "sub": subject,
        "aud": client,
        "azp": client,
        "iat": now,
        "exp": now + 300,
        "nonce": nonce,
        "name": format!("Name of {subject}"),
        "email": format!("{subject}@example.org"),
        "email_verified": true,
    });
    let mut typ = "JWT";
    let mut kid = shared.key.kid.as_deref().expect("fixture key id");
    match fault {
        Some(Fault::WrongNonce) => claims["nonce"] = json!("another-nonce"),
        Some(Fault::EmptySubject) => claims["sub"] = json!(""),
        Some(Fault::WrongIssuer) => claims["iss"] = json!("https://evil.example"),
        Some(Fault::WrongAudience) => {
            claims["aud"] = json!("another-client");
            claims["azp"] = json!("another-client");
        }
        Some(Fault::TwoAudiencesWithoutAuthorizedParty) => {
            claims["aud"] = json!([client, "another-client"]);
            claims.as_object_mut().expect("claims").remove("azp");
        }
        Some(Fault::WrongAuthorizedParty) => claims["azp"] = json!("another-client"),
        Some(Fault::Expired) => {
            claims["iat"] = json!(now - 7200);
            claims["exp"] = json!(now - 3600);
        }
        Some(Fault::DevelopmentIdToken) => {
            claims[POSTURE_CLAIM] = json!(Posture::Development.as_str());
        }
        Some(Fault::AccessTokenType) => typ = "at+jwt",
        Some(Fault::UnknownKey) => kid = "an-unpublished-key",
        _ => {}
    }
    let wrong_key;
    let key = if fault == Some(Fault::ProductIssuerSignature) {
        wrong_key = fixtures::ed25519_pair().0;
        &wrong_key
    } else {
        &shared.key
    };
    let signed =
        registry_platform_testing::sign_ed25519_compact_jwt_with_key(key, typ, kid, claims.clone());
    match fault {
        Some(Fault::BadSignature) => {
            let (signed_part, signature) = signed.rsplit_once('.').expect("a compact JWT");
            let first = if signature.starts_with('A') { 'B' } else { 'A' };
            format!("{signed_part}.{first}{}", &signature[1..])
        }
        Some(Fault::UnlistedAlgorithm) => {
            let header = json!({"alg": "HS256", "typ": "JWT", "kid": kid});
            format!(
                "{}.{}.{}",
                URL_SAFE_NO_PAD.encode(header.to_string()),
                URL_SAFE_NO_PAD.encode(claims.to_string()),
                URL_SAFE_NO_PAD.encode([7u8; 32])
            )
        }
        _ => signed,
    }
}

fn authenticated(shared: &Shared, form: &HashMap<String, String>) -> Option<String> {
    let client = form.get("client_id")?;
    let secret = shared.client_secrets.get(client)?;
    (form.get("client_secret") == Some(secret)).then(|| client.clone())
}

fn authenticate_token_client(shared: &Shared, form: &HashMap<String, String>) -> Option<String> {
    let get = |name| form.get(name).map(String::as_str);
    let mut inner = shared.inner.lock().expect("lock");
    let registered = inner.signed_client.as_mut();
    let uses_assertion =
        form.contains_key("client_assertion") || form.contains_key("client_assertion_type");
    if !uses_assertion
        && registered
            .as_ref()
            .is_none_or(|client| get("client_id") != Some(client.id.as_str()))
    {
        return authenticated(shared, form);
    }
    let client = registered?;
    if get("client_id").is_some_and(|id| id != client.id)
        || get("client_assertion_type")
            != Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
        || form.contains_key("client_secret")
    {
        return None;
    }

    let assertion = parse_compact_jws(get("client_assertion")?, &JwsLimits::default()).ok()?;
    let payload = assertion
        .verify(&client.key, &[client.key.algorithm().ok()?])
        .ok()?;
    let claims: Value = serde_json::from_slice(payload).ok()?;
    let now = unix_now();
    let expiry = claims.get("exp")?.as_i64()?;
    let jti = claims.get("jti")?.as_str()?;
    if claims["iss"] != client.id
        || claims["sub"] != client.id
        || claims["aud"] != client.audience
        || expiry <= now
        || expiry > now + client.max_lifetime_seconds
        || jti.is_empty()
        || !client.used_assertions.insert(jti.to_owned())
    {
        return None;
    }
    Some(client.id.clone())
}

fn issue_refresh(
    shared: &Shared,
    inner: &mut Inner,
    family: u64,
    client: &str,
    resource: &str,
    subject: &str,
) -> Option<String> {
    if shared.omit_refresh_token.load(Ordering::Acquire) {
        return None;
    }
    let token = random(32);
    inner.refresh.insert(
        token.clone(),
        RefreshRecord {
            family,
            client: client.to_owned(),
            resource: resource.to_owned(),
            subject: subject.to_owned(),
            used: false,
        },
    );
    inner.issued.push((client.to_owned(), token.clone()));
    Some(token)
}

async fn token(State(shared): State<Arc<Shared>>, headers: HeaderMap, body: Bytes) -> Response {
    shared.token_calls.fetch_add(1, Ordering::AcqRel);
    let form = form(&body);
    if form
        .get("grant_type")
        .is_some_and(|kind| kind == "authorization_code")
    {
        let mut inner = shared.inner.lock().expect("lock");
        if inner.signed_client.is_some() {
            inner.signed_code_requests.push(SignedCodeRequest {
                assertion: form.get("client_assertion").cloned(),
                assertion_fields: url::form_urlencoded::parse(&body)
                    .filter(|(name, _)| name == "client_assertion")
                    .count(),
                assertion_type: form.get("client_assertion_type").cloned(),
                client_id: form.get("client_id").cloned(),
                code: form.get("code").cloned(),
                has_secret: form.contains_key("client_secret"),
                has_authorization_header: headers.contains_key(axum::http::header::AUTHORIZATION),
                received_at: unix_now(),
            });
        }
    }
    if *shared.fault.lock().expect("lock") == Some(Fault::RejectClientAssertion) {
        let assertion = form.get("client_assertion").map_or("", String::as_str);
        return json_response(
            StatusCode::UNAUTHORIZED,
            &json!({
                "error": "invalid_client",
                "error_description": format!("{ASSERTION_REJECTION_CANARY} {assertion}"),
            }),
        );
    }
    if form
        .get("grant_type")
        .is_some_and(|kind| kind == "client_credentials")
    {
        return service_token(&shared, &form);
    }
    let Some(client) = authenticate_token_client(&shared, &form) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "error": "invalid_client" }),
        );
    };
    let lifetime = shared.access_lifetime.load(Ordering::Acquire);
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            shared.code_gate.pass().await;
            let fault = *shared.fault.lock().expect("lock");
            let mut inner = shared.inner.lock().expect("lock");
            let Some(code) = form.get("code").and_then(|code| inner.codes.remove(code)) else {
                return oauth_error("invalid_grant");
            };
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            let resource = form.get("resource").cloned().unwrap_or_default();
            if code.client != client
                || challenge != code.challenge
                || form.get("redirect_uri") != Some(&code.redirect_uri)
                || resource != code.resource
                || (shared.identity_only && form.contains_key("resource"))
            {
                return oauth_error("invalid_grant");
            }
            if shared.identity_only {
                return json_response(
                    StatusCode::OK,
                    &json!({"id_token": id_token(&shared, &client, &code.subject, &code.nonce)}),
                );
            }
            let family = inner.next_family;
            inner.next_family += 1;
            let refresh = issue_refresh(
                &shared,
                &mut inner,
                family,
                &client,
                &resource,
                &code.subject,
            );
            let mut answer = json!({
                "access_token": access_token(&shared, &client, &code.subject, &resource),
                "token_type": "Bearer",
                "expires_in": lifetime,
                "id_token": id_token(&shared, &client, &code.subject, &code.nonce),
            });
            if let Some(refresh) = refresh {
                answer["refresh_token"] = json!(refresh);
            }
            let object = answer.as_object_mut().expect("an object");
            match fault {
                Some(Fault::NoIdToken) => {
                    object.remove("id_token");
                }
                Some(Fault::NoExpiresIn) => {
                    object.remove("expires_in");
                }
                _ => {}
            }
            json_response(StatusCode::OK, &answer)
        }
        Some("urn:ietf:params:oauth:grant-type:token-exchange") => {
            let mut inner = shared.inner.lock().expect("lock");
            let index = inner.exchange_requests.len();
            inner.exchange_requests.push(form.clone());
            let get = |field: &str| form.get(field).map(String::as_str);
            let Some(provider) = &inner.exchange_provider else {
                return oauth_error("invalid_grant");
            };
            let Some(id_token) = get("subject_token")
                .and_then(|token| parse_compact_jws(token, &JwsLimits::default()).ok())
            else {
                return oauth_error("invalid_grant");
            };
            let claims = id_token
                .verify(
                    &provider.shared.key.public(),
                    &[registry_platform_crypto::SigningAlgorithm::EdDsa],
                )
                .ok()
                .and_then(|payload| serde_json::from_slice::<Value>(payload).ok());
            let Some(subject) = claims.as_ref().and_then(|claims| claims["sub"].as_str()) else {
                return oauth_error("invalid_grant");
            };
            let Some(resource) = get("resource") else {
                return oauth_error("invalid_target");
            };
            if get("subject_token_type") != Some("urn:ietf:params:oauth:token-type:id_token")
                || get("requested_token_type")
                    != Some("urn:ietf:params:oauth:token-type:access_token")
                || get("actor_token").is_some()
                || get("actor_token_type").is_some()
                || headers.contains_key(axum::http::header::AUTHORIZATION)
            {
                return oauth_error("invalid_request");
            }
            let mut response = json!({
                "token_type": "Bearer",
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "access_token": access_token(&shared, &client, subject, resource),
                "expires_in": lifetime,
            });
            if let Some(overrides) = inner.exchange_answers.get(index) {
                if let Some(error) = overrides.get("oauth_error").and_then(Value::as_str) {
                    return oauth_error(error);
                }
                for (field, value) in overrides.as_object().expect("test overrides") {
                    if value.is_null() {
                        response.as_object_mut().expect("response").remove(field);
                    } else {
                        response[field] = value.clone();
                    }
                }
            }
            json_response(StatusCode::OK, &response)
        }
        Some("refresh_token") => {
            shared.refresh_calls.fetch_add(1, Ordering::AcqRel);
            if *shared.fault.lock().expect("lock") == Some(Fault::RenewalUnavailable) {
                return json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"error": "temporarily_unavailable"}),
                );
            }
            let answer = {
                let mut inner = shared.inner.lock().expect("lock");
                let presented = form.get("refresh_token").cloned().unwrap_or_default();
                let Some(record) = inner.refresh.get_mut(&presented) else {
                    return oauth_error("invalid_grant");
                };
                let (family, reused) = (record.family, record.used);
                if record.client != client || inner.revoked_families.contains(&family) {
                    return oauth_error("invalid_grant");
                }
                if reused {
                    inner.revoked_families.insert(family);
                    return oauth_error("invalid_grant");
                }
                let record = inner.refresh.get_mut(&presented).expect("present");
                record.used = true;
                let resource = form
                    .get("resource")
                    .cloned()
                    .unwrap_or_else(|| record.resource.clone());
                let subject = record.subject.clone();
                let refresh =
                    issue_refresh(&shared, &mut inner, family, &client, &resource, &subject);
                let mut answer = json!({
                    "access_token": access_token(&shared, &client, &subject, &resource),
                    "token_type": "Bearer",
                    "expires_in": lifetime,
                });
                if let Some(refresh) = refresh {
                    answer["refresh_token"] = json!(refresh);
                }
                let fault = *shared.fault.lock().expect("lock");
                match fault {
                    Some(Fault::NoExpiresIn) => {
                        answer
                            .as_object_mut()
                            .expect("an object")
                            .remove("expires_in");
                    }
                    Some(Fault::DevelopmentIdToken) => {
                        answer["id_token"] = json!(id_token(&shared, &client, &subject, ""));
                    }
                    Some(Fault::OtherRenewedIdSubject) => {
                        answer["id_token"] = json!(id_token(&shared, &client, ANOTHER_SUBJECT, ""));
                    }
                    _ => {}
                }
                answer
            };
            shared.refresh_response_gate.pass().await;
            json_response(StatusCode::OK, &answer)
        }
        _ => oauth_error("unsupported_grant_type"),
    }
}

fn service_token(shared: &Shared, form: &HashMap<String, String>) -> Response {
    shared.service_calls.fetch_add(1, Ordering::AcqRel);
    if *shared.fault.lock().expect("lock") == Some(Fault::ServiceEndpointUnavailable) {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "temporarily_unavailable", "error_description": "token-endpoint-diagnostic-canary"}),
        );
    }
    let get = |name| form.get(name).map_or("", String::as_str);
    let client = get("client_id");
    let audience = get("resource");
    let key = PrivateJwk::parse(fixtures::ED25519_ROTATED_PRIVATE_JWK)
        .expect("fixture key")
        .public();
    let key = jsonwebtoken::DecodingKey::from_ed_components(key.x.as_deref().expect("public key"))
        .expect("decoding key");
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::EdDSA);
    validation.set_audience(&[&shared.origin]);
    validation.set_issuer(&[SERVICE_CLIENT]);
    validation.sub = Some(SERVICE_CLIENT.to_owned());
    if client != SERVICE_CLIENT
        || get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        || form.contains_key("client_secret")
        || !matches!(
            audience,
            PERSON_AUDIENCE | CASEWORK_AUDIENCE | FLOW_AUDIENCE
        )
        || jsonwebtoken::decode::<Value>(get("client_assertion"), &key, &validation).is_err()
    {
        return oauth_error("invalid_client");
    }
    let requested = form.get("scope");
    shared
        .service_scopes
        .lock()
        .expect("lock")
        .push(requested.cloned());
    let fault = *shared.fault.lock().expect("lock");
    let narrowed = "records:lookup issuer-extra-canary";
    let claim = match fault {
        Some(Fault::ServiceScopeClaimMissing) => None,
        Some(Fault::ServiceScopeClaimNarrowed) => Some(json!(narrowed)),
        Some(Fault::ServiceScopeClaimMalformed) => {
            Some(json!(["records:lookup", "records:claim", 3]))
        }
        Some(Fault::ServiceScopeClaimMalformedString) => {
            Some(json!("records:lookup  records:claim"))
        }
        Some(Fault::ServiceScopeClaimArray) => {
            requested.map(|scopes| json!(scopes.split(' ').collect::<Vec<_>>()))
        }
        _ => requested.map(|scope| json!(scope)),
    };
    let issue = || access_token_with_scope(shared, client, client, audience, claim);
    let credential = match shared
        .service_reissues
        .lock()
        .expect("service reissues")
        .as_mut()
    {
        Some(reissues) => reissues
            .entry(audience.to_owned())
            .or_insert_with(issue)
            .clone(),
        None => issue(),
    };
    let mut response = json!({
        "access_token": credential,
        "token_type": "Bearer",
        "expires_in": shared.service_lifetime.load(Ordering::Acquire)
    });
    match fault {
        Some(Fault::ServiceScopeResponseNarrowed) => response["scope"] = json!(narrowed),
        Some(Fault::ServiceScopeClaimMalformed) => response["scope"] = json!(requested),
        _ => {}
    }
    json_response(StatusCode::OK, &response)
}

async fn revoke(State(shared): State<Arc<Shared>>, body: Bytes) -> Response {
    shared.revoke_calls.fetch_add(1, Ordering::AcqRel);
    shared.revoke_gate.pass().await;
    let form = form(&body);
    if authenticated(&shared, &form).is_none() {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "error": "invalid_client" }),
        );
    }
    let mut inner = shared.inner.lock().expect("lock");
    // RFC 7009 lets an issuer ignore a token it already spent: only the
    // current token of a family ends it.
    let family = form
        .get("token")
        .and_then(|token| inner.refresh.get(token))
        .filter(|record| !record.used)
        .map(|record| record.family);
    if let Some(family) = family {
        inner.revoked_families.insert(family);
    }
    StatusCode::OK.into_response()
}

async fn jwks(State(shared): State<Arc<Shared>>) -> Response {
    if let Some((clock, by)) = shared.advance_on_jwks.lock().expect("lock").take() {
        clock.advance(by);
    }
    json_response(
        StatusCode::OK,
        &registry_platform_testing::jwks_from_private_jwk(&shared.key),
    )
}

async fn logout(State(shared): State<Arc<Shared>>, RawQuery(query): RawQuery) -> Response {
    let names = query
        .as_deref()
        .map(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .map(|(name, _)| name.into_owned())
                .collect()
        })
        .unwrap_or_default();
    shared
        .inner
        .lock()
        .expect("lock")
        .end_session_visits
        .push(names);
    (StatusCode::OK, "signed out at the issuer").into_response()
}

/// The `aud` of a compact JWT, without verifying it.
pub fn audience_of(jwt: &str) -> String {
    let payload = jwt.split('.').nth(1).expect("a JWT payload");
    let bytes = URL_SAFE_NO_PAD.decode(payload).expect("base64url payload");
    let claims: Value = serde_json::from_slice(&bytes).expect("JSON claims");
    claims["aud"].as_str().expect("aud").to_owned()
}

/// Write a secret file the way the runtime requires: owner-only.
pub fn write_secret(directory: &Path, name: &str, value: &[u8]) {
    let path = directory.join(name);
    std::fs::write(&path, value).expect("write secret");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("permissions");
}

type PendingClockAdvance = Option<(Arc<TestClock>, std::time::Duration)>;
type NextAuditWrite = Box<dyn FnOnce() + Send>;

/// An audit destination a test controls: it keeps every line the service
/// writes and refuses every write once its budget of accepted writes is spent.
#[derive(Clone, Default)]
pub struct AuditSink {
    lines: Arc<Mutex<Vec<u8>>>,
    budget: Arc<Mutex<Option<u64>>>,
    next_write: Arc<Mutex<Option<NextAuditWrite>>>,
    written: Arc<tokio::sync::Notify>,
}

impl AuditSink {
    /// Accept `writes` more writes, then refuse every later one.
    pub fn fail_after(&self, writes: u64) {
        *self.budget.lock().expect("lock") = Some(writes);
    }

    pub fn advance_clock_on_next_write(&self, clock: Arc<TestClock>, by: std::time::Duration) {
        self.on_next_write(move || clock.advance(by));
    }

    pub fn on_next_write(&self, hook: impl FnOnce() + Send + 'static) {
        *self.next_write.lock().expect("lock") = Some(Box::new(hook));
    }

    pub async fn wait_for(&self, predicate: impl Fn(&str) -> bool) {
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            loop {
                let notified = self.written.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if predicate(&self.text()) {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect("audit record was written");
    }

    pub fn text(&self) -> String {
        String::from_utf8(self.lines.lock().expect("lock").clone()).expect("utf-8")
    }

    pub fn assert_withheld(&self, action: &str, reason: &str) {
        let responses: Vec<_> = self
            .text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|entry| entry["phase"] == "response" && entry["record"]["action"] == action)
            .collect();
        let [authorized, withheld] = &responses[responses.len().saturating_sub(2)..] else {
            panic!("expected authorization and withheld audit responses");
        };
        assert_eq!(authorized["record"]["outcome"], "ok");
        assert_eq!(withheld["record"]["outcome"], "refused");
        assert_eq!(withheld["record"]["reason"], reason);
        assert_eq!(
            withheld["record"]["credentialWithheldFor"],
            authorized["correlation"]
        );
    }
}

impl std::io::Write for AuditSink {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let mut budget = self.budget.lock().expect("lock");
        match budget.as_mut() {
            Some(0) => return Err(std::io::Error::other("the test audit sink refuses")),
            Some(remaining) => *remaining -= 1,
            None => {}
        }
        self.lines.lock().expect("lock").extend_from_slice(buffer);
        if let Some(hook) = self.next_write.lock().expect("lock").take() {
            hook();
        }
        self.written.notify_waiters();
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct TestClockState {
    elapsed: std::time::Duration,
    wall_base: time::OffsetDateTime,
}

/// A clock that moves only when a test advances it.
pub struct TestClock {
    start: std::time::Instant,
    state: Mutex<TestClockState>,
}

impl TestClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            start: std::time::Instant::now(),
            state: Mutex::new(TestClockState {
                elapsed: std::time::Duration::ZERO,
                wall_base: time::OffsetDateTime::now_utc(),
            }),
        })
    }

    pub fn advance(&self, by: std::time::Duration) {
        self.state.lock().expect("lock").elapsed += by;
    }

    pub fn set_wall_base(&self, base: time::OffsetDateTime) {
        self.state.lock().expect("lock").wall_base = base.to_offset(time::UtcOffset::UTC);
    }
}

impl registry_session::clock::Clock for TestClock {
    fn now(&self) -> std::time::Instant {
        self.start + self.state.lock().expect("lock").elapsed
    }

    fn wall_now(&self) -> time::OffsetDateTime {
        let state = self.state.lock().expect("lock");
        state.wall_base + state.elapsed
    }
}

pub struct Options {
    /// Rewrites the runtime document before it is written.
    pub edit: Box<dyn Fn(String) -> String>,
    /// The browser origin when a test runs a real gateway in front of Session.
    pub gateway_origin: Option<String>,
    pub audit_sink: Option<AuditSink>,
    /// Appended to the runtime document, such as a `rateLimits` block.
    pub extra_document: String,
    /// The clock every expiry reads. The system clock when absent.
    pub clock: Option<Arc<dyn registry_session::clock::Clock>>,
    pub posture: Posture,
    /// A `renew` function the citizen and staff may call, reaching BReg and
    /// Casework, and the pass listener it needs.
    pub functions: bool,
    /// A Casework module with a private source read check.
    pub source_reads: bool,
    pub machine: bool,
    pub service_identity: bool,
    /// Webhook functions and their check listener: `receive` under
    /// standard-webhooks with [`WEBHOOK_KEY`], `notify` under path-token with
    /// [`WEBHOOK_PATH_TOKEN`] and a page caller. Needs `functions`.
    pub webhook: bool,
    /// Keep sessions in this schema, as `Service::build` does, instead of
    /// in memory. Every expiry then reads the system clock.
    #[cfg(feature = "postgres-test")]
    pub store: Option<Arc<StoreSchema>>,
}

/// The synthetic Standard Webhooks key the harness gives `receive`.
pub const WEBHOOK_KEY: [u8; 32] = [0x5a; 32];

/// The synthetic path token the harness gives `notify`: 32 bytes as
/// base64url without padding.
pub const WEBHOOK_PATH_TOKEN: &str = "c3ludGhldGljLXBhdGgtdG9rZW4tZml4dHVyZS0wMDE";

impl Default for Options {
    fn default() -> Self {
        Self {
            edit: Box::new(|document| document),
            gateway_origin: None,
            audit_sink: None,
            extra_document: String::new(),
            clock: None,
            posture: Posture::Development,
            functions: false,
            source_reads: false,
            machine: false,
            service_identity: false,
            webhook: false,
            #[cfg(feature = "postgres-test")]
            store: None,
        }
    }
}

/// A response as a browser or the gateway sees it.
pub struct Page {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Page {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    pub fn location(&self) -> &str {
        self.header("location").expect("a location header")
    }

    /// The `name=value` pair of the cookie this response sets under `name`.
    pub fn cookie_pair(&self, name: &str) -> Option<String> {
        self.set_cookie(name)
            .map(|value| value.split(';').next().expect("pair").to_owned())
    }

    /// The whole `Set-Cookie` value for the cookie `name`.
    pub fn set_cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with(&format!("{name}=")))
            .map(str::to_owned)
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("a JSON body")
    }

    /// The path the continue page moves the browser to.
    pub fn continue_path(&self) -> Option<String> {
        let marker = "url=";
        let start = self.body.find(marker)? + marker.len();
        let end = self.body[start..].find('"')? + start;
        Some(self.body[start..end].replace("&amp;", "&"))
    }

    /// The session's own answer marker.
    pub fn marked(&self) -> bool {
        self.header("registry-session-answer") == Some("1")
    }
}

pub fn browser() -> reqwest::Client {
    registry_platform_httputil::reqwest_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
}

pub async fn page(response: reqwest::Response) -> Page {
    let status = StatusCode::from_u16(response.status().as_u16()).expect("status");
    let mut headers = HeaderMap::new();
    for (name, value) in response.headers() {
        headers.append(
            axum::http::HeaderName::from_bytes(name.as_str().as_bytes()).expect("name"),
            axum::http::HeaderValue::from_bytes(value.as_bytes()).expect("value"),
        );
    }
    let body = response.text().await.expect("body");
    Page {
        status,
        headers,
        body,
    }
}

pub use registry_session::config::{FLOW_COOKIE, SESSION_COOKIE};

/// How a sign-in ended.
pub struct SignedIn {
    /// The `name=value` pair of the session cookie.
    pub cookie: String,
    /// The final response, the continue page.
    pub page: Page,
    /// How many times the browser visited the authorization endpoint.
    pub hops: usize,
}

/// A running service and the browser that drives it.
pub struct Harness {
    pub issuer: FakeIssuer,
    pub store: Arc<registry_session::store::Store>,
    /// The function calls' passes, as the service's stop ends them.
    pub calls: registry_session::call_ends::LiveCalls,
    pub public: String,
    pub check: String,
    /// The pass listener's base URL, when the options declare functions.
    pub pass: Option<String>,
    /// The review listener's base URL, when source reads are configured.
    pub review: Option<String>,
    pub machine: Option<String>,
    /// The webhook check listener's base URL, when webhooks are configured.
    pub webhook: Option<String>,
    /// Public verifier for signed `Txn-Token` call contexts when configured.
    pub call_context_verifier: Option<CallContextVerifier>,
    pub http: reqwest::Client,
    pub directory: TempDir,
    pub audit_path: PathBuf,
    pub citizen_secret: String,
    pub staff_secret: String,
    stop: watch::Sender<bool>,
    served: Mutex<Vec<tokio::task::JoinHandle<std::io::Result<()>>>>,
}

fn document(
    public: std::net::SocketAddr,
    check: std::net::SocketAddr,
    origin: &str,
    issuer: &str,
    secrets: &Path,
    audit: &Path,
) -> String {
    format!(
        "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\n\
kind: PlatformSessionRuntimeConfig\n\
listener:\n  bind: \"{public}\"\n  tlsTermination: development-loopback\n\
checkListener: \"{check}\"\n\
publicOrigin: {origin}\n\
secretProviders:\n  file:\n    root: {secrets}\n\
issuer:\n  id: {issuer}\n  authorization: {issuer}/authorize\n  endSession: {issuer}/logout\n  token: {issuer}/token\n  revocation: {issuer}/revoke\n  jwks: {issuer}/jwks\n\
personAudience: {PERSON_AUDIENCE}\n\
modules:\n\
\x20 - id: breg\n    product: breg\n    prefix: /api/registry/\n    audience: person\n\
\x20 - id: documents\n    product: documents\n    prefix: /api/documents/\n    audience: person\n\
\x20 - id: casework\n    product: casework\n    prefix: /api/casework/\n    audience: {CASEWORK_AUDIENCE}\n    signIns: [staff]\n\
pages:\n  - prefix: /apply/\n    signIn: citizen\n  - prefix: /staff/\n    signIn: staff\n\
signIns:\n\
\x20 citizen:\n    clientId: {CITIZEN_CLIENT}\n    clientSecretRef: secret:file/citizen-secret\n    scopes: [registry:read]\n\
\x20 staff:\n    clientId: {STAFF_CLIENT}\n    clientSecretRef: secret:file/staff-secret\n    scopes: [registry:read, casework:work]\n\
session:\n  store:\n    database:\n      runtimeUrlRef: secret:file/session-store-runtime-url\n      migrationUrlRef: secret:file/session-store-migration-url\n    \
sealingKeys:\n      current:\n        version: 1\n        keyRef: secret:file/session-sealing-key\n\
audit:\n  hashKeyRef: secret:file/audit-key\n  path: {audit}\n  retentionDays: 90\n",
        secrets = secrets.display(),
        audit = audit.display(),
    )
}

/// `text`, which has a `gateway` block, with nine seconds for the issuer to
/// answer one attempt.
pub fn wait_nine_seconds_for_the_issuer(text: String) -> String {
    let edited = text
        .replace(
            "\nissuer:\n",
            "\nissuer:\n  attemptTimeoutMilliseconds: 9000\n",
        )
        .replace(
            "\ngateway:\n",
            "\ngateway:\n  checkTimeoutMilliseconds: 10000\n",
        );
    assert_eq!(edited.matches("TimeoutMilliseconds").count(), 2);
    edited
}

pub const CALL_CONTEXT_BLOCK: &str =
    "callContext:\n  signingKeyRef: secret:file/call-context-key\n";

/// `text` with a pass listener at `pass` and a `renew` function the citizen
/// and staff may call from a page, reaching the `permits` product through the
/// BReg module and the `casework` product through the Casework module.
fn with_function(text: &str, check: std::net::SocketAddr, pass: std::net::SocketAddr) -> String {
    let check_line = format!("checkListener: \"{check}\"\n");
    assert!(text.contains(&check_line) && text.contains("pages:\n"));
    format!(
        "{}{CALL_CONTEXT_BLOCK}",
        text.replace(
            &check_line,
            &format!("{check_line}passCheckListener: \"{pass}\"\n"),
        )
        .replace(
            "pages:\n",
            "functions:\n  serviceId: permits\n  declarationDigest: sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\n  entries:\n    renew:\n      prefix: /api/functions/renew\n      \
             asCaller: [{product: permits, module: breg}, {product: casework, module: casework}]\n      \
             callers:\n        page:\n          roles: []\n          signIns: [citizen, staff]\npages:\n",
        )
    )
}

fn with_source_reads(
    text: &str,
    public: std::net::SocketAddr,
    check: std::net::SocketAddr,
    review: std::net::SocketAddr,
    pass: Option<std::net::SocketAddr>,
) -> String {
    let (pass_port, functions_door, host) = pass.map_or_else(
        || (String::new(), "", ""),
        |pass| {
            (
                format!(", passCheckPort: {}", pass.port()),
                ", functions: unix:/run/registry/doors/functions.sock",
                "  functionHost: {address: unix:/run/registry/functions/host.sock}\n",
            )
        },
    );
    text.replace("publicOrigin:", &format!("reviewCheckListener: \"{review}\"\npublicOrigin:"))
        .replace("modules:\n", &format!(
            "gateway:\n  service: {{host: 127.0.0.1, publicPort: {}, checkPort: {}, reviewCheckPort: {}{pass_port}}}\n  internalDoors: {{review: unix:/run/registry/doors/review.sock{functions_door}}}\n{host}modules:\n",
            public.port(), check.port(), review.port(),
        ))
        .replace("    prefix: /api/registry/\n", "    prefix: /api/registry/\n    upstream: {cluster: registry, prefixRewrite: /}\n")
        .replace("    prefix: /api/documents/\n", "    prefix: /api/documents/\n    upstream: {cluster: documents}\n")
        .replace("    prefix: /api/casework/\n", "    prefix: /api/casework/\n    upstream: {cluster: casework}\n")
        .replace("    signIn: citizen\n", "    signIn: citizen\n    upstream: {cluster: pages}\n")
        .replace("    signIn: staff\n", "    signIn: staff\n    upstream: {cluster: pages}\n")
        .replace("    signIns: [staff]\n", "    signIns: [staff]\n    sourceReads:\n      sourceAudience: person\n      sourceProfiles: {staff: reviewer}\n      upstream: registry\n")
}

fn with_machine(text: &str, address: std::net::SocketAddr) -> String {
    assert!(
        text.contains("passCheckListener:")
            && text.contains("functions:\n  serviceId: permits\n")
            && text.contains("          signIns: [citizen, staff]\n")
            && text.contains("pages:\n"),
        "with_machine requires the with_function fixture shape"
    );
    text.replace("passCheckListener:", &format!("machineCheckListener: \"{address}\"\npassCheckListener:"))
        .replace(
            "functions:\n  serviceId: permits\n",
            "functions:\n  serviceId: permits\n  machineAudience: urn:registry:service:permits:functions\n",
        )
        .replace("          signIns: [citizen, staff]\n", "          signIns: [citizen, staff]\n        machine:\n          - {clientId: scheduler-client, role: scheduler}\n")
        .replace("pages:\n", "    preview:\n      prefix: /api/functions/preview\n      callers:\n        machine:\n          - {clientId: permits-functions-caller}\n    page-only:\n      prefix: /api/functions/page-only\n      callers: {page: {roles: [], signIns: [citizen]}}\npages:\n")
}

fn with_webhooks(text: &str, address: std::net::SocketAddr) -> String {
    assert!(
        text.contains("passCheckListener:") && text.contains("pages:\n"),
        "with_webhooks requires the with_function fixture shape"
    );
    // With a gateway block, its service names the webhook check's port.
    let text = match text.find("\ngateway:\n  service: {") {
        Some(start) => {
            let close = start + text[start..].find("}\n").expect("the service mapping");
            format!(
                "{}, webhookCheckPort: {}{}",
                &text[..close],
                address.port(),
                &text[close..]
            )
        }
        None => text.to_owned(),
    };
    text.replace(
        "passCheckListener:",
        &format!("webhookCheckListener: \"{address}\"\npassCheckListener:"),
    )
    .replace(
        "pages:\n",
        "    receive:\n      prefix: /api/functions/receive\n      callers:\n        webhook: {scheme: standard-webhooks, secretRef: secret:file/webhook-receive, delivery: inline}\n      timeoutSeconds: 120\n    notify:\n      prefix: /api/functions/notify\n      callers:\n        page: {roles: [], signIns: [citizen]}\n        webhook: {scheme: path-token, secretRef: secret:file/webhook-notify, delivery: inline}\npages:\n",
    )
}

impl Harness {
    pub fn sign_out_during_next_audit_write(
        &self,
        journal: &AuditSink,
        cookie: &str,
    ) -> tokio::task::JoinHandle<()> {
        let (writing, started) = tokio::sync::oneshot::channel();
        let http = self.http.clone();
        let origin = self.public.clone();
        let cookie = cookie.to_owned();
        let (_, value) = cookie.split_once('=').expect("session cookie");
        let key = registry_session::store::SessionKey::of_cookie(value);
        let store = self.store.clone();
        let runtime = tokio::runtime::Handle::current();
        journal.on_next_write(move || {
            writing.send(()).expect("sign-out is waiting");
            runtime.block_on(async {
                // Less than the five seconds the journal waits for a write, so
                // a sign-out that waits for the journal shows here.
                tokio::time::timeout(std::time::Duration::from_secs(4), async {
                    while store.read(&key, false).await.expect("store").is_some() {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                })
                .await
                .expect("sign-out removes the session while the audit is still writing");
            });
        });
        tokio::spawn(async move {
            started.await.expect("swap is being written");
            let answer = http
                .post(format!("{origin}/session/sign-out"))
                .header("origin", &origin)
                .header("cookie", cookie)
                .send()
                .await
                .expect("sign-out");
            assert_eq!(answer.status(), StatusCode::SEE_OTHER);
        })
    }

    pub async fn start() -> Self {
        Self::start_with(Options::default()).await
    }

    pub async fn start_with(options: Options) -> Self {
        Self::start_with_issuer(options, |_, _, document| document).await
    }

    /// Set up matching issuer registrations, fixture keys and runtime settings
    /// after the issuer address and temporary secrets directory are allocated.
    pub async fn start_with_issuer(
        options: Options,
        configure: impl FnOnce(&FakeIssuer, &Path, String) -> String,
    ) -> Self {
        use registry_session::config::RuntimeConfig;

        let posture = DeclaredPosture {
            posture: options.posture,
            source: PostureSource::Flag,
        };
        let public_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let check_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let public_address = public_listener.local_addr().expect("address");
        let check_address = check_listener.local_addr().expect("address");
        let public = format!("http://{public_address}");
        let origin = options.gateway_origin.as_deref().unwrap_or(&public);
        let public_origin = if posture.posture == Posture::Production {
            origin.replacen("http:", "https:", 1)
        } else {
            origin.to_owned()
        };
        let citizen_secret = random(24);
        let staff_secret = random(24);
        let issuer = FakeIssuer::start(
            &format!("{public_origin}/session/callback"),
            &[
                (CITIZEN_CLIENT, &citizen_secret),
                (STAFF_CLIENT, &staff_secret),
            ],
        )
        .await;

        let directory = tempfile::tempdir().expect("directory");
        let root = directory.path().canonicalize().expect("canonical");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let secrets = root.join("secrets");
        std::fs::create_dir(&secrets).expect("secrets directory");
        std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).expect("mode");
        write_secret(&secrets, "citizen-secret", citizen_secret.as_bytes());
        write_secret(&secrets, "staff-secret", staff_secret.as_bytes());
        write_secret(&secrets, "audit-key", &FIXTURE_AUDIT_KEY);
        if options.service_identity {
            write_secret(
                &secrets,
                "lookup-key",
                fixtures::ED25519_ROTATED_PRIVATE_JWK.as_bytes(),
            );
        }
        if options.webhook {
            write_secret(&secrets, "webhook-receive", &WEBHOOK_KEY);
            write_secret(&secrets, "webhook-notify", WEBHOOK_PATH_TOKEN.as_bytes());
        }
        let call_context_key = registry_platform_crypto::generate_private_jwk(
            registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
        )
        .expect("call context signing key");
        write_private_jwk(&secrets, "call-context-key", &call_context_key);
        let audit_directory = root.join("audit");
        std::fs::create_dir(&audit_directory).expect("audit directory");
        std::fs::set_permissions(&audit_directory, std::fs::Permissions::from_mode(0o700))
            .expect("mode");
        let audit_path = audit_directory.join("audit.jsonl");
        let mut text = document(
            public_address,
            check_address,
            origin,
            issuer.origin(),
            &secrets,
            &audit_path,
        );
        text = configure(&issuer, &secrets, text);
        let pass_check_listener = if options.functions {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let address = listener.local_addr().expect("address");
            text = with_function(&text, check_address, address);
            Some((listener, address))
        } else {
            // People of an outside provider reach the Documents module.
            if text.contains("    identityProvider:\n") {
                text.push_str(CALL_CONTEXT_BLOCK);
            }
            None
        };
        let review_check_listener = if options.source_reads {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let address = listener.local_addr().expect("address");
            text = with_source_reads(
                &text,
                public_address,
                check_address,
                address,
                pass_check_listener.as_ref().map(|(_, address)| *address),
            );
            Some((listener, address))
        } else {
            None
        };
        let machine_check_listener = if options.machine {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let address = listener.local_addr().expect("address");
            text = with_machine(&text, address);
            Some((listener, address))
        } else {
            None
        };
        let webhook_check_listener = if options.webhook {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let address = listener.local_addr().expect("address");
            text = with_webhooks(&text, address);
            Some((listener, address))
        } else {
            None
        };
        let mut text = format!("{}{}", (options.edit)(text), options.extra_document);
        #[cfg(feature = "postgres-test")]
        if let Some(store) = &options.store {
            // A key is 32 random bytes, any of which may be zero.
            let mut key: [u8; 32] = Sha256::digest(random(32)).into();
            key[7] = 0;
            text = store.configure(&secrets, &key, &text);
        }
        let loopback_issuer = (posture.posture == Posture::Production).then(|| {
            // Validate the production file with HTTPS URLs. The in-process
            // issuer uses HTTP so token policy can be exercised independently
            // of TLS and the host trust store.
            let transport_fixture = RuntimeConfig::loader(DeclaredPosture {
                posture: Posture::Development,
                source: PostureSource::Flag,
            })
            .parse_str::<RuntimeConfig>(&text, |_| None)
            .expect("loopback fixture decodes");
            text = text
                .replace("development-loopback", "operator-controlled-upstream")
                .replace("http://127.0.0.1:", "https://127.0.0.1:");
            transport_fixture.config.issuer
        });
        let config_path = root.join("runtime.yaml");
        std::fs::write(&config_path, text).expect("write document");

        let mut loaded = RuntimeConfig::load(&config_path, posture).expect("document loads");
        let call_context_verifier = loaded.config.call_context.is_some().then(|| {
            let jwks = serde_json::to_vec(&json!({ "keys": [call_context_key.public()] }))
                .expect("call context jwks");
            CallContextVerifier::from_jwks_bytes(loaded.config.origin(), &jwks)
                .expect("call context verifier")
        });
        if let Some(issuer) = loopback_issuer {
            loaded.config.issuer = issuer;
        }
        let writer = options.audit_sink.map(|sink| {
            registry_platform_audit::AuditWriter::from_line_sink(Box::new(sink), posture.posture)
        });
        #[cfg(feature = "postgres-test")]
        let postgres = options.store.is_some();
        #[cfg(not(feature = "postgres-test"))]
        let postgres = false;
        let service = if postgres {
            assert!(
                options.clock.is_none(),
                "the PostgreSQL store reads the system clock"
            );
            registry_session::runtime::Service::build(loaded, writer).await
        } else {
            let clock = options
                .clock
                .unwrap_or_else(|| Arc::new(registry_session::clock::SystemClock));
            registry_session::runtime::Service::build_with_clock(loaded, writer, clock).await
        }
        .expect("service starts");
        let store = service.store.clone();
        let calls = service.calls.clone();
        let (stop, stopped) = watch::channel(false);
        let mut served = Vec::new();
        let mut serve = |listener, router| {
            let mut stopped = stopped.clone();
            served.push(tokio::spawn(registry_session::runtime::serve_until(
                listener,
                router,
                async move {
                    let _ = stopped.wait_for(|stop| *stop).await;
                },
            )));
        };
        serve(public_listener, service.public);
        serve(check_listener, service.check);
        let pass = match (pass_check_listener, service.pass) {
            (Some((listener, address)), Some(router)) => {
                serve(listener, router);
                Some(format!("http://{address}"))
            }
            (None, None) => None,
            _ => panic!("the pass listener and the pass router go together"),
        };
        let review = match (review_check_listener, service.review) {
            (Some((listener, address)), Some(router)) => {
                serve(listener, router);
                Some(format!("http://{address}"))
            }
            (None, None) => None,
            _ => panic!("the review listener and the review router go together"),
        };
        let machine = match (machine_check_listener, service.machine) {
            (Some((listener, address)), Some(router)) => {
                serve(listener, router);
                Some(format!("http://{address}"))
            }
            (None, None) => None,
            _ => panic!("the machine listener and the machine router go together"),
        };
        let webhook = match (webhook_check_listener, service.webhook) {
            (Some((listener, address)), Some(router)) => {
                serve(listener, router);
                Some(format!("http://{address}"))
            }
            (None, None) => None,
            _ => panic!("the webhook listener and the webhook router go together"),
        };
        Self {
            issuer,
            store,
            calls,
            public,
            check: format!("http://{check_address}"),
            pass,
            review,
            machine,
            webhook,
            call_context_verifier,
            http: browser(),
            directory,
            audit_path,
            citizen_secret,
            staff_secret,
            stop,
            served: Mutex::new(served),
        }
    }

    /// The runtime document the service was started with.
    pub fn runtime_path(&self) -> PathBuf {
        self.directory
            .path()
            .canonicalize()
            .expect("canonical")
            .join("runtime.yaml")
    }

    /// Closes every listener and waits until each is closed, so another
    /// process can listen on the same addresses.
    pub async fn stop(&self) {
        self.stop.send_replace(true);
        let served = std::mem::take(&mut *self.served.lock().expect("lock"));
        for task in served {
            task.await.expect("listener task").expect("listener closed");
        }
    }

    pub async fn get(&self, path: &str, cookie: Option<&str>) -> Page {
        let mut request = self.http.get(format!("{}{path}", self.public));
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        page(request.send().await.expect("response")).await
    }

    /// A sign-out request with the headers of `extra`.
    pub async fn sign_out(&self, cookie: Option<&str>, extra: &[(&str, &str)]) -> Page {
        self.public_request("POST", "/session/sign-out", cookie, extra, None)
            .await
    }

    /// A request to the public listener with optional session cookie, extra
    /// headers, and optional raw body.
    pub async fn public_request(
        &self,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        extra: &[(&str, &str)],
        body: Option<&str>,
    ) -> Page {
        let mut request = self.http.request(
            reqwest::Method::from_bytes(method.as_bytes()).expect("method"),
            format!("{}{path}", self.public),
        );
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        if let Some(body) = body {
            request = request.body(body.to_owned());
        }
        page(request.send().await.expect("response")).await
    }

    /// What the gateway's call to the check listener gets back for a request
    /// to `path` with the browser's `cookie`.
    pub async fn check(&self, method: &str, path: &str, cookie: Option<&str>) -> Page {
        let mut request = self.http.request(
            reqwest::Method::from_bytes(method.as_bytes()).expect("method"),
            format!("{}/check{path}", self.check),
        );
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        page(request.send().await.expect("response")).await
    }

    /// Start a sign-in for `return_to` and return the response.
    pub async fn start_sign_in(&self, return_to: &str) -> Page {
        self.get(
            &format!(
                "/session/sign-in?return={}",
                url::form_urlencoded::byte_serialize(return_to.as_bytes()).collect::<String>()
            ),
            None,
        )
        .await
    }

    /// Follow one authorization redirect as the person `subject`: visit the
    /// authorization endpoint and return its redirect back to the service.
    pub async fn authorize_as(&self, location: &str, subject: &str) -> String {
        let response = self
            .http
            .get(format!("{location}&login_hint={subject}"))
            .send()
            .await
            .expect("authorization response");
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        response
            .headers()
            .get("location")
            .expect("location")
            .to_str()
            .expect("ascii")
            .to_owned()
    }

    pub async fn callback(&self, callback_url: &str, flow_cookie: Option<&str>) -> Page {
        // Reach the private listener as the TLS-terminating gateway would.
        let callback = callback_url.replacen("https://127.0.0.1:", "http://127.0.0.1:", 1);
        let mut request = self.http.get(callback);
        if let Some(cookie) = flow_cookie {
            request = request.header("cookie", cookie);
        }
        page(request.send().await.expect("response")).await
    }

    /// Sign `subject` in for `return_to` through every redirect the service
    /// asks for.
    pub async fn sign_in(&self, return_to: &str, subject: &str) -> SignedIn {
        self.sign_in_as(return_to, &[subject]).await
    }

    /// Sign in with a different subject at each hop, in order; the last
    /// subject repeats for any further hop.
    pub async fn sign_in_as(&self, return_to: &str, subjects: &[&str]) -> SignedIn {
        let mut response = self.start_sign_in(return_to).await;
        let mut hops = 0;
        loop {
            assert_eq!(response.status, StatusCode::FOUND, "{}", response.body);
            let flow = response.cookie_pair(FLOW_COOKIE).expect("a flow cookie");
            let subject = subjects[hops.min(subjects.len() - 1)];
            hops += 1;
            let callback = self.authorize_as(response.location(), subject).await;
            response = self.callback(&callback, Some(&flow)).await;
            if response.status == StatusCode::OK {
                let cookie = response
                    .cookie_pair(SESSION_COOKIE)
                    .expect("the callback sets a session cookie");
                return SignedIn {
                    cookie,
                    page: response,
                    hops,
                };
            }
            assert!(hops < 8, "too many hops: {}", response.status);
        }
    }

    /// One sign-in attempt through the first hop only, returning the
    /// callback's response, which is the final one when the first hop is also
    /// the last or when it fails.
    pub async fn sign_in_attempt(&self, return_to: &str, subject: &str) -> Page {
        let start = self.start_sign_in(return_to).await;
        assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
        let flow = start.cookie_pair(FLOW_COOKIE).expect("a flow cookie");
        let callback = self.authorize_as(start.location(), subject).await;
        self.callback(&callback, Some(&flow)).await
    }

    pub fn audit_text(&self) -> String {
        let directory = self.audit_path.parent().expect("directory");
        let mut entries: Vec<_> = std::fs::read_dir(directory)
            .expect("read directory")
            .map(|entry| entry.expect("entry").path())
            .collect();
        entries.sort();
        entries
            .into_iter()
            .filter(|path| path.is_file())
            .map(|path| std::fs::read_to_string(path).expect("read audit"))
            .collect()
    }
}

/// The process-wide log buffer. A subscriber installed for the whole process
/// keeps every callsite enabled, so what a test asserts on does not depend on
/// which tests ran beside it. A value a test asserts the logs lack is either
/// random per test or one no test may log, so another test's lines cannot
/// match it by accident.
pub fn captured_logs() -> String {
    static BUFFER: std::sync::OnceLock<std::sync::Arc<std::sync::Mutex<Vec<u8>>>> =
        std::sync::OnceLock::new();
    #[derive(Clone)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buffer = BUFFER.get_or_init(|| {
        let buffer = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Sink(buffer.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || sink.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("one global subscriber");
        buffer
    });
    String::from_utf8(buffer.lock().expect("logs").clone()).expect("utf8")
}

pub const ACTING_FOR_PATH: &str = "/session/acting-for";
pub const FIXTURE_AUDIT_KEY: [u8; 32] = [0x5a; 32];
pub const ACTING_FOR_CLASS: &str = "session-acting-for-v1";
pub const PRINCIPAL_CLASS: &str = "session-principal-v1";

pub fn acting_for_json(register: &str, party: &str) -> String {
    json!({ "register": register, "party": party }).to_string()
}

pub fn assert_acting_for_mutation_ok(page: &Page, label: &str) {
    assert!(
        page.status.is_success(),
        "{label}: expected 2xx status, got {}",
        page.status
    );
    assert!(!page.marked(), "{label}: 2xx mutation should not be marked");
    assert!(
        page.header("cache-control") == Some("no-store"),
        "{label}: unexpected cache-control"
    );
    assert!(
        page.set_cookie(SESSION_COOKIE).is_none(),
        "{label}: mutation must not issue a new session cookie"
    );
}

pub fn fixture_audit_hasher() -> registry_platform_audit::AuditKeyHasher {
    registry_platform_audit::AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
        FIXTURE_AUDIT_KEY.to_vec(),
    ))
    .expect("synthetic fixture audit profile")
    .key_hasher()
}

pub fn journal_reference(
    hasher: &registry_platform_audit::AuditKeyHasher,
    class: &str,
    parts: [&str; 2],
) -> String {
    hasher
        .audit_reference_hash(class, "", &json!(parts).to_string())
        .expect("journal reference")
}

pub fn parse_journal_lines(raw: &str, skip: usize, label: &str) -> Vec<Value> {
    raw.lines()
        .skip(skip)
        .map(|line| {
            serde_json::from_str(line).unwrap_or_else(|_| panic!("{label}: invalid journal JSON"))
        })
        .collect()
}

pub fn assert_journal_field(rec: &Value, field: &str, expected: Option<&str>, label: &str) {
    match expected {
        Some(want) => assert!(
            rec.get(field).and_then(Value::as_str) == Some(want),
            "{label} {field}"
        ),
        None => assert!(rec.get(field).is_none(), "{label} unexpected {field}"),
    }
}

#[derive(Clone, Copy)]
pub struct ExpectedJournalPair<'a> {
    pub action: &'a str,
    pub outcome: &'a str,
    pub reason: Option<&'a str>,
    pub sign_in: &'a str,
    pub client_pseudonym: &'a str,
    pub principal_pseudonym: &'a str,
    pub party: Option<(&'a str, &'a str)>,
    pub previous: Option<(&'a str, &'a str)>,
}

pub fn assert_journal_pair(
    req: &Value,
    resp: &Value,
    expected: &ExpectedJournalPair<'_>,
    correlations: &mut HashSet<String>,
    label: &str,
) {
    let corr = req["correlation"].as_str().filter(|v| !v.is_empty());
    assert!(
        corr.is_some() && corr == resp["correlation"].as_str(),
        "{label}: matching non-empty correlation"
    );
    assert!(
        correlations.insert(corr.expect("correlation").to_owned()),
        "{label}: distinct correlation"
    );
    assert!(
        req["record"].get("outcome").is_none(),
        "{label}: request must omit outcome"
    );
    assert!(
        req["record"].get("reason").is_none(),
        "{label}: request must omit reason"
    );
    let resp_label = format!("{label} response");
    assert_journal_field(
        &resp["record"],
        "outcome",
        Some(expected.outcome),
        &resp_label,
    );
    assert_journal_field(&resp["record"], "reason", expected.reason, &resp_label);

    let (party_reg, party_ref) = expected.party.unzip();
    let (prev_reg, prev_ref) = expected.previous.unzip();
    for (phase, entry) in [("request", req), ("response", resp)] {
        let rec = &entry["record"];
        let phase_label = format!("{label} {phase}");
        assert!(
            entry.get("phase").and_then(Value::as_str) == Some(phase),
            "{phase_label}: unexpected phase"
        );
        assert_journal_field(rec, "event", Some("session"), &phase_label);
        assert_journal_field(rec, "action", Some(expected.action), &phase_label);
        assert_journal_field(rec, "signIn", Some(expected.sign_in), &phase_label);
        assert_journal_field(
            rec,
            "clientPseudonym",
            Some(expected.client_pseudonym),
            &phase_label,
        );
        assert_journal_field(
            rec,
            "principalPseudonym",
            Some(expected.principal_pseudonym),
            &phase_label,
        );
        assert_journal_field(rec, "actingForRegister", party_reg, &phase_label);
        assert_journal_field(rec, "actingForReference", party_ref, &phase_label);
        assert_journal_field(rec, "previousActingForRegister", prev_reg, &phase_label);
        assert_journal_field(rec, "previousActingForReference", prev_ref, &phase_label);
    }
}

pub fn assert_journal_redacted(raw: &str, forbidden: &[(&str, &str)]) {
    for (label, value) in forbidden {
        assert!(!value.is_empty(), "empty forbidden {label}");
        assert!(!raw.contains(value), "journal leaked raw {label}");
    }
}

/// The last line of the store's `database` block in every runtime document
/// of these tests.
pub const STORE_DATABASE_LINE: &str =
    "      migrationUrlRef: secret:file/session-store-migration-url\n";

/// A schema of its own in the disposable test server that
/// `SESSION_TEST_DATABASE_URL` names, so tests never share rows. Session
/// creates its tables there at start.
#[cfg(feature = "postgres-test")]
pub struct StoreSchema {
    pub name: String,
    url: String,
    /// Where Session reaches the server instead, when a test relays it.
    relay: Option<std::net::SocketAddr>,
}

#[cfg(feature = "postgres-test")]
impl StoreSchema {
    pub async fn create() -> Self {
        let url = std::env::var("SESSION_TEST_DATABASE_URL")
            .expect("SESSION_TEST_DATABASE_URL names a disposable PostgreSQL test server");
        let digest = Sha256::digest(random(16));
        let name = format!(
            "session_it_{}",
            digest[..8]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        let schema = Self {
            name,
            url,
            relay: None,
        };
        schema
            .client()
            .await
            .batch_execute(&format!("CREATE SCHEMA {}", schema.name))
            .await
            .expect("create the test schema");
        schema
    }

    /// This schema, reached by Session through `relay`.
    pub fn with_relay(mut self, relay: std::net::SocketAddr) -> Self {
        self.relay = Some(relay);
        self
    }

    /// The test server's address.
    pub fn server(&self) -> std::net::SocketAddr {
        let url = url::Url::parse(&self.url).expect("the test server URL");
        let host = url.host_str().expect("the test server host");
        let port = url.port().unwrap_or(5432);
        std::net::ToSocketAddrs::to_socket_addrs(&(host, port))
            .expect("the test server address")
            .next()
            .expect("an address")
    }

    /// The test server's URL with this schema first on the search path.
    pub fn url(&self) -> String {
        let separator = if self.url.contains('?') { '&' } else { '?' };
        format!(
            "{}{separator}options=-csearch_path%3D{}",
            self.url, self.name
        )
    }

    /// The URL Session connects with: [`StoreSchema::url`], through the
    /// relay when there is one.
    fn session_url(&self) -> String {
        let Some(relay) = self.relay else {
            return self.url();
        };
        let mut url = url::Url::parse(&self.url()).expect("the test server URL");
        url.set_host(Some(&relay.ip().to_string()))
            .expect("the relay host");
        url.set_port(Some(relay.port())).expect("the relay port");
        url.to_string()
    }

    /// A connection of the test's own, outside Session's pool.
    pub async fn client(&self) -> tokio_postgres::Client {
        let (client, connection) = tokio_postgres::connect(&self.url(), tokio_postgres::NoTls)
            .await
            .expect("connect to the test server");
        tokio::spawn(async move {
            let _ended = connection.await;
        });
        client
    }

    /// Writes the store's secret files into `secrets`, with `key` as the
    /// current sealing key, and returns `text` with its database reached
    /// over loopback without TLS.
    pub fn configure(&self, secrets: &Path, key: &[u8; 32], text: &str) -> String {
        let url = self.session_url();
        write_secret(secrets, "session-store-runtime-url", url.as_bytes());
        write_secret(secrets, "session-store-migration-url", url.as_bytes());
        write_secret(secrets, "session-sealing-key", key);
        assert!(
            text.contains(STORE_DATABASE_LINE),
            "the document has a store"
        );
        text.replacen(
            STORE_DATABASE_LINE,
            &format!("{STORE_DATABASE_LINE}      transport: loopback-plaintext\n"),
            1,
        )
    }

    /// Every row Session keeps, each as PostgreSQL prints it, with `bytea`
    /// columns in hexadecimal.
    pub async fn rows(&self) -> Vec<String> {
        let client = self.client().await;
        let mut rows = Vec::new();
        for table in ["sessions", "pending_sign_ins"] {
            for row in client
                .query(&format!("SELECT t::text FROM {table} t"), &[])
                .await
                .expect("read the store's rows")
            {
                rows.push(row.get::<_, String>(0));
            }
        }
        rows
    }

    pub async fn drop_schema(self) {
        self.client()
            .await
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.name))
            .await
            .expect("drop the test schema");
    }
}

/// Asserts that no row holds `value` in clear, as text or as bytes.
#[cfg(feature = "postgres-test")]
pub fn assert_not_stored(rows: &[String], label: &str, value: &str) {
    assert!(!value.is_empty(), "empty {label}");
    let hex: String = value.bytes().map(|byte| format!("{byte:02x}")).collect();
    for row in rows {
        assert!(
            !row.contains(value),
            "a stored row holds the {label} in clear"
        );
        assert!(
            !row.contains(&hex),
            "a stored row holds the {label} in clear bytes"
        );
    }
}
