//! Proof that the offer boundary is a resource server for standards-based
//! access tokens, including one issued by the pinned stock local issuer.
//!
//! The adopter-facing offer endpoint is the only authorization boundary this
//! service has. Focused cases use a deterministic signer to vary one claim at a
//! time. The ignored exact gate provisions the installed pinned issuer, obtains
//! a token with `private_key_jwt`, and verifies it against the issuer's own
//! public key snapshot.
//!
//! Nothing here touches the client half of the process. This service's own token
//! client identity has no part in any decision below, which is the separation
//! [`registry_evidence_oid4vci::authorizer`] exists to keep.

use std::{
    collections::BTreeMap,
    io::{self, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt as _,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_evidence_client::{PrivateKeyJwt, PrivateKeyJwtConfig, TokenProvider};
use registry_evidence_oid4vci::{
    audit::DeliveryAudit,
    authorizer::{AuthorizationError, MintResourceServer, OfferAuthorizer},
    config::{AccessTokenAlgorithm, Restriction},
};
use registry_platform_audit::AuditWriter;
use registry_platform_authcommon::FailedCheck;
use registry_platform_crypto::{sign, PrivateJwk, PublicJwk};
use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig, TokenVerifier};
use registry_thunderid_tooling::{
    container::Session,
    description::SessionIdentity,
    local::{self, TypedLocalClient},
    render,
    version::ThunderIdPin,
};
use serde_json::{json, Value};

const FIXTURE_ISSUER: &str = "https://issuer.example.org";
const OFFER_AUDIENCE: &str = "https://delivery.example.org";
const CLIENT_ID: &str = "offer-caller";
const PRINCIPAL: &str = "urn:example:offer-caller";

#[derive(Clone, Default)]
struct AuditCapture(Arc<Mutex<Vec<u8>>>);

impl Write for AuditCapture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .expect("audit capture lock")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl AuditCapture {
    fn entries(&self) -> Vec<Value> {
        String::from_utf8(self.0.lock().expect("audit capture lock").clone())
            .expect("audit is UTF-8 JSON Lines")
            .lines()
            .map(|line| serde_json::from_str(line).expect("audit entry is JSON"))
            .collect()
    }
}

/// Deterministic P-256 material for the token signing key, so the access token
/// this test verifies is ES256 signed exactly as a deployment's would be.
fn signing_key_pair(seed: u8) -> (Value, Value) {
    let scalar = [seed; 32];
    let signing = p256::ecdsa::SigningKey::from_slice(&scalar).expect("a valid P-256 scalar");
    let encoded = signing.verifying_key().to_sec1_point(false);
    let x = URL_SAFE_NO_PAD.encode(encoded.x().expect("an uncompressed point has x"));
    let y = URL_SAFE_NO_PAD.encode(encoded.y().expect("an uncompressed point has y"));
    let bare = PublicJwk::parse(
        &json!({"kty": "EC", "crv": "P-256", "alg": "ES256", "x": x, "y": y}).to_string(),
    )
    .expect("the public JWK parses");
    let kid = bare.jkt().expect("the thumbprint computes");
    (
        json!({"kty": "EC", "crv": "P-256", "alg": "ES256", "kid": kid, "x": x, "y": y}),
        json!({"kty": "EC", "crv": "P-256", "alg": "ES256", "kid": kid, "x": x, "y": y,
               "d": URL_SAFE_NO_PAD.encode(scalar)}),
    )
}

struct OfferFixtureConfig {
    issuer: String,
    audience: String,
    algorithm: AccessTokenAlgorithm,
    allowed_clients: Restriction,
    required_scopes: Restriction,
}

/// The offer boundary, built over the profile and a trusted key snapshot.
fn resource_server(config: &OfferFixtureConfig, key_set: &Value) -> MintResourceServer {
    let parsed: jsonwebtoken::jwk::JwkSet =
        serde_json::from_value(key_set.clone()).expect("the issuer publishes a parsable key set");
    let fetcher = Arc::new(JwksFetcher::new_static(
        parsed,
        JwksFetcherConfig::defaults(),
    ));
    MintResourceServer::new(Arc::new(TokenVerifier::new(
        registry_platform_oidc::TokenVerifierConfig::access_token_profile(
            &config.issuer,
            vec![config.audience.clone()],
            vec![config.algorithm.to_jsonwebtoken()],
            registry_platform_oidc::access_token_typ_set("at+jwt"),
        )
        .with_allowed_clients(config.allowed_clients.items().to_vec())
        .with_max_token_lifetime(Some(std::time::Duration::from_secs(900))),
        fetcher,
    )))
    .with_required_scopes(config.required_scopes.items().to_vec())
}

fn offer_config(
    issuer: &str,
    audience: &str,
    algorithm: AccessTokenAlgorithm,
) -> OfferFixtureConfig {
    OfferFixtureConfig {
        issuer: issuer.to_owned(),
        audience: audience.to_owned(),
        algorithm,
        allowed_clients: Restriction::Unrestricted,
        required_scopes: Restriction::Unrestricted,
    }
}

/// The required-scope gate: a correctly signed, audience-matching token whose
/// scope set omits the configured offer permission authorizes nothing.
#[tokio::test]
async fn a_token_without_the_required_offer_scope_is_refused() {
    let (issued, key_set) = signed_offer_fixture(json!({"scope":"offers:read"}));
    let mut config = offer_config(FIXTURE_ISSUER, OFFER_AUDIENCE, AccessTokenAlgorithm::ES256);
    config.required_scopes = Restriction::Listed(vec!["oid4vci:offer".to_owned()]);
    assert_eq!(
        resource_server(&config, &key_set).authorize(&issued).await,
        Err(AuthorizationError::Refused(FailedCheck::Scope)),
        "a correctly signed audience-matching token with no offer scope authorized an offer"
    );

    let (signing_public, signing_document) = signing_key_pair(7);
    let private =
        PrivateJwk::parse(&signing_document.to_string()).expect("the fixture signing key parses");
    let kid = signing_public["kid"].as_str().expect("the key has an id");
    let now = chrono::Utc::now().timestamp();
    let header = json!({"alg": "ES256", "typ": "at+jwt", "kid": kid});
    let claims = json!({
        "iss": FIXTURE_ISSUER,
        "aud": OFFER_AUDIENCE,
        "sub": PRINCIPAL,
        "iat": now,
        "exp": now + 300,
        "scope": "oid4vci:offer offers:read",
    });
    let encode =
        |value: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).expect("serializes"));
    let signing_input = format!("{}.{}", encode(&header), encode(&claims));
    let signature = sign(signing_input.as_bytes(), &private).expect("the fixture signs");
    let fixture = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));

    let key_set = json!({"keys": [signing_public]});
    resource_server(&config, &key_set)
        .authorize(&fixture)
        .await
        .expect("a token carrying the required offer scope authorizes an offer");
}

fn signed_offer_fixture(extra: Value) -> (String, Value) {
    let (signing_public, signing_document) = signing_key_pair(7);
    let private =
        PrivateJwk::parse(&signing_document.to_string()).expect("the fixture signing key parses");
    let kid = signing_public["kid"].as_str().expect("the key has an id");
    let now = chrono::Utc::now().timestamp();
    let header = json!({"alg": "ES256", "typ": "at+jwt", "kid": kid});
    let mut claims = json!({
        "iss": FIXTURE_ISSUER,
        "aud": OFFER_AUDIENCE,
        "sub": PRINCIPAL,
        "iat": now,
        "exp": now + 300,
        "scope": "oid4vci:offer",
    });
    claims
        .as_object_mut()
        .expect("claims are an object")
        .extend(
            extra
                .as_object()
                .expect("extra claims are an object")
                .clone(),
        );
    let encode =
        |value: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).expect("serializes"));
    let signing_input = format!("{}.{}", encode(&header), encode(&claims));
    let signature = sign(signing_input.as_bytes(), &private).expect("the fixture signs");
    (
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)),
        json!({"keys": [signing_public]}),
    )
}

#[tokio::test]
async fn offer_authorizer_fetches_declared_loopback_jwks_without_http_opt_in() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let (token, keys) = signed_offer_fixture(json!({"iss": issuer, "client_id": CLIENT_ID}));
    let app = axum::Router::new().route(
        "/jwks",
        axum::routing::get(move || async move { axum::Json(keys) }),
    );
    let service = tokio::spawn(async move { axum::serve(listener, app).await });
    let offers = json!({
        "issuers": {"primary": {
            "issuer": issuer, "audience": OFFER_AUDIENCE, "algorithms": ["ES256"],
            "jwksSource": {"type": "uri", "uri": format!("{issuer}/jwks")},
            "allowedClients": [CLIENT_ID],
        }},
        "requiredScopes": ["oid4vci:offer"]
    });
    authorizer_from_offers(&offers)
        .authorize(&token)
        .await
        .expect("the signed offer token must verify with the loopback key set");
    service.abort();
}

#[tokio::test]
async fn restricted_and_unrestricted_clients_audit_the_same_canonical_azp() {
    const AZP: &str = "canonical-offer-client";
    const CLIENT_ID: &str = "non-authoritative-client-id";
    let (token, keys) = signed_offer_fixture(json!({"azp":AZP,"client_id":CLIENT_ID}));
    let unrestricted = offer_config(FIXTURE_ISSUER, OFFER_AUDIENCE, AccessTokenAlgorithm::ES256);
    let mut restricted = offer_config(FIXTURE_ISSUER, OFFER_AUDIENCE, AccessTokenAlgorithm::ES256);
    restricted.allowed_clients = Restriction::Listed(vec![AZP.to_owned()]);

    let unrestricted_actor = resource_server(&unrestricted, &keys)
        .authorize(&token)
        .await
        .expect("the unrestricted boundary accepts the signed token");
    let restricted_actor = resource_server(&restricted, &keys)
        .authorize(&token)
        .await
        .expect("the restricted boundary accepts the signed token through azp");
    assert_eq!(unrestricted_actor.client.as_deref(), Some(AZP));
    assert_eq!(restricted_actor.client.as_deref(), Some(AZP));

    let captured = AuditCapture::default();
    let audit = DeliveryAudit::with_writer(
        AuditWriter::from_line_sink(
            Box::new(captured.clone()),
            registry_platform_config::Posture::Production,
        ),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .expect("the audit profile loads");
    audit
        .begin_offer_creation("unrestricted-exchange", &unrestricted_actor, None)
        .await
        .expect("the unrestricted audit begins")
        .created()
        .await
        .expect("the unrestricted audit completes");
    audit
        .begin_offer_creation("restricted-exchange", &restricted_actor, None)
        .await
        .expect("the restricted audit begins")
        .created()
        .await
        .expect("the restricted audit completes");

    let entries = captured.entries();
    assert_eq!(
        entries[0]["record"]["clientPseudonym"],
        entries[2]["record"]["clientPseudonym"]
    );
    let rendered = serde_json::to_string(&entries).expect("audit renders");
    assert!(!rendered.contains(AZP));
    assert!(!rendered.contains(CLIENT_ID));
}

#[tokio::test]
async fn a_sub_only_offer_token_is_accepted_and_audited_without_inventing_a_client() {
    let (token, keys) = signed_offer_fixture(json!({}));
    let config = offer_config(FIXTURE_ISSUER, OFFER_AUDIENCE, AccessTokenAlgorithm::ES256);
    let actor = resource_server(&config, &keys)
        .authorize(&token)
        .await
        .expect("the existing sub-only offer token remains supported");
    assert_eq!(actor.client, None);
    assert_eq!(actor.subject.as_deref(), Some(PRINCIPAL));

    let captured = AuditCapture::default();
    let audit = DeliveryAudit::with_writer(
        AuditWriter::from_line_sink(
            Box::new(captured.clone()),
            registry_platform_config::Posture::Production,
        ),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .expect("the audit profile loads");
    audit
        .begin_offer_creation("sub-only-exchange", &actor, None)
        .await
        .expect("the subject audit begins")
        .created()
        .await
        .expect("the subject audit completes");

    let entries = captured.entries();
    assert!(entries[0]["record"]["clientPseudonym"].is_null());
    assert!(entries[0]["record"]["subjectPseudonym"]
        .as_str()
        .is_some_and(|value| value.starts_with("hmac-sha256:")));
    assert!(!serde_json::to_string(&entries)
        .expect("audit renders")
        .contains(PRINCIPAL));
}

#[tokio::test]
async fn an_offer_token_without_a_nonempty_client_or_subject_is_refused() {
    let config = offer_config(FIXTURE_ISSUER, OFFER_AUDIENCE, AccessTokenAlgorithm::ES256);
    for identities in [
        json!({"sub":null}),
        json!({"sub":"","azp":"","client_id":""}),
    ] {
        let (token, keys) = signed_offer_fixture(identities);
        assert_eq!(
            resource_server(&config, &keys).authorize(&token).await,
            Err(AuthorizationError::Refused(FailedCheck::TokenClient))
        );
    }
}

#[tokio::test]
async fn task_bound_and_partial_grants_cannot_create_deferred_wallet_offers() {
    let now = chrono::Utc::now().timestamp();
    let (task_bound, keys) = signed_offer_fixture(json!({
        "registry_actor_kind":"agent",
        "registry_grant_id":"grant-a",
        "registry_approver":"approver-pseudonym",
        "registry_grant_source_issuer":"https://casework.example",
        "registry_grant_client":"offer-caller",
        "registry_grant_resource":OFFER_AUDIENCE,
        "registry_purpose":"credential-delivery",
        "registry_grant_exp":now + 300,
        "registry_grant_bounds":{"type":"evidence","requirement":"urn:example:requirement"}
    }));
    let config = {
        let mut config = offer_config(FIXTURE_ISSUER, OFFER_AUDIENCE, AccessTokenAlgorithm::ES256);
        config.required_scopes = Restriction::Listed(vec!["oid4vci:offer".to_owned()]);
        config
    };
    let (partial, partial_keys) = signed_offer_fixture(json!({"registry_grant_id":"grant-a"}));
    for posture in [
        registry_platform_config::Posture::Production,
        registry_platform_config::Posture::Development,
    ] {
        for (token, keys) in [(&task_bound, &keys), (&partial, &partial_keys)] {
            assert_eq!(
                resource_server(&config, keys)
                    .with_posture(posture)
                    .authorize(token)
                    .await,
                Err(AuthorizationError::Refused(FailedCheck::TaskGrantClaims))
            );
        }
    }
}

#[tokio::test]
async fn ordinary_offer_token_posture_refuses_development_in_production() {
    let (token, keys) = signed_offer_fixture(json!({"registry_posture":"development"}));
    let config = offer_config(FIXTURE_ISSUER, OFFER_AUDIENCE, AccessTokenAlgorithm::ES256);
    assert_eq!(
        resource_server(&config, &keys).authorize(&token).await,
        Err(AuthorizationError::DevelopmentAssertion)
    );
    assert_eq!(
        AuthorizationError::DevelopmentAssertion.failed_check(),
        FailedCheck::TaskGrantClaims
    );
    resource_server(&config, &keys)
        .with_posture(registry_platform_config::Posture::Development)
        .authorize(&token)
        .await
        .expect("development accepts the marked ordinary credential");
}

#[tokio::test]
async fn an_ordinary_service_offer_with_purpose_but_no_grant_remains_supported() {
    let (ordinary, keys) = signed_offer_fixture(json!({
        "registry_actor_kind":"service",
        "registry_purpose":"credential-delivery"
    }));
    let mut config = offer_config(FIXTURE_ISSUER, OFFER_AUDIENCE, AccessTokenAlgorithm::ES256);
    config.required_scopes = Restriction::Listed(vec!["oid4vci:offer".to_owned()]);
    resource_server(&config, &keys)
        .authorize(&ordinary)
        .await
        .expect("an ordinary service offer remains supported");
}

#[tokio::test]
async fn a_token_issued_for_another_resource_server_is_refused() {
    let (token, key_set) = signed_offer_fixture(json!({}));
    // The same correctly signed token, presented to a deployment that answers to a
    // different audience. An adopter's token for another resource server is
    // not an offer authorization here.
    assert_eq!(
        resource_server(
            &offer_config(
                FIXTURE_ISSUER,
                "https://elsewhere.example.org",
                AccessTokenAlgorithm::ES256
            ),
            &key_set
        )
        .authorize(&token)
        .await,
        Err(AuthorizationError::Refused(FailedCheck::TokenAudience))
    );
}

#[tokio::test]
async fn a_token_this_issuer_did_not_sign_is_refused() {
    let (token, key_set) = signed_offer_fixture(json!({}));
    let config = offer_config(FIXTURE_ISSUER, OFFER_AUDIENCE, AccessTokenAlgorithm::ES256);
    let server = resource_server(&config, &key_set);

    // A token whose signature was replaced, presented otherwise unchanged.
    let mut parts: Vec<&str> = token.split('.').collect();
    parts.pop();
    let forged = format!("{}.{}", parts.join("."), URL_SAFE_NO_PAD.encode([0_u8; 64]));
    assert_eq!(
        server.authorize(&forged).await,
        Err(AuthorizationError::Refused(FailedCheck::TokenSignature))
    );
    assert_eq!(
        server.authorize("not-a-token").await,
        Err(AuthorizationError::Refused(
            FailedCheck::CredentialMalformed
        ))
    );
    assert_eq!(server.authorize("").await, Err(AuthorizationError::Missing));
}

struct OwnedStockSession {
    label: String,
    id: String,
    port: u16,
    state_root: PathBuf,
    image: String,
    docker: PathBuf,
}

impl Drop for OwnedStockSession {
    fn drop(&mut self) {
        let session = Session {
            label: &self.label,
            id: &self.id,
            port: self.port,
            state_root: &self.state_root,
            image: &self.image,
        };
        let _ = local::stop(&session, &self.docker);
    }
}

fn installed_or_env(variable: &str, binary: &str) -> PathBuf {
    if let Some(path) = std::env::var_os(variable) {
        return PathBuf::from(path);
    }
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|directory| directory.join(binary))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| panic!("set {variable} for the exact stock-issuer gate"))
}

/// Replacement acceptance for the former in-process supporting-issuer fixture. This gate
/// uses the installed pinned issuer, its native private-key-JWT registration,
/// its real token endpoint, and the exact public RS256 keys it served.
#[test]
#[ignore = "exact gate: starts the pinned stock issuer container"]
fn stock_issuer_service_token_authorizes_the_offer_boundary() {
    let reservation = TcpListener::bind("127.0.0.1:0").expect("reserve issuer port");
    let port = reservation.local_addr().expect("issuer address").port();
    let issuer = format!("http://127.0.0.1:{port}");
    let directory = tempfile::tempdir().expect("private stock issuer state");
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
        .expect("issuer state is owner-only");
    let state_root = directory.path().join("issuer");
    let label = format!("oid4vci-offer-{port}");
    let id = format!("oid4vci-offer-session-{port}");
    let (public, private) = signing_key_pair(11);
    let description = local::typed_local_description(
        SessionIdentity {
            label: label.clone(),
            id: id.clone(),
        },
        port,
        state_root.clone(),
        OFFER_AUDIENCE.to_owned(),
        vec![TypedLocalClient {
            client_id: CLIENT_ID.to_owned(),
            public_jwks: json!({"keys":[public]}).to_string(),
            claims: BTreeMap::from([
                ("registry_actor_kind".to_owned(), json!("service")),
                ("registry_purpose".to_owned(), json!("credential-delivery")),
            ]),
            scopes: vec!["oid4vci:offer".to_owned()],
            allow_human_fixture: false,
        }],
    )
    .expect("the stock issuer description is valid");
    render::render(&description).expect("the stock issuer resources render");
    let pin = ThunderIdPin::load().expect("the maintained stock issuer pin loads");
    let docker = installed_or_env("DOCKER_BIN", "docker");
    let session = Session {
        label: &label,
        id: &id,
        port,
        state_root: &state_root,
        image: &pin.image,
    };
    drop(reservation);
    let keys =
        local::start(&session, &docker, &mut || false).expect("the pinned stock issuer starts");
    let _owned = OwnedStockSession {
        label,
        id,
        port,
        state_root,
        image: pin.image,
        docker,
    };

    let private = PrivateJwk::parse(&private.to_string()).expect("the client key parses");
    let provider = PrivateKeyJwt::new(
        PrivateKeyJwtConfig::new(
            format!("{issuer}/oauth2/token")
                .parse()
                .expect("the token endpoint parses"),
            CLIENT_ID,
            private,
        )
        .with_audience(issuer.clone())
        .with_resource(OFFER_AUDIENCE)
        .with_scopes(["oid4vci:offer".to_owned()]),
    )
    .expect("the private-key-JWT client is valid");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the HTTP runtime builds");
    let issued = runtime
        .block_on(provider.bearer_token())
        .expect("the stock issuer issues an offer token");
    let authorization = issued.authorization_header_value();
    let compact = authorization
        .to_str()
        .expect("the issued token is header-safe")
        .strip_prefix("Bearer ")
        .expect("the provider uses the bearer scheme");
    let config = offer_config(&issuer, OFFER_AUDIENCE, AccessTokenAlgorithm::RS256);
    let authorized = runtime
        .block_on(resource_server(&config, &keys).authorize(compact))
        .expect("the offer boundary accepts the stock issuer token");
    assert_eq!(authorized.client.as_deref(), Some(CLIENT_ID));
    assert!(authorized.subject.is_some());
}

struct OfferIssuerSet {
    _keys: registry_platform_testing::MockHttpUpstream,
    offers: Value,
}

impl OfferIssuerSet {
    async fn two() -> Self {
        let keys = registry_platform_testing::MockHttpUpstream::start().await;
        for (route, seed) in [("/first", 7), ("/second", 8)] {
            keys.expect("GET", route)
                .respond_json(200, json!({"keys": [signing_key_pair(seed).0]}))
                .await;
        }
        let entry = |issuer, audience, client, route, scope| {
            json!({
                "issuer": issuer, "audience": audience,
                "jwksSource": {"type": "uri", "uri": format!("{}{route}", keys.url())},
                "allowedClients": [client], "scopeClaim": scope, "algorithms": ["ES256"]
            })
        };
        let offers = json!({
            "issuers": {
                "first": entry(FIXTURE_ISSUER, OFFER_AUDIENCE, CLIENT_ID, "/first", "scope"),
                "second": entry("https://second.invalid", "second-audience", "second-client", "/second", "permissions")
            },
            "requiredScopes": ["oid4vci:offer"]
        });
        Self {
            _keys: keys,
            offers,
        }
    }

    fn authorizer(&self) -> MintResourceServer {
        authorizer_from_offers(&self.offers)
    }
}

fn authorizer_from_offers(offers: &Value) -> MintResourceServer {
    authorizer_from_offers_under(offers, registry_platform_config::Posture::Production)
}

fn authorizer_from_offers_under(
    offers: &Value,
    posture: registry_platform_config::Posture,
) -> MintResourceServer {
    use registry_evidence_oid4vci::config::DeliveryConfig;
    use registry_platform_config::{DeclaredPosture, PostureSource};
    let base = include_str!("../../../products/evidence/examples/oid4vci-runtime/runtime.yaml");
    let start = base.find("offers:\n").expect("offer configuration");
    let end = base.find("store:\n").expect("store configuration");
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("runtime.yaml");
    std::fs::write(
        &path,
        format!("{}offers: {}\n{}", &base[..start], offers, &base[end..]),
    )
    .unwrap();
    let config = DeliveryConfig::load(
        &path,
        DeclaredPosture {
            posture,
            source: PostureSource::Flag,
        },
    )
    .expect("issuer configuration loads");
    MintResourceServer::from_config(&config.offers)
        .expect("offer verifier initializes")
        .with_posture(posture)
}

fn caller_token(seed: u8, typ: &str, fields: Value) -> String {
    let (public, private) = signing_key_pair(seed);
    let key = PrivateJwk::parse(&private.to_string()).unwrap();
    let now = chrono::Utc::now().timestamp();
    let header = json!({"alg": "ES256", "typ": typ, "kid": public["kid"]});
    let mut claims = json!({
        "iss": FIXTURE_ISSUER, "aud": OFFER_AUDIENCE, "client_id": CLIENT_ID,
        "sub": PRINCIPAL, "iat": now, "exp": now + 300,
    });
    claims
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let input = format!("{header}.{claims}");
    let signature = URL_SAFE_NO_PAD.encode(sign(input.as_bytes(), &key).unwrap());
    format!("{input}.{signature}")
}

#[tokio::test]
async fn a_token_from_each_configured_issuer_is_verified_under_its_own_rules() {
    let fixture = OfferIssuerSet::two().await;
    let authorizer = fixture.authorizer();
    let first = caller_token(7, "at+jwt", json!({"scope": "oid4vci:offer"}));
    let second = caller_token(
        8,
        "at+jwt",
        json!({
            "iss": "https://second.invalid", "aud": "second-audience",
            "client_id": "second-client", "permissions": "oid4vci:offer"
        }),
    );
    let first = authorizer.authorize(&first).await.unwrap();
    let second = authorizer.authorize(&second).await.unwrap();
    let first_client = format!("{}:{FIXTURE_ISSUER}{CLIENT_ID}", FIXTURE_ISSUER.len());
    let second_issuer = "https://second.invalid";
    let second_client = format!("{}:{second_issuer}second-client", second_issuer.len());
    assert_eq!(first.client.as_deref(), Some(first_client.as_str()));
    assert_eq!(second.client.as_deref(), Some(second_client.as_str()));
    assert_ne!(first.subject, second.subject);
}

#[tokio::test]
async fn a_token_naming_one_issuer_signed_by_the_other_is_refused() {
    let fixture = OfferIssuerSet::two().await;
    let token = caller_token(8, "at+jwt", json!({"scope": "oid4vci:offer"}));
    assert_eq!(
        fixture
            .authorizer()
            .authorize(&token)
            .await
            .unwrap_err()
            .failed_check(),
        FailedCheck::TokenKey
    );
}

#[tokio::test]
async fn a_token_from_an_unconfigured_issuer_is_refused() {
    let fixture = OfferIssuerSet::two().await;
    let token = caller_token(
        7,
        "at+jwt",
        json!({"iss": "https://unconfigured.invalid", "scope": "oid4vci:offer"}),
    );
    assert_eq!(
        fixture
            .authorizer()
            .authorize(&token)
            .await
            .unwrap_err()
            .failed_check(),
        FailedCheck::TokenIssuer
    );
}

#[tokio::test]
async fn a_jwt_typed_token_is_refused_by_default_and_the_log_names_the_setting() {
    let fixture = OfferIssuerSet::two().await;
    let token = caller_token(7, "JWT", json!({"scope": "oid4vci:offer"}));
    let error = fixture.authorizer().authorize(&token).await.unwrap_err();
    let AuthorizationError::Caller(note) = error else {
        panic!("{error}")
    };
    assert_eq!(note.check, FailedCheck::TokenType);
    assert!(note
        .remedy
        .is_some_and(|remedy| remedy.contains("accessTokenType")));
}

#[tokio::test]
async fn a_jwt_typed_token_is_admitted_when_the_issuer_states_it() {
    let mut fixture = OfferIssuerSet::two().await;
    fixture.offers["issuers"]["first"]["accessTokenType"] = json!("JWT");
    let token = caller_token(7, "JWT", json!({"scope": "oid4vci:offer"}));
    assert!(fixture.authorizer().authorize(&token).await.is_ok());
}

#[tokio::test]
async fn an_id_token_is_refused_whether_or_not_jwt_is_admitted() {
    let mut fixture = OfferIssuerSet::two().await;
    let token = caller_token(
        7,
        "JWT",
        json!({"scope": "oid4vci:offer", "nonce": "synthetic"}),
    );
    for typ in ["at+jwt", "JWT"] {
        fixture.offers["issuers"]["first"]["accessTokenType"] = json!(typ);
        assert_eq!(
            fixture
                .authorizer()
                .authorize(&token)
                .await
                .unwrap_err()
                .failed_check(),
            FailedCheck::TokenType
        );
    }
}

#[tokio::test]
async fn an_identity_only_token_is_refused_without_a_declared_kind() {
    let fixture = OfferIssuerSet::two().await;
    let token = caller_token(
        7,
        "at+jwt",
        json!({"scope": "openid profile offline_access"}),
    );
    assert_eq!(
        fixture
            .authorizer()
            .authorize(&token)
            .await
            .unwrap_err()
            .failed_check(),
        FailedCheck::ActorKind
    );
}

#[tokio::test]
async fn a_declared_client_kind_admits_a_token_without_a_kind() {
    let mut fixture = OfferIssuerSet::two().await;
    fixture.offers["issuers"]["first"]["clientActorKinds"] = json!({(CLIENT_ID): "service"});
    fixture.offers["requiredScopes"] = json!(["openid"]);
    let token = caller_token(7, "at+jwt", json!({"scope": "openid"}));
    assert!(fixture.authorizer().authorize(&token).await.is_ok());
}

#[tokio::test]
async fn an_unlisted_client_is_refused() {
    let fixture = OfferIssuerSet::two().await;
    let token = caller_token(
        7,
        "at+jwt",
        json!({"client_id": "unlisted", "scope": "oid4vci:offer"}),
    );
    assert_eq!(
        fixture
            .authorizer()
            .authorize(&token)
            .await
            .unwrap_err()
            .failed_check(),
        FailedCheck::TokenClient
    );
}

#[tokio::test]
async fn an_unrestricted_offer_entry_drops_another_entrys_listed_client() {
    let mut fixture = OfferIssuerSet::two().await;
    fixture.offers["issuers"]["first"]["allowedClients"] = json!("unrestricted");
    let authorizer = authorizer_from_offers_under(
        &fixture.offers,
        registry_platform_config::Posture::Development,
    );
    let token = caller_token(
        7,
        "at+jwt",
        json!({"scope":"oid4vci:offer", "client_id":"second-client"}),
    );
    let offer = authorizer.authorize(&token).await.unwrap();
    assert!(offer.client.is_none());
    assert!(offer.subject.is_some());
}

#[tokio::test]
async fn authorizer_from_offers_under_applies_the_declared_posture() {
    let fixture = OfferIssuerSet::two().await;
    let dev_token = caller_token(
        7,
        "at+jwt",
        json!({"scope": "oid4vci:offer", "registry_posture": "development"}),
    );
    let prod = authorizer_from_offers_under(
        &fixture.offers,
        registry_platform_config::Posture::Production,
    );
    assert_eq!(
        prod.authorize(&dev_token).await.unwrap_err().failed_check(),
        FailedCheck::TaskGrantClaims
    );
    let dev = authorizer_from_offers_under(
        &fixture.offers,
        registry_platform_config::Posture::Development,
    );
    dev.authorize(&dev_token)
        .await
        .expect("development posture accepts development-marked offer token");
}

#[tokio::test]
async fn a_delegated_token_is_refused() {
    let fixture = OfferIssuerSet::two().await;
    let direct = caller_token(7, "at+jwt", json!({"scope": "oid4vci:offer"}));
    fixture
        .authorizer()
        .authorize(&direct)
        .await
        .expect("a direct offer token is admitted");
    for (claim, value, expected) in [
        (
            "act",
            json!({"sub": "assistant-actor"}),
            FailedCheck::Delegation,
        ),
        (
            "may_act",
            json!({"sub": "assistant-actor"}),
            FailedCheck::Delegation,
        ),
        (
            "cnf",
            json!({"jkt": "thumbprint"}),
            FailedCheck::SenderConstraint,
        ),
        // This service has no assertionIssuers setting, so an exchanged token
        // that names its assertion authority is refused beside the others.
        (
            registry_platform_oidc::ASSERTION_ISSUER_CLAIM,
            json!("https://people.example.test"),
            FailedCheck::TokenAssertionIssuer,
        ),
    ] {
        let token = caller_token(
            7,
            "at+jwt",
            json!({"scope": "oid4vci:offer", (claim): value}),
        );
        assert_eq!(
            fixture
                .authorizer()
                .authorize(&token)
                .await
                .unwrap_err()
                .failed_check(),
            expected,
            "{claim}"
        );
    }
}

#[tokio::test]
async fn direct_mint_resource_server_new_refuses_delegated_tokens() {
    let config = offer_config(FIXTURE_ISSUER, OFFER_AUDIENCE, AccessTokenAlgorithm::ES256);
    let (direct, keys) = signed_offer_fixture(json!({}));
    resource_server(&config, &keys)
        .authorize(&direct)
        .await
        .expect("a direct offer token is admitted");
    for (claim, value, expected) in [
        (
            "act",
            json!({"sub": "assistant-actor"}),
            FailedCheck::Delegation,
        ),
        (
            "may_act",
            json!({"sub": "assistant-actor"}),
            FailedCheck::Delegation,
        ),
        (
            "cnf",
            json!({"jkt": "thumbprint"}),
            FailedCheck::SenderConstraint,
        ),
    ] {
        let (delegated, keys) = signed_offer_fixture(json!({ (claim): value }));
        assert_eq!(
            resource_server(&config, &keys)
                .authorize(&delegated)
                .await
                .unwrap_err()
                .failed_check(),
            expected,
            "MintResourceServer::new must refuse {claim}"
        );
    }
}
