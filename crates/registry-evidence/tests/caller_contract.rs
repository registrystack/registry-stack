// SPDX-License-Identifier: Apache-2.0

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_evidence::auth::{AuthenticationError, Authenticator};
use registry_evidence::config::{ConfigError, EvidenceConfig};
use registry_platform_authcommon::FailedCheck;
use registry_platform_config::collect_posture_settings;
use registry_platform_crypto::{generate_private_jwk, sign, GeneratedKeyAlgorithm, PrivateJwk};
use serde_json::{json, Value};
use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};

const ISSUER_A: &str = "https://issuer-a.invalid";
const ISSUER_B: &str = "https://issuer-b.invalid";
const AUDIENCE_A: &str = "evidence-a";
const AUDIENCE_B: &str = "evidence-b";
const CLIENT_A: &str = "caller-a";
const CLIENT_B: &str = "caller-b";

fn bundle(issuers: Value) -> Value {
    let mut bundle: Value = serde_norway::from_str(include_str!(
        "../../../products/evidence/fixtures/acceptance/adult-status/evidence.yaml"
    ))
    .expect("the acceptance bundle is YAML");
    bundle["authentication"]["oidc"] = json!({
        "issuers": issuers,
        "principalClaim": "sub",
        "requesterTagsClaim": "evidence_tags",
        "evidenceAudienceClaim": "evidence_audience",
        "requiredScopes": ["evidence:invoke"]
    });
    bundle
}

fn entry(issuer: &str, audience: &str, uri: &str, clients: Value) -> Value {
    json!({
        "issuer": issuer,
        "audience": audience,
        "jwksSource": {"type": "uri", "uri": uri},
        "algorithms": ["ES256"],
        "maximumTokenLifetimeSeconds": 300,
        "revokedKeyIds": [],
        "allowedClients": clients
    })
}

fn parse(bundle: &Value) -> Result<EvidenceConfig, ConfigError> {
    EvidenceConfig::parse_yaml(&serde_json::to_vec(bundle).expect("the bundle serializes"))
}

fn refusal(bundle: &Value) -> registry_platform_yaml::Report {
    let error = parse(bundle).err().expect("the bundle is refused");
    match error {
        ConfigError::Refused(report) => *report,
        other => panic!("expected positioned diagnostics, got {other}"),
    }
}

async fn mount_issuer(server: &MockServer, route: &str, key: &PrivateJwk) -> String {
    Mock::given(path(route))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys": [key.public()]})))
        .mount(server)
        .await;
    format!("{}{route}", server.uri())
}

struct IssuerFixture {
    _server: MockServer,
    first_key: PrivateJwk,
    second_key: PrivateJwk,
    bundle: Value,
}

impl IssuerFixture {
    async fn two_issuers() -> Self {
        let server = MockServer::start().await;
        let first_key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("first key");
        let second_key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("second key");
        let first_uri = mount_issuer(&server, "/first", &first_key).await;
        let second_uri = mount_issuer(&server, "/second", &second_key).await;
        let first = entry(ISSUER_A, AUDIENCE_A, &first_uri, json!([CLIENT_A]));
        let mut second = entry(ISSUER_B, AUDIENCE_B, &second_uri, json!([CLIENT_B]));
        second["scopeClaim"] = json!("permissions");
        Self {
            _server: server,
            first_key,
            second_key,
            bundle: bundle(json!({"first": first, "second": second})),
        }
    }

    fn authenticator(&self) -> Authenticator {
        let config = parse(&self.bundle).expect("the issuer set loads");
        Authenticator::from_config(&config.authentication, Default::default())
            .expect("verifiers initialize")
    }
}

fn token(
    key: &PrivateJwk,
    issuer: &str,
    audience: &str,
    client: &str,
    scope_claim: &str,
) -> String {
    let mut claims = claims(issuer, audience, client);
    claims[scope_claim] = json!("evidence:invoke");
    sign_token(key, "at+jwt", claims)
}

fn claims(issuer: &str, audience: &str, client: &str) -> Value {
    let now = chrono::Utc::now().timestamp();
    json!({
        "iss": issuer,
        "aud": audience,
        "client_id": client,
        "sub": "requester",
        "evidence_tags": ["agency"],
        "evidence_audience": "https://relying-party.invalid",
        "registry_actor_kind": "service",
        "iat": now - 1,
        "exp": now + 120
    })
}

fn sign_token(key: &PrivateJwk, typ: &str, claims: Value) -> String {
    let header = json!({"typ": typ, "alg": "ES256", "kid": key.public().kid});
    let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims"));
    let input = format!("{header}.{claims}");
    let signature = URL_SAFE_NO_PAD.encode(sign(input.as_bytes(), key).expect("signature"));
    format!("{input}.{signature}")
}

fn failed_check(result: Option<AuthenticationError>) -> FailedCheck {
    result.expect("the token is refused").failed_check()
}

#[tokio::test]
async fn a_token_from_each_configured_issuer_is_verified_under_its_own_rules() {
    let fixture = IssuerFixture::two_issuers().await;
    let auth = fixture.authenticator();
    for (key, issuer, audience, client, scope_claim) in [
        (&fixture.first_key, ISSUER_A, AUDIENCE_A, CLIENT_A, "scope"),
        (
            &fixture.second_key,
            ISSUER_B,
            AUDIENCE_B,
            CLIENT_B,
            "permissions",
        ),
    ] {
        let token = token(key, issuer, audience, client, scope_claim);
        let caller = auth
            .authenticate(&token)
            .await
            .expect("caller authenticates");
        assert_eq!(caller.client(), Some(client));
    }
}

#[tokio::test]
async fn a_token_naming_one_issuer_signed_by_the_other_is_refused() {
    let fixture = IssuerFixture::two_issuers().await;
    let auth = fixture.authenticator();
    let token = token(&fixture.second_key, ISSUER_A, AUDIENCE_A, CLIENT_A, "scope");
    assert_eq!(
        failed_check(auth.authenticate(&token).await.err()),
        FailedCheck::TokenKey
    );
}

#[tokio::test]
async fn a_token_from_an_unconfigured_issuer_is_refused() {
    let fixture = IssuerFixture::two_issuers().await;
    let auth = fixture.authenticator();
    let token = token(
        &fixture.first_key,
        "https://unconfigured.invalid",
        AUDIENCE_A,
        CLIENT_A,
        "scope",
    );
    assert_eq!(
        failed_check(auth.authenticate(&token).await.err()),
        FailedCheck::TokenIssuer
    );
}

#[test]
fn two_issuers_with_the_same_iss_refuse_at_startup() {
    let bundle = bundle(json!({
        "first": entry(ISSUER_A, AUDIENCE_A, ISSUER_A, json!([CLIENT_A])),
        "second": entry(ISSUER_A, AUDIENCE_B, ISSUER_A, json!([CLIENT_B]))
    }));
    assert!(refusal(&bundle).diagnostics().iter().any(|diagnostic| {
        diagnostic.path == "/authentication/oidc/issuers/second/issuer"
            && diagnostic.code == "platform.oidc.duplicate-issuer"
    }));
}

#[test]
fn unrestricted_clients_is_listed_as_an_explicit_production_setting() {
    let bundle = bundle(json!({
        "first": entry(ISSUER_A, AUDIENCE_A, ISSUER_A, json!("unrestricted")),
        "second": entry(ISSUER_B, AUDIENCE_B, ISSUER_B, json!([CLIENT_B]))
    }));
    let (parsed, settings) = collect_posture_settings(|| parse(&bundle));
    assert!(parsed.is_ok(), "{:?}", parsed.err());
    let explicit = settings.explicit;
    assert_eq!(explicit.len(), 1);
    assert_eq!(
        explicit[0].setting.code,
        "platform.posture.unrestricted-clients"
    );
    assert_eq!(
        explicit[0].pointer.as_deref(),
        Some("/authentication/oidc/issuers/first/allowedClients")
    );
}

#[test]
fn token_types_is_refused_with_its_replacement_named() {
    let mut bundle = bundle(json!({
        "first": entry(ISSUER_A, AUDIENCE_A, ISSUER_A, json!([CLIENT_A]))
    }));
    bundle["authentication"]["oidc"]["tokenTypes"] = json!(["at+jwt"]);
    let report = refusal(&bundle);
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| {
            diagnostic.path == "/authentication/oidc/tokenTypes"
                && diagnostic.code == "config.removed-key"
        })
        .expect("the diagnostic names the retired member");
    let replacement = &diagnostic.suggested_action;
    assert!(replacement.contains("authentication.oidc.issuers.ISSUER_ID.accessTokenType"));
    assert!(replacement.contains("at+jwt"));
    assert!(replacement.contains("JWT"));
}

#[test]
fn each_removed_member_names_its_place_in_the_issuer_entry() {
    let issuer = entry(ISSUER_A, AUDIENCE_A, ISSUER_A, json!([CLIENT_A]));
    for (member, value) in [
        ("issuer", json!(ISSUER_A)),
        ("audience", json!(AUDIENCE_A)),
        ("jwksSource", issuer["jwksSource"].clone()),
        ("allowInsecureHttp", json!(false)),
        ("algorithms", json!(["ES256"])),
        ("maximumTokenLifetimeSeconds", json!(300)),
        ("revokedKeyIds", json!([])),
        ("allowedClients", json!([CLIENT_A])),
        ("assertionIssuers", json!({CLIENT_A: [ISSUER_A]})),
        ("tlsTrustProfile", json!("issuer-pki")),
    ] {
        let mut bundle = bundle(json!({"first": issuer}));
        bundle["authentication"]["oidc"][member] = value;
        let report = refusal(&bundle);
        let diagnostic = report
            .diagnostics()
            .iter()
            .find(|diagnostic| {
                diagnostic.path == format!("/authentication/oidc/{member}")
                    && diagnostic.code == "config.removed-key"
            })
            .unwrap_or_else(|| panic!("removed key {member} is missing: {report:?}"));
        assert!(
            diagnostic
                .suggested_action
                .contains("authentication.oidc.issuers.ISSUER_ID."),
            "{member}: {diagnostic:?}"
        );
    }
}

#[test]
fn an_absent_scope_claim_reads_scope() {
    let bundle = bundle(json!({
        "first": entry(ISSUER_A, AUDIENCE_A, ISSUER_A, json!([CLIENT_A]))
    }));
    let config = parse(&bundle).expect("the issuer's scope claim is optional");
    let projection = serde_json::to_value(config).expect("the bundle projects");
    assert_eq!(
        projection["authentication"]["oidc"]["issuers"]["first"]["scopeClaim"],
        "scope"
    );
}

#[tokio::test]
async fn a_token_without_a_kind_authenticates_as_unspecified() {
    let fixture = IssuerFixture::two_issuers().await;
    let auth = fixture.authenticator();
    let mut claims = claims(ISSUER_A, AUDIENCE_A, CLIENT_A);
    claims["scope"] = json!("evidence:invoke");
    claims
        .as_object_mut()
        .expect("claim object")
        .remove("registry_actor_kind");
    let token = sign_token(&fixture.first_key, "at+jwt", claims);
    let context = auth
        .authenticate(&token)
        .await
        .expect("the caller authenticates");
    assert_eq!(context.actor_kind(), None);
}

#[tokio::test]
async fn a_declared_client_kind_admits_a_token_without_a_kind() {
    let mut fixture = IssuerFixture::two_issuers().await;
    fixture.bundle["authentication"]["oidc"]["issuers"]["first"]["clientActorKinds"] =
        json!({(CLIENT_A): "service"});
    let auth = fixture.authenticator();
    let mut claims = claims(ISSUER_A, AUDIENCE_A, CLIENT_A);
    claims["scope"] = json!("evidence:invoke");
    claims
        .as_object_mut()
        .expect("claim object")
        .remove("registry_actor_kind");
    let token = sign_token(&fixture.first_key, "at+jwt", claims);
    let context = auth
        .authenticate(&token)
        .await
        .expect("the caller authenticates");
    assert_eq!(
        context.actor_kind().map(|kind| kind.as_str()),
        Some("service")
    );
}

#[tokio::test]
async fn a_token_kind_that_contradicts_the_declared_kind_is_refused() {
    let mut fixture = IssuerFixture::two_issuers().await;
    fixture.bundle["authentication"]["oidc"]["issuers"]["first"]["actorKind"] = json!("human");
    let auth = fixture.authenticator();
    let token = token(&fixture.first_key, ISSUER_A, AUDIENCE_A, CLIENT_A, "scope");
    assert_eq!(
        failed_check(auth.authenticate(&token).await.err()),
        FailedCheck::ActorKind
    );
}

#[tokio::test]
async fn an_identity_only_token_is_refused_without_a_declared_kind() {
    let fixture = IssuerFixture::two_issuers().await;
    let auth = fixture.authenticator();
    let mut claims = claims(ISSUER_A, AUDIENCE_A, CLIENT_A);
    claims["scope"] = json!("openid profile offline_access");
    claims
        .as_object_mut()
        .expect("claim object")
        .remove("registry_actor_kind");
    let token = sign_token(&fixture.first_key, "at+jwt", claims);
    assert_eq!(
        failed_check(auth.authenticate(&token).await.err()),
        FailedCheck::ActorKind
    );
}

#[tokio::test]
async fn an_unlisted_client_is_refused() {
    let fixture = IssuerFixture::two_issuers().await;
    let auth = fixture.authenticator();
    let token = token(&fixture.first_key, ISSUER_A, AUDIENCE_A, CLIENT_B, "scope");
    assert_eq!(
        failed_check(auth.authenticate(&token).await.err()),
        FailedCheck::TokenClient
    );
}

#[tokio::test]
async fn a_client_another_issuer_lists_is_not_named_by_an_issuer_that_admits_every_client() {
    let mut fixture = IssuerFixture::two_issuers().await;
    fixture.bundle["authentication"]["oidc"]["issuers"]["first"]["allowedClients"] =
        json!("unrestricted");
    let auth = fixture.authenticator();
    let token = token(&fixture.first_key, ISSUER_A, AUDIENCE_A, CLIENT_B, "scope");
    let caller = auth
        .authenticate(&token)
        .await
        .expect("caller authenticates");
    assert_eq!(caller.client(), None);
}

#[tokio::test]
async fn a_client_listed_by_another_issuer_cannot_present_assertion_authority() {
    let mut fixture = IssuerFixture::two_issuers().await;
    let first = &mut fixture.bundle["authentication"]["oidc"]["issuers"]["first"];
    first["allowedClients"] = json!("unrestricted");
    first["assertionIssuers"] = json!({(CLIENT_B): ["https://authority.invalid"]});
    let auth = fixture.authenticator();
    let mut claims = claims(ISSUER_A, AUDIENCE_A, CLIENT_B);
    claims["scope"] = json!("evidence:invoke");
    claims[registry_platform_oidc::ASSERTION_ISSUER_CLAIM] = json!("https://authority.invalid");
    let token = sign_token(&fixture.first_key, "at+jwt", claims);
    assert_eq!(
        failed_check(auth.authenticate(&token).await.err()),
        FailedCheck::TokenAssertionIssuer
    );
}

#[tokio::test]
async fn the_default_admits_both_rfc_9068_spellings_and_refuses_other_types() {
    let fixture = IssuerFixture::two_issuers().await;
    let auth = fixture.authenticator();
    let mut claims = claims(ISSUER_A, AUDIENCE_A, CLIENT_A);
    claims["scope"] = json!("evidence:invoke");
    for typ in ["at+jwt", "application/at+jwt"] {
        let token = sign_token(&fixture.first_key, typ, claims.clone());
        assert!(auth.authenticate(&token).await.is_ok(), "{typ}");
    }
    for typ in ["JWT", "other+jwt"] {
        let token = sign_token(&fixture.first_key, typ, claims.clone());
        assert_eq!(
            failed_check(auth.authenticate(&token).await.err()),
            FailedCheck::TokenType
        );
    }
}

#[tokio::test]
async fn a_jwt_typed_token_is_admitted_when_the_issuer_states_it() {
    let mut fixture = IssuerFixture::two_issuers().await;
    fixture.bundle["authentication"]["oidc"]["issuers"]["first"]["accessTokenType"] = json!("JWT");
    let auth = fixture.authenticator();
    let mut claims = claims(ISSUER_A, AUDIENCE_A, CLIENT_A);
    claims["scope"] = json!("evidence:invoke");
    let token = sign_token(&fixture.first_key, "JWT", claims);
    assert!(auth.authenticate(&token).await.is_ok());
}

#[tokio::test]
async fn an_id_token_is_refused_whether_or_not_jwt_is_admitted() {
    let mut fixture = IssuerFixture::two_issuers().await;
    let mut claims = claims(ISSUER_A, AUDIENCE_A, CLIENT_A);
    claims["scope"] = json!("evidence:invoke");
    claims["nonce"] = json!("oidc-session");
    let token = sign_token(&fixture.first_key, "JWT", claims);
    assert_eq!(
        failed_check(fixture.authenticator().authenticate(&token).await.err()),
        FailedCheck::TokenType
    );
    fixture.bundle["authentication"]["oidc"]["issuers"]["first"]["accessTokenType"] = json!("JWT");
    assert_eq!(
        failed_check(fixture.authenticator().authenticate(&token).await.err()),
        FailedCheck::TokenType
    );
}
