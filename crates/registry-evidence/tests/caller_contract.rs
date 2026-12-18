// SPDX-License-Identifier: Apache-2.0

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_evidence::auth::{AuthenticationError, Authenticator};
use registry_evidence::config::{ConfigError, EvidenceConfig, EVIDENCE_BUNDLE_FORMAT};
use registry_platform_authcommon::FailedCheck;
use registry_platform_config::collect_posture_settings;
use registry_platform_crypto::{generate_private_jwk, sign, GeneratedKeyAlgorithm, PrivateJwk};
use registry_platform_yaml::{Expect, Reader};
use serde_json::{json, Value};
use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};

const ISSUER_A: &str = "https://issuer-a.invalid";
const ISSUER_B: &str = "https://issuer-b.invalid";
const AUDIENCE_A: &str = "evidence-a";
const AUDIENCE_B: &str = "evidence-b";
const CLIENT_A: &str = "caller-a";
const CLIENT_B: &str = "caller-b";

fn bundle(issuers: Value) -> Value {
    let mut bundle = Reader::new("evidence.yaml")
        .read(
            include_bytes!(
                "../../../products/evidence/fixtures/acceptance/adult-status/evidence.yaml"
            ),
            &Expect::one(&EVIDENCE_BUNDLE_FORMAT),
        )
        .expect("the acceptance bundle is YAML")
        .to_json_value();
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
    let error = parse(bundle).expect_err("the bundle is refused");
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
            && diagnostic
                .source
                .as_ref()
                .is_some_and(|source| source.line.is_some() && source.column.is_some())
            && diagnostic.related.iter().any(|related| {
                related.path == "/authentication/oidc/issuers/first/issuer"
                    && related.line.is_some()
                    && related.column.is_some()
            })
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

/// Task-grant claim names are the fixed `registry_*` names Casework and the
/// exchange issuer write, so the member that renamed them is refused with the
/// edit to make, even when it spells a default.
#[test]
fn a_task_grant_claim_name_mapping_is_refused_as_removed() {
    let mut bundle = bundle(json!({
        "first": entry(ISSUER_A, AUDIENCE_A, ISSUER_A, json!([CLIENT_A]))
    }));
    bundle["authentication"]["oidc"]["claims"] = json!({"grantId": "registry_grant_id"});
    let report = refusal(&bundle);
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| {
            diagnostic.path == "/authentication/oidc/claims"
                && diagnostic.code == "config.removed-key"
        })
        .unwrap_or_else(|| panic!("the removed member is named: {report:?}"));
    assert!(
        diagnostic.suggested_action.contains("registry_grant_id"),
        "{diagnostic:?}"
    );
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
    let mut fixture = IssuerFixture::two_issuers().await;
    fixture.bundle["authentication"]["oidc"]["requiredScopes"] = json!("unrestricted");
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
    fixture.bundle["authentication"]["oidc"]["issuers"]["first"]["clientActorKinds"] =
        json!({(CLIENT_A): "service"});
    let admitted = fixture
        .authenticator()
        .authenticate(&token)
        .await
        .expect("a declared client kind admits an identity-only token");
    assert_eq!(
        admitted.actor_kind().map(|kind| kind.as_str()),
        Some("service")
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

#[tokio::test]
async fn issuer_namespaces_preserve_single_issuer_principals_and_ignore_entry_ids() {
    let mut fixture = IssuerFixture::two_issuers().await;
    let first = token(&fixture.first_key, ISSUER_A, AUDIENCE_A, CLIENT_A, "scope");
    let second = token(
        &fixture.second_key,
        ISSUER_B,
        AUDIENCE_B,
        CLIENT_B,
        "permissions",
    );
    let entries = fixture.bundle["authentication"]["oidc"]["issuers"]
        .as_object_mut()
        .unwrap();
    let second_entry = entries.remove("second").unwrap();
    assert_eq!(
        fixture
            .authenticator()
            .authenticate(&first)
            .await
            .unwrap()
            .principal(),
        "requester"
    );
    fixture.bundle["authentication"]["oidc"]["issuers"]["second"] = second_entry;
    let auth = fixture.authenticator();
    let first_principal = auth.authenticate(&first).await.unwrap();
    let second_principal = auth.authenticate(&second).await.unwrap();
    assert_ne!(first_principal.principal(), second_principal.principal());

    let entries = fixture.bundle["authentication"]["oidc"]["issuers"]
        .as_object_mut()
        .unwrap();
    let first_entry = entries.remove("first").unwrap();
    entries.insert("third".to_owned(), first_entry);
    let reordered = fixture.authenticator();
    assert_eq!(
        reordered.authenticate(&first).await.unwrap().principal(),
        first_principal.principal()
    );
    assert_eq!(
        reordered.authenticate(&second).await.unwrap().principal(),
        second_principal.principal()
    );
}

#[test]
fn every_bad_issuer_entry_is_reported_at_its_own_member() {
    let first = entry(
        "https://issuer-a.invalid?bad",
        AUDIENCE_A,
        "https://keys.invalid/first",
        json!([CLIENT_A]),
    );
    let second = entry(
        "https://issuer-b.invalid?bad",
        AUDIENCE_B,
        "https://keys.invalid/second",
        json!([CLIENT_B]),
    );
    let report = refusal(&bundle(json!({"first": first, "second": second})));
    for id in ["first", "second"] {
        let pointer = format!("/authentication/oidc/issuers/{id}/issuer");
        assert!(report
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.path == pointer));
    }
}

#[test]
fn a_foreign_client_cannot_be_assigned_an_actor_kind() {
    let mut first = entry(
        ISSUER_A,
        AUDIENCE_A,
        "https://keys.invalid/first",
        json!("unrestricted"),
    );
    first["clientActorKinds"] = json!({CLIENT_B: "human"});
    let second = entry(
        ISSUER_B,
        AUDIENCE_B,
        "https://keys.invalid/second",
        json!([CLIENT_B]),
    );
    let report = refusal(&bundle(json!({"first": first, "second": second})));
    assert!(report.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "platform.oidc.actor-kind-for-unadmitted-client"
            && diagnostic.path == "/authentication/oidc/issuers/first/clientActorKinds/caller-b"
    }));
}

#[tokio::test]
async fn the_same_subject_at_another_issuer_cannot_present_the_first_issuers_grant() {
    let mut fixture = IssuerFixture::two_issuers().await;
    let auth = fixture.authenticator();
    let expires = chrono::Utc::now().timestamp() + 120;
    let issue = |issuer, audience, client, scope, key: &PrivateJwk| {
        let mut token_claims = claims(issuer, audience, client);
        token_claims[scope] = json!("evidence:invoke");
        token_claims.as_object_mut().unwrap().extend(
            json!({
                "registry_actor_kind": "agent",
                "registry_purpose": "eligibility-check",
                "registry_grant_id": "grant-a",
                "registry_grant_source_issuer": "https://review.invalid",
                "registry_grant_client": CLIENT_A,
                "registry_grant_resource": AUDIENCE_A,
                "registry_grant_exp": expires,
                "registry_grant_bounds": {"type":"evidence", "requirement":"urn:example:requirement"},
                "registry_approver": "h:synthetic-approver"
            })
            .as_object().unwrap().clone(),
        );
        sign_token(key, "at+jwt", token_claims)
    };
    let first = issue(ISSUER_A, AUDIENCE_A, CLIENT_A, "scope", &fixture.first_key);
    let second = issue(
        ISSUER_B,
        AUDIENCE_B,
        CLIENT_B,
        "permissions",
        &fixture.second_key,
    );
    let first = auth.authenticate(&first).await.unwrap();
    let second = auth.authenticate(&second).await.unwrap();
    assert!(matches!(first.grant(), Ok(Some(_))));
    assert_ne!(
        first.principal(),
        second.principal(),
        "the same sub at two issuers must resolve to distinct issuer-qualified principals"
    );
    assert_eq!(
        second.grant(),
        Err(registry_evidence::auth::TaskGrantError::Client)
    );

    // Even when a second issuer shares the first issuer's audience and admits
    // unrestricted clients, claiming the first issuer's listed client still
    // produces a distinct principal, strips the foreign client, and refuses
    // the grant.
    fixture.bundle["authentication"]["oidc"]["issuers"]["second"]["audience"] = json!(AUDIENCE_A);
    fixture.bundle["authentication"]["oidc"]["issuers"]["second"]["allowedClients"] =
        json!("unrestricted");
    let shared_audience_auth = fixture.authenticator();
    let replayed = issue(
        ISSUER_B,
        AUDIENCE_A,
        CLIENT_A,
        "permissions",
        &fixture.second_key,
    );
    let replayed = shared_audience_auth.authenticate(&replayed).await.unwrap();
    assert_ne!(first.principal(), replayed.principal());
    assert_eq!(replayed.client(), None);
    assert_eq!(
        replayed.grant(),
        Err(registry_evidence::auth::TaskGrantError::Client)
    );
}

#[tokio::test]
async fn an_issuer_qualified_maximum_length_subject_fits_source_attribution() {
    let fixture = IssuerFixture::two_issuers().await;
    let mut claims = claims(ISSUER_A, AUDIENCE_A, CLIENT_A);
    claims["scope"] = json!("evidence:invoke");
    claims["sub"] = json!("a".repeat(512));
    let caller = fixture
        .authenticator()
        .authenticate(&sign_token(&fixture.first_key, "at+jwt", claims))
        .await
        .unwrap();
    assert!(
        registry_adapter_engine::host_protocol::HostAccessAttribution::try_new(
            caller.principal(),
            "eligibility-check",
        )
        .is_ok()
    );
}

#[test]
fn audiences_inside_an_issuer_entry_is_refused_with_its_replacement() {
    let mut first = entry(
        ISSUER_A,
        AUDIENCE_A,
        "https://issuer-a.invalid/jwks",
        json!([CLIENT_A]),
    );
    first.as_object_mut().unwrap().remove("audience");
    first["audiences"] = json!([AUDIENCE_A]);
    let report = refusal(&bundle(json!({"first": first})));
    assert!(
        report.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "config.removed-key"
                && diagnostic.path == "/authentication/oidc/issuers/first/audiences"
                && diagnostic
                    .suggested_action
                    .contains("authentication.oidc.issuers.ISSUER_ID.audience")
        }),
        "{report:?}"
    );
}
