//! Characterises Evidence's access-token authentication against the shared
//! token fixture corpus in `products/platform/conformance/tokens`.
//!
//! Every row of `expected.yaml` with an `evidence` cell runs through
//! `Authenticator::from_config`, the constructor the server calls, with the
//! issuer key set served over HTTP from a loopback listener. The row's
//! configuration is expressed through the bundle's own authentication members.
//!
//! The real authenticator reports the verification stage for each refusal.

use axum::{routing::get, Json, Router};
use registry_evidence::{
    auth::Authenticator,
    config::{AccessTokenAlgorithm, AuthenticationConfig, EvidenceConfig, EVIDENCE_BUNDLE_FORMAT},
};
use registry_platform_authcommon::FailedCheck;
use registry_platform_testing::{
    ClaimValue, Configuration, FixtureCase, Outcome, Stage, TokenCorpus, TokenSigner,
};
use registry_platform_yaml::{Expect, Reader};
use serde_json::{json, Value};

/// The audience the product under test is configured with.
const PRODUCT_AUDIENCE: &str = "evidence-fixture";

/// The client the `default` configuration admits when a fixture names none,
/// and the scope the `recipe` configuration requires when a fixture carries
/// none.
const FALLBACK_CLIENT: &str = "journey-app";
const FALLBACK_SCOPE: &str = "records:get";

fn literal_string(case: &FixtureCase, claim: &str) -> Option<String> {
    match case.fixture.claims.get(claim) {
        Some(ClaimValue::Literal(Value::String(text))) => Some(text.clone()),
        _ => None,
    }
}

fn fixture_client(case: &FixtureCase) -> Option<String> {
    literal_string(case, "client_id").or_else(|| literal_string(case, "azp"))
}

/// The first scope the fixture carries, read from `scope` or `scp`.
fn first_scope(case: &FixtureCase) -> Option<String> {
    case.fixture
        .read_scope("scope")
        .or_else(|| case.fixture.read_scope("scp"))
}

/// The algorithm Evidence is configured with for the row: the fixture's own
/// where Evidence admits it, and the starter's otherwise.
fn configured_algorithm(case: &FixtureCase) -> AccessTokenAlgorithm {
    match case
        .fixture
        .header
        .as_ref()
        .map(|header| header.alg.as_str())
    {
        Some("RS256") => AccessTokenAlgorithm::RS256,
        Some("EdDSA") => AccessTokenAlgorithm::EdDSA,
        _ => AccessTokenAlgorithm::ES256,
    }
}

fn row_config(case: &FixtureCase, jwks_uri: &str) -> AuthenticationConfig {
    let mut bundle = Reader::new("evidence.yaml")
        .read(
            include_bytes!(
                "../../../products/evidence/fixtures/acceptance/adult-status/evidence.yaml"
            ),
            &Expect::one(&EVIDENCE_BUNDLE_FORMAT),
        )
        .expect("the starter bundle is YAML")
        .to_json_value();
    let oidc = &mut bundle["authentication"]["oidc"];
    let client = fixture_client(case);
    let clients = match (case.configuration, &client) {
        (Configuration::Default, client) => json!([client.as_deref().unwrap_or(FALLBACK_CLIENT)]),
        (_, Some(client)) => json!([client]),
        (_, None) => json!("unrestricted"),
    };
    let jwt_typed = case
        .fixture
        .header
        .as_ref()
        .and_then(|header| header.typ.as_deref())
        .is_some_and(|typ| typ.eq_ignore_ascii_case("JWT"));
    let access_token_type = if case.configuration == Configuration::JwtAccepted
        || (case.configuration == Configuration::Recipe && jwt_typed)
    {
        "JWT"
    } else {
        "at+jwt"
    };
    let scope_claim = if case.configuration == Configuration::Recipe
        && case.fixture.claims.contains_key("scp")
        && !case.fixture.claims.contains_key("scope")
    {
        "scp"
    } else {
        "scope"
    };
    let mut issuer = json!({
        "issuer": case.issuer,
        "audience": case.audience,
        "jwksSource": {"type": "uri", "uri": jwks_uri},
        "accessTokenType": access_token_type,
        "scopeClaim": scope_claim,
        "algorithms": [configured_algorithm(case)],
        "maximumTokenLifetimeSeconds": 86_400,
        "allowedClients": clients,
        "revokedKeyIds": []
    });
    if let Some(kind) = case.declared_kind {
        if let Some(client) = client {
            issuer["clientActorKinds"] = json!({ (client): kind });
        } else {
            issuer["actorKind"] = json!(kind);
        }
    }
    oidc["issuers"] = json!({"primary": issuer});
    oidc["requiredScopes"] = match case.configuration {
        Configuration::Default => json!("unrestricted"),
        _ => json!([first_scope(case).as_deref().unwrap_or(FALLBACK_SCOPE)]),
    };
    EvidenceConfig::parse_yaml(bundle.to_string().as_bytes())
        .expect("the corpus bundle parses")
        .authentication
}

/// Serve the signer's public key set from a loopback listener and return the
/// origin, which doubles as the issuer.
async fn serve_key_set(key_set: Value) -> String {
    let app = Router::new().route(
        "/jwks.json",
        get(move || {
            let key_set = key_set.clone();
            async move { Json(key_set) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port is free");
    let port = listener
        .local_addr()
        .expect("the listener has an address")
        .port();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("the key set server runs for the test");
    });
    format!("http://127.0.0.1:{port}")
}

async fn authenticate(case: FixtureCase, key_set_uri: String) -> Outcome {
    let config = row_config(&case, &key_set_uri);
    let authenticator =
        Authenticator::from_config(&config, Default::default()).expect("the verifier initializes");
    match authenticator.authenticate(case.token.expose()).await {
        Ok(context) => Outcome::Admitted(Some(
            context
                .actor_kind()
                .map_or("unspecified", |kind| kind.as_str())
                .to_owned(),
        )),
        Err(error) => Outcome::Refused(match error.failed_check() {
            FailedCheck::CredentialMalformed => Stage::Header,
            FailedCheck::TokenAlgorithm => Stage::Algorithm,
            FailedCheck::TokenType => Stage::TokenType,
            FailedCheck::TokenKey => Stage::Key,
            FailedCheck::TokenSignature => Stage::Signature,
            FailedCheck::TokenIssuer => Stage::Issuer,
            FailedCheck::TokenAudience => Stage::Audience,
            FailedCheck::TokenTime => Stage::Time,
            FailedCheck::TokenClient => Stage::Client,
            FailedCheck::Scope => Stage::Scope,
            FailedCheck::ActorKind => Stage::ActorKind,
            FailedCheck::KeySourceUnavailable => Stage::Unavailable,
            _ => Stage::Claims,
        }),
    }
}

#[tokio::test]
async fn evidence_authentication_matches_the_token_corpus() {
    let corpus = TokenCorpus::load().expect("the token corpus loads");
    let signer = TokenSigner::new();
    let origin = serve_key_set(signer.public_key_set()).await;
    let key_set_uri = format!("{origin}/jwks.json");
    let report = corpus
        .run_product_async("evidence", &signer, &origin, PRODUCT_AUDIENCE, |case| {
            authenticate(case, key_set_uri.clone())
        })
        .await
        .expect("the corpus runs for evidence");
    assert!(
        report.rows.iter().any(|row| row.observed.is_some()),
        "no row ran through Evidence"
    );
    report.assert_matches();
}
