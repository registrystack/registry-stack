//! Characterises the Evidence OID4VCI offer endpoint's access-token
//! authentication against the shared token fixture corpus in
//! `products/platform/conformance/tokens`.
//!
//! The real runtime loader decides whether the offer configuration can start.
//! Each runnable row uses `MintResourceServer::from_config` over a loopback
//! key set and checks the response the offer authorization boundary renders.

use crate::{
    authorizer::{MintResourceServer, OfferAuthorizer},
    config::{AccessTokenAlgorithm, ConfigError, DeliveryConfig},
};
use axum::{response::IntoResponse as _, routing::get, Json, Router};
use registry_platform_authcommon::{FailedCheck, RefusalClass};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_testing::{
    assert_token_refusal, request_token_route, ClaimValue, Configuration, FixtureCase, Observation,
    Outcome, Stage, TokenCorpus, TokenSigner,
};
use serde_json::{json, Value};
use std::sync::Arc;

/// The audience the product under test is configured with.
const PRODUCT_AUDIENCE: &str = "evidence-oid4vci-fixture";

/// The client the `default` configuration admits when a fixture names none,
/// and the scope the `recipe` configuration requires when a fixture carries
/// none.
const FALLBACK_CLIENT: &str = "journey-app";
const FALLBACK_SCOPE: &str = "oid4vci:offer";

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

/// The algorithm the offer boundary is configured with for the row: the
/// fixture's own where the product admits it, and ES256 otherwise.
fn configured_algorithm(case: &FixtureCase) -> AccessTokenAlgorithm {
    match case
        .fixture
        .header
        .as_ref()
        .map(|header| header.alg.as_str())
    {
        Some("RS256") => AccessTokenAlgorithm::RS256,
        Some("RS384") => AccessTokenAlgorithm::RS384,
        Some("ES384") => AccessTokenAlgorithm::ES384,
        Some("EdDSA") => AccessTokenAlgorithm::EdDSA,
        _ => AccessTokenAlgorithm::ES256,
    }
}

fn row_config(
    case: &FixtureCase,
    jwks_uri: &str,
    posture: Posture,
) -> Result<DeliveryConfig, ConfigError> {
    let client = fixture_client(case);
    let clients = match (case.configuration, &client) {
        (Configuration::Recipe, None) => json!("unrestricted"),
        (_, client) => json!([client.as_deref().unwrap_or(FALLBACK_CLIENT)]),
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
        "maximumTokenLifetimeSeconds": 3600,
        "allowedClients": clients
    });
    if let Some(kind) = case.declared_kind {
        if let Some(client) = client {
            issuer["clientActorKinds"] = json!({(client): kind});
        } else {
            issuer["actorKind"] = json!(kind);
        }
    }
    let scopes = json!([first_scope(case).as_deref().unwrap_or(FALLBACK_SCOPE)]);
    let offers = json!({"issuers": {"primary": issuer}, "requiredScopes": scopes});
    let runtime =
        include_str!("../../../../products/evidence/examples/oid4vci-runtime/runtime.yaml");
    let start = runtime.find("offers:\n").expect("offers block");
    let end = runtime.find("store:\n").expect("store block");
    let file = tempfile::tempdir().expect("test directory");
    let path = file.path().join("runtime.yaml");
    std::fs::write(
        &path,
        format!("{}offers: {offers}\n{}", &runtime[..start], &runtime[end..]),
    )
    .expect("test configuration writes");
    DeliveryConfig::load(
        &path,
        DeclaredPosture {
            posture,
            source: PostureSource::Flag,
        },
    )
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

async fn authenticate(case: FixtureCase, key_set_uri: String, posture: Posture) -> Observation {
    let config = row_config(&case, &key_set_uri, posture);
    if posture == Posture::Production
        && case.configuration == Configuration::Recipe
        && fixture_client(&case).is_none()
    {
        let error = config.expect_err("unrestricted offer clients require development");
        assert!(
            error.diagnostics().iter().any(|diagnostic| {
                diagnostic.code == "evidence.posture.unrestricted-offer-gate"
                    && diagnostic.path == "/offers/issuers/primary/allowedClients"
            }),
            "{:?}",
            error.diagnostics()
        );
        return Observation::StartupRefused("evidence.posture.unrestricted-offer-gate");
    }
    let config = config.expect("the corpus configuration loads");
    let posture = config.posture.posture();
    let authorizer = Arc::new(
        MintResourceServer::from_config(&config.offers)
            .expect("authorizer initializes")
            .with_posture(posture),
    );
    let admission = authorizer.authorize(case.token.expose()).await;
    if let Err(error) = &admission {
        let check = error.failed_check();
        let authorizer = Arc::clone(&authorizer);
        let router = Router::new()
            .route(
                "/",
                get(move |headers: axum::http::HeaderMap| {
                    let authorizer = Arc::clone(&authorizer);
                    async move {
                        match super::authorize_offer(authorizer.as_ref(), &headers).await {
                            Ok(_) => axum::http::StatusCode::OK.into_response(),
                            Err(response) => response,
                        }
                    }
                }),
            )
            .layer(registry_platform_httpsec::refusal_detail::name_failed_check(posture))
            .layer(super::security_headers(
                super::CspBuilder::deny_by_default(),
                posture,
            ))
            .layer(axum::middleware::from_fn(super::add_no_store));
        let response = request_token_route(router, &case.token).await;
        let golden: Value =
            serde_json::from_str(include_str!("../../tests/golden/refusals.json")).expect("golden");
        let key = if case.fixture.id == "development-task-grant" {
            assert_eq!(check, FailedCheck::TaskGrantClaims);
            match posture {
                Posture::Production => {
                    assert!(matches!(
                        error,
                        crate::authorizer::AuthorizationError::DevelopmentAssertion
                    ));
                    "offer-development-assertion"
                }
                Posture::Development => {
                    assert!(matches!(
                        error,
                        crate::authorizer::AuthorizationError::Refused(
                            FailedCheck::TaskGrantClaims
                        )
                    ));
                    "offer-admission-refused"
                }
            }
        } else {
            match (error, check.class()) {
                (crate::authorizer::AuthorizationError::DevelopmentAssertion, _) => {
                    "offer-development-assertion"
                }
                (_, RefusalClass::Credential) => "offer-wrong-token",
                (_, RefusalClass::Admission) => "offer-admission-refused",
                (_, RefusalClass::Unavailable) => "offer-key-source-unavailable",
            }
        };
        assert_token_refusal(
            response,
            &golden[key],
            posture,
            check.as_str(),
            &case.fixture.id,
        )
        .await;
    }
    match admission {
        Ok(_) => {
            let kind = authorizer.corpus_actor_kind(case.token.expose()).await;
            return Observation::admitted(
                Some("offers"),
                kind.map(registry_platform_oidc::ActorKind::as_str),
                false,
            );
        }
        Err(error) => Outcome::Refused(match error.failed_check() {
            FailedCheck::CredentialMalformed | FailedCheck::CredentialMissing => Stage::Header,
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
    .into()
}

#[tokio::test]
async fn evidence_oid4vci_authentication_matches_the_token_corpus() {
    let corpus = TokenCorpus::load().expect("the token corpus loads");
    let signer = TokenSigner::new();
    let origin = serve_key_set(signer.public_key_set()).await;
    let key_set_uri = format!("{origin}/jwks.json");
    let mut reports = Vec::new();
    for posture in [Posture::Production, Posture::Development] {
        let report = corpus
            .run_product_in_posture(
                "evidence-oid4vci",
                &signer,
                &origin,
                PRODUCT_AUDIENCE,
                posture,
                |case| authenticate(case, key_set_uri.clone(), posture),
            )
            .await
            .expect("the corpus runs for evidence-oid4vci");
        let marked_grant = report
            .rows
            .iter()
            .find(|row| row.fixture == "development-task-grant")
            .expect("maintained marked grant row");
        assert_eq!(
            marked_grant.observed,
            Some(Outcome::Refused(Stage::Claims)),
            "the offer gate must execute and refuse the marked grant in {posture:?}"
        );
        report.print_counts(posture);
        reports.push(report);
    }
    let [production, development] = reports.as_slice() else {
        unreachable!("both postures run");
    };
    assert_eq!(
        production
            .rows
            .iter()
            .filter(|row| row.startup_refusal.is_some())
            .count(),
        4
    );
    production.assert_matches();
    development.assert_matches();
    production.assert_same_admissions(development);
}
