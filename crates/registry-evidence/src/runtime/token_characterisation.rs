//! Characterises Evidence's access-token authentication against the shared
//! token fixture corpus in `products/platform/conformance/tokens`.
//!
//! Every row of `expected.yaml` with an `evidence` cell runs through
//! `Authenticator::from_config`, the constructor the server calls, with the
//! issuer key set served over HTTP from a loopback listener. The row's
//! configuration is expressed through the bundle's own authentication members.
//!
//! The real authenticator reports the verification stage for each refusal.

use crate::{
    bundle::{evidence_package_limits, tests as bundle_fixtures, Bundle, BundleError},
    config::{AccessTokenAlgorithm, AssuranceProfile, RuntimeConfig, EVIDENCE_BUNDLE_FORMAT},
};
use axum::{response::IntoResponse as _, routing::get, Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_platform_authcommon::{FailedCheck, RefusalClass};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_testing::{
    assert_token_refusal, request_token_route, ClaimValue, Configuration, FixtureCase, Observation,
    Outcome, Stage, TokenCorpus, TokenSigner,
};
use registry_platform_yaml::{Expect, Reader};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt as _;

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

#[cfg(test)]
fn fixture_package() -> Value {
    Reader::new("evidence.yaml")
        .read(
            include_bytes!(
                "../../../../products/evidence/fixtures/acceptance/adult-status/evidence.yaml"
            ),
            &Expect::one(&EVIDENCE_BUNDLE_FORMAT),
        )
        .expect("the starter bundle is YAML")
        .to_json_value()
}

fn row_package(case: &FixtureCase, jwks_uri: &str) -> Value {
    let mut bundle = fixture_package();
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
    bundle
}

#[cfg(test)]
fn load_package(
    mut package: Value,
    posture: Posture,
    assurance: AssuranceProfile,
) -> Result<Bundle, BundleError> {
    let document = include_str!(
        "../../../../products/evidence/reference/request-adapter/deployment-projects/sqlite-extract-evidence/runtime.yaml"
    );
    let mut runtime = RuntimeConfig::parse_yaml_with(
        document.as_bytes(),
        DeclaredPosture {
            posture,
            source: PostureSource::Flag,
        },
        |_| None,
    )
    .expect("the runtime configuration loads");
    package["assuranceProfile"] = json!(assurance);

    let scratch = tempfile::tempdir().expect("scratch Evidence package");
    let root = scratch.path();
    bundle_fixtures::copy_acceptance_bundle("adult-status", root);
    std::fs::write(root.join("evidence.yaml"), package.to_string()).expect("write corpus package");
    bundle_fixtures::refresh_package_envelope(root);
    let verified = registry_platform_config::verify_package(
        root,
        &evidence_package_limits(),
        "evidencectl package",
    )
    .expect("verify corpus package");
    let bundle = Bundle::load_as_found_under(root, &verified, posture, &mut Vec::new())?;
    bundle.decide_posture(
        &mut runtime.posture,
        &runtime.config,
        std::path::Path::new("runtime.yaml"),
    )?;
    Ok(bundle)
}

#[test]
fn corpus_package_refuses_incompatible_assurance_in_both_postures() {
    for (posture, assurance, expected) in [
        (
            Posture::Development,
            AssuranceProfile::EvidenceGrade,
            "evidence.posture.assurance-profile-conflict",
        ),
        (
            Posture::Production,
            AssuranceProfile::Local,
            "evidence.posture.local-assurance",
        ),
    ] {
        let error = load_package(fixture_package(), posture, assurance)
            .expect_err("the package and runtime postures conflict");
        let BundleError::Refused(report) = error else {
            panic!("expected a posture diagnostic, got {error:?}");
        };
        assert!(
            report.diagnostics().iter().any(|diagnostic| {
                diagnostic.code == expected && diagnostic.path == "/assuranceProfile"
            }),
            "{:?}",
            report.diagnostics()
        );
    }
}

/// A package on disk that omits `assertionIssuers` refuses a token an exchange
/// issued, and the operator's log line names the setting to add. The same
/// package with the client and authority listed admits the same token.
#[tokio::test]
async fn a_package_without_assertion_issuers_refuses_an_exchanged_token_and_logs_the_remedy() {
    use tracing::instrument::WithSubscriber as _;

    const AUTHORITY: &str = "https://authority.example.test";
    const CLIENT: &str = "portal-exchange";
    let key = registry_platform_crypto::generate_private_jwk(
        registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
    )
    .expect("ES256 key");
    let origin = serve_key_set(json!({"keys": [key.public()]})).await;
    let mut unlisted = fixture_package();
    unlisted["authentication"]["oidc"]["issuers"] = json!({"primary": {
        "issuer": origin,
        "audience": PRODUCT_AUDIENCE,
        "jwksSource": {"type": "uri", "uri": format!("{origin}/jwks.json")},
        "algorithms": ["ES256"],
        "maximumTokenLifetimeSeconds": 300,
        "allowedClients": [CLIENT],
        "clientActorKinds": {CLIENT: "service"},
        "revokedKeyIds": []
    }});
    unlisted["authentication"]["oidc"]["requiredScopes"] = json!([FALLBACK_SCOPE]);
    let mut listed = unlisted.clone();
    listed["authentication"]["oidc"]["issuers"]["primary"]["assertionIssuers"] =
        json!({CLIENT: [AUTHORITY]});
    let oidc = &unlisted["authentication"]["oidc"];
    let member = |name: &str| oidc[name].as_str().expect("claim name").to_owned();

    let now = chrono::Utc::now().timestamp();
    let mut claims = json!({
        "iss": origin,
        "aud": PRODUCT_AUDIENCE,
        "client_id": CLIENT,
        "sub": "canary-principal",
        "scope": FALLBACK_SCOPE,
        "iat": now,
        "exp": now + 120,
        "registry_assertion_issuer": AUTHORITY
    });
    claims[member("requesterTagsClaim")] = json!(["agency"]);
    claims[member("evidenceAudienceClaim")] = json!("https://relying-party.invalid");
    let encoded = |value: &Value| {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).expect("the token part serializes"))
    };
    let header = json!({"alg": "ES256", "typ": "at+jwt", "kid": key.public().kid});
    let input = format!("{}.{}", encoded(&header), encoded(&claims));
    let signature = registry_platform_crypto::sign(input.as_bytes(), &key).expect("signature");
    let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature));

    for (package, admitted) in [(unlisted, false), (listed, true)] {
        let bundle = load_package(
            package,
            Posture::Production,
            AssuranceProfile::EvidenceGrade,
        )
        .expect("the package loads");
        let authenticator = Arc::new(
            super::runtime_authenticator(
                &bundle.config.authentication,
                Default::default(),
                Posture::Production,
            )
            .expect("the verifier initializes"),
        );
        let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
        let request = axum::http::Request::get("/")
            .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .expect("request");
        let response = authentication_router(
            authenticator,
            bundle.config.service.public_origin.as_str(),
            Posture::Production,
        )
        .oneshot(request)
        .with_subscriber(logs.subscriber())
        .await
        .expect("the router responds");
        if admitted {
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            continue;
        }
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("problem body");
        let body = std::str::from_utf8(&body).expect("UTF-8 problem");
        assert!(!body.contains("ssertionIssuer"), "{body}");
        let written = logs.text();
        let line: Value = written
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("JSON log line"))
            .find(|line| line["fields"]["message"] == "request refused")
            .expect("a refusal line");
        assert_eq!(line["fields"]["failed_check"], "token-assertion-issuer");
        assert!(
            line["fields"]["remedy"]
                .as_str()
                .is_some_and(|remedy| remedy.contains("assertionIssuers")),
            "{line}"
        );
        for value in [token.as_str(), AUTHORITY, CLIENT, "canary-principal"] {
            assert!(!written.contains(value), "{written}");
        }
    }
}

/// The corpus refusal route: the real authenticator behind the response layers
/// the server builds.
fn authentication_router(
    authenticator: Arc<crate::auth::Authenticator>,
    public_origin: &str,
    posture: Posture,
) -> Router {
    let router = Router::new().route(
        "/",
        get(move |request: axum::extract::Request| {
            let authenticator = Arc::clone(&authenticator);
            async move {
                let bearer = request.headers()[axum::http::header::AUTHORIZATION]
                    .to_str()
                    .expect("authorization");
                let token = registry_platform_authcommon::parse_bearer_token(bearer)
                    .expect("syntactic corpus bearer");
                match authenticator.authenticate(token).await {
                    Ok(_) => axum::http::StatusCode::OK.into_response(),
                    Err(error) => crate::server::corpus_refusal(
                        super::authentication_refusal(&error),
                        request.extensions(),
                    ),
                }
            }
        }),
    );
    crate::server::corpus_response_layers(router, public_origin, posture)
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
    let assurance = match posture {
        Posture::Production => AssuranceProfile::EvidenceGrade,
        Posture::Development => AssuranceProfile::Local,
    };
    let bundle = load_package(row_package(&case, &key_set_uri), posture, assurance)
        .expect("the corpus package meets the runtime posture");
    let authenticator = Arc::new(
        super::runtime_authenticator(&bundle.config.authentication, Default::default(), posture)
            .expect("the verifier initializes"),
    );
    let admission = authenticator.authenticate(case.token.expose()).await;
    if let Err(error) = &admission {
        let check = error.failed_check();
        let router = authentication_router(
            authenticator,
            bundle.config.service.public_origin.as_str(),
            posture,
        );
        let response = request_token_route(router, &case.token).await;
        let golden: Value =
            serde_json::from_str(include_str!("../../tests/golden/refusal_answers.json"))
                .expect("golden");
        let key = match (error, check.class()) {
            (crate::auth::AuthenticationError::DevelopmentAssertion, _) => {
                "development-marked-token"
            }
            (_, RefusalClass::Credential) => "not-a-compact-token",
            (_, RefusalClass::Admission) => "no-entitlement-for-the-requester",
            (_, RefusalClass::Unavailable) => panic!("the local JWKS is available"),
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
        Ok(context) => {
            return Observation::admitted(
                None,
                context
                    .actor_kind()
                    .map(registry_platform_oidc::ActorKind::as_str),
                true,
            )
        }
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
    .into()
}

#[tokio::test]
async fn evidence_authentication_matches_the_token_corpus() {
    let corpus = TokenCorpus::load().expect("the token corpus loads");
    let signer = TokenSigner::new();
    let origin = serve_key_set(signer.public_key_set()).await;
    let key_set_uri = format!("{origin}/jwks.json");
    let mut reports = Vec::new();
    for posture in [Posture::Production, Posture::Development] {
        let report = corpus
            .run_product_in_posture(
                "evidence",
                &signer,
                &origin,
                PRODUCT_AUDIENCE,
                posture,
                |case| authenticate(case, key_set_uri.clone(), posture),
            )
            .await
            .expect("the corpus runs for evidence");
        report.print_counts(posture);
        reports.push(report);
    }
    let [production, development] = reports.as_slice() else {
        unreachable!("both postures run");
    };
    production.assert_matches();
    development.assert_matches();
    production.assert_same_admissions(development);
}
