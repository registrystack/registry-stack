// SPDX-License-Identifier: Apache-2.0
//! Characterises which identity-provider tokens the facade's real caller
//! authentication admits, against the token fixture corpus in
//! `products/platform/conformance/tokens`.
//!
//! Each row builds the authenticator the server builds, through
//! `serve::authenticator`, over a static key set holding the corpus signer's
//! public keys, and presents the fixture to `Authenticator::authenticate`. The
//! payment host builds its authenticator through the same function and
//! authenticates a bearer through the same method. The module sits under
//! `serve` so it can also ask the authenticator's own verifier for the check
//! that refused a token and compare it with the check `CallerRefusal` carries.
use super::*;
use axum::{response::IntoResponse as _, Router};
use registry_platform_config::{Posture, PostureSource};
use registry_platform_testing::{
    assert_token_refusal, request_token_route, ClaimValue, Configuration, FixtureCase, Observation,
    Outcome, TokenCorpus, TokenFixture, TokenSigner,
};
use serde_json::{json, Value};
use std::path::Path;

const ISSUER: &str = "https://issuer.example.test";
const AUDIENCE: &str = "registry-adapter-test";
const KEY_FILE: &str = "issuer-keys.json";
const PLACEHOLDER_CLIENT: &str = "journey-app";

fn literal(fixture: &TokenFixture, claim: &str) -> Option<String> {
    match fixture.claims.get(claim) {
        Some(ClaimValue::Literal(Value::String(text))) => Some(text.clone()),
        _ => None,
    }
}

/// The client the token names, read the way the verifier reads it.
fn client_of(fixture: &TokenFixture) -> Option<String> {
    literal(fixture, "azp").or_else(|| literal(fixture, "client_id"))
}

fn runtime_for(
    case: &FixtureCase,
    home: &Path,
    posture: Posture,
) -> registry_platform_config::LoadedRuntimeConfig<AdapterRuntimeConfig> {
    let client = client_of(&case.fixture);
    let mut issuer = json!({
        "issuer": case.issuer,
        "audience": case.audience,
        "jwksSource": {"type": "static", "documentRef": format!("secret:file/{KEY_FILE}")},
        "allowedClients": [client.as_deref().unwrap_or(PLACEHOLDER_CLIENT)]
    });
    let recipe = case.configuration == Configuration::Recipe;
    if case.configuration == Configuration::JwtAccepted
        || (recipe
            && case
                .fixture
                .header
                .as_ref()
                .and_then(|header| header.typ.as_deref())
                == Some("JWT"))
    {
        issuer["accessTokenType"] = json!("JWT");
    }
    if recipe && case.fixture.claims.contains_key("scp") {
        issuer["scopeClaim"] = json!("scp");
    }
    if let Some(kind) = case.declared_kind {
        let kind = match kind {
            registry_platform_oidc::ActorKind::Human => "human",
            registry_platform_oidc::ActorKind::Agent => "agent",
            registry_platform_oidc::ActorKind::Service => "service",
        };
        if let Some(client) = client {
            issuer["clientActorKinds"] = json!({(client): kind});
        } else {
            issuer["actorKind"] = json!(kind);
        }
    }
    let runtime = json!({
        "apiVersion": registry_adapter_core::ADAPTER_RUNTIME_API_VERSION,
        "kind": registry_adapter_core::ADAPTER_RUNTIME_KIND,
        "secretProviders": {"file": {"root": home}},
        "id": "token-characterisation",
        "endpoints": [{"endpoint": "tracker", "baseUrl": "https://tracker.example.invalid"}],
        "listener": {"bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext"},
        "database": {
            "runtimeUrlRef": "secret:file/database-runtime",
            "migrationUrlRef": "secret:file/database-migration"
        },
        "oidc": {"issuers": {"primary": issuer}},
        "allowedPrivateCidrs": ["10.0.0.0/8"],
        "audit": {"hashKeyRef": "secret:env/AUDIT_KEY", "destination": "stdout"}
    });
    let path = home.join("runtime.json");
    std::fs::write(&path, runtime.to_string()).expect("adapter runtime file");
    load_serve_configuration(
        &path,
        None,
        registry_platform_config::DeclaredPosture {
            posture,
            source: PostureSource::Flag,
        },
    )
    .expect("adapter runtime")
    .0
}

async fn observe(
    authenticator: Arc<Authenticator>,
    case: FixtureCase,
    posture: Posture,
) -> Observation {
    let token = case.token.expose();
    let verdict = authenticator.issuers.verify(token).await;
    let admission = authenticator.authenticate(token).await;
    if let Err(refusal) = &admission {
        let check = refusal.failed_check();
        for (name, render, raw_golden) in [
            (
                "facade",
                crate::facade::corpus_refusal as fn(_) -> _,
                include_str!("../../tests/golden/facade_refusals.json"),
            ),
            (
                "payment",
                crate::payments::http::corpus_refusal as fn(_) -> _,
                include_str!("../../tests/golden/payment_refusals.json"),
            ),
        ] {
            let authenticator = Arc::clone(&authenticator);
            let router = Router::new()
                .route(
                    "/",
                    axum::routing::get(move |headers: axum::http::HeaderMap| {
                        let authenticator = Arc::clone(&authenticator);
                        async move {
                            let bearer = headers[axum::http::header::AUTHORIZATION]
                                .to_str()
                                .expect("authorization");
                            let token = registry_platform_authcommon::parse_bearer_token(bearer)
                                .expect("corpus bearer scheme");
                            match authenticator.authenticate(token).await {
                                Ok(_) => axum::http::StatusCode::OK.into_response(),
                                Err(refusal) => render(refusal),
                            }
                        }
                    }),
                )
                .layer(registry_platform_httpsec::refusal_detail::name_failed_check(posture))
                .layer(registry_platform_httpsec::posture_mark(posture));
            let response = request_token_route(router, &case.token).await;
            let golden: Value = serde_json::from_str(raw_golden).expect("golden refusal answers");
            let key = match (name, *refusal, check.class()) {
                (_, CallerRefusal::DevelopmentAssertion, _) => "development-marked-token",
                (_, _, registry_platform_authcommon::RefusalClass::Credential) => {
                    "not-a-compact-token"
                }
                (_, _, registry_platform_authcommon::RefusalClass::Admission) => {
                    "actor-kind-malformed"
                }
                (_, _, registry_platform_authcommon::RefusalClass::Unavailable) => {
                    panic!("a static key source cannot be unavailable")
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
    }
    match (admission, verdict) {
        (Ok(_), Ok(caller)) => {
            return Observation::admitted(
                None,
                caller
                    .kind
                    .kind()
                    .map(registry_platform_oidc::ActorKind::as_str),
                false,
            )
        }
        (Ok(_), Err(_)) => panic!("authenticate admitted a token its own verifier refused"),
        (Err(refusal), Err(error)) => {
            assert_eq!(
                refusal.failed_check(),
                error.failed_check(),
                "the refusal carries the check the verifier named"
            );
            Outcome::refused_by(&error.error)
        }
        (Err(CallerRefusal::Unauthenticated(_) | CallerRefusal::DevelopmentAssertion), Ok(_)) => {
            "refused/claims".parse().expect("result value")
        }
        (Err(CallerRefusal::Unavailable), Ok(_)) => {
            "refused/unavailable".parse().expect("result value")
        }
    }
    .into()
}

/// The corpus public keys a static key document may hold: it admits RSA and
/// EC keys only, so the corpus's EdDSA key is left out.
fn static_key_document(signer: &TokenSigner) -> String {
    let mut keys = signer.public_key_set();
    keys["keys"]
        .as_array_mut()
        .expect("a key set lists keys")
        .retain(|key| key["kty"] != "OKP");
    keys.to_string()
}

#[tokio::test]
async fn caller_authentication_matches_the_token_corpus() {
    let corpus = TokenCorpus::load().expect("the token corpus loads");
    let signer = TokenSigner::new();
    let root = tempfile::tempdir().expect("key directory");
    let root_path = root.path().canonicalize().expect("physical key directory");
    let key_file = root_path.join(KEY_FILE);
    std::fs::write(&key_file, static_key_document(&signer)).expect("write the key set");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only key file");
    }
    let mut reports = Vec::new();
    for posture in [Posture::Production, Posture::Development] {
        let report = corpus
            .run_product_in_posture("adapter", &signer, ISSUER, AUDIENCE, posture, |case| {
                let root_path = &root_path;
                async move {
                    let loaded = runtime_for(&case, root_path, posture);
                    let resolver = loaded
                        .config
                        .secret_providers
                        .as_ref()
                        .expect("file secret provider")
                        .resolver(loaded.development.as_ref())
                        .expect("resolve Adapter secrets");
                    let authenticator = authenticator(&loaded.config, &resolver)
                        .await
                        .expect("the authenticator builds over the static key set")
                        .with_peer_policy(PeerPolicy::from_posture(loaded.posture.posture()));
                    observe(Arc::new(authenticator), case, loaded.posture.posture()).await
                }
            })
            .await
            .expect("the corpus runs");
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
