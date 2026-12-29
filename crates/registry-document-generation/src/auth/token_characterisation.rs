//! Characterises which identity-provider tokens Document Generation's real caller
//! authentication admits, against the token fixture corpus in
//! `products/platform/conformance/tokens`.
//!
//! Each row loads a runtime file the way `serve` does, builds the callers
//! through `callers`, and presents the fixture to `authenticate` for the
//! render route, the call every render and document route makes. The module
//! sits under `auth` so it can also ask the issuer set for the check that
//! refused a token, which `AuthenticationError` carries only in part.
use super::*;
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_oidc::{ActorKind, PeerPolicy};
use registry_platform_testing::{
    assert_token_refusal, golden_with_request_trace, request_token_route, ClaimValue,
    Configuration, FixtureCase, Observation, Outcome, TokenCorpus, TokenFixture, TokenSigner,
};
use serde_json::Value;
use std::path::Path;

const ISSUER: &str = "https://issuer.example.test";
const AUDIENCE: &str = "urn:document-generation:test";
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

fn kind_name(kind: ActorKind) -> &'static str {
    match kind {
        ActorKind::Human => "human",
        ActorKind::Agent => "agent",
        ActorKind::Service => "service",
    }
}

/// A runtime file for one row. The recipe for a token that names no client
/// writes `unrestricted`, as the runtime allows; every other row lists
/// the fixture's client, or a placeholder when the token names none. The
/// recipe also admits a token typed `JWT` and reads scopes from `scp` where
/// the fixture carries that claim, and the render scope is the one the
/// fixture carries.
fn write_runtime(home: &Path, case: &FixtureCase) -> std::path::PathBuf {
    let fixture = &case.fixture;
    let client = client_of(fixture);
    let recipe = case.configuration == Configuration::Recipe;
    let clients = match (&client, recipe) {
        (Some(client), _) => format!("[{client}]"),
        (None, true) => "unrestricted".to_owned(),
        (None, false) => format!("[{PLACEHOLDER_CLIENT}]"),
    };
    let jwt_typed = fixture
        .header
        .as_ref()
        .and_then(|header| header.typ.as_deref())
        .is_some_and(|typ| typ.eq_ignore_ascii_case("JWT"));
    let mut entry = String::new();
    if case.configuration == Configuration::JwtAccepted || (recipe && jwt_typed) {
        entry.push_str("        accessTokenType: JWT\n");
    }
    let scope_claim = if recipe && fixture.claims.contains_key("scp") {
        entry.push_str("        scopeClaim: scp\n");
        "scp"
    } else {
        "scope"
    };
    if let Some(kind) = case.declared_kind {
        let kind = kind_name(kind);
        match &client {
            Some(client) => {
                entry.push_str(&format!(
                    "        clientActorKinds:\n          {client}: {kind}\n"
                ));
            }
            None => entry.push_str(&format!("        actorKind: {kind}\n")),
        }
    }
    let render_scope = fixture
        .read_scope(scope_claim)
        .map(|scope| format!("    renderScope: {scope}\n"))
        .unwrap_or_default();
    let runtime = format!(
        "apiVersion: {}\nkind: {}\nlistener:\n  bind: 127.0.0.1:18080\npackage:\n  root: {}\nsecretProviders:\n  file:\n    root: {}\nauthentication:\n  oidc:\n{render_scope}    issuers:\n      main:\n        issuer: {}\n        audience: {}\n        allowedClients: {}\n{entry}        jwksSource:\n          type: static\n          documentRef: secret:file/{KEY_FILE}\naudit:\n  path: {}\n  retentionDays: 90\n",
        crate::runtime::RUNTIME_API_VERSION,
        crate::runtime::RUNTIME_KIND,
        home.join("bundle").display(),
        home.display(),
        case.issuer,
        case.audience,
        clients,
        home.join("audit").join("render.jsonl").display(),
    );
    let path = home.join("runtime.yaml");
    std::fs::write(&path, runtime).expect("write the runtime file");
    path
}

async fn observe(callers: &Callers, token: &str) -> Outcome {
    let verdict = callers.issuers.verify(token).await;
    let admission = callers.authenticate(token, Route::Render).await;
    match (admission, verdict) {
        (Ok(_), Ok(_)) => Outcome::Admitted(None),
        (Ok(_), Err(_)) => panic!("authenticate admitted a token its own issuer set refused"),
        (Err(refused), Err(refusal)) => {
            assert_eq!(
                refused.failed_check(),
                refusal.failed_check(),
                "the recorded check is the verifier's"
            );
            Outcome::refused_by(&refusal.error)
        }
        (Err(AuthenticationError::Forbidden { check, .. }), Ok(_)) => match check {
            FailedCheck::Scope => "refused/scope",
            FailedCheck::TokenClient => "refused/client",
            FailedCheck::ActorKind => "refused/actor-kind",
            _ => "refused/claims",
        }
        .parse()
        .expect("result value"),
        (
            Err(AuthenticationError::Refused { .. } | AuthenticationError::DevelopmentAssertion),
            Ok(_),
        ) => "refused/claims".parse().expect("result value"),
        (Err(AuthenticationError::Unavailable), Ok(_)) => {
            "refused/unavailable".parse().expect("result value")
        }
    }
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
    let scratch = tempfile::tempdir().expect("home directory");
    let home = scratch
        .path()
        .canonicalize()
        .expect("physical home directory");
    std::fs::create_dir(home.join("bundle")).expect("package directory");
    std::fs::create_dir(home.join("audit")).expect("audit directory");
    let key_file = home.join(KEY_FILE);
    std::fs::write(&key_file, static_key_document(&signer)).expect("write the key set");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only key file");
    }
    let home = &home;
    let mut reports = Vec::new();
    for posture in [Posture::Production, Posture::Development] {
        let report = corpus
            .run_product_in_posture(
                "document-generation",
                &signer,
                ISSUER,
                AUDIENCE,
                posture,
                |case| async move {
                    let path = write_runtime(home, &case);
                    let (loaded, _) = crate::runtime::load_with_positions(
                        &path,
                        DeclaredPosture {
                            posture,
                            source: PostureSource::Flag,
                        },
                    )
                    .expect("the runtime file loads and validates");
                    let callers = callers(
                        &loaded.config,
                        loaded.development.as_ref(),
                        PeerPolicy::from_posture(loaded.posture.posture()),
                    )
                    .await
                    .expect("the callers build over the static key set")
                    .expect("the runtime declares oidc authentication");
                    let outcome = observe(&callers, case.token.expose()).await;
                    let kind = callers
                        .issuers
                        .verify(case.token.expose())
                        .await
                        .ok()
                        .and_then(|caller| caller.kind.kind());
                    let check = callers
                        .authenticate(case.token.expose(), Route::Render)
                        .await
                        .err()
                        .map(|error| error.failed_check());
                    let response = request_token_route(
                        crate::server::tests::corpus_router(callers, loaded.posture),
                        &case.token,
                    )
                    .await;
                    if let Some(check) = check {
                        let golden: Value = serde_json::from_str(include_str!(
                            "../../tests/golden/authentication_refusals.json"
                        ))
                        .expect("golden");
                        let key = match check {
                            FailedCheck::TaskGrantClaims if posture == Posture::Production => {
                                "development-assertion"
                            }
                            FailedCheck::Scope => "scope-on-render-route",
                            _ => match check.class() {
                                registry_platform_authcommon::RefusalClass::Credential => {
                                    "compact-token-shape"
                                }
                                registry_platform_authcommon::RefusalClass::Admission => {
                                    "actor-kind-conflict"
                                }
                                registry_platform_authcommon::RefusalClass::Unavailable => {
                                    "key-source-unavailable"
                                }
                            },
                        };
                        assert_token_refusal(
                            response,
                            &golden_with_request_trace(&golden[key]),
                            posture,
                            check.as_str(),
                            &case.fixture.id,
                        )
                        .await;
                    } else {
                        assert_eq!(
                            response.status(),
                            axum::http::StatusCode::OK,
                            "{}",
                            case.fixture.id
                        );
                    }
                    if matches!(outcome, Outcome::Admitted(_)) {
                        return Observation::admitted(
                            Some("render"),
                            kind.map(ActorKind::as_str),
                            false,
                        );
                    }
                    outcome.into()
                },
            )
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
