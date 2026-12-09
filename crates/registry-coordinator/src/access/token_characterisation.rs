// SPDX-License-Identifier: Apache-2.0
//! Characterises which identity-provider tokens the Coordinator's real caller
//! authentication admits, against the token fixture corpus in
//! `products/platform/conformance/tokens`.
//!
//! Each row builds the authenticator the server builds, through
//! `AccessConfig::authenticator`, over a static key set holding the corpus
//! signer's public keys, and presents the fixture to `Authenticator::authenticate`.
//! The module sits under `access` so it can also ask the authenticator's own
//! verifier for the check that refused a token and compare it with the check
//! the refusal carries.
use super::*;
use axum::{response::IntoResponse as _, Router};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_oidc::ActorKind;
use registry_platform_testing::{
    assert_token_refusal, golden_with_request_trace, request_token_route, Binding, ClaimValue,
    Configuration, FixtureCase, FixtureClass, Observation, Outcome, RowConfiguration, Stage,
    TokenCorpus, TokenFixture, TokenSigner,
};
use serde_json::json;
use serde_json::Value;

const ISSUER: &str = "https://issuer.example.test";
const AUDIENCE: &str = "urn:coordinator:test";
const KEY_FILE: &str = "issuer-keys.json";
const PLACEHOLDER_CLIENT: &str = "journey-app";
const PLACEHOLDER_SUBJECT: &str = "placeholder-subject";
const PLACEHOLDER_SCOPE: &str = "records:get";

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

async fn authenticator_for(case: &FixtureCase, secrets: &SecretProvidersConfig) -> Authenticator {
    authenticator_in_posture(case, secrets, Posture::Production).await
}

async fn authenticator_in_posture(
    case: &FixtureCase,
    secrets: &SecretProvidersConfig,
    posture: Posture,
) -> Authenticator {
    let recipe = case.configuration == Configuration::Recipe;
    let jwt_typed = case
        .fixture
        .header
        .as_ref()
        .and_then(|header| header.typ.as_deref())
        == Some("JWT");
    let scope_claim = if recipe && case.fixture.claims.contains_key("scp") {
        "scp"
    } else {
        "scope"
    };
    let client = client_of(&case.fixture).unwrap_or_else(|| PLACEHOLDER_CLIENT.into());
    let policy = AccessProfile {
        acts_as: ActsAs::Requester,
        requester_clients: vec![client],
        subjects: vec![literal(&case.fixture, "sub").unwrap_or_else(|| PLACEHOLDER_SUBJECT.into())],
        required_scopes: vec![case
            .fixture
            .read_scope(scope_claim)
            .filter(|scope| {
                ![
                    "openid",
                    "profile",
                    "email",
                    "address",
                    "phone",
                    "offline_access",
                ]
                .contains(&scope.as_str())
            })
            .unwrap_or_else(|| PLACEHOLDER_SCOPE.into())],
    };
    let mut entry = json!({
        "issuer": case.issuer,
        "audience": case.audience,
        "jwksSource": {"type": "static", "documentRef": format!("secret:file/{KEY_FILE}")},
        "allowedClients": "from-access-profiles",
    });
    if recipe {
        entry["scopeClaim"] = json!(scope_claim);
    }
    if case.configuration == Configuration::JwtAccepted || (recipe && jwt_typed) {
        entry["accessTokenType"] = json!("JWT");
    }
    if let Some(kind) = case.declared_kind {
        if let Some(client) = client_of(&case.fixture) {
            entry["clientActorKinds"] = json!({(client): kind});
        } else {
            entry["actorKind"] = json!(kind);
        }
    }
    let access = json!({"issuers": {"main": entry}, "accessProfiles": {"caller": policy}});
    let mut document = registry_platform_yaml::Reader::new("runtime.yaml")
        .scan(include_bytes!(
            "../../../../products/coordinator/examples/single-flow-runtime.yaml"
        ))
        .expect("scan runtime")
        .expect("parse runtime")
        .to_json_value();
    let home = &secrets.file.as_ref().expect("file key provider").root;
    document["secretProviders"]["file"]["root"] = json!(home);
    document["deployment"]["listener"]["tlsTermination"] = json!("loopback-plaintext");
    document["deployment"]["operatorProfiles"] = json!([]);
    document["deployment"]["recoveryProfiles"] = json!([]);
    document["deployment"]["workflows"]["delayed-follow-up"]["startingProfiles"] =
        json!(["caller"]);
    document["deployment"]["workflows"]["delayed-follow-up"]["operatorProfiles"] = json!([]);
    document["deployment"]["workflows"]["delayed-follow-up"]["recoveryProfiles"] = json!([]);
    document["deployment"]["authentication"] = access;
    let path = home.join("runtime.yaml");
    std::fs::write(
        &path,
        serde_norway::to_string(&document).expect("encode Coordinator runtime"),
    )
    .expect("write Coordinator runtime");
    let runtime = crate::runtime::RuntimeConfig::load_with_posture(
        &path,
        DeclaredPosture {
            posture,
            source: PostureSource::Flag,
        },
    )
    .expect("Coordinator runtime");
    runtime
        .deployment
        .as_ref()
        .expect("deployment")
        .authenticator(&runtime.secret_providers, runtime.development.as_ref())
        .await
        .expect("the authenticator builds over the static key set")
        .with_peer_policy(PeerPolicy::from_posture(runtime.posture()))
}

async fn observe(authenticator: &Authenticator, token: &str) -> Outcome {
    let verdict = authenticator.issuers.verify(token).await;
    let admission = authenticator.authenticate(token).await;
    match (admission, verdict) {
        (Ok(_), Ok(_)) => Outcome::Admitted(None),
        (Ok(_), Err(_)) => panic!("authenticate admitted a token its own verifier refused"),
        (Err(refusal), Err(error)) => {
            assert_eq!(
                refusal.check,
                Some(error.failed_check()),
                "the refusal names the verifier's check"
            );
            Outcome::refused_by(&error.error)
        }
        (Err(error), Ok(_)) => {
            let (outcome, checks): (_, &[FailedCheck]) = match error.code.as_str() {
                "access.denied" if error.check == Some(FailedCheck::TokenClient) => {
                    ("refused/client", &[FailedCheck::TokenClient])
                }
                "access.denied" => (
                    "refused/scope",
                    &[FailedCheck::AccessProfile, FailedCheck::Scope],
                ),
                "access.unauthenticated" => (
                    "refused/claims",
                    &[
                        FailedCheck::TokenAssertionIssuer,
                        FailedCheck::TokenClaims,
                        FailedCheck::Delegation,
                    ],
                ),
                "access.unavailable" => {
                    ("refused/unavailable", &[FailedCheck::KeySourceUnavailable])
                }
                other => panic!("authenticate refused with the unexpected code {other}"),
            };
            assert!(
                error.check.is_some_and(|check| checks.contains(&check)),
                "{} carries a check from {checks:?}, not {:?}",
                error.code,
                error.check
            );
            outcome.parse().expect("result value")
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

fn static_secrets(root: &std::path::Path, signer: &TokenSigner) -> SecretProvidersConfig {
    let root_path = root.canonicalize().expect("physical key directory");
    let key_file = root_path.join(KEY_FILE);
    std::fs::write(&key_file, static_key_document(signer)).expect("write the key set");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only key file");
    }
    SecretProvidersConfig {
        file: Some(registry_platform_config::FileSecretProviderConfig::new(
            root_path,
        )),
        environment: None,
    }
}

#[tokio::test]
async fn a_jwt_typed_token_is_refused_by_default_and_the_log_names_the_setting() {
    use crate::http::refusal_recording_tests::refused_in;
    use registry_platform_config::Posture;

    let corpus = TokenCorpus::load().unwrap();
    let fixture = corpus.fixture("keycloak-client-credentials").unwrap();
    let signer = TokenSigner::new();
    let root = tempfile::tempdir().unwrap();
    let secrets = static_secrets(root.path(), &signer);
    let binding = Binding {
        issuer: ISSUER.into(),
        audience: AUDIENCE.into(),
    };
    let case = FixtureCase {
        fixture: fixture.clone(),
        against: registry_platform_testing::Against::PlainRead,
        configuration: Configuration::Default,
        declared_kind: None,
        issuer: binding.issuer.clone(),
        audience: binding.audience.clone(),
        token: signer.sign(fixture, &binding).unwrap(),
        jwks: signer.public_key_set(),
    };
    let authenticator = authenticator_for(&case, &secrets).await;
    for posture in [Posture::Production, Posture::Development] {
        let Err(error) = authenticator.authenticate(case.token.expose()).await else {
            panic!("the default entry admitted a JWT access token");
        };
        assert_eq!(error.check, Some(FailedCheck::TokenType));
        let (status, body, _, log) = refused_in(error, posture).await;
        assert_eq!(status.as_u16(), 401);
        assert!(log.contains("set accessTokenType on the entry"), "{log}");
        assert!(!body.to_string().contains("accessTokenType"));
    }
}

#[tokio::test]
async fn an_unset_scope_claim_reads_scope_and_ignores_registry_scopes() {
    let corpus = TokenCorpus::load().expect("the token corpus loads");
    let signer = TokenSigner::new();
    let root = tempfile::tempdir().expect("key directory");
    let secrets = static_secrets(root.path(), &signer);
    let source = corpus
        .fixture("thunderid-user-access")
        .expect("the user access fixture");
    let binding = Binding {
        issuer: ISSUER.into(),
        audience: AUDIENCE.into(),
    };
    let case_for = |fixture: TokenFixture| FixtureCase {
        token: signer.sign(&fixture, &binding).expect("sign the fixture"),
        fixture,
        against: registry_platform_testing::Against::PlainRead,
        configuration: Configuration::Default,
        declared_kind: Some(registry_platform_oidc::ActorKind::Human),
        issuer: binding.issuer.clone(),
        audience: binding.audience.clone(),
        jwks: signer.public_key_set(),
    };

    let with_scope = case_for(source.clone());
    let authenticator = authenticator_for(&with_scope, &secrets).await;
    assert_eq!(
        observe(&authenticator, with_scope.token.expose()).await,
        Outcome::Admitted(None)
    );

    let mut legacy = source.clone();
    let scopes = legacy
        .claims
        .remove("scope")
        .expect("the fixture has scope");
    legacy.claims.insert("registry_scopes".into(), scopes);
    let only_registry_scopes = case_for(legacy);
    assert_eq!(
        observe(&authenticator, only_registry_scopes.token.expose()).await,
        Outcome::Refused(Stage::Scope)
    );
}

#[tokio::test]
async fn caller_authentication_matches_the_token_corpus() {
    let corpus = TokenCorpus::load().expect("the token corpus loads");
    let signer = TokenSigner::new();
    let root = tempfile::tempdir().expect("key directory");
    let secrets = static_secrets(root.path(), &signer);
    let secrets = &secrets;
    let mut reports = Vec::new();
    for posture in [Posture::Production, Posture::Development] {
        let report = corpus
            .run_product_in_posture(
                "coordinator",
                &signer,
                ISSUER,
                AUDIENCE,
                posture,
                |case| async move {
                    let authenticator =
                        Arc::new(authenticator_in_posture(&case, secrets, posture).await);
                    let outcome = observe(&authenticator, case.token.expose()).await;
                    match authenticator.authenticate(case.token.expose()).await {
                        Ok(caller) => {
                            return Observation::admitted(
                                Some(&caller.actor.client_id),
                                caller.kind.kind().map(ActorKind::as_str),
                                false,
                            )
                        }
                        Err(error) => {
                            let check = error.check.expect("named refusal");
                            let router = Router::new()
                                .route(
                                    "/",
                                    axum::routing::get(move |headers: axum::http::HeaderMap| {
                                        let authenticator = Arc::clone(&authenticator);
                                        async move {
                                            let token = crate::http::bearer_token(&headers)
                                                .expect("syntactic corpus bearer");
                                            match authenticator.authenticate(token).await {
                                                Ok(_) => axum::http::StatusCode::OK.into_response(),
                                                Err(error) => crate::http::problem(error),
                                            }
                                        }
                                    }),
                                )
                                .layer(
                                    registry_platform_httpsec::refusal_detail::name_failed_check(
                                        posture,
                                    ),
                                );
                            let headers = registry_platform_httpsec::security_headers(
                                registry_platform_httpsec::CspBuilder::deny_by_default(),
                                posture,
                            );
                            let router = router.layer(if posture == Posture::Development {
                                headers.without_hsts()
                            } else {
                                headers
                            });
                            let response = request_token_route(router, &case.token).await;
                            let golden: Value = serde_json::from_str(include_str!(
                                "../../tests/golden/refusal_answers.json"
                            ))
                            .expect("golden");
                            let key = match (error.development_assertion, check.class()) {
                                (true, _) => "development-marked-token",
                                (_, registry_platform_authcommon::RefusalClass::Credential) => {
                                    "malformed-compact-token"
                                }
                                (_, registry_platform_authcommon::RefusalClass::Admission) => {
                                    "missing-scope"
                                }
                                (_, registry_platform_authcommon::RefusalClass::Unavailable) => {
                                    panic!("static key source is available")
                                }
                            };
                            let mut expected = golden_with_request_trace(&golden[key]);
                            if posture == Posture::Development {
                                expected["headers"]["strict-transport-security"] = Value::Null;
                            }
                            assert_token_refusal(
                                response,
                                &expected,
                                posture,
                                check.as_str(),
                                &case.fixture.id,
                            )
                            .await;
                        }
                    }
                    outcome.into()
                },
            )
            .await
            .expect("the corpus runs");
        for (fixture, stage) in [
            ("thunderid-id-token", Stage::Audience),
            ("keycloak-id-token", Stage::Audience),
            ("supabase-id-token", Stage::Audience),
            ("entra-id-token", Stage::TokenType),
        ] {
            let row = report
                .rows
                .iter()
                .find(|row| {
                    row.fixture == fixture
                        && row.against == registry_platform_testing::Against::PlainRead
                        && row.configuration == RowConfiguration::JwtAccepted
                })
                .expect("each ID-token refusal has a JWT-accepted row");
            assert_eq!(
                row.observed,
                Some(Outcome::Refused(stage)),
                "{posture:?} / {fixture}"
            );
        }
        report.print_counts(posture);
        reports.push(report);
    }
    // Exercise proposed rows whose current cell has no runnable expectation.
    for row in &corpus.expectations().rows {
        let cell = &row.products["coordinator"];
        if !matches!(cell.expected(), Outcome::None)
            || matches!(cell.target, Outcome::None | Outcome::NotApplicable)
        {
            continue;
        }
        let fixture = corpus
            .fixture(&row.fixture)
            .expect("the row names a fixture");
        let configuration = row.configuration.block();
        let audience = match (fixture.class, configuration, literal(fixture, "aud")) {
            (FixtureClass::Positive, Configuration::Recipe, Some(audience)) => audience,
            _ => AUDIENCE.to_owned(),
        };
        let binding = Binding {
            issuer: ISSUER.into(),
            audience,
        };
        let case = FixtureCase {
            fixture: fixture.clone(),
            against: row.against,
            configuration,
            declared_kind: row.configuration.declared_kind(fixture),
            issuer: binding.issuer.clone(),
            audience: binding.audience.clone(),
            token: signer.sign(fixture, &binding).expect("the fixture signs"),
            jwks: signer.public_key_set(),
        };
        let authenticator = authenticator_for(&case, secrets).await;
        let observed = observe(&authenticator, case.token.expose()).await;
        eprintln!(
            "{} / {:?} / {:?}: target {}, observed {observed}",
            row.fixture, row.against, row.configuration, cell.target
        );
    }
    let [production, development] = reports.as_slice() else {
        unreachable!("both postures run");
    };
    production.assert_matches();
    development.assert_matches();
    production.assert_same_admissions(development);
}

#[tokio::test]
async fn config_refused_key_sources_answer_503_service_unavailable() {
    use registry_platform_oidc::{CallerRefusal, OidcEndpoint, StaticJwksError};

    let mut statuses = Vec::new();
    for error in [
        OidcError::StaticKeySet(StaticJwksError::Empty),
        OidcError::ConflictingEndpointConfiguration,
        OidcError::InsecureHttpRequiresOptIn,
        OidcError::EndpointRefused {
            endpoint: OidcEndpoint::DeclaredJwks,
            remedy: "synthetic endpoint refusal",
        },
    ] {
        let variant = format!("{error:?}");
        let error = verification_error(CallerRefusal {
            error,
            remedy: None,
        });
        assert_eq!(error.code, "access.unavailable", "{variant}");
        assert_eq!(error.check, Some(FailedCheck::KeySourceUnavailable));
        let (status, _, _, _) = crate::http::refusal_recording_tests::refused_in(
            error,
            registry_platform_config::Posture::Production,
        )
        .await;
        statuses.push((variant, status.as_u16()));
    }
    assert!(
        statuses.iter().all(|(_, status)| *status == 503),
        "{statuses:?}"
    );
}

async fn caller_refusal_test(
    configuration: Configuration,
    declared_kind: Option<registry_platform_oidc::ActorKind>,
    token_issuer: &str,
    modify: impl FnOnce(&mut TokenFixture),
    check: FailedCheck,
    remedy: &str,
) {
    let corpus = TokenCorpus::load().unwrap();
    let mut fixture = corpus
        .fixture("keycloak-client-credentials")
        .unwrap()
        .clone();
    fixture.header.as_mut().unwrap().typ = Some("at+jwt".into());
    modify(&mut fixture);
    let signer = TokenSigner::new();
    let root = tempfile::tempdir().unwrap();
    let secrets = static_secrets(root.path(), &signer);
    let binding = Binding {
        issuer: token_issuer.into(),
        audience: AUDIENCE.into(),
    };
    let case = FixtureCase {
        token: signer.sign(&fixture, &binding).unwrap(),
        fixture,
        against: registry_platform_testing::Against::PlainRead,
        configuration,
        declared_kind,
        issuer: ISSUER.into(),
        audience: binding.audience,
        jwks: signer.public_key_set(),
    };
    let authenticator = authenticator_for(&case, &secrets).await;
    let Err(error) = authenticator.authenticate(case.token.expose()).await else {
        panic!("the caller was admitted");
    };
    let (status, body, _, log) = crate::http::refusal_recording_tests::refused_in(
        error,
        registry_platform_config::Posture::Development,
    )
    .await;
    let expected_status = match check.class() {
        registry_platform_authcommon::RefusalClass::Credential => 401,
        registry_platform_authcommon::RefusalClass::Admission => 403,
        registry_platform_authcommon::RefusalClass::Unavailable => 503,
    };
    assert_eq!(status.as_u16(), expected_status);
    assert_eq!(body["failedCheck"], check.as_str(), "{body}");
    assert!(log.contains(remedy), "{log}");
    assert!(!body.to_string().contains(remedy));
}

#[tokio::test]
async fn an_id_token_is_refused_whether_or_not_jwt_is_admitted() {
    for (configuration, remedy) in [
        (Configuration::Default, "set accessTokenType on the entry"),
        (
            Configuration::JwtAccepted,
            "The token carries an ID token claim.",
        ),
    ] {
        caller_refusal_test(
            configuration,
            None,
            ISSUER,
            |fixture| {
                fixture.header.as_mut().unwrap().typ = Some("JWT".into());
                fixture
                    .claims
                    .insert("typ".into(), ClaimValue::Literal(json!("ID")));
            },
            FailedCheck::TokenType,
            remedy,
        )
        .await;
    }
}

#[tokio::test]
async fn a_token_kind_that_contradicts_the_declared_kind_is_refused() {
    caller_refusal_test(
        Configuration::Default,
        Some(registry_platform_oidc::ActorKind::Service),
        ISSUER,
        |fixture| {
            fixture.claims.insert(
                "registry_actor_kind".into(),
                ClaimValue::Literal(json!("human")),
            );
        },
        FailedCheck::ActorKind,
        "The token's actor kind claim differs from the kind declared",
    )
    .await;
}

#[tokio::test]
async fn an_identity_only_token_is_refused_without_a_declared_kind() {
    caller_refusal_test(
        Configuration::Default,
        None,
        ISSUER,
        |fixture| {
            fixture.claims.insert(
                "scope".into(),
                ClaimValue::Literal(json!("openid profile email address phone offline_access")),
            );
        },
        FailedCheck::ActorKind,
        "The token grants no scope and its kind is not declared.",
    )
    .await;
}

#[tokio::test]
async fn an_unknown_issuer_refusal_logs_the_issuer_entry_remedy() {
    caller_refusal_test(
        Configuration::Default,
        None,
        "https://other.example.test",
        |_| {},
        FailedCheck::TokenIssuer,
        "No issuer entry names the token's issuer. Add an entry under issuers",
    )
    .await;
}
