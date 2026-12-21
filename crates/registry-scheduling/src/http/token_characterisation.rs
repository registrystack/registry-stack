// SPDX-License-Identifier: Apache-2.0

//! Characterisation of Scheduling's bearer authentication against the token
//! fixture corpus (`products/platform/conformance/tokens`).
//!
//! Every row of `expected.yaml` with a `scheduling` cell is run through the
//! authenticator the server builds: the verifier profile and the authenticator
//! settings come from a `RuntimeConfig` loaded from a runtime file, the keys
//! from that file's static key source, and the credential goes through
//! `SchedulingAuthenticator::authenticate_read`, the plain read. No database is
//! involved.
//!
//! The authenticator reports a verifier refusal as one error. The stage of that
//! refusal is read by running the same token through a second verifier built
//! from the same configuration and keys, so the stage is the shared verifier's
//! own label.

use axum::{response::IntoResponse as _, Router};
use std::sync::Arc;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use crate::auth::{AuthenticationError, AuthenticationFailure, SchedulingAuthenticator};
use crate::config::{package_limits, RuntimeConfig, PACKAGE_COMMAND};
use crate::runtime::secret_resolver;
use registry_platform_authcommon::FailedCheck;
use registry_platform_config::write_package;
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_httputil::PeerPolicy;
use registry_platform_testing::{
    assert_token_refusal, golden_with_request_trace, request_token_route, ClaimValue,
    Configuration, FixtureCase, Observation, Outcome, TokenCorpus, TokenSigner,
};
use registry_scheduling_core::{
    AUTHORED_POLICY_FILE, SCHEDULING_RUNTIME_API_VERSION, SCHEDULING_RUNTIME_KIND,
};
use serde_json::{json, Value};

const ISSUER: &str = "https://identity.example.test";
const AUDIENCE: &str = "urn:example:scheduling";
/// The client a fixture without a client claim is configured against: the
/// allowed list always holds one client, as the runtime requires.
const PLACEHOLDER_CLIENT: &str = "journey-app";
const PLACEHOLDER_SCOPE: &str = "records:get";
/// A scope no fixture carries, so the explain scope never equals the read scope.
const EXPLAIN_SCOPE: &str = "corpus:explain";

fn literal_string(case: &FixtureCase, claim: &str) -> Option<String> {
    match case.fixture.claims.get(claim) {
        Some(ClaimValue::Literal(Value::String(text))) => Some(text.clone()),
        _ => None,
    }
}

/// The client the fixture names, from `client_id` or `azp`.
fn fixture_client(case: &FixtureCase) -> String {
    literal_string(case, "client_id")
        .or_else(|| literal_string(case, "azp"))
        .unwrap_or_else(|| PLACEHOLDER_CLIENT.to_owned())
}

/// The claim the configuration reads scopes from.
fn scope_claim(case: &FixtureCase) -> &'static str {
    if case.configuration == Configuration::Recipe
        && case.fixture.claims.contains_key("scp")
        && !case.fixture.claims.contains_key("scope")
    {
        "scp"
    } else {
        "scope"
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write a private file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("restrict the file");
}

/// The key set a static key source accepts: it refuses a set holding any key
/// that is not RSA or EC, so the corpus's EdDSA key stays out of the file. No
/// admitted algorithm uses it.
fn static_key_set(jwks: &Value) -> Value {
    let keys: Vec<Value> = jwks["keys"]
        .as_array()
        .expect("a key set with a keys array")
        .iter()
        .filter(|key| matches!(key["kty"].as_str(), Some("RSA" | "EC")))
        .cloned()
        .collect();
    json!({ "keys": keys })
}

fn refusal(stage_label: &str) -> Outcome {
    format!("refused/{stage_label}")
        .parse()
        .expect("a stage the corpus knows")
}

async fn observe(package_root: PathBuf, case: FixtureCase, posture: Posture) -> Observation {
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().expect("a temp dir"))
        .expect("a runtime directory");
    let secrets = root.path().join("secrets");
    fs::create_dir(&secrets).expect("a secrets directory");
    fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700)).expect("restrict secrets");
    write_private(
        &secrets.join("issuer-jwks"),
        &serde_json::to_vec(&static_key_set(&case.jwks)).expect("a key set"),
    );
    let claim = scope_claim(&case);
    let scope = case
        .fixture
        .read_scope(claim)
        .unwrap_or_else(|| PLACEHOLDER_SCOPE.to_owned());
    let client = fixture_client(&case);
    let mut entry = json!({
        "issuer": case.issuer,
        "audience": case.audience,
        "jwksSource": {"type": "static", "documentRef": "secret:file/issuer-jwks"},
        "allowedClients": [client],
        "scopeClaim": claim
    });
    // A row that admits a token typed `JWT`, or whose recipe does, says so.
    let jwt_typed = case
        .fixture
        .header
        .as_ref()
        .and_then(|header| header.typ.as_deref())
        .is_some_and(|typ| typ.eq_ignore_ascii_case("JWT"));
    if case.configuration == Configuration::JwtAccepted
        || (case.configuration == Configuration::Recipe && jwt_typed)
    {
        entry["accessTokenType"] = json!("JWT");
    }
    // The operator's declared kind is for the fixture's client, or for the
    // whole issuer where the token names no client.
    if let Some(kind) = case.declared_kind {
        let kind = match kind {
            registry_platform_oidc::ActorKind::Human => "human",
            registry_platform_oidc::ActorKind::Agent => "agent",
            registry_platform_oidc::ActorKind::Service => "service",
        };
        if literal_string(&case, "client_id")
            .or_else(|| literal_string(&case, "azp"))
            .is_some()
        {
            entry["clientActorKinds"] = json!({ client: kind });
        } else {
            entry["actorKind"] = json!(kind);
        }
    }
    let runtime_path = root.path().join("runtime.json");
    fs::write(
        &runtime_path,
        serde_json::to_vec(&json!({
            "apiVersion": SCHEDULING_RUNTIME_API_VERSION,
            "kind": SCHEDULING_RUNTIME_KIND,
            "identity": {"databaseId": "token-characterisation"},
            "package": {"root": package_root},
            "listener": {"bind": "127.0.0.1:0", "tlsTermination": "loopback-plaintext", "networkExposure": "private-address"},
            "secretProviders": {"file": {"root": secrets}, "environment": {}},
            "database": {
                "runtimeUrlRef": "secret:env/SCHEDULING_RUNTIME_URL",
                "migrationUrlRef": "secret:env/SCHEDULING_MIGRATION_URL"
            },
            "authentication": {"oidc": {
                "issuers": {"main": entry},
                "readsScope": scope,
                "explainScope": EXPLAIN_SCOPE
            }},
            "taskGrantStatus": "unchecked-final-fifteen-minutes",
            "audit": {"path": root.path().join("audit.jsonl"), "hashKeyRef": "secret:file/audit-key", "retentionDays": 90},
            "destinations": {},
            "retention": {"receiptRetentionDays": 7}
        }))
        .expect("a runtime document"),
    )
    .expect("write the runtime file");
    let config = RuntimeConfig::load(
        &runtime_path,
        DeclaredPosture {
            posture,
            source: PostureSource::Flag,
        },
    )
    .expect("the runtime configuration loads");
    let resolver = secret_resolver(&config).expect("the secret resolver");
    let sources = config
        .issuer_sources(&resolver)
        .await
        .expect("the issuer entries build over the static key source");
    let authenticator = Arc::new(
        SchedulingAuthenticator::new(&config.authentication.oidc, sources)
            .expect("the issuer entries name distinct issuers")
            .with_peer_policy(PeerPolicy::from_posture(config.posture_report().posture())),
    );
    let token = case.token.expose();
    // The verifier's own verdict names the stage of a refusal, which the
    // authenticator reports only as the check that failed.
    let verdict = authenticator.verify(token).await;
    let admission = authenticator.authenticate_read(token).await;
    if let Err(error) = &admission {
        check_http_refusal(Arc::clone(&authenticator), &case, posture, error).await;
    }
    match admission {
        Ok(caller) => {
            assert!(verdict.is_ok(), "an admitted token the issuer set refused");
            return Observation::admitted(Some(&scope), Some(&caller.actor_kind), true);
        }
        Err(AuthenticationFailure {
            error: AuthenticationError::Claims(_) | AuthenticationError::DevelopmentAssertion,
            ..
        }) => refusal("claims"),
        Err(AuthenticationFailure {
            error: AuthenticationError::Unavailable,
            ..
        }) => refusal("unavailable"),
        Err(AuthenticationFailure {
            error: AuthenticationError::AmbiguousProfile(_),
            ..
        }) => unreachable!("authenticate_read checks readsScope only"),
        Err(AuthenticationFailure {
            error: error @ (AuthenticationError::Refused(_) | AuthenticationError::Profile(_)),
            ..
        }) => match verdict {
            Err(failure) => {
                // The refusal records the issuer set's own check, or the
                // malformed credential the compact-token admission refuses
                // before the set runs.
                assert!(
                    matches!(
                        error,
                        AuthenticationError::Refused(check)
                            if check == failure.error.failed_check()
                                || check == FailedCheck::CredentialMalformed
                    ),
                    "{error:?} does not carry the issuer set's check"
                );
                Outcome::refused_by(&failure.error)
            }
            Ok(verified) if matches!(error, AuthenticationError::Profile(_)) => {
                if verified.token.scopes.iter().any(|held| held == &scope) {
                    refusal("profile")
                } else {
                    assert_eq!(error, AuthenticationError::Profile(FailedCheck::Scope));
                    refusal("scope")
                }
            }
            // The credential is not a compact access token, so the verifier is
            // never reached.
            Ok(_) => {
                assert_eq!(
                    error,
                    AuthenticationError::Refused(FailedCheck::CredentialMalformed)
                );
                refusal("header")
            }
        },
    }
    .into()
}

/// The standalone example policy, installed as a package the runtime file can name.
fn installed_example_package() -> tempfile::TempDir {
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().expect("a temp dir"))
        .expect("a package directory");
    write_package(
        &root.path().join("package"),
        &BTreeMap::from([(
            AUTHORED_POLICY_FILE.to_owned(),
            include_bytes!(
                "../../../../products/scheduling/examples/standalone-exact-time/scheduling.yaml"
            )
            .to_vec(),
        )]),
        None,
        &package_limits(),
        PACKAGE_COMMAND,
    )
    .expect("the installed example package");
    root
}

#[tokio::test]
async fn scheduling_authentication_matches_the_token_corpus() {
    let corpus = TokenCorpus::load().expect("the token corpus loads");
    let installed = installed_example_package();
    let signer = TokenSigner::new();
    let mut reports = Vec::new();
    for posture in [Posture::Production, Posture::Development] {
        let report = corpus
            .run_product_in_posture("scheduling", &signer, ISSUER, AUDIENCE, posture, |case| {
                observe(installed.path().join("package"), case, posture)
            })
            .await
            .expect("every scheduling row is planned and signed");
        report.print_counts(posture);
        assert!(
            report.rows.iter().any(|row| row.observed.is_some()),
            "no row ran"
        );
        reports.push(report);
    }
    let [production, development] = reports.as_slice() else {
        unreachable!("both postures run");
    };
    production.assert_matches();
    development.assert_matches();
    production.assert_same_admissions(development);
}

async fn check_http_refusal(
    authenticator: Arc<SchedulingAuthenticator>,
    case: &FixtureCase,
    posture: Posture,
    error: &AuthenticationFailure,
) {
    let router = Router::new()
        .route(
            "/",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                let authenticator = Arc::clone(&authenticator);
                async move {
                    let token = super::bearer_token(&headers).expect("syntactic corpus bearer");
                    match authenticator.authenticate_read(token).await {
                        Ok(_) => axum::http::StatusCode::OK.into_response(),
                        Err(error) => super::authentication_problem(error).into_response(),
                    }
                }
            }),
        )
        .layer(registry_platform_httpsec::refusal_detail::name_failed_check(posture));
    let response = request_token_route(super::http_edge(router, posture), &case.token).await;
    let check = super::authentication_error_problem(error.error.clone())
        .note
        .expect("authentication check")
        .check;
    let golden: Value =
        serde_json::from_str(include_str!("../../tests/golden/refusal-answers.json"))
            .expect("golden answers");
    let key = if matches!(error.error, AuthenticationError::DevelopmentAssertion) {
        "development-assertion"
    } else {
        match check.class() {
            registry_platform_authcommon::RefusalClass::Credential => "credential-malformed",
            registry_platform_authcommon::RefusalClass::Admission => "actor-kind",
            registry_platform_authcommon::RefusalClass::Unavailable => "key-source-unavailable",
        }
    };
    let expected = &golden[key];
    assert_token_refusal(
        response,
        &golden_with_request_trace(expected),
        posture,
        check.as_str(),
        &case.fixture.id,
    )
    .await;
}
