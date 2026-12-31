// SPDX-License-Identifier: Apache-2.0

//! Characterisation of Notifications’ bearer authentication against the token
//! fixture corpus (`products/platform/conformance/tokens`).
//!
//! Every row of `expected.yaml` with a `notifications` cell is run through the
//! authenticator the server builds: the verifier profile comes from a
//! `RuntimeConfig` loaded from a runtime file, the keys from that file's static
//! key source, and the credential goes through
//! `NotificationsAuthenticator::authenticate`. No database is involved.
//!
//! The authenticator reports a verifier refusal as one error. The stage of that
//! refusal is read from the authenticator's own `verify`, so the stage is the
//! shared verifier's own label.

use axum::{response::IntoResponse as _, Router};
use std::sync::Arc;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use crate::auth::{AuthenticationError, NotificationsAuthenticator};
use crate::config::RuntimeConfig;
use crate::package::{package_inputs, write_package_inputs};
use registry_notifications_core::{
    AccessProfile, AccessProfiles, ActorKind, ActsAs, NOTIFICATIONS_RUNTIME_API_VERSION,
    NOTIFICATIONS_RUNTIME_KIND,
};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_httputil::PeerPolicy;
use registry_platform_testing::{
    assert_token_refusal, golden_with_request_trace, request_token_route, Against, ClaimValue,
    Configuration, FixtureCase, Observation, Outcome, TokenCorpus, TokenSigner,
};
use serde_json::{json, Value};

const ISSUER: &str = "https://identity.example.test";
const AUDIENCE: &str = "urn:example:notifications";
/// The client a fixture without a client claim is configured against: the
/// allowed list always holds one client, as the runtime requires.
const PLACEHOLDER_CLIENT: &str = "journey-app";
/// Clients the installed starter package names. The runtime refuses a
/// configuration whose allowed list omits a client of a package profile.
const PACKAGE_CLIENTS: [&str; 2] = ["case-system", "operations-console"];
const PLACEHOLDER_SCOPE: &str = "records:get";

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

/// The claim the configuration reads scopes from. The recipe reads `scp`
/// where the fixture carries that claim.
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

fn profiles(case: &FixtureCase, scope: &str) -> AccessProfiles {
    AccessProfiles::new(vec![AccessProfile {
        id: "corpus".to_owned(),
        label: None,
        description: None,
        principal_claim: "sub".to_owned(),
        required_scopes: vec![scope.to_owned()],
        requester_clients: vec![fixture_client(case)],
        actor_kind: (case.against == Against::HumanOnlyProfile).then_some(ActorKind::Human),
        acts_as: ActsAs::Operator,
        sender_profiles: Vec::new(),
        templates: Vec::new(),
        allow_direct_content: false,
        requests_per_minute: 60,
        burst: 10,
        maximum_messages_per_day: None,
        maximum_messages_per_recipient_per_day: 100,
    }])
    .expect("a valid access profile")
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
        "allowedClients": [client, PACKAGE_CLIENTS[0], PACKAGE_CLIENTS[1]],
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
            "apiVersion": NOTIFICATIONS_RUNTIME_API_VERSION,
            "kind": NOTIFICATIONS_RUNTIME_KIND,
            "identity": {"databaseId": "token-characterisation"},
            "package": {"root": package_root},
            "listener": {"bind": "127.0.0.1:0", "tlsTermination": "loopback-plaintext"},
            "secretProviders": {"file": {"root": secrets}, "environment": {}},
            "database": {
                "runtimeUrlRef": "secret:env/NOTIFICATIONS_RUNTIME_URL",
                "migrationUrlRef": "secret:env/NOTIFICATIONS_MIGRATION_URL"
            },
            "authentication": {"oidc": {"issuers": {"main": entry}}},
            "audit": {"path": root.path().join("audit"), "hashKeyRef": "secret:file/audit-hash-key", "retentionDays": 90}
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
    let resolver = config.secret_resolver().expect("the secret resolver");

    let profiles = profiles(&case, &scope);
    let sources = config
        .issuer_sources(&resolver, &profiles)
        .await
        .expect("the issuer entries build over the static key source");
    let authenticator = Arc::new(
        NotificationsAuthenticator::new(sources, profiles)
            .expect("the issuer entries name distinct issuers")
            .with_peer_policy(PeerPolicy::from_posture(config.posture_report().posture())),
    );
    let token = case.token.expose();
    // The verifier's own verdict names the stage of a refusal, which the
    // authenticator reports only as the check that failed.
    let verdict = authenticator.verify(token).await;
    let admission = authenticator.authenticate(token).await;
    if let Err(error) = &admission {
        check_http_refusal(Arc::clone(&authenticator), &case, posture, error).await;
    }
    match admission {
        Ok(caller) => {
            assert!(verdict.is_ok(), "an admitted token the issuer set refused");
            return Observation::admitted(
                Some(&caller.profile.id),
                caller.actor_kind.map(ActorKind::as_str),
                true,
            );
        }
        Err(AuthenticationError::Claims(_)) => refusal("claims"),
        Err(AuthenticationError::Unavailable) => refusal("unavailable"),
        Err(
            error @ (AuthenticationError::Refused(_)
            | AuthenticationError::Profile(_)
            | AuthenticationError::DevelopmentAssertion),
        ) => {
            match verdict {
                Err(failure) => Outcome::refused_by(&failure.error),
                Ok(verified) if matches!(error, AuthenticationError::Profile(_)) => {
                    if verified.token.scopes.iter().any(|held| held == &scope) {
                        refusal("profile")
                    } else {
                        refusal("scope")
                    }
                }
                // The credential is not a compact access token, so the
                // verifier is never reached.
                Ok(_) => refusal("header"),
            }
        }
    }
    .into()
}

/// The published starter, installed as a package the runtime file can name.
fn installed_starter_package() -> tempfile::TempDir {
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().expect("a temp dir"))
        .expect("a package directory");
    let starter =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/notifications/examples/starter");
    let project = root.path().join("project");
    fs::create_dir_all(&project).expect("a project directory");
    fs::copy(
        starter.join("notifications.yaml"),
        project.join("notifications.yaml"),
    )
    .expect("the starter manifest");
    copy_tree(&starter.join("templates"), &project.join("templates"));
    copy_tree(&starter.join("providers"), &project.join("providers"));
    let inputs = package_inputs(&project).expect("the starter package inputs");
    write_package_inputs(&root.path().join("package"), &inputs, None)
        .expect("the installed starter package");
    root
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("a directory");
    for entry in fs::read_dir(from).expect("a directory to copy") {
        let entry = entry.expect("a directory entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("an entry type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("a copied file");
        }
    }
}

#[tokio::test]
async fn notifications_authentication_matches_the_token_corpus() {
    let corpus = TokenCorpus::load().expect("the token corpus loads");
    let installed = installed_starter_package();
    let signer = TokenSigner::new();
    let mut reports = Vec::new();
    for posture in [Posture::Production, Posture::Development] {
        let report = corpus
            .run_product_in_posture(
                "notifications",
                &signer,
                ISSUER,
                AUDIENCE,
                posture,
                |case| observe(installed.path().join("package"), case, posture),
            )
            .await
            .expect("every notifications row is planned and signed");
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
    authenticator: Arc<NotificationsAuthenticator>,
    case: &FixtureCase,
    posture: Posture,
    error: &AuthenticationError,
) {
    let router = Router::new()
        .route(
            "/",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                let authenticator = Arc::clone(&authenticator);
                async move {
                    let token = super::bearer_token(&headers).expect("syntactic corpus bearer");
                    match authenticator.authenticate(token).await {
                        Ok(_) => axum::http::StatusCode::OK.into_response(),
                        Err(error) => super::authentication_problem(error).into_response(),
                    }
                }
            }),
        )
        .layer(registry_platform_httpsec::refusal_detail::name_failed_check(posture));
    let response = request_token_route(super::http_edge(router, posture), &case.token).await;
    let check = error.failed_check();
    let golden: Value = serde_json::from_str(include_str!("../../tests/golden/refusals.json"))
        .expect("golden answers");
    let key = if matches!(error, AuthenticationError::DevelopmentAssertion) {
        "development-marked token"
    } else {
        match check.class() {
            registry_platform_authcommon::RefusalClass::Credential => "not a compact token",
            registry_platform_authcommon::RefusalClass::Admission => "malformed actor kind",
            registry_platform_authcommon::RefusalClass::Unavailable => "key endpoint outage",
        }
    };
    let expected = golden
        .as_array()
        .expect("golden list")
        .iter()
        .find(|entry| entry["name"] == key)
        .expect("golden entry");
    assert_token_refusal(
        response,
        &golden_with_request_trace(expected),
        posture,
        check.as_str(),
        &case.fixture.id,
    )
    .await;
}
