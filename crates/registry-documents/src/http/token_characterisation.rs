#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]
// SPDX-License-Identifier: Apache-2.0

//! Characterisation of the Document Store's bearer authentication against the
//! token fixture corpus (`products/platform/conformance/tokens`).
//!
//! Every row of `expected.yaml` with a `documents` cell is run through the
//! authenticator the server builds: the issuer entry comes from a
//! `RuntimeConfig` loaded from a runtime file, the keys from that file's static
//! key source, the access profiles from a project package, and the credential
//! goes through `DocumentsAuthenticator::authenticate`. No database is involved.
//!
//! The project package is the published starter with its `staff` access profile
//! rewritten for the row: the fixture's client, the first scope the fixture
//! carries, and the actor kind the fixture declares (`human` when it declares
//! none, or when the row selects the human-only profile).
//!
//! The authenticator reports a verifier refusal as one error. The stage of that
//! refusal is read from the issuer set's own verdict on the same token, so the
//! stage is the shared verifier's own label.

use axum::{response::IntoResponse as _, Router};
use std::sync::Arc;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use crate::auth::{AuthenticationError, DocumentsAuthenticator};
use crate::config::RuntimeConfig;
use crate::package::{package_limits, PACKAGE_COMMAND, PROJECT_FILE};
use registry_documents_core::{AccessProfiles, DocumentsProject};
use registry_platform_config::write_package;
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_testing::{
    assert_token_refusal, golden_with_request_trace, request_token_route, Against, ClaimValue,
    Configuration, FixtureCase, Observation, Outcome, TokenCorpus, TokenSigner,
};
use serde_json::{json, Value};

const ISSUER: &str = "https://identity.example.test";
const AUDIENCE: &str = "urn:example:documents";
/// The client a fixture without a client claim is configured against: the
/// allowed list always holds one client, as the runtime requires.
const PLACEHOLDER_CLIENT: &str = "journey-app";
const PLACEHOLDER_SCOPE: &str = "records:get";
/// The clients the starter's other access profiles name. The allowed list
/// keeps them so every profile of the package resolves a client.
const STARTER_CLIENTS: [&str; 5] = [
    "civil-registry-app",
    "citizen-portal",
    "partner-portal",
    "partner-service",
    "operations-console",
];
const STARTER_PROJECT: &str =
    include_str!("../../../../products/documents/examples/starter/documents.yaml");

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

/// The actor kind the profile admits: the one the operator declared or the
/// fixture carries when it is a kind the Document Store has, and `human`
/// otherwise or when the row selects the human-only profile.
fn profile_actor_kind(case: &FixtureCase) -> &'static str {
    if case.against == Against::HumanOnlyProfile {
        return "human";
    }
    if case.declared_kind == Some(registry_platform_oidc::ActorKind::Service) {
        return "service";
    }
    match literal_string(case, "registry_actor_kind").as_deref() {
        Some("service") => "service",
        _ => "human",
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

/// The starter project with its `staff` profile rewritten for the row.
fn project_text(client: &str, scope: &str, kind: &str) -> String {
    let mut project: Value = serde_norway::from_str(STARTER_PROJECT).expect("the starter parses");
    let staff = project
        .pointer_mut("/accessProfiles/staff")
        .expect("the starter has a staff access profile");
    staff["requesterClients"] = json!([client]);
    staff["requiredScopes"] = json!([scope]);
    staff["actorKind"] = json!(kind);
    serde_norway::to_string(&project).expect("the project serialises")
}

fn refusal(stage_label: &str) -> Outcome {
    format!("refused/{stage_label}")
        .parse()
        .expect("a stage the corpus knows")
}

async fn observe(case: FixtureCase, posture: Posture) -> Observation {
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().expect("a temp dir"))
        .expect("a runtime directory");
    let secrets = root.path().join("secrets");
    fs::create_dir(&secrets).expect("a secrets directory");
    fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700)).expect("restrict secrets");
    write_private(
        &secrets.join("jwks.json"),
        &serde_json::to_vec(&static_key_set(&case.jwks)).expect("a key set"),
    );
    // The database is never contacted: only the key source and the verifier
    // profile are built from this runtime file.
    write_private(
        &secrets.join("database-url"),
        b"postgresql://corpus@127.0.0.1:1/corpus",
    );
    write_private(
        &secrets.join("audit-key"),
        b"documents-corpus-audit-key-0123456789",
    );
    write_private(
        &secrets.join("hook-key"),
        b"documents-corpus-hook-key-0123456789",
    );

    let claim = scope_claim(&case);
    let scope = case
        .fixture
        .read_scope(claim)
        .unwrap_or_else(|| PLACEHOLDER_SCOPE.to_owned());
    let client = fixture_client(&case);
    let project = project_text(&client, &scope, profile_actor_kind(&case));
    let package = root.path().join("package");
    write_package(
        &package,
        &BTreeMap::from([(PROJECT_FILE.to_owned(), project.clone().into_bytes())]),
        None,
        &package_limits(),
        PACKAGE_COMMAND,
    )
    .expect("the package for the row");

    let mut allowed = vec![client.clone()];
    allowed.extend(STARTER_CLIENTS.map(str::to_owned));
    let mut entry = json!({
        "issuer": case.issuer,
        "audience": case.audience,
        "jwksSource": {"type": "static", "documentRef": "secret:file/jwks.json"},
        "allowedClients": allowed,
        "scopeClaim": claim,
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
    let oidc = serde_norway::to_string(&json!({"issuers": {"main": entry}}))
        .expect("the issuer entries serialise")
        .lines()
        .map(|line| format!("    {line}\n"))
        .collect::<String>();
    let runtime_path = root.path().join("runtime.yaml");
    fs::write(
        &runtime_path,
        format!(
            "\
apiVersion: id.registrystack.org/formats/documents/runtime/v1alpha1
kind: DocumentsRuntimeConfig
identity:
  databaseId: token-characterisation
package:
  root: {package}
listener:
  bind: 127.0.0.1:0
  tlsTermination: loopback-plaintext
  networkExposure: private-address
secretProviders:
  file:
    root: {secrets}
database:
  runtimeUrlRef: secret:file/database-url
  migrationUrlRef: secret:file/database-url
authentication:
  oidc:
{oidc}audit:
  destination: file
  path: {audit}
  retentionDays: 90
  hashKeyRef: secret:file/audit-key
storage:
  type: database
contentVerification:
  type: http
  url: http://127.0.0.1:9/verify
  authorizationRef: secret:file/verifier-fixture
  policyId: token-characterisation
cleanup:
  erasure: active
destinations:
  hooks:
    owning-system-events:
      url: http://127.0.0.1:9/document-events
      hmacSha256KeyRef: secret:file/hook-key
      attemptTimeoutMilliseconds: 1000
      maximumAttempts: 2
",
            package = package.display(),
            secrets = secrets.display(),
            audit = root.path().join("audit.ndjson").display(),
        ),
    )
    .expect("write the runtime file");
    let config = RuntimeConfig::load_with_posture(
        &runtime_path,
        DeclaredPosture {
            posture,
            source: PostureSource::Flag,
        },
    )
    .expect("the runtime configuration loads");
    let resolver = config.secret_resolver().expect("the secret resolver");
    let decoded = DocumentsProject::decode(PROJECT_FILE, project.as_bytes())
        .expect("the rewritten project decodes")
        .value;

    let sources = config
        .issuer_sources(&resolver, &decoded)
        .await
        .expect("the issuer entries build over the static key source");
    let authenticator = Arc::new(
        DocumentsAuthenticator::new(sources, AccessProfiles::new(&decoded))
            .expect("the issuer entries name distinct issuers")
            .with_peer_policy(config.peer_policy()),
    );
    let token = case.token.expose();
    // The issuer set's own verdict names the stage of a refusal, which the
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
                Some(caller.profile_id.as_str()),
                Some(caller.kind.as_str()),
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

#[tokio::test]
async fn documents_authentication_matches_the_token_corpus() {
    let corpus = TokenCorpus::load().expect("the token corpus loads");
    let signer = TokenSigner::new();
    let mut reports = Vec::new();
    for posture in [Posture::Production, Posture::Development] {
        let report = corpus
            .run_product_in_posture("documents", &signer, ISSUER, AUDIENCE, posture, |case| {
                observe(case, posture)
            })
            .await
            .expect("every documents row is planned and signed");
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
    authenticator: Arc<DocumentsAuthenticator>,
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
                        Err(error) => {
                            super::refusal_response(super::authentication_refusal(error).into())
                        }
                    }
                }
            }),
        )
        .layer(registry_platform_httpsec::refusal_detail::name_failed_check(posture));
    let response =
        request_token_route(super::finish(router, Router::new(), posture), &case.token).await;
    let check = error.failed_check();
    let golden: Value = serde_json::from_str(include_str!("../../tests/golden/refusals.json"))
        .expect("golden answers");
    let key = if matches!(error, AuthenticationError::DevelopmentAssertion) {
        "not-a-compact-token"
    } else {
        match check.class() {
            registry_platform_authcommon::RefusalClass::Credential => "not-a-compact-token",
            registry_platform_authcommon::RefusalClass::Admission => "malformed-actor-kind",
            registry_platform_authcommon::RefusalClass::Unavailable => {
                panic!("the static JWKS is available")
            }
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
