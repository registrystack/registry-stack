// SPDX-License-Identifier: Apache-2.0
//! Shared synthetic constants, loopback district OIDC issuer, binary lookup,
//! and ephemeral directory/database helpers for the live Casework + Coordinator
//! officer-question integration proof.

pub mod casework;
pub mod coordinator;
pub mod decision;
pub mod fixture;
pub mod messaging;
pub mod services;

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

use axum::{
    extract::{Form, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use registry_platform_crypto::PrivateJwk;
use registry_platform_testing::{
    access_token_test_key, jwks_from_private_jwk, sign_compact_jwt_with_key,
};
use serde_json::json;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// Trusted producer issuer declared in verbatim `casework.yaml`.
pub const DISTRICT_ISSUER: &str = "https://identity.district.example.test";
pub const CASEWORK_AUDIENCE: &str = "urn:coordinator:office-answer:casework";
pub const COORDINATOR_AUDIENCE: &str = "urn:coordinator:office-answer:coordinator";
pub const MESSAGING_AUDIENCE: &str = "urn:coordinator:office-answer:messaging";

/// Producer and staff identities matching verbatim `casework.yaml`.
pub const CASEWORK_PRODUCER_CLIENT: &str = "coordinator";
pub const CASEWORK_PRODUCER_SUBJECT: &str = "coordinator";
pub const CASEWORK_STAFF_CLIENT: &str = "district-staff";
pub const CASEWORK_ACCESSIBILITY_STAFF_SUBJECT: &str = "officer-accessibility-1";
pub const CASEWORK_REGIONAL_STAFF_SUBJECT: &str = "officer-regional-1";
pub const CASEWORK_SUPERVISOR_CLIENT: &str = "district-supervisor";
pub const CASEWORK_SUPERVISOR_SUBJECT: &str = "supervisor-district-1";
pub const CASEWORK_ADMIN_CLIENT: &str = "district-admin";
pub const CASEWORK_ADMIN_SUBJECT: &str = "admin-district-1";

pub const COORDINATOR_OPERATOR_CLIENT: &str = "coordinator-operator";
pub const COORDINATOR_OPERATOR_SUBJECT: &str = "office-answer-operator";
pub const COORDINATOR_RECOVERY_CLIENT: &str = "coordinator-recovery";
pub const COORDINATOR_RECOVERY_SUBJECT: &str = "office-answer-recovery";

pub const CASEWORK_POLICY_ACCESSIBILITY_ID: &str = "accessibility-opinion";
pub const CASEWORK_POLICY_ACCESSIBILITY_VERSION: &str = "1";
pub const CASEWORK_POLICY_REGIONAL_ID: &str = "regional-access-opinion";
pub const CASEWORK_POLICY_REGIONAL_VERSION: &str = "1";

pub const CASEWORK_QUEUE_ACCESSIBILITY: &str = "accessibility";
pub const CASEWORK_QUEUE_REGIONAL: &str = "regional-access";
pub const CASEWORK_TEAM_ACCESSIBILITY: &str = "accessibility-officers";
pub const CASEWORK_TEAM_REGIONAL: &str = "regional-access-officers";
pub const CASEWORK_SOURCE_NAMESPACE: &str = "district";

pub const EVENT_SOURCE_ID: &str = "urn:example:district:office-answer-synthetic";
pub const EVENT_SIGNING_KEY: [u8; 32] = [0x53; 32];

/// Synthetic private value returned by the district service that must never be
/// disclosed to Casework reviewers or leaked in Coordinator responses.
pub const PRIVATE_CANARY: &str = "synthetic-private-household-canary-never-disclose";

pub const CANDIDATE_DIR_ENV: &str = "COORDINATOR_OFFICE_ANSWER_CANDIDATE_DIR";
pub const COORDINATORCTL_BIN_ENV: &str = "COORDINATOR_OFFICE_ANSWER_COORDINATORCTL_BIN";
pub const COORDINATOR_BIN_ENV: &str = "COORDINATOR_OFFICE_ANSWER_COORDINATOR_BIN";

fn binary_command(override_env: &str, fallback: &str) -> Command {
    let bin = std::env::var_os(override_env)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(fallback));
    assert!(
        bin.is_file(),
        "binary does not exist ({override_env}): {}",
        bin.display()
    );
    Command::new(bin)
}

pub fn coordinatorctl_command() -> Command {
    binary_command(COORDINATORCTL_BIN_ENV, env!("CARGO_BIN_EXE_coordinatorctl"))
}

pub fn coordinator_command() -> Command {
    binary_command(COORDINATOR_BIN_ENV, env!("CARGO_BIN_EXE_coordinator"))
}

/// Loopback OIDC token and JWKS server signing ES256 tokens with
/// `iss = "https://identity.district.example.test"` so verbatim `casework.yaml`
/// runs unmodified with identical policy digests.
pub struct LocalDistrictIssuer {
    issuer: &'static str,
    origin: String,
    signing_key: PrivateJwk,
    kid: String,
    server: JoinHandle<()>,
}

#[derive(Clone)]
struct IssuerState {
    issuer: &'static str,
    signing_key: PrivateJwk,
    kid: String,
}

impl LocalDistrictIssuer {
    pub async fn start() -> Self {
        Self::start_for_issuer(DISTRICT_ISSUER).await
    }

    pub async fn start_for_issuer(issuer: &'static str) -> Self {
        let signing_key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let kid = signing_key
            .kid
            .clone()
            .unwrap_or_else(|| "district-office-answer-es256".to_owned());
        let state = Arc::new(IssuerState {
            issuer,
            signing_key: signing_key.clone(),
            kid: kid.clone(),
        });
        let app = Router::new()
            .route("/jwks.json", get(handle_jwks))
            .route("/token", post(handle_token))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener for LocalDistrictIssuer");
        let addr = listener
            .local_addr()
            .expect("read LocalDistrictIssuer address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve LocalDistrictIssuer");
        });
        Self {
            issuer,
            origin: format!("http://{addr}"),
            signing_key,
            kid,
            server,
        }
    }

    pub fn issuer(&self) -> &'static str {
        self.issuer
    }

    pub fn token_endpoint(&self) -> String {
        format!("{}/token", self.origin)
    }

    pub fn jwks_uri(&self) -> String {
        format!("{}/jwks.json", self.origin)
    }

    pub fn jwks_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&jwks_from_private_jwk(&self.signing_key))
            .expect("serialize LocalDistrictIssuer JWKS")
    }

    pub fn issue_access_token(
        &self,
        client_id: &str,
        subject: &str,
        audience: &str,
        scope: &str,
        actor_kind: &str,
    ) -> String {
        let now = Utc::now().timestamp();
        let claims = json!({
            "iss": self.issuer,
            "sub": subject,
            "aud": audience,
            "iat": now,
            "nbf": now,
            "exp": now + 3600,
            "jti": Uuid::new_v4().to_string(),
            "client_id": client_id,
            "azp": client_id,
            "scope": scope,
            "registry_actor_kind": actor_kind,
        });
        sign_compact_jwt_with_key(&self.signing_key, "at+jwt", &self.kid, claims)
    }

    pub async fn stop(self) {
        self.server.abort();
    }
}

impl Drop for LocalDistrictIssuer {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn handle_jwks(State(state): State<Arc<IssuerState>>) -> impl IntoResponse {
    Json(jwks_from_private_jwk(&state.signing_key))
}

async fn handle_token(
    State(state): State<Arc<IssuerState>>,
    Form(form): Form<BTreeMap<String, String>>,
) -> impl IntoResponse {
    if form.get("grant_type").map(String::as_str) != Some("client_credentials") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "unsupported_grant_type"})),
        )
            .into_response();
    }
    if form.get("client_assertion_type").map(String::as_str)
        != Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_client"})),
        )
            .into_response();
    }
    if form
        .get("client_assertion")
        .is_none_or(|value| value.is_empty())
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_client"})),
        )
            .into_response();
    }
    let Some(resource) = form
        .get("resource")
        .filter(|value| !value.is_empty())
        .cloned()
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_target"})),
        )
            .into_response();
    };
    let Some(scope) = form.get("scope").filter(|value| !value.is_empty()).cloned() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_scope"})),
        )
            .into_response();
    };
    let now = Utc::now().timestamp();
    let claims = json!({
        "iss": state.issuer,
        "sub": CASEWORK_PRODUCER_SUBJECT,
        "aud": resource,
        "iat": now,
        "nbf": now,
        "exp": now + 3600,
        "jti": Uuid::new_v4().to_string(),
        "client_id": CASEWORK_PRODUCER_CLIENT,
        "azp": CASEWORK_PRODUCER_CLIENT,
        "scope": scope,
        "registry_actor_kind": "service",
    });
    let access_token = sign_compact_jwt_with_key(&state.signing_key, "at+jwt", &state.kid, claims);
    (
        StatusCode::OK,
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        })),
    )
        .into_response()
}

pub fn private_file(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create private fixture parent directory");
    }
    std::fs::write(path, bytes).expect("write private fixture file");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .expect("set 0600 permissions on private fixture file");
}

pub fn require_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        panic!(
            "{name} is required; run products/coordinator/scripts/test-office-answer.sh with dedicated ephemeral local databases"
        )
    })
}

pub fn require_distinct_databases() -> (String, String) {
    let coordinator_db = require_env("COORDINATOR_TEST_DATABASE_URL");
    let casework_db = require_env("COORDINATOR_CASEWORK_TEST_DATABASE_URL");
    assert_ne!(
        coordinator_db, casework_db,
        "COORDINATOR_TEST_DATABASE_URL and COORDINATOR_CASEWORK_TEST_DATABASE_URL must be distinct disposable databases"
    );
    (coordinator_db, casework_db)
}

/// Loopback TCP port reservation kept bound until immediately before the
/// target child service spawns, preventing sibling parallel tests from
/// stealing the ephemeral port during CLI package/plan/apply steps.
pub struct ReservedLoopbackPort {
    addr: SocketAddr,
    listener: Option<tokio::net::TcpListener>,
}

impl ReservedLoopbackPort {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn release(mut self) {
        drop(self.listener.take());
    }
}

pub async fn reserve_loopback_port() -> ReservedLoopbackPort {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve loopback port");
    let addr = listener.local_addr().expect("read reserved loopback addr");
    ReservedLoopbackPort {
        addr,
        listener: Some(listener),
    }
}

/// Ephemeral directory removed on normal exit and retained on panic so logs
/// remain available for failure diagnosis.
pub struct EphemeralRoot(PathBuf);

impl EphemeralRoot {
    pub fn new(prefix: &str) -> Self {
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temp root");
        let dir = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(base)
            .expect("create ephemeral fixture root")
            .keep();
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for EphemeralRoot {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            if let Err(error) = std::fs::remove_dir_all(&self.0) {
                eprintln!("ephemeral office_answer root cleanup failed: {error}");
            }
        }
    }
}
