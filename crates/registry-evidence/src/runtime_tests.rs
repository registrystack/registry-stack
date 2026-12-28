#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request as HttpRequest, StatusCode},
};
use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use jsonwebtoken::{jwk::JwkSet, Algorithm};
use registry_platform_audit::{AuditDestination, AuditWriter, FileDestination};
use registry_platform_crypto::{
    sign, KeyReadiness, LocalJwkSigner, PrivateJwk, PublicJwk, SigningAlgorithm, SigningError,
    SigningProvider,
};
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::call_context::{
    access_token_hash, CallContextVerifier, ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER,
    CALL_CONTEXT_TOKEN_TYPE, TXN_TOKEN_HEADER,
};
use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig, TokenVerifier, TokenVerifierConfig};
use rusqlite::Connection;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt as _;
use wiremock::{
    matchers::{body_json, header, method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

use crate::{
    audit::{
        AuditAuthority, AuditDecision, AuditPhase, AuditSubject,
        AuthorityKind as AuditAuthorityKind, EvidenceAuditEvent, EvidenceAuditLog,
        ResponseProtection,
    },
    auth::{AuthenticatedContext, AuthenticationClaimsConfig, AuthenticationError, Authenticator},
    bundle::DeploymentInputs,
    config::{AssuranceProfile, ResponseFormat, MAXIMUM_HOLDER_BOUND_BATCH_SIZE},
    contracts::evidence_contract_accepts,
    local_verification::{
        prepare_local_relying_procedure, LocalRelyingProcedure, LocalRelyingProcedureInput,
        LocalResponseFormat, LOCAL_RELYING_PROCEDURE_INPUT_SCHEMA_V1,
    },
    model::{
        Evidence, EvidenceDefinitions, EvidenceRequest, EvidenceRequestBatch,
        EvidenceRequestBatchItem, EvidenceSelectorField, FlattenedJws, PublicValue,
        RequestedSelector, RequestedSubject, SdJwtVcBatchEnvelope, SelectorValue,
        UnsignedEvidenceEnvelope,
    },
    observability::{metrics_app, CORRELATION_HEADER, REQUEST_LOG_TARGET},
    pack_source::PackSourceError,
    problem::ProblemCode,
    runtime::{EvidenceRuntime, RuntimeAuthenticator, RuntimeInitializationError},
    server::{build_app, build_app_at_for_test, build_app_with_metrics, serve_listener_for_test},
    signing::EvidenceSigner,
    verifier::{
        verify_flattened_jws, verify_sd_jwt_vc, EvidenceVerificationPolicy,
        EvidenceVerificationPolicyDocument, ExpectedValueForm,
    },
    EVIDENCE_JWS_MEDIA_TYPE, EVIDENCE_REQUEST_BATCH_MEDIA_TYPE,
    EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE, EVIDENCE_SD_JWT_VC_MEDIA_TYPE,
    EVIDENCE_UNSIGNED_MEDIA_TYPE, SD_JWT_VC_BATCH_SCHEMA_V1,
};
use registry_evidence_verifier::model::{
    EvidenceRequestBatchResponse, EvidenceRequestBatchResponseItem,
};

#[path = "discovery_channel_tests.rs"]
mod discovery_channel_tests;
#[path = "evidence_source_tests.rs"]
mod evidence_source_tests;
mod external_authorization_tests;
#[path = "refusal_recording_tests.rs"]
mod refusal_recording_tests;
#[path = "../tests/support/shared_extract.rs"]
mod shared_extract;
#[path = "wallet_channel_tests.rs"]
mod wallet_channel_tests;

const AUTH_PRIVATE_JWK: &str = r#"{"kty":"EC","crv":"P-256","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU","alg":"ES256","kid":"acceptance-auth-key"}"#;
const EVIDENCE_KEY_ID: &str = "_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo";
const EVIDENCE_PRIVATE_JWK: &str = r#"{"kty":"EC","crv":"P-256","d":"MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4","x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4","y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU","alg":"ES256","kid":"_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo"}"#;
const TOKEN_ISSUER: &str = "https://identity.invalid";
const TOKEN_AUDIENCE: &str = "evidence-fixture";
const EVIDENCE_AUDIENCE: &str = "https://relying.invalid/procedure";
const AUTHORITY: &str = "statutory-caseworker-v1";
const BEARER: &str = "source-bearer-canary";
const BASIC_USER: &str = "source-user-canary";
const BASIC_PASSWORD: &str = "source-password-canary";
const PARENT_REFERENCE: &str = "synthetic-parent-reference-001";
const NON_PARENT_REFERENCE: &str = "synthetic-non-parent-reference-003";
const LOG_TOKEN_CANARY: &str = "operational-log-token-canary";
const LOG_SELECTOR_CANARY: &str = "operational-log-selector-canary";
const REGISTRY_LOOKUP_PROBLEM_TYPE: &str =
    "https://source.invalid/problems/registry-lookup-unresolved";
const REGISTRY_LOOKUP_PROBLEM_CODE: &str = "registry.lookup-unresolved";

pub(crate) struct AcceptanceRuntime {
    _temporary: TempDir,
    bundle_root: PathBuf,
    runtime_path: PathBuf,
    pub(crate) runtime: Arc<EvidenceRuntime>,
    server: MockServer,
    pub(crate) audit_path: PathBuf,
}

struct PreparedAcceptance {
    temporary: TempDir,
    bundle_root: PathBuf,
    runtime_path: PathBuf,
    server: MockServer,
    audit_path: PathBuf,
}

/// A prepared bundle and runtime file with no opinion about what serves the
/// configured source origin.
struct PreparedFixture {
    temporary: TempDir,
    bundle_root: PathBuf,
    runtime_path: PathBuf,
    audit_path: PathBuf,
}

mod mapped_projection_tests;
use mapped_projection_tests as mapped_projection;

#[derive(Clone, Copy)]
enum AcceptancePackVariant {
    AccessAttribution,
    Base,
    MappedProjection(mapped_projection::Review),
    ExactRegistry,
    ExtraFact,
    InputsPattern,
    MalformedLookupResult,
    PathBound,
    SearchThenFetch,
    SearchThenFetchOAuth,
    SearchThenFetchMissingProperty,
    SelectorSubset,
    SignedEvidence,
    FetchSet,
    FetchSetWide,
    Sqlite,
}

struct SignedEvidenceFixture<'a> {
    protocol_config: &'a [u8],
    token_endpoint: &'a str,
    authenticated: bool,
    terminal_finally_precedence: bool,
}

struct FailOnceAfterSelfTestSigner {
    delegate: LocalJwkSigner,
    calls: AtomicUsize,
}

struct UnavailableReadinessSigner {
    delegate: LocalJwkSigner,
}

struct OversizedAfterSelfTestSigner {
    delegate: LocalJwkSigner,
    calls: AtomicUsize,
}

/// A provider whose startup proof is immediate and whose serving signatures
/// cross a deliberately short acquisition deadline.
struct DelayedAfterSelfTestSigner {
    delegate: LocalJwkSigner,
    calls: AtomicUsize,
    delay: Duration,
}

struct SlowDisclosureSink {
    bytes: Arc<Mutex<Vec<u8>>>,
    release_started: Arc<Mutex<Option<Instant>>>,
    delay: Duration,
}

impl io::Write for SlowDisclosureSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        const RELEASE_PHASE: &[u8] = b"\"phase\":\"disclosure-release\"";
        if buf
            .windows(RELEASE_PHASE.len())
            .any(|window| window == RELEASE_PHASE)
        {
            *self
                .release_started
                .lock()
                .map_err(|_| io::Error::other("release-start lock poisoned"))? =
                Some(Instant::now());
            std::thread::sleep(self.delay);
        }
        self.bytes
            .lock()
            .map_err(|_| io::Error::other("captured-audit lock poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct CountingAuthenticator {
    delegate: Authenticator,
    authenticate_calls: Arc<AtomicUsize>,
}

/// Start the real Evidence HTTP router over TCP for one operator-driven curl,
/// then verify the returned JWS and durable audit before completing.
///
/// This intentionally uses the deterministic acceptance source and a static
/// test JWKS. Live provider credentials are neither needed nor read here.
///
/// Run it from the repository root, then send the curl commands it prints from
/// a second terminal:
///
/// ```text
/// cargo test --locked -p registry-evidence \
///   first_curl_exercises_and_verifies_the_evidence_server -- --ignored --nocapture
/// ```
///
/// The harness writes `request.json` and `session.env` (only the short-lived
/// synthetic bearer token) to the ignored, owner-only
/// `products/evidence/.first-curl/`. It then waits up to three minutes each for
/// `definitions.json` (a GET of `/v1/evidence-definitions`) and `response.json`
/// (a POST of `request.json` to `/v1/evidence` with
/// `Accept: application/jose+json`). An optional unsigned leg, saved as
/// `response-unsigned.json` with
/// `Accept: application/vnd.registrystack.evidence-unsigned+json`, must run
/// before the signed POST because the harness stops once that one verifies.
#[tokio::test]
#[ignore = "operator-driven local curl checkpoint"]
async fn first_curl_exercises_and_verifies_the_evidence_server() {
    let fixture = acceptance_runtime().await;
    // The documented optional unsigned curl may run before the signed one, so
    // the deterministic source accepts one or two identical lookups.
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .and(header("accept", "application/json"))
        .and(header("authorization", format!("Bearer {BEARER}").as_str()))
        .and(body_json(json!({
            "lookup": {
                "given_name": "Amina",
                "family_name": "Diallo",
                "birth_date": "2000-01-01"
            },
            "fields": ["date_of_birth"],
            "limit": 2
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "date_of_birth": "2000-01-01"
        })))
        .expect(1..=2)
        .mount(&fixture.server)
        .await;

    let request = adult_request();
    let token = access_token(Some(parent_grant_claims()));
    let state_root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence/.first-curl");
    fs::create_dir_all(&state_root).expect("first-curl state directory is created");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700))
            .expect("first-curl state directory is owner-only");
    }
    let definitions_path = state_root.join("definitions.json");
    let response_path = state_root.join("response.json");
    let unsigned_path = state_root.join("response-unsigned.json");
    for stale in [&definitions_path, &response_path, &unsigned_path] {
        match fs::remove_file(stale) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("stale first-curl output could not be removed: {error}"),
        }
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:18080")
        .await
        .expect("first-curl listener binds on 127.0.0.1:18080");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    write_secret(
        &state_root,
        "request.json",
        &serde_json::to_string_pretty(&request).expect("request serializes"),
    );
    write_secret(
        &state_root,
        "session.env",
        &format!("EVIDENCE_ACCESS_TOKEN={token}\n"),
    );

    let state = "products/evidence/.first-curl";
    println!(
        "Evidence first-curl server is ready at http://{address}. The ignored session.env contains only the short-lived synthetic bearer token. From the repository root in a second terminal, run each step within three minutes:"
    );
    println!("  set -a; . {state}/session.env; set +a");
    println!(
        "  curl --fail-with-body --header \"Authorization: Bearer ${{EVIDENCE_ACCESS_TOKEN}}\" --header 'Accept: application/json' --output {state}/definitions.json http://{address}/v1/evidence-definitions"
    );
    println!(
        "  curl --fail-with-body --request POST --header \"Authorization: Bearer ${{EVIDENCE_ACCESS_TOKEN}}\" --header 'Content-Type: application/json' --header 'Accept: application/jose+json' --data-binary @{state}/request.json --output {state}/response.json http://{address}/v1/evidence"
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let runtime = Arc::clone(&fixture.runtime);
    let server = tokio::spawn(async move {
        serve_listener_for_test(runtime, listener, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let definitions = tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            if let Ok(bytes) = fs::read(&definitions_path) {
                if let Ok(definitions) = serde_json::from_slice::<EvidenceDefinitions>(&bytes) {
                    break definitions;
                }
                if let Ok(problem) = serde_json::from_slice::<Value>(&bytes) {
                    if let Some(code) = problem.get("code").and_then(Value::as_str) {
                        panic!("Evidence discovery returned the safe problem code {code}");
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("curl discovery response arrives within three minutes");
    assert_eq!(definitions.definitions.len(), 4);
    // Discovery publishes the revision an assertion for that one requirement
    // will carry, so a relying party pins per requirement and the four
    // coequal requirements do not share one deployment-wide value.
    for definition in &definitions.definitions {
        assert_eq!(
            Some(definition.configuration_revision.as_str()),
            fixture
                .runtime
                .bundle()
                .configuration_revision(&definition.requirement)
        );
    }
    let published_revisions: BTreeSet<&str> = definitions
        .definitions
        .iter()
        .map(|definition| definition.configuration_revision.as_str())
        .collect();
    assert_eq!(published_revisions.len(), 4);
    let serialized_definitions =
        serde_json::to_string(&definitions).expect("discovery response serializes");
    for prohibited in [
        "fixture-agency",
        "statutory-caseworker-v1",
        "source-a",
        "adapters/",
        "derivations/",
        "codelists/",
        "valueClaims",
        "requesterTags",
        "authorityProfiles",
        "constraints",
        "secret:",
    ] {
        assert!(!serialized_definitions.contains(prohibited));
    }

    let serialized = tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            if let Ok(bytes) = fs::read(&response_path) {
                if serde_json::from_slice::<FlattenedJws>(&bytes).is_ok() {
                    break bytes;
                }
                if let Ok(problem) = serde_json::from_slice::<Value>(&bytes) {
                    if let Some(code) = problem.get("code").and_then(Value::as_str) {
                        panic!("Evidence returned the safe problem code {code}");
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("curl response arrives within three minutes");

    let evidence = verify_flattened_jws(
        &serialized,
        fixture.runtime.jwks(),
        &verification_policy(&fixture.runtime, &request, &serialized),
    )
    .expect("curl response JWS verifies against the running Evidence JWKS");
    assert_eq!(
        evidence.supported_values[0].value,
        PublicValue::Boolean(true)
    );
    assert_minimized_payload(&serialized);

    shutdown_tx
        .send(())
        .expect("first-curl server is still running");
    server
        .await
        .expect("first-curl server task joins")
        .expect("first-curl server stops cleanly");

    // The optional unsigned leg, when the operator ran it, produced its own
    // self-identifying envelope and its own pair of durable audit events.
    let unsigned_leg_ran = match fs::read(&unsigned_path) {
        Ok(bytes) => {
            let envelope: UnsignedEvidenceEnvelope = serde_json::from_slice(&bytes)
                .expect("unsigned first-curl output parses as the closed envelope");
            assert_eq!(
                envelope.evidence.request_nonce.as_deref(),
                Some(request.request_nonce.as_str())
            );
            assert!(
                verify_flattened_jws(
                    &bytes,
                    fixture.runtime.jwks(),
                    &verification_policy(&fixture.runtime, &request, &serialized),
                )
                .is_err(),
                "the strict JWS verifier must reject the unsigned envelope"
            );
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => panic!("unsigned first-curl output could not be read: {error}"),
    };
    let audit = fs::read_to_string(&fixture.audit_path).expect("first-curl audit is readable");
    let expected_audit_lines = if unsigned_leg_ran { 4 } else { 2 };
    assert_eq!(audit.lines().count(), expected_audit_lines);
    assert!(!audit.contains(&request.request_nonce));
    if unsigned_leg_ran {
        println!(
            "PASS: authenticated discovery listed four safe request shapes, Evidence returned HTTP 200 in both formats, the JWS verified, the unsigned envelope was self-identifying and rejected by the JWS verifier, adult-status was true, minimization held, and all four audit events were durable."
        );
    } else {
        println!(
            "PASS: authenticated discovery listed four safe request shapes, Evidence returned HTTP 200, its JWS verified, adult-status was true, minimization held, and both audit events were durable."
        );
    }
}

#[async_trait]
impl SigningProvider for UnavailableReadinessSigner {
    fn algorithm(&self) -> SigningAlgorithm {
        self.delegate.algorithm()
    }

    fn key_id(&self) -> &str {
        self.delegate.key_id()
    }

    fn public_jwk(&self) -> PublicJwk {
        self.delegate.public_jwk()
    }

    fn readiness(&self) -> KeyReadiness {
        KeyReadiness::NotReady
    }

    async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SigningError> {
        self.delegate.sign(payload).await
    }
}

#[async_trait]
impl RuntimeAuthenticator for CountingAuthenticator {
    async fn authenticate(
        &self,
        access_token: &str,
    ) -> Result<AuthenticatedContext, AuthenticationError> {
        self.authenticate_calls.fetch_add(1, Ordering::AcqRel);
        self.delegate.authenticate(access_token).await
    }

    async fn probe_key_source(&self) {
        self.delegate.probe_key_source().await;
    }

    async fn announce_key_source(&self) {
        self.delegate.announce_key_source().await;
    }

    async fn key_source_ready(&self) -> bool {
        true
    }
}

#[async_trait]
impl SigningProvider for FailOnceAfterSelfTestSigner {
    fn algorithm(&self) -> SigningAlgorithm {
        self.delegate.algorithm()
    }

    fn key_id(&self) -> &str {
        self.delegate.key_id()
    }

    fn public_jwk(&self) -> PublicJwk {
        self.delegate.public_jwk()
    }

    fn readiness(&self) -> KeyReadiness {
        if self.calls.load(Ordering::Acquire) == 2 {
            KeyReadiness::NotReady
        } else {
            KeyReadiness::Ready
        }
    }

    async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SigningError> {
        match self.calls.fetch_add(1, Ordering::AcqRel) {
            0 => self.delegate.sign(payload).await,
            1 => Err(SigningError::external("synthetic unavailable signer")),
            _ => self.delegate.sign(payload).await,
        }
    }
}

#[async_trait]
impl SigningProvider for OversizedAfterSelfTestSigner {
    fn algorithm(&self) -> SigningAlgorithm {
        self.delegate.algorithm()
    }

    fn key_id(&self) -> &str {
        self.delegate.key_id()
    }

    fn public_jwk(&self) -> PublicJwk {
        self.delegate.public_jwk()
    }

    fn readiness(&self) -> KeyReadiness {
        KeyReadiness::Ready
    }

    async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SigningError> {
        if self.calls.fetch_add(1, Ordering::AcqRel) == 0 {
            self.delegate.sign(payload).await
        } else {
            Ok(vec![0x5a; 80 * 1024])
        }
    }
}

#[async_trait]
impl SigningProvider for DelayedAfterSelfTestSigner {
    fn algorithm(&self) -> SigningAlgorithm {
        self.delegate.algorithm()
    }

    fn key_id(&self) -> &str {
        self.delegate.key_id()
    }

    fn public_jwk(&self) -> PublicJwk {
        self.delegate.public_jwk()
    }

    fn readiness(&self) -> KeyReadiness {
        KeyReadiness::Ready
    }

    async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SigningError> {
        if self.calls.fetch_add(1, Ordering::AcqRel) != 0 {
            tokio::time::sleep(self.delay).await;
        }
        self.delegate.sign(payload).await
    }
}

/// A signer that refuses one nominated signature and serves every other, so a
/// test can fail a batch on a member the loop reached only after signing an
/// earlier one. Call index zero is the startup self-test.
struct FailOnNthSignatureSigner {
    delegate: LocalJwkSigner,
    calls: AtomicUsize,
    fail_at: usize,
}

#[async_trait]
impl SigningProvider for FailOnNthSignatureSigner {
    fn algorithm(&self) -> SigningAlgorithm {
        self.delegate.algorithm()
    }

    fn key_id(&self) -> &str {
        self.delegate.key_id()
    }

    fn public_jwk(&self) -> PublicJwk {
        self.delegate.public_jwk()
    }

    fn readiness(&self) -> KeyReadiness {
        KeyReadiness::Ready
    }

    async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SigningError> {
        if self.calls.fetch_add(1, Ordering::AcqRel) == self.fail_at {
            return Err(SigningError::external("synthetic member signing failure"));
        }
        self.delegate.sign(payload).await
    }
}

#[tokio::test]
async fn indeterminate_source_outage_has_no_retry_after_and_does_not_change_readiness() {
    let fixture = acceptance_runtime().await;
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&fixture.server)
        .await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let response = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .json(&adult_request())
        .await;
    assert_eq!(response.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.json::<Value>()["code"], "source.unavailable");
    assert!(response.maybe_header("retry-after").is_none());
    http.get("/ready").await.assert_status_ok();
    assert_eq!(
        fixture.server.received_requests().await.unwrap().len(),
        1,
        "readiness checks its own dependencies without probing the source-data endpoint"
    );
}

#[tokio::test]
async fn real_router_serves_all_definitions_concurrently_without_crossing_boundaries() {
    let fixture = acceptance_runtime().await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));

    let health = http.get("/health").await;
    health.assert_status_ok();
    assert_eq!(health.json::<Value>(), json!({"status": "ok"}));
    let ready = http.get("/ready").await;
    ready.assert_status_ok();
    let ready_body = ready.json::<Value>();
    assert_eq!(ready_body["status"], "ready");
    assert_eq!(ready_body["posture"], "development");
    assert!(ready_body["developmentSettings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|setting| {
            setting["code"] == "evidence.posture.local-assurance"
                && setting["pointer"] == "/assuranceProfile"
        }));
    assert_eq!(ready.header("Registry-Posture"), "development");
    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    let jwks = http.get("/.well-known/evidence/jwks.json").await;
    jwks.assert_status_ok();
    assert_eq!(jwks.header("content-type"), "application/jwk-set+json");
    assert_eq!(jwks.header("cache-control"), "public, max-age=600");
    let jwks_etag = jwks.header("etag");
    assert_eq!(
        jwks.json::<crate::model::JwksDocument>(),
        *fixture.runtime.jwks()
    );
    let not_modified = http
        .get("/.well-known/evidence/jwks.json")
        .add_header("if-none-match", jwks_etag)
        .await;
    assert_eq!(not_modified.status_code(), StatusCode::NOT_MODIFIED);
    assert_eq!(not_modified.header("cache-control"), "public, max-age=600");

    let protected_resource = http.get("/.well-known/oauth-protected-resource").await;
    protected_resource.assert_status_ok();
    assert_eq!(
        protected_resource.json::<Value>(),
        json!({
            "resource": fixture.runtime.bundle().config.service.public_origin,
            "authorization_servers": [fixture.runtime.bundle().config.authentication.oidc.issuers.iter().next().unwrap().1.issuer()],
            "jwks_uri": format!(
                "{}{}",
                fixture.runtime.bundle().config.service.public_origin,
                fixture.runtime.bundle().config.signing.jwks_path
            ),
            "bearer_methods_supported": ["header"]
        })
    );
    assert_eq!(
        protected_resource.header("cache-control"),
        "public, max-age=600"
    );

    let standard_token = access_token(None);
    let parent_token = access_token(Some(parent_grant_claims()));
    let missing_credential = http.get("/v1/evidence-definitions").await;
    missing_credential.assert_status_unauthorized();
    assert_eq!(
        missing_credential.header("www-authenticate"),
        format!(
            "Bearer realm=\"registry-evidence\", resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            fixture.runtime.bundle().config.service.public_origin
        )
    );
    let standard_discovery = http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {standard_token}"))
        .await;
    standard_discovery.assert_status_ok();
    assert_eq!(
        standard_discovery.header("content-type"),
        "application/json"
    );
    let standard_definitions = standard_discovery.json::<EvidenceDefinitions>();
    assert_eq!(standard_definitions.definitions.len(), 3);
    for definition in &standard_definitions.definitions {
        assert_eq!(
            Some(definition.configuration_revision.as_str()),
            fixture
                .runtime
                .bundle()
                .configuration_revision(&definition.requirement)
        );
    }
    assert!(standard_definitions
        .definitions
        .iter()
        .all(|definition| !definition.requirement.contains("legal-parent")));

    let parent_discovery = http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {parent_token}"))
        .await;
    parent_discovery.assert_status_ok();
    let parent_definitions = parent_discovery.json::<EvidenceDefinitions>();
    assert_eq!(parent_definitions.definitions.len(), 1);
    let adult_definition = standard_definitions
        .definitions
        .iter()
        .find(|definition| definition.requirement.ends_with(":adult-status:v1"))
        .expect("authorized adult definition is discoverable");
    assert_eq!(adult_definition.handle, "adult-status");
    assert_eq!(
        adult_definition.response_formats,
        [ResponseFormat::SignedJws, ResponseFormat::UnsignedJson]
    );
    assert_eq!(adult_definition.concepts.len(), 1);
    assert_eq!(adult_definition.concepts[0].handle, "is_adult");
    assert!(adult_definition.concepts[0].required);
    assert!(adult_definition.subjects[0].selector.fields.iter().any(
        |field| matches!(field, EvidenceSelectorField::Date { name } if name == "birth_date")
    ));
    let parent_definition = parent_definitions
        .definitions
        .iter()
        .find(|definition| {
            definition
                .requirement
                .ends_with(":legal-parent-relationship:v1")
        })
        .expect("grant-backed relationship definition is discoverable");
    assert_eq!(
        parent_definition.subjects[1].selector.value_origin,
        "authenticated-grant"
    );
    let serialized_discovery =
        serde_json::to_string(&parent_definitions).expect("discovery serializes");
    for prohibited in [
        "fixture-agency",
        "statutory-caseworker-v1",
        "source-a",
        "adapters/",
        "derivations/",
        "codelists/",
        "secret:",
    ] {
        assert!(
            !serialized_discovery.contains(prohibited),
            "discovery exposed protected deployment material"
        );
    }
    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    assert!(
        fs::read_to_string(&fixture.audit_path)
            .expect("audit is readable")
            .is_empty(),
        "metadata discovery must not create evidence-data audit records"
    );

    mount_success_sources(&fixture.server, false).await;
    let adult_request = adult_request();
    let residence_request = residence_request();
    let licence_request = licence_request();
    let parent_request = parent_request();

    let adult = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {standard_token}"))
        .json(&adult_request);
    let residence = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {standard_token}"))
        .json(&residence_request);
    let licence = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {standard_token}"))
        .json(&licence_request);
    let parent = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {parent_token}"))
        .json(&parent_request);
    let (adult, residence, licence, parent) = tokio::join!(adult, residence, licence, parent);

    for (response, request, expected_concept, expected_value, expected_roles) in [
        (
            adult,
            &adult_request,
            "urn:example:fixture:concept:adult-status",
            PublicValue::Boolean(true),
            vec!["subject"],
        ),
        (
            residence,
            &residence_request,
            "urn:example:fixture:concept:residence-region",
            PublicValue::String("REGION-NORTH".to_owned()),
            vec!["subject"],
        ),
        (
            licence,
            &licence_request,
            "urn:example:fixture:concept:licence-active",
            PublicValue::Boolean(true),
            vec!["subject"],
        ),
        (
            parent,
            &parent_request,
            "urn:example:fixture:concept:legal-parent-relationship-confirmed",
            PublicValue::Boolean(false),
            vec!["child", "candidate-parent"],
        ),
    ] {
        response.assert_status_ok();
        assert_eq!(response.header("content-type"), "application/jose+json");
        let jws = response.json::<FlattenedJws>();
        let serialized = serde_json::to_vec(&jws).expect("router JWS serializes");
        let evidence = verify_flattened_jws(
            &serialized,
            fixture.runtime.jwks(),
            &verification_policy(&fixture.runtime, request, &serialized),
        )
        .expect("router response verifies");
        assert_eq!(
            evidence
                .subjects
                .iter()
                .map(|subject| subject.role.as_str())
                .collect::<Vec<_>>(),
            expected_roles
        );
        assert!(evidence.supported_values.iter().any(|value| {
            value.provides_value_for == expected_concept && value.value == expected_value
        }));
        assert_minimized_payload(&serialized);
    }

    let audit = fs::read_to_string(&fixture.audit_path).expect("durable audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 4);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 4);
    for canary in privacy_canaries() {
        assert!(!audit.contains(canary));
    }
}

/// The boundary carries W3C trace context on every response while retaining a
/// separately minted operation for audit and operational logs.
#[tokio::test]
async fn trace_transport_carries_safe_response_correlation_without_replacing_operation_identity() {
    let fixture = acceptance_runtime().await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));

    let traceparent = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";
    let health = http
        .get("/health")
        .add_header("traceparent", traceparent)
        .await;
    health.assert_status_ok();
    let first = correlation_id(&health);
    assert!(first
        .as_str()
        .expect("traceparent is text")
        .starts_with("00-0123456789abcdef0123456789abcdef-"));

    // A rejected request reports one identifier, not one per error site.
    let denied = http.get("/v1/evidence-definitions").await;
    assert_eq!(denied.status_code(), axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(
        &correlation_id(&denied)
            .as_str()
            .expect("traceparent is text")[3..35],
        denied.json::<Value>()["traceId"]
            .as_str()
            .expect("trace ID is text")
    );

    // An unrouted request correlates on the same terms.
    let unknown = http.get("/absent").await;
    assert_eq!(unknown.status_code(), axum::http::StatusCode::NOT_FOUND);
    assert_eq!(
        unknown.json::<Value>()["code"],
        ProblemCode::ResourceNotFound.code()
    );

    // Identifiers are request-scoped, never process-scoped.
    let second = http.get("/health").await;
    assert_ne!(first, correlation_id(&second));
}

/// Section 12 fixes exactly what an operational record may contain. Anything
/// outside that set is a disclosure the record has never been reviewed for, so
/// the field set is asserted whole rather than field by field.
#[test]
fn operational_logs_carry_only_the_reviewed_fields_and_disclose_no_value() {
    let emitted = capture_evidence_logs(|| async {
        let fixture = acceptance_runtime().await;
        let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));

        http.get("/health").await.assert_status_ok();

        // The body parses and its selector values are held in memory before
        // authentication rejects the request, so this exercises the disclosure
        // path rather than an early parse failure.
        let rejected = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {LOG_TOKEN_CANARY}"))
            .json(&request(
                "urn:example:fixture:requirement:adult-status:v1",
                "fixture-eligibility",
                vec![requested_subject(
                    "subject",
                    "person-demographics-v1",
                    Some([
                        ("given_name", LOG_SELECTOR_CANARY),
                        ("family_name", "Diallo"),
                        ("birth_date", "2000-01-01"),
                    ]),
                )],
            ))
            .await;
        assert_eq!(
            rejected.status_code(),
            axum::http::StatusCode::UNAUTHORIZED,
            "the canary token is not a verifiable access token"
        );
    });

    let served: Vec<&Value> = emitted
        .iter()
        .filter(|record| record["target"] == json!(REQUEST_LOG_TARGET))
        .collect();
    assert_eq!(served.len(), 2, "one operational record per served request");

    for record in &served {
        let fields = record["fields"]
            .as_object()
            .expect("an operational record carries fields");
        assert_eq!(
            fields.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "message",
                "route",
                "operation",
                "trace_id",
                "duration_ms",
                "status",
                "error",
                "category"
            ])
        );
        assert!(fields["duration_ms"].is_u64());
        assert!(!fields["operation"]
            .as_str()
            .expect("the operation identifier is a string")
            .is_empty());
    }

    // The route template, never the requested path, and a status category
    // rather than a code.
    assert_eq!(served[0]["fields"]["route"], json!("/health"));
    assert_eq!(served[0]["fields"]["status"], json!("success"));
    assert_eq!(served[0]["fields"]["error"], json!("none"));
    // A successful request raises no runtime failure, so it logs the fixed
    // placeholder rather than omitting the field.
    assert_eq!(served[0]["fields"]["category"], json!("none"));
    assert_eq!(served[1]["fields"]["route"], json!("/v1/evidence"));
    assert_eq!(served[1]["fields"]["status"], json!("client-error"));
    assert_eq!(
        served[1]["fields"]["error"],
        json!("auth.invalid-credential")
    );
    // The runtime's internal classification for this rejection, distinct from
    // (and narrower than) the public problem code above.
    assert_eq!(served[1]["fields"]["category"], json!("authentication"));

    // No token, selector value, purpose, or requirement identity reaches an
    // operational record this crate emits.
    let raw = serde_json::to_string(&emitted).expect("captured records serialize");
    for canary in [
        LOG_TOKEN_CANARY,
        LOG_SELECTOR_CANARY,
        "Diallo",
        "2000-01-01",
        "fixture-eligibility",
        "adult-status",
    ] {
        assert!(
            !raw.contains(canary),
            "an operational log disclosed {canary}"
        );
    }
}

/// The runtime computes a safe internal failure category for every failure;
/// the observation layer must not let the HTTP boundary discard it before a
/// served request is logged. A no-matching-record outcome and an ambiguous
/// outcome are two different unresolved classes that `runtime.rs` deliberately
/// collapses onto one category so the public contract carries no existence
/// oracle (security invariant V1-I16); this proves that collapse holds at the
/// log boundary too, not only at the `RuntimeFailure` type boundary.
#[test]
fn operational_logs_carry_the_runtime_failure_category_and_still_collapse_unresolved_classes() {
    let emitted = capture_evidence_logs(|| async {
        let fixture = acceptance_runtime().await;
        let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
        let parent_token = access_token(Some(parent_grant_claims()));

        for response in [
            json!({"total": 0, "records": []}),
            json!({"total": 2, "records": [{}, {}]}),
        ] {
            mount_parent_source(&fixture.server, response).await;
            let failed = http
                .post("/v1/evidence")
                .add_header("authorization", format!("Bearer {parent_token}"))
                .json(&parent_request())
                .await;
            assert_eq!(
                failed.status_code(),
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                "an unresolved record is publicly reported as unavailable evidence"
            );
            fixture.server.reset().await;
        }
    });

    let served: Vec<&Value> = emitted
        .iter()
        .filter(|record| record["target"] == json!(REQUEST_LOG_TARGET))
        .collect();
    assert_eq!(served.len(), 2, "one operational record per served request");
    for record in &served {
        assert_eq!(record["fields"]["error"], json!("evidence.unavailable"));
        assert_eq!(record["fields"]["category"], json!("evidence-unavailable"));
    }
    // A no-match failure and an ambiguous-match failure log the identical
    // category: the log record does not become a way to tell them apart.
    assert_eq!(
        served[0]["fields"]["category"],
        served[1]["fields"]["category"]
    );
}

/// The operator log records emitted at the source boundary with `message`.
fn source_records<'a>(emitted: &'a [Value], message: &str) -> Vec<&'a Value> {
    emitted
        .iter()
        .filter(|record| {
            record["target"] == json!("registry_evidence::source")
                && record["fields"]["message"] == json!(message)
        })
        .collect()
}

fn governed_pack_result_contract_violation(runtime: &EvidenceRuntime, source_id: &str) -> String {
    let source = runtime
        .bundle()
        .config
        .sources
        .get(source_id)
        .expect("the governed source is configured");
    format!(
        "pack {}@{}; route {}; artifact {}/pack.yaml; result contract violated",
        source.pack.id.as_str(),
        source.pack.version,
        source.route.as_str(),
        source.pack.artifact_prefix.as_str()
    )
}

const UNDECLARED_NOT_FOUND: &str = "source answered 404 with an undeclared shape";
const PROJECTION_DRIFT: &str = "the source response does not match its declared projection";

fn registry_lookup_problem_body(code: &str, detail: &str, trace_id: &str) -> String {
    serde_json::to_string(&json!({
        "type": REGISTRY_LOOKUP_PROBLEM_TYPE,
        "title": "Registry lookup unresolved",
        "status": 404,
        "detail": detail,
        "code": code,
        "traceId": trace_id
    }))
    .expect("the synthetic lookup problem serializes")
}

/// A 404 whose shape the operator never declared stays `source.unavailable`
/// for the caller: a distinct code would reveal subject absence the operator
/// never chose to disclose. The operator log is where the cause is named, by
/// source identifier and a closed reason, and nothing from the response body,
/// the request, or the subject reaches it.
#[test]
fn an_undeclared_source_404_stays_source_unavailable_and_logs_a_value_free_cause() {
    const BODY_CANARY: &str = "undeclared-not-found-body-canary";
    let emitted = capture_evidence_logs(|| async {
        let fixture = acceptance_runtime().await;
        let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
        let parent_token = access_token(Some(parent_grant_claims()));
        Mock::given(method("POST"))
            .and(path("/v1/child-relationships"))
            .respond_with(ResponseTemplate::new(404).set_body_raw(
                format!(r#"{{"status":404,"detail":"{BODY_CANARY}"}}"#),
                "application/problem+json",
            ))
            .expect(1)
            .mount(&fixture.server)
            .await;
        let failed = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {parent_token}"))
            .json(&parent_request())
            .await;
        assert_eq!(
            failed.status_code(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(failed.json::<Value>()["code"], "source.unavailable");
    });

    let causes = source_records(&emitted, UNDECLARED_NOT_FOUND);
    assert_eq!(causes.len(), 1, "one cause per undeclared 404: {emitted:?}");
    assert_eq!(causes[0]["level"], json!("WARN"));
    let fields = causes[0]["fields"]
        .as_object()
        .expect("the cause carries fields");
    assert_eq!(
        fields.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from(["message", "source", "unresolved_problem", "suppressed"])
    );
    assert_eq!(fields["source"], json!("source-d"));
    assert_eq!(fields["unresolved_problem"], json!("not declared"));
    assert_eq!(fields["suppressed"], json!(0));

    // The served request keeps its reviewed category; the cause is extra
    // operator material beside it, not a new caller-visible distinction.
    let served: Vec<&Value> = emitted
        .iter()
        .filter(|record| record["target"] == json!(REQUEST_LOG_TARGET))
        .collect();
    assert_eq!(served.len(), 1);
    assert_eq!(served[0]["fields"]["error"], json!("source.unavailable"));
    assert_eq!(served[0]["fields"]["category"], json!("source-status"));

    let raw = serde_json::to_string(&emitted).expect("captured records serialize");
    for canary in privacy_canaries().iter().chain([&BODY_CANARY]) {
        assert!(!raw.contains(canary), "an operator log disclosed {canary}");
    }
}

/// A source that declares the exact unresolved Problem writes no warning for
/// that ordinary data-free outcome. A 404 outside the declared tuple remains
/// a dependency failure and reports only the governed source and the closed
/// `not matched` reason, never fields from the provider response.
#[test]
fn a_declared_unresolved_problem_logs_a_cause_only_when_a_404_does_not_match_it() {
    const DETAIL_CANARY: &str = "mismatched-registry-problem-detail-canary";
    const TRACE_CANARY: &str = "mismatched-registry-problem-trace-canary";
    let emitted = capture_evidence_logs(|| async {
        let server = MockServer::start().await;
        let prepared = prepare_fixture_with_pack_variant(
            "subject-binding-secret-canary-32-bytes-minimum",
            &server.uri(),
            &FixtureCeilings::deployment_defaults(),
            AcceptancePackVariant::ExactRegistry,
            |_| {},
        );
        let runtime = Arc::new(
            EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
                .await
                .expect("the declared unresolved runtime initializes"),
        );

        Mock::given(method("POST"))
            .and(path(
                "/v2/resources/residence-record/lookups/by-record-reference",
            ))
            .respond_with(ResponseTemplate::new(404).set_body_raw(
                registry_lookup_problem_body(
                    REGISTRY_LOOKUP_PROBLEM_CODE,
                    "an ordinary unresolved outcome",
                    "ordinary-registry-problem-trace",
                ),
                "application/problem+json",
            ))
            .expect(1)
            .mount(&server)
            .await;
        let declared = runtime
            .evaluate(
                "operation-declared-registry-problem",
                &access_token(None),
                &residence_request(),
            )
            .await
            .expect_err("the exact declared Problem releases no Evidence");
        assert_eq!(declared.problem(), ProblemCode::EvidenceNotAvailable);
        server.reset().await;

        Mock::given(method("POST"))
            .and(path(
                "/v2/resources/residence-record/lookups/by-record-reference",
            ))
            .respond_with(ResponseTemplate::new(404).set_body_raw(
                registry_lookup_problem_body(
                    "registry.different-outcome",
                    DETAIL_CANARY,
                    TRACE_CANARY,
                ),
                "application/problem+json",
            ))
            .expect(1)
            .mount(&server)
            .await;
        let mismatched = runtime
            .evaluate(
                "operation-mismatched-registry-problem",
                &access_token(None),
                &residence_request(),
            )
            .await
            .expect_err("a mismatched 404 remains a dependency failure");
        assert_eq!(mismatched.problem(), ProblemCode::DependencyUnavailable);
    });

    let causes = source_records(&emitted, UNDECLARED_NOT_FOUND);
    assert_eq!(
        causes.len(),
        1,
        "only the mismatched declared Problem writes a warning: {emitted:?}"
    );
    let fields = causes[0]["fields"]
        .as_object()
        .expect("the cause carries fields");
    assert_eq!(
        fields.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from(["message", "source", "unresolved_problem", "suppressed"])
    );
    assert_eq!(fields["source"], json!("source-b"));
    assert_eq!(fields["unresolved_problem"], json!("not matched"));
    assert_eq!(fields["suppressed"], json!(0));

    let raw = serde_json::to_string(&emitted).expect("captured records serialize");
    for canary in privacy_canaries()
        .iter()
        .chain([&DETAIL_CANARY, &TRACE_CANARY])
    {
        assert!(!raw.contains(canary), "an operator log disclosed {canary}");
    }
}

/// A reviewed unresolved route result is an ordinary data-free outcome. A
/// response outside that closed result contract stays `source.unavailable`,
/// and neither path retains the private response body.
#[test]
fn a_reviewed_unresolved_result_and_protocol_failure_do_not_log_private_response_fields() {
    const TRACE_CANARY: &str = "mismatched-unresolved-trace-canary";
    let emitted = capture_evidence_logs(|| async {
        let server = MockServer::start().await;
        let origin = server.uri();
        let prepared = prepare_fixture_with_pack_variant(
            "subject-binding-secret-canary-32-bytes-minimum",
            &origin,
            &FixtureCeilings::deployment_defaults(),
            AcceptancePackVariant::SearchThenFetch,
            |_| {},
        );
        let runtime = Arc::new(
            EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
                .await
                .expect("declared unresolved runtime initializes"),
        );
        let http = TestServer::new(build_app(runtime));

        Mock::given(method("POST"))
            .and(path("/v1/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "lookup": "unresolved",
                "trace": TRACE_CANARY
            })))
            .expect(1)
            .mount(&server)
            .await;
        let declared = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {}", access_token(None)))
            .json(&adult_request())
            .await;
        assert_eq!(
            declared.status_code(),
            axum::http::StatusCode::UNPROCESSABLE_ENTITY
        );
        server.reset().await;

        Mock::given(method("POST"))
            .and(path("/v1/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "lookup": "outside-reviewed-contract",
                "trace": TRACE_CANARY
            })))
            .expect(1)
            .mount(&server)
            .await;
        let mismatched = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {}", access_token(None)))
            .json(&adult_request())
            .await;
        assert_eq!(
            mismatched.status_code(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(mismatched.json::<Value>()["code"], "source.unavailable");
    });

    let raw = serde_json::to_string(&emitted).expect("captured records serialize");
    for canary in privacy_canaries().iter().chain([&TRACE_CANARY]) {
        assert!(!raw.contains(canary), "an operator log disclosed {canary}");
    }
    assert!(raw.contains("source-protocol"));
}

/// A source that renames a declared member is diagnosed at the governed pack
/// result boundary. The warning names the exact pack, route, and captured
/// contract location at most once per interval per source, the counter records
/// every drifted response, and a valid superset response is not drift.
#[test]
fn a_renamed_source_member_warns_once_per_interval_and_counts_every_drifted_response() {
    const VALUE_CANARY: &str = "renamed-member-value-canary";
    let exposition = Arc::new(std::sync::Mutex::new(String::new()));
    let rendered = Arc::clone(&exposition);
    let expected_violation = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_violation = Arc::clone(&expected_violation);
    let emitted = capture_evidence_logs(|| async move {
        let fixture = acceptance_runtime().await;
        *captured_violation.lock().expect("expected violation lock") =
            governed_pack_result_contract_violation(&fixture.runtime, "source-d");
        let (app, metrics) = build_app_with_metrics(Arc::clone(&fixture.runtime));
        let http = TestServer::new(app);
        let parent_token = access_token(Some(parent_grant_claims()));

        let mut renamed = parent_source_response(vec!["synthetic-parent-reference-001"]);
        let record = renamed["records"][0]
            .as_object_mut()
            .expect("the record is an object");
        record.remove("parent_references");
        record.insert("parent_reference_ids".to_owned(), json!([VALUE_CANARY]));
        mount_parent_source_expecting(&fixture.server, renamed, 2).await;
        for _ in 0..2 {
            let failed = http
                .post("/v1/evidence")
                .add_header("authorization", format!("Bearer {parent_token}"))
                .json(&parent_request())
                .await;
            assert!(!failed.status_code().is_success());
        }
        fixture.server.reset().await;

        // More members than the projection selects, every declared one present.
        let mut superset = parent_source_response(vec!["synthetic-parent-reference-001"]);
        superset["records"][0]["undeclared_extra"] = json!(VALUE_CANARY);
        superset["page"] = json!(1);
        mount_parent_source(&fixture.server, superset).await;
        http.post("/v1/evidence")
            .add_header("authorization", format!("Bearer {parent_token}"))
            .json(&parent_request())
            .await;

        let scraped = TestServer::new(metrics_app(
            Arc::clone(&metrics),
            registry_platform_config::Posture::Development,
        ))
        .get("/metrics")
        .await;
        scraped.assert_status_ok();
        *rendered.lock().expect("exposition lock") = scraped.text();
    });

    let drift = source_records(&emitted, PROJECTION_DRIFT);
    assert_eq!(
        drift.len(),
        1,
        "one WARN per interval per source: {drift:?}"
    );
    assert_eq!(drift[0]["level"], json!("WARN"));
    let fields = drift[0]["fields"]
        .as_object()
        .expect("the WARN carries fields");
    assert_eq!(
        fields.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "message",
            "source",
            "violations",
            "total_violations",
            "suppressed"
        ])
    );
    assert_eq!(fields["source"], json!("source-d"));
    assert_eq!(
        fields["violations"],
        json!(expected_violation
            .lock()
            .expect("expected violation lock")
            .as_str())
    );
    assert_eq!(fields["total_violations"], json!(1));
    assert_eq!(fields["suppressed"], json!(0));

    let body = exposition.lock().expect("exposition lock").clone();
    assert!(body.contains("# TYPE evidence_source_shape_drift_total counter\n"));
    assert!(
        body.contains("\nevidence_source_shape_drift_total{source=\"source-d\"} 2\n"),
        "every drifted response is counted, and the superset response is not: {body}"
    );
    assert!(
        body.contains("\nevidence_source_shape_drift_total{source=\"source-a\"} 0\n"),
        "every governed source has a series from startup"
    );

    let raw = serde_json::to_string(&emitted).expect("captured records serialize") + body.as_str();
    for canary in privacy_canaries().iter().chain([
        &VALUE_CANARY,
        &"parent_reference_ids",
        &"undeclared_extra",
    ]) {
        assert!(
            !raw.contains(canary),
            "operator material disclosed {canary}"
        );
    }
}

/// A member whose JSON type changed is refused as a protocol failure. The WARN
/// identifies the governed pack result contract that rejected it, never the
/// value or undeclared member that arrived.
#[test]
fn a_retyped_source_member_warns_with_the_declared_pointer_and_no_value() {
    const VALUE_CANARY: &str = "retyped-member-value-canary";
    let expected_violation = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_violation = Arc::clone(&expected_violation);
    let emitted = capture_evidence_logs(|| async move {
        let fixture = acceptance_runtime().await;
        *captured_violation.lock().expect("expected violation lock") =
            governed_pack_result_contract_violation(&fixture.runtime, "source-d");
        let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
        let parent_token = access_token(Some(parent_grant_claims()));
        mount_parent_source(
            &fixture.server,
            json!({"total": 1, "records": {"retyped_member_key": VALUE_CANARY}}),
        )
        .await;
        let failed = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {parent_token}"))
            .json(&parent_request())
            .await;
        assert_eq!(
            failed.status_code(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(failed.json::<Value>()["code"], "source.unavailable");
    });

    let drift = source_records(&emitted, PROJECTION_DRIFT);
    assert_eq!(drift.len(), 1, "{emitted:?}");
    assert_eq!(drift[0]["fields"]["source"], json!("source-d"));
    assert_eq!(
        drift[0]["fields"]["violations"],
        json!(expected_violation
            .lock()
            .expect("expected violation lock")
            .as_str())
    );
    let raw = serde_json::to_string(&emitted).expect("captured records serialize");
    for canary in privacy_canaries()
        .iter()
        .chain([&VALUE_CANARY, &"retyped_member_key"])
    {
        assert!(!raw.contains(canary), "an operator log disclosed {canary}");
    }
}

/// Counters describe traffic. They must say how the boundary behaved without
/// naming what any request asked for, and their label set must stay bounded by
/// the route table rather than by anything a caller can send.
#[tokio::test]
async fn metrics_report_bounded_series_without_disclosing_request_content() {
    let fixture = acceptance_runtime().await;
    let (app, metrics) = build_app_with_metrics(Arc::clone(&fixture.runtime));
    let http = TestServer::new(app);

    http.get("/health").await.assert_status_ok();
    http.get("/health").await.assert_status_ok();
    let denied = http.get("/v1/evidence-definitions").await;
    assert_eq!(denied.status_code(), axum::http::StatusCode::UNAUTHORIZED);
    http.get("/absent-path-canary").await;

    let exposition = TestServer::new(metrics_app(
        Arc::clone(&metrics),
        registry_platform_config::Posture::Development,
    ));
    let rendered = exposition.get("/metrics").await;
    rendered.assert_status_ok();
    assert_eq!(rendered.header("content-type"), "text/plain; version=0.0.4");
    let body = rendered.text();

    assert!(body.contains(
        "evidence_http_requests_total{route=\"/health\",method=\"GET\",status=\"success\",error=\"none\"} 2\n"
    ));
    assert!(body.contains(
        "evidence_http_requests_total{route=\"/v1/evidence-definitions\",method=\"GET\",status=\"client-error\",error=\"auth.invalid-credential\"} 1\n"
    ));
    assert!(body.contains("evidence_http_request_duration_seconds_count{route=\"/health\""));

    // An unrouted request is one fixed label, never the path the caller chose.
    assert!(body.contains("route=\"unmatched\""));
    assert!(!body.contains("absent-path-canary"));
    for canary in privacy_canaries() {
        assert!(!body.contains(canary), "metrics disclosed {canary}");
    }

    // The metrics application answers for metrics only; it is not a second
    // way to reach the evidence routes.
    for path in ["/health", "/v1/evidence-definitions", "/openapi.json"] {
        assert_eq!(
            exposition.get(path).await.status_code(),
            axum::http::StatusCode::NOT_FOUND,
            "the metrics listener served {path}"
        );
    }
}

/// The metrics endpoint is opt-in deployment surface on its own socket. The
/// evidence listener must not gain a metrics route, and the two listeners must
/// share one lifecycle so shutdown leaves nothing behind.
#[tokio::test]
async fn a_configured_metrics_listener_serves_beside_the_evidence_listener() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let reserved = [(); 2].map(|()| registry_platform_testing::ReservedPort::new());
    let [evidence_port, metrics_port] = reserved.each_ref().map(|reserved| reserved.port());
    let mut document =
        fs::read_to_string(&prepared.runtime_path).expect("runtime configuration is readable");
    replace_exact(
        &mut document,
        "bind: 127.0.0.1:8080",
        &format!("bind: 127.0.0.1:{evidence_port}"),
        1,
    );
    document.push_str(&format!(
        "metricsListener:\n  bind: 127.0.0.1:{metrics_port}\n"
    ));
    // The prepared document is already read-only, as deployment requires, so
    // this variant is written before the runtime captures it.
    make_file_writable(&prepared.runtime_path);
    fs::write(&prepared.runtime_path, &document).expect("runtime configuration is rewritten");
    make_file_read_only(&prepared.runtime_path);
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("the runtime initializes with a metrics listener"),
    );

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(crate::server::serve(runtime, async move {
        let _ = stopped.await;
    }));
    let client = registry_platform_httputil::reqwest_client();
    let evidence = format!("http://127.0.0.1:{evidence_port}");
    let telemetry = format!("http://127.0.0.1:{metrics_port}");
    await_ready(&client, &format!("{evidence}/health")).await;

    let exposition = client
        .get(format!("{telemetry}/metrics"))
        .send()
        .await
        .expect("the metrics listener answers");
    assert_eq!(exposition.status(), reqwest::StatusCode::OK);
    assert!(exposition
        .text()
        .await
        .expect("the exposition is readable")
        .contains("evidence_http_requests_total{route=\"/health\""));

    // The evidence listener gained no metrics route of its own.
    let on_evidence_listener = client
        .get(format!("{evidence}/metrics"))
        .send()
        .await
        .expect("the evidence listener answers");
    assert_eq!(
        on_evidence_listener.status(),
        reqwest::StatusCode::NOT_FOUND
    );
    assert_eq!(
        on_evidence_listener
            .json::<Value>()
            .await
            .expect("problem body")["code"],
        json!("resource.not-found")
    );

    let _ = stop.send(());
    server
        .await
        .expect("the service task joins")
        .expect("the service stops cleanly");

    // One shutdown closes both sockets.
    assert!(client
        .get(format!("{telemetry}/metrics"))
        .send()
        .await
        .is_err());
    assert!(client
        .get(format!("{evidence}/health"))
        .send()
        .await
        .is_err());
}

async fn await_ready(client: &reqwest::Client, url: &str) {
    // Generous because it only bounds a failure.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while std::time::Instant::now() < deadline {
        if let Ok(response) = client.get(url).send().await {
            if response.status().is_success() {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the evidence listener never became reachable at {url}");
}

fn correlation_id(response: &axum_test::TestResponse) -> Value {
    json!(response
        .header(CORRELATION_HEADER)
        .to_str()
        .expect("the correlation header is ASCII"))
}

/// Collect every record this crate emits while `body` runs.
///
/// The subscriber is thread-local and the request future is driven to
/// completion on this thread, so records emitted from the detached evaluation
/// task land in the same buffer.
///
/// Earlier tests serve requests with no subscriber installed, which caches the
/// request boundary's callsite as permanently uninteresting and drops the
/// global maximum level to off. A thread-local subscriber does not undo that on
/// its own, so one subscriber is installed process-wide on first use and routes
/// each record to the buffer of the thread that emitted it. Tests running
/// concurrently on other threads have no buffer and their records are dropped.
pub(crate) fn capture_evidence_logs<F, Fut>(body: F) -> Vec<Value>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    capture_logs(body, |target| target.starts_with("registry_evidence"))
}

fn capture_logs<F, Fut>(body: F, captured_target: impl Fn(&str) -> bool) -> Vec<Value>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .json()
                .with_max_level(tracing::Level::INFO)
                .with_writer(CapturedLogs)
                .finish(),
        )
        .expect("this test binary installs no other subscriber");
    });

    let buffer = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    CAPTURED_LOGS.with(|slot| *slot.borrow_mut() = Some(Arc::clone(&buffer)));
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a single-threaded executor builds");
    executor.block_on(body());
    CAPTURED_LOGS.with(|slot| *slot.borrow_mut() = None);

    let raw = buffer
        .lock()
        .expect("the log buffer is not poisoned")
        .clone();
    String::from_utf8(raw)
        .expect("operational records are UTF-8")
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|record| record["target"].as_str().is_some_and(&captured_target))
        .collect()
}

thread_local! {
    /// The buffer `capture_evidence_logs` is filling on this thread, if any.
    static CAPTURED_LOGS: std::cell::RefCell<Option<Arc<std::sync::Mutex<Vec<u8>>>>> =
        const { std::cell::RefCell::new(None) };
}

#[derive(Clone)]
struct CapturedLogs;

impl std::io::Write for CapturedLogs {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        // A record emitted outside a capture window belongs to a test that is
        // not inspecting logs, so it is deliberately discarded rather than
        // written anywhere.
        let _ = CAPTURED_LOGS.try_with(|slot| {
            if let Some(sink) = slot.borrow().as_ref() {
                sink.lock()
                    .expect("the log buffer is not poisoned")
                    .extend_from_slice(buffer);
            }
        });
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for CapturedLogs {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn openapi_route_serves_the_generated_contract_without_authentication_or_source_access() {
    let fixture = acceptance_runtime().await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));

    let document = http.get("/openapi.json").await;
    document.assert_status_ok();
    assert_eq!(document.header("content-type"), "application/json");
    assert_eq!(document.header("cache-control"), "no-store");

    // The served bytes are the committed release artifact, not a second
    // hand-maintained description of the same routes.
    let generated = crate::contracts::documents().expect("generated contracts build");
    assert_eq!(document.text(), generated[crate::contracts::OPENAPI_FILE]);

    // The document is static public material: it names no definition, reveals
    // no package digest, and reaches no source.
    let served = document.json::<Value>();
    assert_eq!(served["openapi"], json!("3.1.0"));
    assert!(served["paths"]["/openapi.json"]["get"].is_object());
    assert!(!document
        .text()
        .contains(&fixture.runtime.bundle().package_digest().to_string()));
    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());

    // Only GET is in the contract; anything else joins the closed unknown-route
    // problem response.
    let rejected = http.post("/openapi.json").await;
    assert_eq!(
        rejected.status_code(),
        ProblemCode::ResourceNotFound.status()
    );
    assert_eq!(
        rejected.json::<Value>()["code"],
        json!(ProblemCode::ResourceNotFound.code())
    );

    let audit = fs::read_to_string(&fixture.audit_path).expect("durable audit is readable");
    assert!(audit.is_empty());
}

#[tokio::test]
async fn provider_discovery_description_serves_exact_bytes_without_authentication_or_side_effects()
{
    let fixture = acceptance_runtime().await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let expected = fixture
        .runtime
        .bundle()
        .discovery_description()
        .expect("acceptance bundle publishes discovery");
    assert_eq!(
        expected,
        fs::read(fixture.bundle_root.join("catalog.jsonld"))
            .expect("the packaged description is readable"),
        "the route must serve the packaged bytes, not a runtime reconstruction"
    );

    let response = http.get("/catalog.jsonld").await;
    response.assert_status_ok();
    assert_eq!(
        response.header("content-type"),
        registry_discovery_profile::MEDIA_TYPE
    );
    assert_eq!(response.header("cache-control"), "no-store");
    assert_eq!(response.as_bytes(), expected);
    registry_discovery_profile::parse_description(response.as_bytes())
        .expect("served bytes satisfy the shared profile");

    let rejected_head = http
        .method(axum::http::Method::HEAD, "/catalog.jsonld")
        .await;
    assert_eq!(
        rejected_head.status_code(),
        ProblemCode::ResourceNotFound.status()
    );
    assert!(rejected_head.as_bytes().is_empty());
    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    assert!(
        fs::read_to_string(&fixture.audit_path)
            .expect("audit is readable")
            .is_empty(),
        "provider discovery must not create Evidence audit records"
    );
}

#[tokio::test]
async fn discovery_requires_authentication_and_returns_no_unentitled_definitions() {
    let fixture = acceptance_runtime().await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));

    let missing = http.get("/v1/evidence-definitions").await;
    assert_eq!(missing.status_code(), axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(
        missing.json::<Value>()["code"],
        json!("auth.invalid-credential")
    );

    let filtered = http
        .get("/v1/evidence-definitions?requirement=caller-selected")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .await;
    assert_eq!(filtered.status_code(), axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(
        filtered.json::<Value>()["code"],
        json!("evidence.invalid-request")
    );

    let body_response = build_app(Arc::clone(&fixture.runtime))
        .oneshot(
            HttpRequest::builder()
                .uri("/v1/evidence-definitions")
                .header("authorization", format!("Bearer {}", access_token(None)))
                .body(Body::from("{}"))
                .expect("discovery request is valid"),
        )
        .await
        .expect("discovery router responds");
    assert_eq!(body_response.status(), axum::http::StatusCode::BAD_REQUEST);

    let now = Utc::now().timestamp();
    let unentitled = signed_access_token(json!({
        "iss": TOKEN_ISSUER,
        "aud": TOKEN_AUDIENCE,
        "sub": "unentitled-discovery-principal",
        "iat": now - 1,
        "exp": now + 3600,
        "client_id": "evidence-task-agent",
        "registry_actor_kind": "service",
        "evidence_tags": ["unentitled-agency"],
        "evidence_audience": EVIDENCE_AUDIENCE
    }));
    let response = http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {unentitled}"))
        .await;
    response.assert_status_ok();
    assert!(response
        .json::<EvidenceDefinitions>()
        .definitions
        .is_empty());
    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    assert!(
        fs::read_to_string(&fixture.audit_path)
            .expect("audit is readable")
            .is_empty(),
        "denied discovery must not create evidence-data audit records"
    );
}

async fn discover_acceptance_bundle(edit: impl FnOnce(&Path)) -> Value {
    let prepared = prepare_fixture_with_pack_variant(
        &"x".repeat(32),
        "https://source.example.org",
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::Base,
        edit,
    );
    let deployment = DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("discovery bundle loads");
    let runtime = EvidenceRuntime::initialize_from_with_authenticator(deployment, authenticator())
        .await
        .expect("discovery runtime initializes");
    let document = runtime
        .discover(&access_token(None))
        .await
        .expect("authenticated discovery succeeds");
    serde_json::to_value(document).expect("definitions serialize")
}

fn published_entry<'a>(entries: &'a Value, handle: &str) -> &'a Value {
    entries
        .as_array()
        .expect("discovery lists the entries")
        .iter()
        .find(|entry| entry["handle"] == handle)
        .expect("the caller can discover the entry")
}

#[tokio::test]
async fn discovery_publishes_authored_display_and_omits_it_when_absent() {
    let handle = "professional-licence-status";
    let plain = discover_acceptance_bundle(|_| {}).await;
    let definition = published_entry(&plain["definitions"], handle);
    assert!(plain.get("issuerDisplay").is_none());
    assert!(definition.get("label").is_none());
    assert!(definition.get("display").is_none());
    let active = published_entry(&definition["concepts"], "licence-active");
    assert!(active.get("label").is_none());

    let issuer = json!({
        "label": {"en": "Registry", "fr": "Registre"},
        "logo": {"uri": "https://example.org/seal.png", "altText": "Seal"}
    });
    let label = json!({"en": "Licence", "fr": "Permis"});
    let display = json!({
        "order": ["licence-expiry-category", "licence-active"],
        "logo": {"uri": "https://example.org/card.png?v=3", "altText": {"en": "Licence"}},
        "backgroundColor": "#12107C",
        "textColor": "#FFFFFF"
    });
    let published = discover_acceptance_bundle(|root| {
        mutate_acceptance_configuration(&root.join("evidence.yaml"), |config| {
            config["issuer"]["display"] = issuer.clone();
            let requirement = configuration_requirement_mut(config, handle);
            requirement["label"] = label.clone();
            requirement["display"] = display.clone();
            requirement["concepts"][0]["label"] = json!("Active");
        });
    })
    .await;
    let definition = published_entry(&published["definitions"], handle);
    assert_eq!(published["issuerDisplay"], issuer);
    assert_eq!(definition["label"], label);
    assert_eq!(definition["display"], display);
    let active = published_entry(&definition["concepts"], "licence-active");
    let expiry = published_entry(&definition["concepts"], "licence-expiry-category");
    assert_eq!(active["label"], "Active");
    assert!(expiry.get("label").is_none());
}

#[tokio::test]
async fn discovery_names_the_claim_of_a_projected_structured_value() {
    let published = discover_acceptance_bundle(|root| {
        fs::write(
            root.join("schemas/closed-structure.schema.yaml"),
            include_bytes!("../../../products/evidence/fixtures/conformance/supported-values/schemas/closed-structure.schema.yaml"),
        )
        .expect("the reviewed schema is included in the bundle");
        mutate_acceptance_configuration(&root.join("evidence.yaml"), |config| {
            let requirement = configuration_requirement_mut(config, "adult-status");
            let concepts = requirement["concepts"].as_array_mut().expect("concepts");
            let mut record = json!({
                "handle": "record",
                "uri": "urn:example:fixture:concept:record",
                "type": "reviewed-structured-value",
                "required": false,
                "constraints": {
                    "schema": "urn:example:fixture:schema:closed-structure:v1",
                    "maximumSerializedBytes": 512
                }
            });
            concepts.push(record.clone());
            record["handle"] = json!("details");
            record["uri"] = json!("urn:example:fixture:concept:details");
            record["sdJwtVc"] = json!({"claim": "status_details", "disclosure": "top-level"});
            concepts.push(record);
        });
    })
    .await;
    let concepts = &published_entry(&published["definitions"], "adult-status")["concepts"];
    for handle in ["is_adult", "record"] {
        assert!(published_entry(concepts, handle)
            .get("sdJwtVcClaim")
            .is_none());
    }
    assert_eq!(
        published_entry(concepts, "details")["sdJwtVcClaim"],
        "status_details"
    );
}

#[tokio::test]
async fn discovery_omits_an_authority_shape_that_the_runtime_would_deny_as_ambiguous() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    let mut configuration =
        fs::read_to_string(&configuration_path).expect("acceptance configuration is readable");
    replace_exact(
        &mut configuration,
        "authorityProfiles:\n  statutory-caseworker-v1:",
        r#"authorityProfiles:
  overlapping-caseworker-v1:
    kind: statutory
    requesterTags: [fixture-agency]
    grants:
      - requirement: urn:example:fixture:requirement:adult-status:v1
        purpose: fixture-eligibility
        audienceFrom: authenticated-requester
        subjects:
          - {role: subject, lookup: person-demographics-v1, valueOrigin: request}
  statutory-caseworker-v1:"#,
        1,
    );
    fs::write(&configuration_path, configuration).expect("test configuration is rewritten");
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("overlapping runtime initializes for fail-closed request decisions"),
    );
    let http = TestServer::new(build_app(Arc::clone(&runtime)));

    let response = http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .await;
    response.assert_status_ok();
    let definitions = response.json::<EvidenceDefinitions>();
    assert_eq!(definitions.definitions.len(), 2);
    assert!(definitions
        .definitions
        .iter()
        .all(|definition| !definition.requirement.ends_with(":adult-status:v1")));
    assert!(prepared
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    assert!(fs::read_to_string(&prepared.audit_path)
        .expect("audit is readable")
        .is_empty());

    let refused = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .json(&serde_json::to_value(adult_request()).expect("request serializes"))
        .await;
    assert_eq!(refused.status_code(), axum::http::StatusCode::FORBIDDEN);
    assert_eq!(refused.json::<Value>()["code"], json!("evidence.denied"));
    assert!(prepared
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"decision\":\"not-authorized\"").count(), 1);
    assert_eq!(
        audit
            .matches("\"safeErrorCategory\":\"not-authorized\"")
            .count(),
        1
    );
}

#[tokio::test]
async fn task_grant_router_matches_local_profile_by_issuer_and_refuses_ambiguity() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    let mut configuration =
        fs::read_to_string(&configuration_path).expect("acceptance configuration is readable");
    replace_exact(
        &mut configuration,
        "  statutory-caseworker-v1:\n",
        "  evidence-local-task-profile-v1:\n",
        1,
    );
    fs::write(&configuration_path, configuration).expect("local profile id is written");
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("renamed local task profile initializes"),
    );
    mount_parent_source(
        &prepared.server,
        parent_source_response(vec![PARENT_REFERENCE]),
    )
    .await;
    let http = TestServer::new(build_app(runtime));
    let accepted = http
        .post("/v1/evidence")
        .add_header(
            "authorization",
            format!("Bearer {}", access_token(Some(parent_grant_claims()))),
        )
        .json(&serde_json::to_value(parent_request()).expect("request serializes"))
        .await;
    accepted.assert_status_ok();

    let ambiguous = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&ambiguous.bundle_root);
    let configuration_path = ambiguous.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        let duplicate = configuration["authorityProfiles"]["statutory-caseworker-v1"].clone();
        assert!(!duplicate.is_null(), "the task authority profile exists");
        configuration["authorityProfiles"]["second-local-task-profile-v1"] = duplicate;
    });
    refresh_package_envelope(&ambiguous.bundle_root);
    make_read_only(&ambiguous.bundle_root);
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&ambiguous.runtime_path, authenticator())
            .await
            .expect("overlapping task profiles initialize for request-time refusal"),
    );
    let http = TestServer::new(build_app(runtime));
    let refused = http
        .post("/v1/evidence")
        .add_header(
            "authorization",
            format!("Bearer {}", access_token(Some(parent_grant_claims()))),
        )
        .json(&serde_json::to_value(parent_request()).expect("request serializes"))
        .await;
    assert_eq!(refused.status_code(), axum::http::StatusCode::FORBIDDEN);
    assert_eq!(refused.json::<Value>()["code"], json!("evidence.denied"));
    assert!(ambiguous
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
}

#[tokio::test]
async fn discovery_refuses_duplicate_handles_visible_to_one_requester() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        configuration_requirement_mut(configuration, "adult-status")["purposes"] =
            json!(["fixture-eligibility", "fixture-appeal"]);
        let mut appeal = configuration_grant_mut(
            configuration,
            "statutory-caseworker-v1",
            "urn:example:fixture:requirement:adult-status:v1",
            "fixture-eligibility",
        )
        .clone();
        appeal["purpose"] = json!("fixture-appeal");
        appeal["responseFormats"] = json!(["signed-jws"]);
        configuration["authorityProfiles"]["statutory-caseworker-v1"]["grants"]
            .as_array_mut()
            .expect("the authority profile declares grants")
            .push(appeal);
    });
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("two purpose-specific grants initialize"),
    );
    let http = TestServer::new(build_app(Arc::clone(&runtime)));

    let response = http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .await;
    assert_eq!(response.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.json::<Value>()["code"],
        json!("service.unavailable")
    );
    assert!(prepared
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    assert!(fs::read_to_string(&prepared.audit_path)
        .expect("audit is readable")
        .is_empty());
}

#[tokio::test]
async fn discovery_uses_the_bounded_per_principal_request_budget() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        configuration["rateLimits"]["requestsPerPrincipalPerMinute"] = json!(1);
        configuration["rateLimits"]["burstPerPrincipal"] = json!(1);
    });
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("rate-limited discovery runtime initializes"),
    );
    let http = TestServer::new(build_app(runtime));
    let token = access_token(None);

    http.get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {token}"))
        .await
        .assert_status_ok();
    let limited = http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(
        limited.status_code(),
        axum::http::StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        limited.json::<Value>()["code"],
        json!("evidence.rate-limited")
    );
    assert_eq!(limited.header("retry-after"), "1");
    assert!(prepared
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
}

/// The vocabulary carries no default: absence means audience-scoped. A
/// definition for an audience-scoped requirement must omit the key entirely
/// rather than serialize an explicit `audience-scoped` value, so a definition
/// written before binding modes existed keeps exactly the response it already
/// served.
#[tokio::test]
async fn discovery_omits_the_subject_binding_mode_for_an_audience_scoped_requirement() {
    let fixture = acceptance_runtime().await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));

    let response = http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .await;
    response.assert_status_ok();
    let definitions = response.json::<Value>()["definitions"]
        .as_array()
        .expect("the definitions project")
        .clone();
    assert!(!definitions.is_empty());
    for definition in &definitions {
        assert!(
            definition.get("subjectBindingMode").is_none(),
            "an audience-scoped definition must not carry the key at all"
        );
    }
}

/// A relying party reading a definition for a holder-bound requirement must
/// see the mode stated explicitly, so it knows the assertions this
/// requirement issues bind to a presented holder key rather than an audience.
#[tokio::test]
async fn discovery_declares_the_holder_bound_mode_for_a_holder_bound_requirement() {
    let prepared = holder_bound_acceptance().await;
    let runtime = runtime_for(&prepared).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));

    let response = http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .await;
    response.assert_status_ok();
    let definitions = response.json::<Value>()["definitions"]
        .as_array()
        .expect("the definitions project")
        .clone();
    let adult_status = definitions
        .iter()
        .find(|definition| {
            definition["requirement"]
                .as_str()
                .expect("the requirement projects")
                .ends_with(":adult-status:v1")
        })
        .expect("the holder-bound requirement is discoverable");
    assert_eq!(adult_status["subjectBindingMode"], json!("holder-bound"));
}

#[tokio::test]
async fn serving_runtime_never_reloads_merges_or_falls_back_after_package_capture() {
    let fixture = acceptance_runtime().await;
    let captured_digest = fixture.runtime.bundle().package_digest().to_owned();
    let adult_requirement = adult_request().requirement;
    let captured_requirement_revision = fixture
        .runtime
        .bundle()
        .configuration_revision(&adult_requirement)
        .expect("the captured bundle configures the requirement")
        .to_owned();
    let captured_config = fixture
        .runtime
        .bundle()
        .artifact("evidence.yaml")
        .expect("captured configuration exists")
        .to_vec();
    let pack_prefix = fixture
        .runtime
        .bundle()
        .config
        .sources
        .get("source-a")
        .expect("the adult source is configured")
        .pack
        .artifact_prefix
        .as_str();
    let program_path = format!("{pack_prefix}/scripts/adult-lookup.rhai");
    let captured_program = fixture
        .runtime
        .bundle()
        .artifact(&program_path)
        .expect("captured pack program exists")
        .to_vec();

    make_writable(&fixture.bundle_root);
    make_file_writable(&fixture.runtime_path);
    fs::write(
        &fixture.runtime_path,
        b"this: is-not-the-captured-runtime\n",
    )
    .expect("replace on-disk runtime configuration");
    fs::write(
        fixture.bundle_root.join("evidence.yaml"),
        b"this: is-not-the-captured-revision\n",
    )
    .expect("replace on-disk configuration");
    fs::remove_file(fixture.bundle_root.join(&program_path)).expect("remove on-disk pack program");
    let fallback_path = format!("{pack_prefix}/scripts/fallback.rhai");
    fs::write(
        fixture.bundle_root.join(&fallback_path),
        b"fn extract(_) { no_match() }\n",
    )
    .expect("add an unreferenced fallback-like artifact");

    assert_eq!(fixture.runtime.bundle().package_digest(), captured_digest);
    assert_eq!(
        fixture
            .runtime
            .bundle()
            .configuration_revision(&adult_requirement),
        Some(captured_requirement_revision.as_str())
    );
    assert_eq!(
        fixture.runtime.bundle().artifact("evidence.yaml"),
        Some(captured_config.as_slice())
    );
    assert_eq!(
        fixture.runtime.bundle().artifact(&program_path),
        Some(captured_program.as_slice())
    );
    assert!(fixture.runtime.bundle().artifact(&fallback_path).is_none());

    mount_adult_source(&fixture.server).await;
    let request = adult_request();
    let jws = fixture
        .runtime
        .evaluate(
            "operation-captured-bundle-revision",
            &access_token(None),
            &request,
        )
        .await
        .expect("captured runtime still evaluates with captured artifacts");
    let serialized = serde_json::to_vec(&jws).expect("JWS serializes");
    let evidence = verify_flattened_jws(
        &serialized,
        fixture.runtime.jwks(),
        &verification_policy(&fixture.runtime, &request, &serialized),
    )
    .expect("captured-revision assertion verifies");
    assert_eq!(
        evidence.configuration_revision,
        captured_requirement_revision
    );
    assert_eq!(
        evidence.supported_values[0].value,
        PublicValue::Boolean(true)
    );
}

#[tokio::test]
async fn local_runtime_prepares_a_bearer_free_procedure_and_keeps_the_real_security_path() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let local_issuer = prepared.server.uri();
    let auth_private = PrivateJwk::parse(AUTH_PRIVATE_JWK).expect("auth test key parses");
    Mock::given(method("GET"))
        .and(path("/.well-known/jwks.json"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"keys": [auth_private.public()]})),
        )
        .mount(&prepared.server)
        .await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    let strict =
        fs::read_to_string(&configuration_path).expect("acceptance configuration is readable");
    let mut local = strict
        .replace(
            "assuranceProfile: evidence-grade",
            "assuranceProfile: local",
        )
        .lines()
        .filter(|line| !line.trim_start().starts_with("fixtures:"))
        .collect::<Vec<_>>()
        .join("\n");
    replace_exact(
        &mut local,
        "issuer: https://identity.invalid",
        &format!("issuer: {local_issuer}"),
        1,
    );
    replace_exact(
        &mut local,
        "uri: https://identity.invalid/.well-known/jwks.json",
        &format!("uri: {local_issuer}/.well-known/jwks.json"),
        1,
    );
    fs::write(&configuration_path, local).expect("local configuration is written");
    fs::remove_dir_all(prepared.bundle_root.join("fixtures"))
        .expect("unreferenced fixture directory is removed");
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);

    // Close independent expectations before the source exists and before a
    // response or audit record can exist. Preparation deliberately has no
    // bearer and must not fetch the configured authentication JWKS.
    let request = adult_request();
    let deployment = DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("the immutable local deployment reloads");
    let input = LocalRelyingProcedureInput {
        schema: LOCAL_RELYING_PROCEDURE_INPUT_SCHEMA_V1.to_owned(),
        response_format: LocalResponseFormat::SignedJws,
        requirement: request.requirement.clone(),
        purpose: request.purpose.clone(),
        audience: EVIDENCE_AUDIENCE.to_owned(),
        subjects: request.subjects.clone(),
    };
    let procedure = prepare_local_relying_procedure(&deployment, &input)
        .await
        .expect("trusted local procedure closes without a bearer");
    assert!(
        !prepared.audit_path.exists(),
        "procedure preparation never opens audit storage"
    );
    let preparation_requests = prepared
        .server
        .received_requests()
        .await
        .expect("request journal is available");
    assert!(
        preparation_requests.is_empty(),
        "procedure preparation reaches neither authentication nor source HTTP"
    );

    let mut wrong_subject_input = input.clone();
    wrong_subject_input.subjects[0]
        .selector
        .values
        .as_mut()
        .expect("adult selectors are request-owned")
        .insert(
            "family_name".to_owned(),
            SelectorValue::String("Different".to_owned()),
        );
    let wrong_subject_procedure =
        prepare_local_relying_procedure(&deployment, &wrong_subject_input)
            .await
            .expect("a different request-origin subject creates a different binding");

    let runtime = Arc::new(
        EvidenceRuntime::initialize(
            &prepared.runtime_path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .await
        .expect("local runtime initializes without an authenticator override"),
    );
    assert_eq!(
        runtime.bundle().config.assurance_profile,
        AssuranceProfile::Local
    );
    assert!(runtime.bundle().fixtures.is_empty());

    let token = access_token_for_issuer(&local_issuer, "requester-principal-canary", None);
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let definitions_response = http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {token}"))
        .await;
    definitions_response.assert_status_ok();
    let definitions = definitions_response.json::<EvidenceDefinitions>();
    assert_eq!(definitions.assurance_profile, AssuranceProfile::Local);

    mount_adult_source(&prepared.server).await;
    let response = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .json(&request)
        .await;
    response.assert_status_ok();
    assert_eq!(response.header("content-type"), "application/jose+json");
    let jws = response.json::<FlattenedJws>();
    let serialized = serde_json::to_vec(&jws).expect("JWS serializes");
    let policy = local_procedure_policy(&procedure, &request.request_nonce, Utc::now());
    let verified = verify_flattened_jws(&serialized, &procedure.trusted_jwks, &policy)
        .expect("the response strictly verifies against the prepared procedure");
    assert_eq!(
        verified.request_nonce.as_deref(),
        Some(request.request_nonce.as_str())
    );
    assert_eq!(
        verified.supported_values[0].value,
        PublicValue::Boolean(true)
    );
    assert_eq!(
        serde_json::to_value(&procedure.trusted_jwks).expect("procedure JWKS serializes"),
        serde_json::to_value(runtime.jwks()).expect("runtime JWKS serializes"),
        "the procedure pins the exact public signing JWKS"
    );

    let wrong_nonce = URL_SAFE_NO_PAD.encode([0x22; 32]);
    let wrong_nonce_policy = local_procedure_policy(&procedure, &wrong_nonce, Utc::now());
    assert!(
        verify_flattened_jws(&serialized, &procedure.trusted_jwks, &wrong_nonce_policy).is_err(),
        "a response cannot verify against another retained request nonce"
    );
    let wrong_subject_policy =
        local_procedure_policy(&wrong_subject_procedure, &request.request_nonce, Utc::now());
    assert!(
        verify_flattened_jws(
            &serialized,
            &wrong_subject_procedure.trusted_jwks,
            &wrong_subject_policy,
        )
        .is_err(),
        "a response cannot verify against another subject binding"
    );

    let mut wrong_revision = local_procedure_policy_document(&procedure, &request.request_nonce);
    wrong_revision.configuration_revision = "sha256:wrong-bundle".to_owned();
    let wrong_revision = wrong_revision
        .try_into_policy(Utc::now())
        .expect("changed revision remains a bounded policy");
    assert!(
        verify_flattened_jws(&serialized, &procedure.trusted_jwks, &wrong_revision).is_err(),
        "a response cannot verify against another configuration revision"
    );

    let mut wrong_assurance = local_procedure_policy_document(&procedure, &request.request_nonce);
    wrong_assurance.expected_assurance_profile = AssuranceProfile::Production;
    let wrong_assurance = wrong_assurance
        .try_into_policy(Utc::now())
        .expect("changed assurance remains a bounded policy");
    assert!(
        verify_flattened_jws(&serialized, &procedure.trusted_jwks, &wrong_assurance).is_err(),
        "a response cannot verify as production evidence"
    );

    let mut tampered_response = serde_json::to_value(&jws).expect("flattened response serializes");
    tampered_response["signature"] = json!("A".repeat(86));
    assert!(
        verify_flattened_jws(
            &serde_json::to_vec(&tampered_response).expect("tampered response serializes"),
            &procedure.trusted_jwks,
            &policy,
        )
        .is_err(),
        "response tampering fails closed"
    );

    let expired_at = DateTime::parse_from_rfc3339(&verified.valid_until)
        .expect("validUntil parses")
        .with_timezone(&Utc)
        + chrono::Duration::seconds(
            i64::try_from(
                runtime
                    .bundle()
                    .config
                    .signing
                    .verifier_clock_skew_seconds
                    .get(),
            )
            .expect("clock skew fits i64")
                + 1,
        );
    let expired_policy = local_procedure_policy(&procedure, &request.request_nonce, expired_at);
    assert!(
        verify_flattened_jws(&serialized, &procedure.trusted_jwks, &expired_policy).is_err(),
        "an expired response fails strict portable verification"
    );

    let evidence = verify_flattened_jws(
        &serialized,
        runtime.jwks(),
        &verification_policy(&runtime, &request, &serialized),
    )
    .expect("local assertion verifies under an explicit local expectation");
    assert_eq!(evidence.assurance_profile, AssuranceProfile::Local);

    let events = fs::read_to_string(&prepared.audit_path).expect("audit reads");
    let events = events
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit event parses"))
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 2);
    assert!(events
        .iter()
        .all(|event| event["record"]["assuranceProfile"] == json!("local")));
}

fn local_procedure_policy_document(
    procedure: &LocalRelyingProcedure,
    request_nonce: &str,
) -> EvidenceVerificationPolicyDocument {
    EvidenceVerificationPolicyDocument {
        api_version: Default::default(),
        kind: Default::default(),
        expected_assurance_profile: procedure.expected_assurance_profile,
        issued_by: procedure.issued_by.clone(),
        provided_by: procedure.provided_by.clone(),
        requirement: procedure.requirement.clone(),
        evidence_type: procedure.evidence_type.clone(),
        purpose: procedure.purpose.clone(),
        audience: procedure.audience.clone(),
        configuration_revision: procedure.configuration_revision.clone(),
        request_nonce: request_nonce.to_owned(),
        expected_subjects: procedure.expected_subjects.clone(),
        expected_outputs: procedure.expected_outputs.clone(),
        revoked_key_ids: procedure.revoked_key_ids.clone(),
        accepted_channels: registry_evidence_verifier::verifier::default_accepted_channels(),
        maximum_credential_age_seconds: None,
        maximum_assertion_lifetime_seconds: procedure.maximum_assertion_lifetime_seconds,
        clock_skew_seconds: procedure.clock_skew_seconds,
        credential_status: None,
    }
}

pub(crate) fn local_procedure_policy(
    procedure: &LocalRelyingProcedure,
    request_nonce: &str,
    now: DateTime<Utc>,
) -> EvidenceVerificationPolicy {
    local_procedure_policy_document(procedure, request_nonce)
        .try_into_policy(now)
        .expect("the prepared local procedure states bounded policy inputs")
}

#[tokio::test]
async fn admitted_evaluation_survives_client_disconnect_and_keeps_audit_writer_usable() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let fixture = acceptance_with_call_context(prepared).await;
    let mut source = mount_held_adult_source(&fixture.server, 1).await;

    let request = adult_request();
    let client_token = access_token(None);
    let context = signed_call_context(&client_token, TOKEN_AUDIENCE, false);
    let body = serde_json::to_vec(&request).expect("request serializes");
    let app = build_app(Arc::clone(&fixture.runtime));
    let client_bound = tokio::spawn(async move {
        app.oneshot(
            HttpRequest::builder()
                .method("POST")
                .uri("/v1/evidence")
                .header("authorization", format!("Bearer {client_token}"))
                .header(TXN_TOKEN_HEADER, context)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .expect("HTTP request builds"),
        )
        .await
    });

    source.arrived().await;
    let access = fs::read_to_string(&fixture.audit_path).unwrap();
    assert_eq!(access.lines().count(), 1);
    assert!(access.contains("\"callContext\""));
    client_bound.abort();
    assert!(
        client_bound
            .await
            .expect_err("client-bound handler is cancelled")
            .is_cancelled(),
        "the regression must exercise handler cancellation"
    );
    source.answer();

    let audit = wait_for_audit_counts(&fixture.audit_path, 1, 1).await;
    assert_eq!(audit.matches("\"callContext\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 1);
    wait_for_runtime_ready(&fixture.runtime).await;

    fixture.server.reset().await;
    mount_adult_source(&fixture.server).await;
    fixture
        .runtime
        .evaluate(
            "operation-after-client-disconnect",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect("a later evaluation can append to the same audit file");
    let audit = wait_for_audit_counts(&fixture.audit_path, 2, 2).await;
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 2);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 2);
    assert!(fixture.runtime.ready().await);
}

#[tokio::test]
async fn graceful_shutdown_waits_for_admitted_evaluation_and_terminal_audit() {
    let fixture = acceptance_runtime().await;
    let mut source = mount_held_adult_source(&fixture.server, 1).await;
    let reserved = registry_platform_testing::ReservedPort::new();
    let address = reserved.address();
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .expect("test listener binds");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let runtime = Arc::clone(&fixture.runtime);
    let serving = tokio::spawn(async move {
        crate::server::serve_listener_for_test(runtime, listener, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });
    tokio::task::yield_now().await;

    let client = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .build()
        .expect("test client builds");
    let request = adult_request();
    let token = access_token(None);
    let response = tokio::spawn(async move {
        client
            .post(format!("http://{address}/v1/evidence"))
            .bearer_auth(token)
            .json(&request)
            .send()
            .await
            .expect("request completes")
    });
    source.arrived().await;
    shutdown_tx
        .send(())
        .expect("server still observes shutdown signal");
    wait_until_refused(address).await;
    assert!(
        !serving.is_finished(),
        "shutdown cannot finish while protected evaluation is active"
    );
    source.answer();

    let response = response.await.expect("request task completes");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    tokio::time::timeout(WAIT_LIMIT, serving)
        .await
        .expect("server drains before timeout")
        .expect("server task does not panic")
        .expect("server exits cleanly");
    let audit = wait_for_audit_counts(&fixture.audit_path, 1, 1).await;
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 1);
}

#[tokio::test]
async fn graceful_shutdown_waits_for_admitted_request_batch_and_terminal_audit() {
    let fixture = acceptance_runtime().await;
    let mut source = mount_held_adult_source(&fixture.server, 2).await;
    let reserved = registry_platform_testing::ReservedPort::new();
    let address = reserved.address();
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .expect("test listener binds");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let runtime = Arc::clone(&fixture.runtime);
    let serving = tokio::spawn(async move {
        crate::server::serve_listener_for_test(runtime, listener, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });
    tokio::task::yield_now().await;

    let client = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .build()
        .expect("test client builds");
    let token = access_token(None);
    let response = tokio::spawn(async move {
        client
            .post(format!("http://{address}/v1/evidence/batch"))
            .bearer_auth(token)
            .header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
            .json(&adult_request_batch(2))
            .send()
            .await
            .expect("request batch completes")
    });
    source.arrived().await;
    shutdown_tx
        .send(())
        .expect("server still observes shutdown signal");
    wait_until_refused(address).await;
    assert!(
        !serving.is_finished(),
        "shutdown cannot finish while a protected request batch is active"
    );
    source.answer();

    let response = response.await.expect("request task completes");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    tokio::time::timeout(WAIT_LIMIT, serving)
        .await
        .expect("server drains before timeout")
        .expect("server task does not panic")
        .expect("server exits cleanly");
    let audit = wait_for_audit_counts(&fixture.audit_path, 2, 1).await;
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 2);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 1);
}

const SESSION_TRUST_DOMAIN: &str = "https://session.example";

fn call_context_fixture(configured: bool) -> PreparedFixture {
    let prepared = prepare_fixture(
        "subject-binding-secret-canary-32-bytes-minimum",
        "https://source.invalid",
        &FixtureCeilings::deployment_defaults(),
    );
    if configured {
        configure_call_context(&prepared.runtime_path);
    }
    prepared
}

fn configure_call_context(runtime_path: &Path) {
    make_file_writable(runtime_path);
    mutate_acceptance_configuration(runtime_path, |runtime| {
        runtime["authentication"] = json!({"callContext": {
            "trustDomain": SESSION_TRUST_DOMAIN,
            "jwksSource": {"type": "static", "documentRef": "secret:file/session-jwks"}
        }});
    });
    make_file_read_only(runtime_path);
}

fn call_context_deployment(prepared: &PreparedFixture) -> DeploymentInputs {
    DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("capture does not require the call context document")
}

async fn initialize_call_context_fixture(
    prepared: &PreparedFixture,
    override_authenticator: bool,
) -> Result<EvidenceRuntime, RuntimeInitializationError> {
    let deployment = call_context_deployment(prepared);
    if override_authenticator {
        EvidenceRuntime::initialize_from_with_authenticator(deployment, authenticator()).await
    } else {
        EvidenceRuntime::initialize_from(deployment).await
    }
}

fn session_jwks() -> Vec<u8> {
    let key = PrivateJwk::parse(AUTH_PRIVATE_JWK).unwrap();
    serde_json::to_vec(&json!({"keys": [key.public()]})).unwrap()
}

fn mount_session_jwks(temporary: &TempDir) {
    let path = temporary.path().join("secrets/session-jwks");
    fs::write(&path, session_jwks()).unwrap();
    make_file_read_only(&path);
}

#[tokio::test]
async fn serving_accepts_a_read_only_call_context_key_set_or_no_binding() {
    for override_authenticator in [false, true] {
        for configured in [false, true] {
            let prepared = call_context_fixture(configured);
            if configured {
                mount_session_jwks(&prepared.temporary);
            }
            let runtime = initialize_call_context_fixture(&prepared, override_authenticator)
                .await
                .expect("serving initializes");
            assert_eq!(
                runtime.runtime_config().authentication.is_some(),
                configured
            );
            assert!(prepared.audit_path.exists());
        }
    }
}

#[tokio::test]
async fn serving_refuses_an_unusable_call_context_document_before_opening_audit() {
    let mut accepted = Vec::new();
    for document in ["missing", "unreadable", "malformed", "unsupported-key"] {
        for override_authenticator in [false, true] {
            let prepared = call_context_fixture(true);
            let path = prepared.temporary.path().join("secrets/session-jwks");
            if document == "unreadable" {
                fs::create_dir(&path).unwrap();
            } else if document == "malformed" {
                fs::write(&path, "document-canary").unwrap();
                make_file_read_only(&path);
            } else if document == "unsupported-key" {
                fs::write(
                    &path,
                    r#"{"keys":[{"kty":"OKP","kid":"document-canary","crv":"Ed25519"}]}"#,
                )
                .unwrap();
                make_file_read_only(&path);
            }
            let result = initialize_call_context_fixture(&prepared, override_authenticator).await;
            let Err(error) = result else {
                accepted.push((document, override_authenticator));
                continue;
            };
            assert!(!prepared.audit_path.exists());
            let message = error.to_string();
            assert!(message.contains("authentication.callContext.jwksSource.documentRef"));
            assert!(message.contains("public key"));
            for value in [
                "session-jwks",
                "session.example",
                "document-canary",
                "bundle",
            ] {
                assert!(!message.contains(value));
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "serving accepted (document, override): {accepted:?}"
    );
}

async fn call_context_runtime(configured: bool) -> (PreparedFixture, Arc<EvidenceRuntime>) {
    let prepared = call_context_fixture(configured);
    if configured {
        mount_session_jwks(&prepared.temporary);
    }
    let runtime = initialize_call_context_fixture(&prepared, true)
        .await
        .expect("static bearer verifier initializes");
    (prepared, Arc::new(runtime))
}

fn signed_call_context(bearer: &str, audience: &str, party: bool) -> String {
    let mut claims = call_context_claims(bearer, audience);
    if party {
        claims["tctx"]["actingFor"] = json!({
            "register": audience, "party": "00000000-0000-4000-8000-000000000001"
        });
    }
    let token = signed_access_token_with_type(claims, CALL_CONTEXT_TOKEN_TYPE);
    // A malformed fixture would also give 400 on the binding and party cases.
    CallContextVerifier::from_jwks_bytes(SESSION_TRUST_DOMAIN, &session_jwks())
        .unwrap()
        .verify_token(&token, audience, bearer)
        .expect("context verifies for its original audience and bearer");
    token
}

fn call_context_claims(bearer: &str, audience: &str) -> Value {
    let now = Utc::now().timestamp();
    json!({
        "txn": "call-evidence-fixture",
        "sub": "synthetic-person",
        "aud": SESSION_TRUST_DOMAIN,
        "iat": now,
        "exp": now + 60,
        "ath": access_token_hash(bearer),
        "scope": "check-evidence",
        "req_wl": "fixture-portal",
        "tctx": {
            "audience": audience,
            "serviceRole": "fixture-reader",
            "declarationDigest": format!("sha256:{}", "a".repeat(64))
        },
        "rctx": {
            "callerKind": "person", "via": "page",
            "signIn": "citizen", "signInIssuer": TOKEN_ISSUER
        }
    })
}

fn service_call_context_claims(bearer: &str, via: &str) -> Value {
    let mut claims = call_context_claims(bearer, TOKEN_AUDIENCE);
    claims["sub"] = json!("synthetic-client");
    claims["rctx"] = json!({"callerKind": "service", "via": via});
    claims
}

fn call_context_requests(bearer: &str, headers: &[(&str, &str)]) -> [HttpRequest<Body>; 4] {
    // The purpose has no grant. A missing guard reaches a local denial without source I/O.
    let mut single = adult_request();
    single.purpose = "fixture-routing".to_owned();
    let batch = request_batch_from_request(&single, 2);
    let request = |mut builder: axum::http::request::Builder, body| {
        builder = builder.header("authorization", format!("Bearer {bearer}"));
        for &(name, value) in headers {
            builder = builder.header(name, value);
        }
        builder.body(body).unwrap()
    };
    [
        request(
            HttpRequest::post("/v1/evidence").header("content-type", "application/json"),
            Body::from(serde_json::to_vec(&single).unwrap()),
        ),
        request(
            HttpRequest::post("/v1/evidence/batch")
                .header("content-type", "application/json")
                .header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE),
            Body::from(serde_json::to_vec(&batch).unwrap()),
        ),
        request(HttpRequest::get("/v1/evidence-definitions"), Body::empty()),
        request(HttpRequest::head("/v1/evidence-definitions"), Body::empty()),
    ]
}

fn assert_call_context_refusals(
    bearer: &str,
    cases: &[(bool, &[(&str, &str)])],
    status: StatusCode,
    code: &str,
) {
    let mut unexpected = Vec::new();
    for &(configured, headers) in cases {
        let logs = capture_evidence_logs(|| async {
            let (prepared, runtime) = call_context_runtime(configured).await;
            let (app, metrics) = build_app_with_metrics(Arc::clone(&runtime));
            for request in call_context_requests(bearer, headers) {
                let route = format!("{} {}", request.method(), request.uri());
                let head = request.method() == "HEAD";
                let response = app.clone().oneshot(request).await.unwrap();
                let actual = response.status();
                let problem = response
                    .extensions()
                    .get::<ProblemCode>()
                    .copied()
                    .map(ProblemCode::code);
                let bytes = axum::body::to_bytes(response.into_body(), 1_048_576)
                    .await
                    .unwrap();
                let matches_body = if head {
                    bytes.is_empty()
                } else {
                    serde_json::from_slice::<Value>(&bytes).unwrap()["code"] == code
                };
                if actual != status || problem != Some(code) || !matches_body {
                    let names: Vec<_> = headers.iter().map(|(name, _)| *name).collect();
                    unexpected.push(format!(
                        "key={configured} {names:?} {route} {actual} {problem:?}"
                    ));
                }
            }
            let rate_keys = runtime.rate_limiter().tracked_key_count().await;
            let audit_bytes = fs::metadata(&prepared.audit_path).unwrap().len();
            let source_work = metrics.render().contains("evidence_source_requests_total{");
            if rate_keys != 0 || audit_bytes != 0 || source_work {
                unexpected.push(format!(
                    "key={configured} rate keys={rate_keys} audit bytes={audit_bytes} source work={source_work}"
                ));
            }
        });
        let text = serde_json::to_string(&logs).unwrap();
        assert!(!text.contains(bearer));
        for &(_, value) in headers {
            assert!(!text.contains(value));
        }
    }
    assert!(
        unexpected.is_empty(),
        "expected {status} {code}\n{}",
        unexpected.join("\n")
    );
}

#[test]
fn unsupported_product_refuses_party_header_with_and_without_context_key() {
    let bearer = access_token(None);
    let token = signed_call_context(&bearer, TOKEN_AUDIENCE, false);
    let represented = signed_call_context(&bearer, TOKEN_AUDIENCE, true);
    let party = (ACTING_FOR_HEADER, "party-canary");
    let actor = (ACTING_FOR_ACTOR_HEADER, "actor-canary");
    let invalid = (TXN_TOKEN_HEADER, "invalid-context-canary");
    assert_call_context_refusals(
        &bearer,
        &[
            (false, &[party]),
            (true, &[party]),
            (false, &[actor]),
            (true, &[actor]),
            (false, &[invalid, party]),
            (true, &[(TXN_TOKEN_HEADER, &token), party]),
            (true, &[(TXN_TOKEN_HEADER, &represented), party]),
        ],
        StatusCode::FORBIDDEN,
        "acting-for.unsupported",
    );
}

#[test]
fn call_context_bearer_refusal_precedes_context_and_party_checks() {
    let headers = [
        (TXN_TOKEN_HEADER, "invalid-context-canary"),
        (ACTING_FOR_HEADER, "party-canary"),
    ];
    assert_call_context_refusals(
        &access_token(Some(json!({"aud": "other-resource"}))),
        &[(false, &headers), (true, &headers)],
        StatusCode::UNAUTHORIZED,
        "auth.invalid-credential",
    );
}

fn assert_invalid_call_context(bearer: &str, headers: &[(&str, &str)]) {
    assert_call_context_refusals(
        bearer,
        &[(true, headers)],
        StatusCode::BAD_REQUEST,
        "call-context.invalid",
    );
}

#[test]
fn call_context_rejects_retired_coordinator_before_source_access() {
    let bearer = access_token(None);
    let mut claims = service_call_context_claims(&bearer, "coordinator");
    claims["tctx"]["run"] = json!({"id": "run-1", "step": "issue", "attempt": 2});
    let token = signed_access_token_with_type(claims, CALL_CONTEXT_TOKEN_TYPE);
    assert_invalid_call_context(&bearer, &[(TXN_TOKEN_HEADER, &token)]);
}

#[test]
fn call_context_invalid_token_precedes_party_refusal() {
    assert_invalid_call_context(
        &access_token(None),
        &[
            (TXN_TOKEN_HEADER, "invalid-context-canary"),
            (ACTING_FOR_HEADER, "party-canary"),
        ],
    );
}

#[test]
fn call_context_duplicate_token_precedes_party_refusal() {
    let bearer = access_token(None);
    let token = signed_call_context(&bearer, TOKEN_AUDIENCE, false);
    let txn = (TXN_TOKEN_HEADER, token.as_str());
    assert_invalid_call_context(&bearer, &[txn, txn, (ACTING_FOR_HEADER, "party-canary")]);
}

#[test]
fn call_context_signed_party_without_header_is_invalid() {
    let bearer = access_token(None);
    let token = signed_call_context(&bearer, TOKEN_AUDIENCE, true);
    assert_invalid_call_context(&bearer, &[(TXN_TOKEN_HEADER, &token)]);
}

#[test]
fn context_binds_to_the_exact_primary_bearer_even_for_the_same_producer() {
    let original = access_token(Some(json!({"jti": "original"})));
    let other = access_token(Some(json!({"jti": "other"})));
    let token = signed_call_context(&original, TOKEN_AUDIENCE, false);
    assert_invalid_call_context(&other, &[(TXN_TOKEN_HEADER, &token)]);
}

#[test]
fn context_binds_to_the_accepted_audience_of_a_multi_audience_bearer() {
    let bearer = access_token(Some(json!({"aud": [EVIDENCE_AUDIENCE, TOKEN_AUDIENCE]})));
    let token = signed_call_context(&bearer, EVIDENCE_AUDIENCE, false);
    assert_invalid_call_context(&bearer, &[(TXN_TOKEN_HEADER, &token)]);
}

#[tokio::test]
async fn context_binds_to_the_audience_of_the_verifying_issuer_entry() {
    let issuer = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(session_jwks()))
        .mount(&issuer)
        .await;
    let prepared = call_context_fixture(true);
    mount_session_jwks(&prepared.temporary);
    let other_issuer = "https://other.example";
    let other_audience = "other-evidence";
    make_writable(&prepared.bundle_root);
    mutate_acceptance_configuration(&prepared.bundle_root.join("evidence.yaml"), |config| {
        let entries = &mut config["authentication"]["oidc"]["issuers"];
        entries["primary"]["jwksSource"]["uri"] = json!(format!("{}/jwks", issuer.uri()));
        entries["secondary"] = entries["primary"].clone();
        entries["secondary"]["issuer"] = json!(other_issuer);
        entries["secondary"]["audience"] = json!(other_audience);
        entries["secondary"]["allowedClients"] = json!(["other-agent"]);
    });
    regenerate_discovery_description(&prepared.bundle_root);
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    let runtime = initialize_call_context_fixture(&prepared, false)
        .await
        .unwrap();
    // Rotation takes effect on restart. The detached requests must verify
    // against the keys captured by this runtime even if the mount changes.
    let document = prepared.temporary.path().join("secrets/session-jwks");
    make_file_writable(&document);
    fs::write(&document, "invalid-after-startup").unwrap();
    let app = build_app_at_for_test(Arc::new(runtime), Utc::now());
    for (issuer, client, accepted, other) in [
        (
            TOKEN_ISSUER,
            "evidence-task-agent",
            TOKEN_AUDIENCE,
            other_audience,
        ),
        (other_issuer, "other-agent", other_audience, TOKEN_AUDIENCE),
    ] {
        let bearer = access_token(Some(json!({
            "iss": issuer, "client_id": client, "aud": [other, accepted]
        })));
        for audience in [accepted, other] {
            let token = signed_call_context(&bearer, audience, false);
            for request in call_context_requests(&bearer, &[(TXN_TOKEN_HEADER, &token)]) {
                let expected = if audience != accepted {
                    StatusCode::BAD_REQUEST
                } else if request.method() == "POST" {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::OK
                };
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), expected);
                if audience != accepted {
                    assert_eq!(
                        response.extensions().get::<ProblemCode>(),
                        Some(&ProblemCode::CallContextInvalid)
                    );
                }
            }
        }
    }
}

#[test]
fn call_context_failure_is_counted_once_and_its_reason_stays_private() {
    use registry_platform_config::Posture;

    for posture in [Posture::Development, Posture::Production] {
        let logs = capture_evidence_logs(|| async {
            let prepared = call_context_fixture(true);
            mount_session_jwks(&prepared.temporary);
            let deployment = call_context_deployment(&prepared).with_test_posture(posture);
            let runtime =
                EvidenceRuntime::initialize_from_with_authenticator(deployment, authenticator())
                    .await
                    .unwrap();
            let (app, metrics) = build_app_with_metrics(Arc::new(runtime));
            let txn = (TXN_TOKEN_HEADER, "invalid-context-canary");
            let [single, ..] = call_context_requests(&access_token(None), &[txn, txn]);
            let response = app.oneshot(single).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(!response.headers().contains_key("www-authenticate"));
            assert!(!response.headers().contains_key("retry-after"));
            assert_eq!(response.headers()["cache-control"], "no-store");
            let bytes = axum::body::to_bytes(response.into_body(), 16_384)
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["code"], "call-context.invalid");
            assert!(body.get("failedCheck").is_none());
            assert!(!body.to_string().contains("duplicate-header"));
            assert!(metrics.render().lines().any(|line| {
                line == "evidence_request_refusals_total{check=\"credential-malformed\"} 1"
            }));
        });
        let mut refusals = logs
            .iter()
            .filter(|log| log["fields"]["decision"] == "refused");
        assert_eq!(
            refusals.next().unwrap()["fields"]["failed_check"],
            "credential-malformed"
        );
        assert!(refusals.next().is_none());
        assert!(logs
            .iter()
            .any(|log| log["fields"]["category"] == "duplicate-header"));
    }
}

#[tokio::test]
async fn call_context_accepts_the_bound_token_and_ignores_it_without_a_key() {
    let bearer = access_token(Some(json!({"aud": [EVIDENCE_AUDIENCE, TOKEN_AUDIENCE]})));
    let token = signed_call_context(&bearer, TOKEN_AUDIENCE, false);
    for (configured, value) in [(true, token.as_str()), (false, "invalid-context-canary")] {
        let (prepared, runtime) = call_context_runtime(configured).await;
        let app = build_app(runtime);
        for headers in [&[(TXN_TOKEN_HEADER, value)][..], &[]] {
            for request in call_context_requests(&bearer, headers) {
                let method = request.method().clone();
                let response = app.clone().oneshot(request).await.unwrap();
                if method == "POST" {
                    // Context cannot widen the caller's grant.
                    assert_eq!(response.status(), StatusCode::FORBIDDEN);
                    assert_eq!(
                        response.extensions().get::<ProblemCode>(),
                        Some(&ProblemCode::NotAuthorized)
                    );
                } else {
                    assert_eq!(response.status(), StatusCode::OK);
                    let body = axum::body::to_bytes(response.into_body(), 1_048_576)
                        .await
                        .unwrap();
                    if method == "GET" {
                        assert_eq!(
                            serde_json::from_slice::<EvidenceDefinitions>(&body)
                                .unwrap()
                                .definitions
                                .len(),
                            3
                        );
                    } else {
                        assert!(body.is_empty());
                    }
                }
            }
        }
        let audit = fs::read_to_string(&prepared.audit_path).unwrap();
        assert_eq!(audit.lines().count(), 4);
        for entry in audit_entries(&audit) {
            assert_eq!(
                entry["schema"],
                crate::audit::AUTHORIZATION_REFUSAL_AUDIT_SCHEMA
            );
            assert!(entry["record"].get("callContext").is_none());
        }
    }
}

#[tokio::test]
async fn call_context_headers_do_not_protect_public_routes() {
    let (_prepared, runtime) = call_context_runtime(true).await;
    let http = TestServer::new(build_app(runtime));
    for path in ["/health", "/openapi.json"] {
        let response = http
            .get(path)
            .add_header(TXN_TOKEN_HEADER, "invalid-context-canary")
            .add_header(ACTING_FOR_HEADER, "party-canary")
            .await;
        assert_eq!(response.status_code(), StatusCode::OK, "{path}");
    }
}

async fn acceptance_with_call_context(prepared: PreparedAcceptance) -> AcceptanceRuntime {
    configure_call_context(&prepared.runtime_path);
    mount_session_jwks(&prepared.temporary);
    initialize_acceptance(prepared, authenticator()).await
}

fn audit_entries(audit: &str) -> impl Iterator<Item = Value> + '_ {
    audit
        .lines()
        .map(|line| serde_json::from_str(line).expect("audit entry is JSON"))
}

// Shared derive_principal_pseudonym and derive_client_pseudonym vectors under
// the acceptance audit key. Only the version prefix differs in Evidence.
const PERSON_PSEUDONYM: &str =
    "hmac-sha256:v1:c2f5d2cd993514c1cce5339edd1931c9226cce8d725df153e7748bb3c659e9b4";
const CLIENT_PSEUDONYM: &str =
    "hmac-sha256:v1:0c4396aec98f04d59ccae9af640c734ed7c9f3bf2cb8bdb0c736cc538a62dbc8";

fn expected_person_call_context() -> Value {
    json!({
        "callerKind": "person", "via": "page", "callId": "call-evidence-fixture",
        "function": "check-evidence", "declarationDigest": format!("sha256:{}", "a".repeat(64)),
        "signIn": "citizen", "serviceRole": "fixture-reader",
        "principalPseudonym": PERSON_PSEUDONYM
    })
}

#[tokio::test]
async fn call_context_on_request_phase_only() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let fixture = acceptance_with_call_context(prepared).await;
    mount_adult_source_expecting(&fixture.server, 2).await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let bearer = access_token(None);
    let token = signed_call_context(&bearer, TOKEN_AUDIENCE, false);
    for with_context in [true, false] {
        let request = adult_request();
        let mut post = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {bearer}"));
        if with_context {
            post = post.add_header(TXN_TOKEN_HEADER, token.as_str());
        }
        let response = post.json(&request).await;
        response.assert_status_ok();
        let bytes = response.as_bytes();
        let policy = verification_policy(&fixture.runtime, &request, bytes);
        verify_flattened_jws(bytes, fixture.runtime.jwks(), &policy).unwrap();
        assert_minimized_payload(bytes);
        assert!(response.maybe_header(TXN_TOKEN_HEADER).is_none());
    }
    let sources = fixture.server.received_requests().await.unwrap();
    assert_eq!(sources.len(), 2);
    assert!(sources
        .iter()
        .all(|request| !request.headers.contains_key(TXN_TOKEN_HEADER)));
    let audit = fs::read_to_string(&fixture.audit_path).unwrap();
    assert_eq!(assert_paired_audit_entries(&audit), 4);
    for raw in [
        bearer.as_str(),
        token.as_str(),
        "synthetic-person",
        TOKEN_ISSUER,
        "fixture-portal",
    ] {
        assert!(!audit.contains(raw));
    }
    let mut entries = audit_entries(&audit);
    let access = entries.next().unwrap();
    assert_eq!(access["phase"], "request");
    assert_eq!(
        access["record"]["callContext"],
        expected_person_call_context()
    );
    assert!(entries.all(|entry| entry["record"].get("callContext").is_none()));
}

#[tokio::test]
async fn access_trace_matches_response_and_keeps_operation_distinct() {
    let prepared = prepare_sqlite_publication("https://source.invalid", Utc::now());
    configure_call_context(&prepared.runtime_path);
    mount_session_jwks(&prepared.temporary);
    let runtime = initialize_call_context_fixture(&prepared, true)
        .await
        .unwrap();
    let http = TestServer::new(build_app(Arc::new(runtime)));
    let bearer = access_token(None);
    let inbound = "0123456789abcdef0123456789abcdef";
    let valid = format!("00-{inbound}-0123456789abcdef-01");
    let invalid = format!("00-{inbound}-0000000000000000-01");
    let cases = [
        (Some(&valid), Some("call-evidence-fixture-1")),
        (Some(&valid), Some("call-evidence-fixture-2")),
        (Some(&valid), None),
        (None, Some("call-evidence-fixture-3")),
        (None, None),
        (Some(&invalid), Some("call-evidence-fixture-4")),
        (Some(&invalid), None),
    ];
    let mut generated = BTreeSet::new();
    let mut response_traces = Vec::new();
    for (parent, call_id) in cases {
        let mut post = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {bearer}"));
        if let Some(parent) = parent {
            post = post.add_header("traceparent", parent.as_str());
        }
        if let Some(id) = call_id {
            let mut claims = call_context_claims(&bearer, TOKEN_AUDIENCE);
            claims["txn"] = json!(id);
            let token = signed_access_token_with_type(claims, CALL_CONTEXT_TOKEN_TYPE);
            post = post.add_header(TXN_TOKEN_HEADER, token);
        }
        let response = post.json(&adult_request()).await;
        response.assert_status_ok();
        assert!(response.maybe_header(TXN_TOKEN_HEADER).is_none());
        assert!(response.maybe_header("x-request-id").is_none());
        assert_minimized_payload(response.as_bytes());
        let trace = registry_platform_httpsec::response_trace_id(response.headers()).unwrap();
        if parent == Some(&valid) {
            assert_eq!(trace.as_str(), inbound);
        } else {
            assert_ne!(trace.as_str(), inbound);
            assert!(generated.insert(trace.to_string()));
        }
        response_traces.push(trace.to_string());
    }

    let audit = fs::read_to_string(&prepared.audit_path).unwrap();
    assert!(!audit.contains(&bearer));
    assert!(!audit.contains("synthetic-person"));
    let mut accesses =
        audit_entries(&audit).filter(|entry| entry["record"]["phase"] == "access-attempt");
    let mut operations = BTreeSet::new();
    let mut access_traces = Vec::new();
    for ((_, call_id), trace) in cases.into_iter().zip(&response_traces) {
        let access = accesses.next().expect("one access per request");
        let record = &access["record"];
        let operation = record["operation"].as_str().unwrap();
        assert_eq!(access["correlation"], operation);
        assert!(operations.insert(operation.to_owned()));
        assert_ne!(operation, trace.as_str());
        assert_ne!(Some(operation), call_id);
        assert_eq!(record["callContext"]["callId"].as_str(), call_id);
        access_traces.push(record["traceId"].clone());
    }
    assert!(accesses.next().is_none());
    assert_eq!(access_traces, response_traces);
}

#[tokio::test]
async fn holder_batch_records_call_context_only_on_the_shared_access() {
    let fixture = acceptance_with_call_context(holder_bound_batch_acceptance(4).await).await;
    let http = TestServer::new(build_app(fixture.runtime));
    mount_adult_source_expecting(&fixture.server, 1).await;
    let bearer = access_token(None);
    let mut claims = service_call_context_claims(&bearer, "webhook");
    claims["rctx"]["callerRole"] = json!("submitter");
    claims["tctx"]["run"] = json!({"id": "run-1", "step": "issue", "attempt": 2});
    claims["tctx"]["webhook"] = json!({"eventId": "event-1", "delivery": "queued"});
    let token = signed_access_token_with_type(claims, CALL_CONTEXT_TOKEN_TYPE);
    let mut body = serde_json::to_value(adult_request()).unwrap();
    body["holderKeys"] = batch_holder_keys(3);
    let response = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {bearer}"))
        .add_header(TXN_TOKEN_HEADER, token.as_str())
        .add_header("accept", EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE)
        .json(&body)
        .await;
    response.assert_status_ok();
    assert_eq!(response.json::<SdJwtVcBatchEnvelope>().credentials.len(), 3);
    let trace = registry_platform_httpsec::response_trace_id(response.headers()).unwrap();
    let audit = fs::read_to_string(&fixture.audit_path).unwrap();
    assert_eq!(assert_paired_audit_entries(&audit), 2);
    assert!(!audit.contains("synthetic-client"));
    assert!(!audit.contains(&token));
    let mut entries = audit_entries(&audit);
    let access = entries.next().unwrap();
    let release = entries.next().unwrap();
    assert_eq!(access["record"]["traceId"], trace.as_str());
    assert!(release["record"].get("traceId").is_none());
    assert_eq!(
        access["record"]["callContext"],
        json!({
            "callerKind": "service", "via": "webhook", "callId": "call-evidence-fixture",
            "function": "check-evidence", "declarationDigest": format!("sha256:{}", "a".repeat(64)),
            "clientPseudonym": CLIENT_PSEUDONYM,
            "callerRole": "submitter", "serviceRole": "fixture-reader",
            "runId": "run-1", "runStep": "issue", "runAttempt": 2, "webhookEventId": "event-1"
        })
    );
    assert_eq!(
        release["record"]["evidenceIds"].as_array().unwrap().len(),
        3
    );
    assert!(release["record"].get("callContext").is_none());
}

#[tokio::test]
async fn response_and_unfinished_omit_call_context() {
    let routes = ["machine", "schedule", "webhook"];
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let fixture = acceptance_with_call_context(prepared).await;
    let http = TestServer::new(build_app(fixture.runtime));
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .respond_with(ResponseTemplate::new(503))
        .expect(routes.len() as u64)
        .mount(&fixture.server)
        .await;
    let bearer = access_token(None);
    for via in routes {
        let mut claims = service_call_context_claims(&bearer, via);
        if via == "schedule" {
            claims["tctx"]["run"] = json!({"id": "run-1", "step": "issue", "attempt": 2});
            claims["tctx"]["schedule"] = json!({"occurrence": "2026-01-01T12:00:00Z"});
        }
        if via == "webhook" {
            claims["tctx"]["webhook"] = json!({"eventId": "event-2", "delivery": "inline"});
        }
        let token = signed_access_token_with_type(claims, CALL_CONTEXT_TOKEN_TYPE);
        let response = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {bearer}"))
            .add_header(TXN_TOKEN_HEADER, token)
            .json(&adult_request())
            .await;
        assert_eq!(response.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.json::<Value>()["code"], "source.unavailable");
    }
    let audit = fs::read_to_string(&fixture.audit_path).unwrap();
    assert!(!audit.contains("2026-01-01T12:00:00Z"));
    assert!(!audit.contains("synthetic-client"));
    // Evidence completes admitted requests, with no separate unfinished entry.
    let mut entries = audit_entries(&audit);
    for via in routes {
        let access = entries.next().unwrap();
        assert_eq!(access["phase"], "request");
        let context = &access["record"]["callContext"];
        assert_eq!(context["via"], via);
        assert_eq!(context["clientPseudonym"], CLIENT_PSEUDONYM);
        assert_eq!(context.get("runId").is_some(), via == "schedule");
        assert_eq!(context.get("webhookEventId").is_some(), via == "webhook");
        let failure = entries.next().unwrap();
        assert_eq!(failure["phase"], "response");
        assert_eq!(failure["record"]["phase"], "transient-failure");
        assert!(failure["record"].get("callContext").is_none());
    }
    assert!(entries.next().is_none());
}

#[tokio::test]
async fn weak_subject_binding_key_fails_initialization_before_source_access() {
    let prepared = prepare_acceptance("0123456789012345678901234567890").await;
    let result =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await;
    let error = match result {
        Ok(_) => panic!("a 31-byte subject-binding key must be rejected"),
        Err(error) => error,
    };
    assert!(
        matches!(error, RuntimeInitializationError::Secrets),
        "weak binding key failed at the wrong boundary: {error:?}"
    );
    assert!(
        prepared
            .server
            .received_requests()
            .await
            .expect("request journal is available")
            .is_empty(),
        "initialization cannot contact an evidence source"
    );
}

#[tokio::test]
async fn readiness_fails_for_missing_credentials_tampered_audit_and_unready_signing() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    fs::remove_file(prepared.temporary.path().join("secrets/source-a-token"))
        .expect("source credential is removed");
    assert!(
        !runtime.ready().await,
        "missing source credentials deny readiness"
    );

    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    fs::write(&prepared.audit_path, b"{}\n").expect("audit is tampered");
    assert!(
        !runtime.ready().await,
        "an externally modified audit file denies readiness"
    );

    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let private = PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).expect("test signing key parses");
    let provider: Arc<dyn SigningProvider> = Arc::new(UnavailableReadinessSigner {
        delegate: LocalJwkSigner::new(private).expect("test signer builds"),
    });
    let signer = EvidenceSigner::initialize(provider, EVIDENCE_KEY_ID)
        .await
        .expect("provider self-test succeeds independently of readiness posture");
    runtime.replace_signer_for_test(signer);
    assert!(
        !runtime.ready().await,
        "unready signing provider denies readiness"
    );
}

/// Readiness asks the access-token issuer for its key set and does not let the
/// answer decide readiness.
///
/// The issuer is not this deployment's to fix, and every replica shares it. A
/// readiness check that failed on it would take the whole deployment out of
/// rotation at once, for a cause removing it from rotation cannot address, and
/// would do so while the verifier was still accepting tokens signed by keys
/// already in hand. The probe stays because the log line it produces is worth
/// having; readiness stays local because the traffic decision is.
#[tokio::test]
async fn readiness_reports_an_unretrievable_issuer_key_set_without_denying_readiness() {
    let private = PrivateJwk::parse(AUTH_PRIVATE_JWK).expect("auth test key parses");
    let issuer = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys": [private.public()]})))
        .mount(&issuer)
        .await;

    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let reachable = EvidenceRuntime::initialize_with_authenticator(
        &prepared.runtime_path,
        fetching_authenticator(&format!("{}/jwks", issuer.uri())),
    )
    .await
    .expect("runtime initializes");
    assert!(
        reachable.ready().await,
        "a retrievable issuer key set is ready"
    );

    // Port 1 on the loopback interface refuses: the shape of a private CA the
    // service does not trust or an issuer that is down, where the address is
    // configured and nothing answers on it.
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let unreachable = EvidenceRuntime::initialize_with_authenticator(
        &prepared.runtime_path,
        fetching_authenticator("http://127.0.0.1:1/jwks"),
    )
    .await
    .expect("runtime initializes");
    assert!(
        unreachable.ready().await,
        "an unretrievable issuer key set is reported, not made a traffic decision"
    );
    // The probe answered, which is what the report is made from, and answering
    // did not disturb the local readiness verdict on a second check either.
    assert!(
        unreachable.ready().await,
        "a repeated check under a suppressed probe holds the same verdict"
    );
}

#[tokio::test]
async fn access_audit_failure_blocks_credentials_and_source_access() {
    let fixture = acceptance_runtime().await;
    fs::write(&fixture.audit_path, b"{}\n").expect("audit tamper writes");

    let error = fixture
        .runtime
        .evaluate(
            "operation-access-audit-failure",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("an unverifiable access audit must fail closed");
    assert_eq!(error.problem(), ProblemCode::ServiceUnavailable);
    assert!(
        fixture
            .server
            .received_requests()
            .await
            .expect("request journal is available")
            .is_empty(),
        "source credentials and data requests remain untouched"
    );
}

#[tokio::test]
async fn access_intent_captures_default_and_overridden_execution_bounds_before_missing_credentials()
{
    for (name, configured, expected) in [
        (
            "default",
            None,
            json!({
                "maximumDataOperations": 5,
                "acquisitionDeadlineMilliseconds": 30_000,
                "maximumResponseBytes": 1_048_576
            }),
        ),
        (
            "overridden",
            Some((7, 42_000, 262_144)),
            json!({
                "maximumDataOperations": 7,
                "acquisitionDeadlineMilliseconds": 42_000,
                "maximumResponseBytes": 262_144
            }),
        ),
    ] {
        let server = MockServer::start().await;
        let prepared = prepare_fixture(
            "subject-binding-secret-canary-32-bytes-minimum",
            &server.uri(),
            &FixtureCeilings::deployment_defaults(),
        );
        if let Some((operations, deadline, bytes)) = configured {
            set_source_acquisition_bounds(&prepared.runtime_path, operations, deadline, bytes);
        }
        let runtime =
            EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
                .await
                .unwrap_or_else(|error| panic!("{name} runtime initializes: {error:?}"));
        let source_credential = prepared.temporary.path().join("secrets/source-a-token");
        fs::remove_file(&source_credential)
            .unwrap_or_else(|error| panic!("{name} source credential is removed: {error}"));

        let error = runtime
            .evaluate(
                &format!("operation-execution-bounds-{name}"),
                &access_token(None),
                &adult_request(),
            )
            .await
            .expect_err("missing credentials fail after the durable access intent");
        assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
        assert!(
            server
                .received_requests()
                .await
                .expect("source journal is available")
                .is_empty(),
            "{name} missing credentials produce no source effect"
        );

        let entries = fs::read_to_string(&prepared.audit_path)
            .expect("durable audit is readable")
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("audit envelope parses"))
            .collect::<Vec<_>>();
        let access = entries
            .iter()
            .find(|entry| entry["record"]["phase"] == "access-attempt")
            .expect("durable access intent precedes credential resolution");
        assert_eq!(access["schema"], "registry.evidence.audit/v3");
        assert_eq!(access["record"]["executionBounds"], expected, "{name}");
        assert!(!entries.iter().any(|entry| {
            entry["record"]["phase"] != "access-attempt"
                && entry["record"].get("executionBounds").is_some()
        }));
    }
}

#[tokio::test]
async fn authorization_refusal_is_minimally_audited() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(
            &prepared.runtime_path,
            authenticator_with_actor_claim("evidence_actor"),
        )
        .await
        .expect("runtime initializes with an actor claim"),
    );
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let principal = "refused-requester-principal-canary";
    let actor = "refused-actor-canary";
    let mut request = adult_request();
    request.purpose = "refused-purpose-canary".to_owned();
    let response = http
        .post("/v1/evidence")
        .add_header(
            "authorization",
            format!(
                "Bearer {}",
                access_token_for(principal, Some(json!({"evidence_actor": actor})))
            ),
        )
        .json(&serde_json::to_value(&request).expect("request serializes"))
        .await;

    assert_eq!(response.status_code(), axum::http::StatusCode::FORBIDDEN);
    assert_eq!(response.json::<Value>()["code"], json!("evidence.denied"));
    assert!(prepared
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    let mut lines = audit.lines();
    let event =
        serde_json::from_str::<Value>(lines.next().expect("one authorization refusal is durable"))
            .expect("audit line is JSON");
    assert!(lines.next().is_none(), "only one refusal event is durable");
    let record = event["record"]
        .as_object()
        .expect("the refusal record is an object");
    assert_eq!(
        record.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "actorKind",
            "actorPseudonym",
            "assuranceProfile",
            "bundleRevision",
            "clientPseudonym",
            "decision",
            "durationMilliseconds",
            "eventId",
            "occurredAt",
            "operation",
            "phase",
            "reason",
            "requesterPseudonym",
            "safeErrorCategory",
        ])
    );
    assert_eq!(
        event["schema"],
        json!("registry.evidence.audit.authorization-refusal/v2")
    );
    assert_eq!(event["phase"], json!("response"));
    assert_eq!(event["correlation"], record["operation"]);
    assert_eq!(record["phase"], json!("denial"));
    assert_eq!(record["decision"], json!("not-authorized"));
    assert_eq!(record["safeErrorCategory"], json!("not-authorized"));
    assert_eq!(record["actorKind"], json!("service"));
    assert_eq!(record["reason"], json!("authorization.profile"));
    assert!(record["requesterPseudonym"].is_string());
    assert!(record["clientPseudonym"].is_string());
    assert!(record["actorPseudonym"].is_string());
    for protected in [
        principal,
        actor,
        request.requirement.as_str(),
        request.purpose.as_str(),
        request.subjects[0].selector.profile.as_str(),
        "Amina",
        "Diallo",
        "2000-01-01",
        AUTHORITY,
        EVIDENCE_AUDIENCE,
        "signed-jws",
    ] {
        assert!(
            !audit.contains(protected),
            "the refusal event must not retain protected request or authority material"
        );
    }
}

#[tokio::test]
async fn production_rejects_development_task_assertions_before_context() {
    let fixture = acceptance_runtime_with_posture_authenticator(
        registry_platform_config::Posture::Production,
    )
    .await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    for expired in [false, true] {
        let mut claims = parent_grant_claims();
        claims["registry_posture"] = json!("development");
        if expired {
            claims["registry_grant_exp"] = json!(Utc::now().timestamp() - 1);
        }
        let authorization = format!("Bearer {}", access_token(Some(claims)));
        let discovery = http
            .get("/v1/evidence-definitions")
            .add_header("authorization", authorization.clone())
            .await;
        let assertion = http
            .post("/v1/evidence")
            .add_header("authorization", authorization)
            .json(&parent_request())
            .await;
        for response in [discovery, assertion] {
            response.assert_status_unauthorized();
            assert_eq!(
                response.json::<Value>()["code"],
                "platform.task-grant.development-assertion"
            );
        }
    }
}

#[tokio::test]
async fn development_accepts_a_verified_marked_task_assertion() {
    let fixture = acceptance_runtime_with_posture_authenticator(
        registry_platform_config::Posture::Development,
    )
    .await;
    mount_parent_source(
        &fixture.server,
        parent_source_response(vec![PARENT_REFERENCE]),
    )
    .await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let mut claims = parent_grant_claims();
    claims["registry_posture"] = json!("development");
    http.post("/v1/evidence")
        .add_header(
            "authorization",
            format!("Bearer {}", access_token(Some(claims))),
        )
        .json(&parent_request())
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn invalid_grant_refusal_keeps_only_a_valid_identifier_pseudonym() {
    let fixture = acceptance_runtime().await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    for (identifier, keep) in [
        (json!("expired-grant-canary"), true),
        (json!({"bad":"shape"}), false),
        (json!(""), false),
    ] {
        let mut claims = parent_grant_claims();
        claims["registry_grant_id"] = identifier;
        claims["registry_grant_exp"] = json!(Utc::now().timestamp() - 1);
        http.post("/v1/evidence")
            .add_header(
                "authorization",
                format!("Bearer {}", access_token(Some(claims))),
            )
            .json(&parent_request())
            .await
            .assert_status_forbidden();
        let audit = fs::read_to_string(&fixture.audit_path).unwrap();
        let event: Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
        let pseudonym = event["record"]["grantPseudonym"].as_str();
        assert_eq!(
            pseudonym.is_some(),
            keep,
            "a valid grant identifier survives grant refusal"
        );
        if let Some(pseudonym) = pseudonym {
            assert!(pseudonym.starts_with("hmac-sha256:"));
        }
        assert!(!audit.contains("expired-grant-canary"));
    }
    assert!(fixture.server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn authorization_refusal_requester_pseudonym_stays_scoped() {
    let fixture = acceptance_runtime().await;
    let principal = "scoped-refusal-principal-canary";
    let token = access_token_for(principal, None);
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    for purpose in [
        "refused-purpose-one",
        "refused-purpose-one",
        "refused-purpose-two",
    ] {
        let mut request = adult_request();
        request.purpose = purpose.to_owned();
        let response = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .json(&serde_json::to_value(request).expect("request serializes"))
            .await;
        assert_eq!(response.status_code(), axum::http::StatusCode::FORBIDDEN);
    }

    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    let audit = fs::read_to_string(&fixture.audit_path).expect("audit is readable");
    let pseudonyms = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit line is JSON"))
        .map(|event| {
            event["record"]["requesterPseudonym"]
                .as_str()
                .expect("requester pseudonym is text")
                .to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(pseudonyms.len(), 3);
    assert_eq!(pseudonyms[0], pseudonyms[1]);
    assert_ne!(pseudonyms[0], pseudonyms[2]);
    for protected in [principal, "refused-purpose-one", "refused-purpose-two"] {
        assert!(!audit.contains(protected));
    }
}

#[tokio::test]
async fn authorization_refusal_audit_failure_returns_service_unavailable() {
    let fixture = acceptance_runtime().await;
    fs::write(&fixture.audit_path, b"{}\n").expect("audit tamper writes");
    let mut request = adult_request();
    request.purpose = "refused-purpose-canary".to_owned();
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let response = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .json(&serde_json::to_value(request).expect("request serializes"))
        .await;

    assert_eq!(
        response.status_code(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        response.json::<Value>()["code"],
        json!("service.unavailable")
    );
    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
}

#[tokio::test]
async fn invalid_selector_does_not_create_an_authorization_refusal() {
    let fixture = acceptance_runtime().await;
    let error = fixture
        .runtime
        .evaluate(
            "operation-invalid-selector-no-audit",
            &access_token(Some(parent_grant_claims())),
            &parent_request_with_candidate_values(),
        )
        .await
        .expect_err("caller substitution remains an invalid selector");

    assert_eq!(error.problem(), ProblemCode::InvalidSelector);
    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    assert!(
        fs::read_to_string(&fixture.audit_path)
            .expect("audit is readable")
            .is_empty(),
        "invalid selectors must not fabricate authorization refusals"
    );
}

fn adult_request_with_family_name(family_name: &str) -> EvidenceRequest {
    request(
        "urn:example:fixture:requirement:adult-status:v1",
        "fixture-eligibility",
        vec![requested_subject(
            "subject",
            "person-demographics-v1",
            Some([
                ("given_name", "Amina"),
                ("family_name", family_name),
                ("birth_date", "2000-01-01"),
            ]),
        )],
    )
}

/// A selector value the reviewed route path cannot carry is refused before a
/// source request is sent. The durable access intent still precedes route
/// execution, including this refusal.
#[tokio::test]
async fn a_selector_value_the_source_path_cannot_carry_is_refused_before_source_access() {
    for family_name in ["a/b", "..", "100%", "a\\b"] {
        let server = MockServer::start().await;
        let prepared = prepare_fixture_with_pack_variant(
            "subject-binding-secret-canary-32-bytes-minimum",
            &server.uri(),
            &FixtureCeilings::deployment_defaults(),
            AcceptancePackVariant::PathBound,
            |_| {},
        );
        let runtime =
            EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
                .await
                .expect("runtime with a selector-bound source path initializes");
        let request = adult_request_with_family_name(family_name);

        let error = runtime
            .evaluate(
                "operation-unencodable-path-selector",
                &access_token(None),
                &request,
            )
            .await
            .expect_err("a selector value the source path cannot carry is refused");
        assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);

        let batch_error = runtime
            .evaluate_request_batch(
                "operation-unencodable-path-selector-batch",
                &access_token(None),
                &request_batch_from_request(&request, 1),
            )
            .await
            .expect_err("the request batch refuses the same selector value");
        assert_eq!(batch_error.problem(), ProblemCode::DependencyUnavailable);

        assert!(server
            .received_requests()
            .await
            .expect("request journal is available")
            .is_empty());
        let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
        assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 2);
        assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    }
}

/// A value the source path cannot carry sends no request, so the operator log
/// does not report a changed source response, the drift series stays put and
/// no source request is counted.
#[test]
fn a_lookup_that_sends_no_source_request_is_not_logged_as_source_drift() {
    let exposition = Arc::new(std::sync::Mutex::new(String::new()));
    let rendered = Arc::clone(&exposition);
    let emitted = capture_evidence_logs(|| async move {
        let server = MockServer::start().await;
        let prepared = prepare_fixture_with_pack_variant(
            "subject-binding-secret-canary-32-bytes-minimum",
            &server.uri(),
            &FixtureCeilings::deployment_defaults(),
            AcceptancePackVariant::PathBound,
            |_| {},
        );
        let runtime =
            EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
                .await
                .expect("runtime with a selector-bound source path initializes");
        for _ in 0..2 {
            let error = runtime
                .evaluate(
                    "operation-unsent-source-request",
                    &access_token(None),
                    &adult_request_with_family_name("unsent/canary"),
                )
                .await
                .expect_err("a selector value the source path cannot carry is refused");
            assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
        }
        *rendered.lock().expect("exposition lock") = crate::observability::Metrics::new(
            runtime.rate_limiter(),
            runtime.source_diagnostics(),
        )
        .render();
    });

    assert!(source_records(&emitted, PROJECTION_DRIFT).is_empty());
    let unsent = source_records(
        &emitted,
        "no source request was sent: the pack route could not build one from this lookup",
    );
    assert_eq!(unsent.len(), 1, "one record per interval: {emitted:?}");
    let raw = serde_json::to_string(&emitted).expect("captured records serialize");
    assert!(!raw.contains("canary"), "an operator log disclosed a value");
    let exposition = exposition.lock().expect("exposition lock");
    assert!(exposition
        .lines()
        .filter(|line| line.starts_with("evidence_source_shape_drift_total{"))
        .all(|line| line.ends_with(" 0")));
    assert!(
        !exposition.contains("evidence_source_requests_total{")
            && !exposition.contains("evidence_source_request_duration_seconds_"),
        "a request that was never sent was counted: {exposition}"
    );
}

/// A selector value that passes its profile but that the Source's inputs
/// schema refuses is a malformed request on the relying routes, as on the
/// public check route: it is refused during selector resolution, before any
/// audit entry or source request, the whole batch is refused when one item
/// carries it, and it is charged to the selector-failure budget.
#[tokio::test]
async fn a_selector_value_the_source_inputs_schema_refuses_is_an_invalid_selector() {
    let server = MockServer::start().await;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::InputsPattern,
        |root| {
            mutate_acceptance_configuration(&root.join("evidence.yaml"), |configuration| {
                configuration["rateLimits"]["requestsPerPrincipalPerMinute"] = json!(120);
                configuration["rateLimits"]["burstPerPrincipal"] = json!(20);
                configuration["rateLimits"]
                    ["failedSelectorAttemptsPerPrincipalAuthorityPerMinute"] = json!(2);
            });
        },
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime with a patterned inputs schema initializes");
    let refused = adult_request_with_family_name("Diallo 2");

    let error = runtime
        .evaluate(
            "operation-inputs-schema-selector",
            &access_token(None),
            &refused,
        )
        .await
        .expect_err("a value the inputs schema refuses is a malformed selector");
    assert_eq!(error.problem(), ProblemCode::InvalidSelector);

    let mut batch = request_batch_from_request(&adult_request(), 2);
    batch.items[1].subjects = refused.subjects.clone();
    let batch_error = runtime
        .evaluate_request_batch(
            "operation-inputs-schema-selector-batch",
            &access_token(None),
            &batch,
        )
        .await
        .expect_err("one refused item refuses the whole batch");
    assert_eq!(batch_error.problem(), ProblemCode::InvalidSelector);

    let exhausted = runtime
        .evaluate(
            "operation-inputs-schema-selector-exhausted",
            &access_token(None),
            &refused,
        )
        .await
        .expect_err("both refusals were charged to the selector-failure budget");
    assert_eq!(exhausted.problem(), ProblemCode::RateLimited);

    assert!(server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    assert!(
        fs::read_to_string(&prepared.audit_path)
            .expect("audit is readable")
            .is_empty(),
        "an inputs-schema refusal is not audited"
    );
}

/// The selector-resolution check refuses only what the path cannot carry: a
/// value that needs percent-encoding still reaches the source, encoded once.
#[tokio::test]
async fn an_encodable_path_selector_value_still_reaches_the_source() {
    let server = MockServer::start().await;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::PathBound,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime with a selector-bound source path initializes");

    // No source response is mounted, so the evaluation itself fails after
    // the source call; only the refusal code and the request path matter.
    let error = runtime
        .evaluate(
            "operation-encodable-path-selector",
            &access_token(None),
            &adult_request_with_family_name("Diallo Ba"),
        )
        .await
        .expect_err("the unmounted source answers no evidence");
    assert_ne!(error.problem(), ProblemCode::InvalidSelector);
    let received = server
        .received_requests()
        .await
        .expect("request journal is available");
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].url.path(), "/v1/facts/Diallo%20Ba");
}

#[tokio::test]
async fn authorized_runtime_forwards_verified_requester_and_purpose_only_to_opted_source() {
    let server = MockServer::start().await;
    let requester = "agence-citoyenne:José";
    let purpose = "fixture-eligibility";
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .and(header(
            "registry-access-requester",
            URL_SAFE_NO_PAD.encode(requester.as_bytes()),
        ))
        .and(header(
            "registry-access-purpose",
            URL_SAFE_NO_PAD.encode(purpose.as_bytes()),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "date_of_birth": "2000-01-01"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::AccessAttribution,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime with attributed source initializes");

    runtime
        .evaluate(
            "operation-source-access-attribution",
            &access_token_for(requester, None),
            &adult_request(),
        )
        .await
        .expect("authorized request succeeds");
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn missing_principal_never_falls_back_to_client_id_or_azp() {
    let fixture = acceptance_runtime_with(authenticator_with_client_admission(None, None)).await;
    let now = Utc::now().timestamp();
    let token = signed_access_token(json!({
        "iss": TOKEN_ISSUER,
        "aud": TOKEN_AUDIENCE,
        "client_id": "fallback-client-canary",
        "azp": "fallback-authorized-party-canary",
        "iat": now - 1,
        "exp": now + 3600,
        "registry_actor_kind": "service",
        "evidence_tags": ["fixture-agency"],
        "evidence_audience": EVIDENCE_AUDIENCE
    }));
    let error = fixture
        .runtime
        .evaluate("operation-missing-principal", &token, &adult_request())
        .await
        .expect_err("a token without the configured principal claim is denied");
    assert_eq!(error.problem(), ProblemCode::AuthenticationFailed);
    assert!(
        fixture
            .server
            .received_requests()
            .await
            .expect("request journal is available")
            .is_empty(),
        "authentication failure cannot acquire source credentials"
    );
    let audit = fs::read_to_string(&fixture.audit_path).expect("audit is readable");
    assert!(audit.is_empty(), "authentication failures are not audited");
    assert!(!audit.contains("fallback-client-canary"));
    assert!(!audit.contains("fallback-authorized-party-canary"));
}

/// A confirmation claim binds the token to a sender-provided proof this
/// profile does not validate. Accepting it as an ordinary bearer would
/// silently discard the constraint the authorization server issued it under,
/// so the only safe outcome is denial.
#[tokio::test]
async fn sender_constrained_tokens_are_denied_rather_than_downgraded() {
    for confirmation in [
        json!({"jkt": "sender-constraint-canary"}),
        json!({"x5t#S256": "sender-constraint-canary"}),
        json!({"jwk": {"kty": "OKP", "crv": "Ed25519", "x": "sender-constraint-canary"}}),
    ] {
        let fixture = acceptance_runtime().await;
        let token = access_token(Some(json!({"cnf": confirmation})));
        let error = fixture
            .runtime
            .evaluate("operation-sender-constrained", &token, &adult_request())
            .await
            .expect_err("a confirmation-bound token is denied");
        assert_eq!(error.problem(), ProblemCode::AuthenticationFailed);
        assert!(
            fixture
                .server
                .received_requests()
                .await
                .expect("request journal is available")
                .is_empty(),
            "a sender-constrained token cannot acquire source credentials"
        );
        let audit = fs::read_to_string(&fixture.audit_path).expect("audit is readable");
        assert!(!audit.contains("sender-constraint-canary"));
    }
}

/// The admission gate: explicit allowed clients and a required scope,
/// checked after signature verification and before any authority claim is
/// read. This is the consumer half of the case where an issuer returns a
/// correctly signed token for a known resource with zero scopes while still
/// emitting the client's static attributes — audience plus attributes alone
/// must not gain Evidence access. The tokens are in-process, test-only signed
/// fixtures; they prove consumer enforcement, not any issuer's behavior.
#[tokio::test]
async fn admission_gates_refuse_unadmitted_clients_and_missing_scopes() {
    let authenticator = admitted_authenticator(&["records-reader"], &["evidence:invoke"]);

    authenticator
        .authenticate(&access_token(Some(json!({
            "client_id": "records-reader",
            "scope": "records:read evidence:invoke",
        }))))
        .await
        .expect("the admitted client carrying the required scope authenticates");

    // The exact failure A04 names: the desired audience, the client's static
    // attributes, a valid signature — and no scope grant for this resource.
    for (label, extra) in [
        (
            "no scope claim at all",
            json!({"client_id": "records-reader"}),
        ),
        (
            "an empty scope claim",
            json!({"client_id": "records-reader", "scope": ""}),
        ),
        (
            "scopes that were narrowed to another resource",
            json!({"client_id": "records-reader", "scope": "records:read"}),
        ),
    ] {
        let includes_scope = extra.get("scope").is_some();
        let mut claims = authenticated_token_claims(TOKEN_ISSUER, "requester", Some(extra));
        if !includes_scope {
            claims.as_object_mut().unwrap().remove("scope");
        }
        let error = authenticator
            .authenticate(&signed_access_token(claims))
            .await
            .expect_err(&format!("{label} was accepted"));
        assert!(
            error.failed_check() == registry_platform_authcommon::FailedCheck::Scope,
            "{label}: {error:?}"
        );
    }

    // A client outside the allowlist is refused even with every scope, and
    // neither the principal nor the requester tags stand in for admission.
    for (label, extra) in [
        (
            "an unadmitted client identifier",
            json!({"client_id": "other-client", "scope": "evidence:invoke"}),
        ),
        (
            "no client identity at all",
            json!({"scope": "evidence:invoke"}),
        ),
    ] {
        let error = authenticator
            .authenticate(&access_token(Some(extra)))
            .await
            .expect_err(&format!("{label} was accepted"));
        assert!(
            matches!(error, AuthenticationError::Verification(_)),
            "{label}: {error:?}"
        );
    }

    /// An authenticator whose verifier carries the explicit client allowlist and
    /// whose scope gate carries the required scopes, both as a generated
    /// configuration would state them through `Authenticator::from_config`.
    fn admitted_authenticator(allowed_clients: &[&str], required_scopes: &[&str]) -> Authenticator {
        let private = PrivateJwk::parse(AUTH_PRIVATE_JWK).expect("auth test key parses");
        let jwks: JwkSet = serde_json::from_value(json!({"keys": [private.public()]}))
            .expect("static auth JWKS parses");
        let fetcher = Arc::new(JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults()));
        let verifier = Arc::new(TokenVerifier::new(
            TokenVerifierConfig::access_token_profile(
                TOKEN_ISSUER,
                vec![TOKEN_AUDIENCE.to_owned()],
                vec![Algorithm::ES256],
                vec!["at+jwt".to_owned()],
            )
            .with_allowed_clients(allowed_clients.iter().map(|id| id.to_string()).collect()),
            fetcher,
        ));
        Authenticator::new(
            verifier,
            AuthenticationClaimsConfig {
                principal_claim: "sub".to_owned(),
                requester_tags_claim: "evidence_tags".to_owned(),
                evidence_audience_claim: "evidence_audience".to_owned(),
                actor_claim: None,
            },
        )
        .with_required_scopes(
            required_scopes
                .iter()
                .map(|scope| scope.to_string())
                .collect(),
        )
        .with_resources(vec![TOKEN_AUDIENCE.to_owned()])
    }

    // Without stated admission the previous behavior stands: any
    // issuer-vouched client, and no scope gate.
    let permissive = authenticator_with_client_admission(None, None);
    permissive
        .authenticate(&access_token(Some(json!({"client_id": "other-client"}))))
        .await
        .expect("absent admission fields keep the existing behavior");
}

#[tokio::test]
async fn disclosure_audit_failure_prevents_signed_response_release() {
    let fixture = acceptance_runtime().await;
    mount_audit_tampering_adult_source(&fixture).await;
    let error = fixture
        .runtime
        .evaluate(
            "operation-disclosure-audit-failure",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("release audit failure cannot return a signed response");
    assert_eq!(error.problem(), ProblemCode::ServiceUnavailable);

    let audit = fs::read_to_string(&fixture.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert!(
        !audit.contains("date_of_birth") && !audit.contains("2000-01-01"),
        "audit failure diagnostics cannot retain source or disclosed values"
    );
}

#[tokio::test]
async fn signing_failure_is_transient_audited_and_never_releases_unsigned_evidence() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let private = PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).expect("test signing key parses");
    let delegate = LocalJwkSigner::new(private).expect("local signer builds");
    let provider = Arc::new(FailOnceAfterSelfTestSigner {
        delegate,
        calls: AtomicUsize::new(0),
    });
    let signing_provider: Arc<dyn SigningProvider> = provider.clone();
    let failing_signer = EvidenceSigner::initialize(signing_provider, EVIDENCE_KEY_ID)
        .await
        .expect("signer passes its startup self-test");
    runtime.replace_signer_for_test(failing_signer);
    mount_adult_source_expecting(&prepared.server, 2).await;

    let error = runtime
        .evaluate(
            "operation-signing-failure",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("signing failure cannot produce any success representation");
    assert_eq!(error.problem(), ProblemCode::ServiceUnavailable);
    assert_eq!(provider.readiness(), KeyReadiness::NotReady);
    assert!(
        runtime.ready().await,
        "readiness retries a failed provider so load-balanced replicas can recover"
    );
    assert_eq!(provider.readiness(), KeyReadiness::Ready);

    runtime
        .evaluate(
            "operation-signing-recovered",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect("a later signed request retries the provider and recovers");
    assert!(runtime.ready().await);

    let metrics = runtime.source_diagnostics();
    let registry = crate::observability::Metrics::new(runtime.rate_limiter(), metrics);
    let text = registry.render();
    assert!(
        text.contains("evidence_signer_requests_total{signer=\"active\",outcome=\"signing\"} 1")
    );
    assert!(
        text.contains("evidence_signer_requests_total{signer=\"active\",outcome=\"success\"} 1")
    );
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 2);
    assert_eq!(audit.matches("\"decision\":\"signing-failure\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 1);
    for canary in privacy_canaries() {
        assert!(!audit.contains(canary));
    }
}

#[tokio::test]
async fn singular_release_does_not_begin_after_its_acquisition_deadline() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    set_source_acquisition_deadline(&prepared.runtime_path, 5_000);
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let private = PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).expect("test signing key parses");
    let provider: Arc<dyn SigningProvider> = Arc::new(DelayedAfterSelfTestSigner {
        delegate: LocalJwkSigner::new(private).expect("local signer builds"),
        calls: AtomicUsize::new(0),
        delay: Duration::from_millis(6_000),
    });
    let signer = EvidenceSigner::initialize(provider, EVIDENCE_KEY_ID)
        .await
        .expect("signer passes its immediate startup self-test");
    runtime.replace_signer_for_test(signer);
    mount_adult_source_expecting(&prepared.server, 1).await;

    let error = runtime
        .evaluate(
            "operation-expired-singular-release",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("an expired acquisition cannot begin disclosure release");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert!(audit.contains("\"safeErrorCategory\":\"acquisition-budget\""));
}

/// A parent-relationship runtime whose signing step takes `signing_delay`,
/// under an acquisition deadline far longer than any grant used here.
async fn parent_runtime_with_slow_signing(
    prepared: &PreparedAcceptance,
    signing_delay: Duration,
) -> EvidenceRuntime {
    set_source_acquisition_deadline(&prepared.runtime_path, 20_000);
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let private = PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).expect("test signing key parses");
    let provider: Arc<dyn SigningProvider> = Arc::new(DelayedAfterSelfTestSigner {
        delegate: LocalJwkSigner::new(private).expect("local signer builds"),
        calls: AtomicUsize::new(0),
        delay: signing_delay,
    });
    let signer = EvidenceSigner::initialize(provider, EVIDENCE_KEY_ID)
        .await
        .expect("signer passes its immediate startup self-test");
    runtime.replace_signer_for_test(signer);
    runtime
}

fn parent_grant_token_expiring_in(seconds: i64) -> String {
    let mut claims = parent_grant_claims();
    claims["registry_grant_exp"] = json!(Utc::now().timestamp() + seconds);
    access_token(Some(claims))
}

#[tokio::test]
async fn release_admission_needs_both_the_acquisition_deadline_and_the_grant_ahead() {
    use crate::runtime::{release_admission, GrantReleaseDeadline};

    let now = tokio::time::Instant::now();
    let wall_now = Utc::now();
    let deadline =
        |expires_at| GrantReleaseDeadline::new(expires_at, wall_now.timestamp_millis(), now);
    let ahead = now + Duration::from_secs(60);
    let behind = now - Duration::from_millis(1);
    let wall_seconds = u64::try_from(wall_now.timestamp()).unwrap();
    let expiry_ahead = wall_seconds + 60;

    release_admission(ahead, None).expect("no grant leaves the acquisition deadline alone");
    release_admission(ahead, Some(deadline(expiry_ahead))).expect("both ahead admits release");
    let expired_grant =
        release_admission(ahead, Some(deadline(wall_seconds - 1))).expect_err("grant expired");
    assert_eq!(expired_grant.problem(), ProblemCode::NotAuthorized);
    assert_eq!(expired_grant.category(), "grant-expired");
    assert_eq!(
        expired_grant.check(),
        Some(registry_platform_authcommon::FailedCheck::TaskGrantExpired)
    );
    let expired_budget =
        release_admission(behind, Some(deadline(expiry_ahead))).expect_err("budget spent");
    assert_eq!(expired_budget.problem(), ProblemCode::DependencyUnavailable);
    assert_eq!(expired_budget.category(), "acquisition-budget");
    assert_eq!(
        expired_budget.check(),
        None,
        "a spent budget is not a refusal"
    );
}

#[test]
fn release_grant_deadline_stops_on_either_clock() {
    let now = tokio::time::Instant::now();
    let deadline = crate::runtime::GrantReleaseDeadline::new(120, 100_000, now);
    assert!(!deadline.is_expired_at(119_999, now));
    assert!(
        deadline.is_expired_at(120_000, now),
        "a forward wall-clock jump expires the grant"
    );
    assert!(
        deadline.is_expired_at(90_000, now + Duration::from_secs(20)),
        "a backward wall-clock jump cannot extend the grant"
    );
}

#[tokio::test]
async fn singular_release_does_not_begin_after_the_task_grant_expired() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let runtime = parent_runtime_with_slow_signing(&prepared, Duration::from_millis(7_000)).await;
    mount_parent_source(
        &prepared.server,
        parent_source_response(vec![PARENT_REFERENCE]),
    )
    .await;

    let error = runtime
        .evaluate(
            "operation-grant-expired-before-release",
            &parent_grant_token_expiring_in(5),
            &parent_request(),
        )
        .await
        .expect_err("a result that outlives its grant is not released");
    assert_eq!(
        error.problem(),
        ProblemCode::NotAuthorized,
        "the caller sees what an expired grant yields"
    );

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert!(audit.contains("\"safeErrorCategory\":\"grant-expired\""));
}

#[tokio::test]
async fn batch_release_does_not_begin_after_the_task_grant_expired() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let runtime = parent_runtime_with_slow_signing(&prepared, Duration::from_millis(7_000)).await;
    mount_parent_source(
        &prepared.server,
        parent_source_response(vec![PARENT_REFERENCE]),
    )
    .await;

    let error = runtime
        .evaluate_request_batch(
            "operation-batch-grant-expired-before-release",
            &parent_grant_token_expiring_in(5),
            &request_batch_from_request(&parent_request(), 1),
        )
        .await
        .expect_err("a batch that outlives its grant is not released");
    assert_eq!(error.problem(), ProblemCode::NotAuthorized);

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert!(audit.contains("\"safeErrorCategory\":\"grant-expired\""));
}

#[tokio::test]
async fn singular_release_inside_the_task_grant_lifetime_is_released() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let runtime = parent_runtime_with_slow_signing(&prepared, Duration::from_millis(500)).await;
    mount_parent_source(
        &prepared.server,
        parent_source_response(vec![PARENT_REFERENCE]),
    )
    .await;

    runtime
        .evaluate(
            "operation-grant-live-at-release",
            &parent_grant_token_expiring_in(60),
            &parent_request(),
        )
        .await
        .expect("a result inside the grant lifetime is released");

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 1);
}

#[tokio::test]
async fn singular_unavailable_result_needs_no_source_facts_or_disclosure_release() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    set_source_acquisition_deadline(&prepared.runtime_path, 20_000);
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let mut request = adult_request();
    request.subjects[0]
        .selector
        .values
        .as_mut()
        .expect("adult selector values exist")
        .insert(
            "given_name".to_owned(),
            SelectorValue::String("Binta".to_owned()),
        );
    mount_named_adult_source(&prepared.server, "Binta", json!({"total": 0})).await;

    let error = runtime
        .evaluate(
            "operation-unavailable-singular-deadline",
            &access_token(None),
            &request,
        )
        .await
        .expect_err("no source facts produce the closed unavailable outcome");
    assert_eq!(error.problem(), ProblemCode::EvidenceNotAvailable);

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"decision\":\"no-match\"").count(), 1);
}

#[tokio::test]
async fn admitted_release_append_completes_and_returns_bytes_after_deadline() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    // The audit stream refuses an append after five seconds, so this one stays
    // below that and above the acquisition budget.
    set_source_acquisition_deadline(&prepared.runtime_path, 2_500);
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let release_started = Arc::new(Mutex::new(None));
    let audit = EvidenceAuditLog::with_writer(
        AuditWriter::from_line_sink(
            Box::new(SlowDisclosureSink {
                bytes: Arc::clone(&captured),
                release_started: Arc::clone(&release_started),
                delay: Duration::from_millis(4_000),
            }),
            registry_platform_config::Posture::Development,
        ),
        b"deadline-test-audit-secret-at-least-32-bytes".to_vec(),
        1,
    )
    .expect("test audit builds");
    runtime.replace_audit_for_test(audit);
    mount_adult_source_expecting(&prepared.server, 1).await;

    let released = runtime
        .evaluate(
            "operation-admitted-slow-release-append",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect("an admitted append completes before its bytes return");
    let returned_at = Instant::now();
    let release_started = release_started
        .lock()
        .expect("release-start lock")
        .expect("release append started");

    assert!(
        returned_at.duration_since(release_started) >= Duration::from_millis(4_000),
        "the response waits for the noncancellable append beyond the acquisition budget"
    );
    assert!(!released.payload.is_empty());
    let audit = String::from_utf8(captured.lock().expect("captured-audit lock").clone())
        .expect("captured audit is UTF-8");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 1);
}

#[tokio::test]
async fn request_batch_release_obeys_the_earliest_item_acquisition_deadline() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    set_source_acquisition_deadline(&prepared.runtime_path, 6_000);
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let private = PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).expect("test signing key parses");
    let provider: Arc<dyn SigningProvider> = Arc::new(DelayedAfterSelfTestSigner {
        delegate: LocalJwkSigner::new(private).expect("local signer builds"),
        calls: AtomicUsize::new(0),
        delay: Duration::from_millis(4_500),
    });
    let signer = EvidenceSigner::initialize(provider, EVIDENCE_KEY_ID)
        .await
        .expect("signer passes its immediate startup self-test");
    runtime.replace_signer_for_test(signer);
    mount_adult_source_expecting(&prepared.server, 2).await;

    let error = runtime
        .evaluate_request_batch(
            "operation-expired-batch-release",
            &access_token(None),
            &adult_request_batch(2),
        )
        .await
        .expect_err("the first contributing deadline gates the complete envelope");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    assert_eq!(
        prepared
            .server
            .received_requests()
            .await
            .expect("source journal is available")
            .len(),
        2,
        "each item remains independently bounded before the shared release gate"
    );

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 2);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"phase\":\"terminal-failure\"").count(), 1);
    assert!(audit.contains("\"safeErrorCategory\":\"acquisition-budget\""));
}

#[tokio::test]
async fn request_batch_unavailable_item_contributes_to_the_earliest_deadline() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    set_source_acquisition_deadline(&prepared.runtime_path, 6_000);
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let private = PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).expect("test signing key parses");
    let provider: Arc<dyn SigningProvider> = Arc::new(DelayedAfterSelfTestSigner {
        delegate: LocalJwkSigner::new(private).expect("local signer builds"),
        calls: AtomicUsize::new(0),
        delay: Duration::from_millis(4_500),
    });
    let signer = EvidenceSigner::initialize(provider, EVIDENCE_KEY_ID)
        .await
        .expect("signer passes its immediate startup self-test");
    runtime.replace_signer_for_test(signer);

    let mut batch = adult_request_batch(2);
    set_batch_adult_given_name(&mut batch, 0, "Binta");
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .and(body_json(adult_source_request_for("Binta")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(2_000))
                .set_body_json(json!({"total": 0})),
        )
        .expect(1)
        .mount(&prepared.server)
        .await;
    mount_named_adult_source(
        &prepared.server,
        "Amina",
        json!({"total": 1, "date_of_birth": "2000-01-01"}),
    )
    .await;

    let error = runtime
        .evaluate_request_batch(
            "operation-unavailable-earliest-deadline",
            &access_token(None),
            &batch,
        )
        .await
        .expect_err("the earlier unavailable item still gates terminal release");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 2);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"phase\":\"terminal-failure\"").count(), 1);
    assert!(audit.contains("\"safeErrorCategory\":\"acquisition-budget\""));
}

#[tokio::test]
async fn configured_jwks_path_is_mechanically_the_served_route() {
    let fixture = acceptance_runtime().await;
    let configured_path = fixture.runtime.bundle().config.signing.jwks_path.clone();
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let response = http.get(&configured_path).await;
    response.assert_status_ok();
    assert_eq!(response.header("content-type"), "application/jwk-set+json");
    let keys = response.json::<crate::model::JwksDocument>();
    assert_eq!(&keys, fixture.runtime.jwks());
}

/// The declared existence-disclosure mode is an enforced invariant, not an
/// inert field: every enabled requirement declares the one closed collapse
/// mode, and the runtime's unresolved outcomes for that mode share one public
/// problem shape whether the record was absent, ambiguous, or uniquely found
/// with inconsistent derivation inputs.
#[tokio::test]
async fn declared_existence_disclosure_mode_governs_the_public_collapse() {
    let fixture = acceptance_runtime().await;
    for requirement in &fixture.runtime.bundle().config.requirements {
        assert_eq!(
            requirement.existence_disclosure,
            crate::config::ExistenceDisclosure::CollapseUnresolved,
            "{}",
            requirement.id
        );
    }

    mount_parent_source(
        &fixture.server,
        json!({"total": 1, "records": [{
            "returned_child_reference": "synthetic-other-child-record",
            "parent_references": ["synthetic-parent-reference-001"],
            "reference_namespace": "urn:example:fixture:person-reference",
            "relationship_set_contract": "urn:example:fixture:legal-parent-set:v1",
            "relationship_set_complete": true
        }]}),
    )
    .await;
    let mismatch = fixture
        .runtime
        .evaluate(
            "operation-existence-derivation-mismatch",
            &access_token(Some(parent_grant_claims())),
            &parent_request(),
        )
        .await
        .expect_err("a returned-child mismatch is not signed evidence");
    assert_eq!(mismatch.problem(), ProblemCode::EvidenceNotAvailable);

    fixture.server.reset().await;
    mount_parent_source(&fixture.server, json!({"total": 0, "records": []})).await;
    let unknown = fixture
        .runtime
        .evaluate(
            "operation-existence-unknown-record",
            &access_token(Some(parent_grant_claims())),
            &parent_request(),
        )
        .await
        .expect_err("an unknown record is not signed evidence");

    // A uniquely found record with inconsistent derivation inputs is publicly
    // indistinguishable from no record at all.
    assert_eq!(mismatch.problem(), unknown.problem());
    let trace = registry_platform_httpsec::TraceId::parse("0123456789abcdef0123456789abcdef")
        .expect("trace parses");
    assert_eq!(
        serde_json::to_value(mismatch.problem().body(trace.clone())).expect("problem serializes"),
        serde_json::to_value(unknown.problem().body(trace)).expect("problem serializes"),
    );
}

async fn activated_authority_fixture() -> (PreparedAcceptance, Arc<EvidenceRuntime>) {
    let server = MockServer::start().await;
    let profiles = RefCell::new(None);
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::Base,
        |root| {
            let path = root.join("evidence.yaml");
            let mut config: Value =
                serde_norway::from_slice(&fs::read(&path).expect("fixture config"))
                    .expect("fixture YAML");
            let mut access = config
                .as_object_mut()
                .expect("config object")
                .remove("authorityProfiles")
                .expect("target profiles");
            for profile in access
                .as_object_mut()
                .expect("profiles object")
                .values_mut()
            {
                profile["actorKind"] = json!("service");
                for grant in profile["grants"].as_array_mut().expect("grants") {
                    grant["responseFormats"] = json!(["signed-jws"]);
                }
            }
            *profiles.borrow_mut() =
                Some(serde_json::from_value(access).expect("target profiles decode"));
            config["project"] = json!("wire-fixture");
            for definition in config["requirements"].as_array_mut().expect("definitions") {
                definition["representations"] = json!(["signed-jws"]);
                definition["grantCeiling"] = json!({
                    "authorities": ["statutory"], "actorKinds": ["service"],
                    "valueOrigins": ["request", "authenticated-grant"],
                    "audiences": [EVIDENCE_AUDIENCE]
                });
            }
            fs::write(
                path,
                serde_norway::to_string(&config).expect("normalized config serializes"),
            )
            .expect("normalized config writes before package freeze");
            regenerate_discovery_description(root);
        },
    );
    let bundle =
        crate::bundle::Bundle::load(&prepared.bundle_root).expect("portable package loads");
    let authority_root = prepared.temporary.path().join("authority");
    let document = crate::authority::AuthorityDocument {
        target: "local".to_owned(),
        project: "wire-fixture".to_owned(),
        access_profiles: profiles.into_inner().expect("compiled profiles"),
        public_check: None,
    };
    crate::authority::activate(
        &authority_root,
        "local",
        &bundle.config,
        bundle.package_digest(),
        &document,
    )
    .expect("authority activation is durable");
    let mut runtime_config: Value =
        serde_norway::from_slice(&fs::read(&prepared.runtime_path).expect("runtime config"))
            .expect("runtime YAML");
    runtime_config["authority"] = json!({"root": authority_root, "target": "local"});
    make_file_writable(&prepared.runtime_path);
    fs::write(
        &prepared.runtime_path,
        serde_norway::to_string(&runtime_config).expect("runtime serializes"),
    )
    .expect("runtime authority binding writes");
    make_file_read_only(&prepared.runtime_path);
    DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("normalized deployment inputs load");
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("normalized runtime captures active authority"),
    );
    (
        PreparedAcceptance {
            temporary: prepared.temporary,
            bundle_root: prepared.bundle_root,
            runtime_path: prepared.runtime_path,
            server,
            audit_path: prepared.audit_path,
        },
        runtime,
    )
}

#[tokio::test]
async fn target_audience_ceiling_refuses_before_source_effects() {
    let (prepared, runtime) = activated_authority_fixture().await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let claims = |audience: &str, actor: &str| {
        let now = Utc::now().timestamp();
        signed_access_token(json!({
            "iss": TOKEN_ISSUER, "aud": TOKEN_AUDIENCE, "sub": "ceiling-caller",
            "iat": now - 1, "exp": now + 299, "client_id": "evidence-task-agent",
            "registry_actor_kind": actor, "evidence_tags": ["fixture-agency"],
            "evidence_audience": audience
        }))
    };
    let credential = prepared.temporary.path().join("secrets/source-a-token");
    fs::remove_file(&credential).expect("remove credential to prove refusal precedes resolution");
    for token in [
        claims("urn:outside:audience", "service"),
        claims(EVIDENCE_AUDIENCE, "human"),
    ] {
        let discovery = http
            .get("/v1/evidence-definitions")
            .add_header("authorization", format!("Bearer {token}"))
            .await;
        discovery.assert_status_ok();
        assert!(discovery
            .json::<EvidenceDefinitions>()
            .definitions
            .is_empty());
        http.post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .json(&adult_request())
            .await
            .assert_status_forbidden();
    }
    let allowed = claims(EVIDENCE_AUDIENCE, "service");
    http.post("/v1/evidence")
        .add_header("authorization", format!("Bearer {allowed}"))
        .add_header("accept", EVIDENCE_UNSIGNED_MEDIA_TYPE)
        .json(&adult_request())
        .await
        .assert_status_forbidden();
    assert!(prepared
        .server
        .received_requests()
        .await
        .expect("source journal")
        .is_empty());
    write_secret(
        credential.parent().expect("secret root"),
        "source-a-token",
        BEARER,
    );
    mount_adult_source(&prepared.server).await;
    http.post("/v1/evidence")
        .add_header("authorization", format!("Bearer {allowed}"))
        .json(&adult_request())
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn release_audit_binds_activated_authority_revision_and_effective_grants() {
    let (prepared, runtime) = activated_authority_fixture().await;
    let revision = runtime
        .bundle()
        .authority_revision()
        .expect("active authority")
        .to_owned();
    let effective = runtime
        .bundle()
        .effective_grant_digest()
        .expect("effective ceiling intersection")
        .to_owned();
    mount_adult_source_expecting(&prepared.server, 3).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let token = access_token(None);
    http.post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .json(&adult_request())
        .await
        .assert_status_ok();
    http.post("/v1/evidence/batch")
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .add_header("authorization", format!("Bearer {token}"))
        .json(&adult_request_batch(2))
        .await
        .assert_status_ok();
    let audit = fs::read_to_string(&prepared.audit_path).expect("durable release audit");
    let events = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit JSON"))
        .collect::<Vec<_>>();
    // Both single and request-batch event streams bind the captured authority.
    let mut release_count = 0;
    for event in events {
        let event = event.get("record").unwrap_or(&event);
        if event.get("authorityRevision").is_some() {
            assert_eq!(event["authorityRevision"], revision);
            assert_eq!(event["effectiveGrantDigest"], effective);
            if event["phase"] == "disclosure-release" {
                release_count += 1;
            }
        }
    }
    assert_eq!(
        release_count, 2,
        "both exact-byte disclosure events bind authority"
    );
}

#[tokio::test]
async fn configuration_revision_pin_precedes_authority_and_uri_only_uses_active_revision() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let calls = Arc::new(AtomicUsize::new(0));
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_runtime_authenticator(
            &prepared.runtime_path,
            Arc::new(CountingAuthenticator {
                delegate: authenticator(),
                authenticate_calls: Arc::clone(&calls),
            }),
        )
        .await
        .expect("runtime initializes"),
    );
    let source_credential = prepared.temporary.path().join("secrets/source-a-token");
    fs::remove_file(&source_credential)
        .expect("stale pin must precede source credential resolution");
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let token = access_token(None);
    let mut request = adult_request();
    let active = runtime
        .bundle()
        .configuration_revision(&request.requirement)
        .expect("active definition revision")
        .to_owned();
    request.expected_configuration_revision = Some(format!("sha256:{}", "0".repeat(64)));
    assert_ne!(
        request.expected_configuration_revision.as_deref(),
        Some(active.as_str())
    );
    let stale = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .json(&request)
        .await;
    stale.assert_status_forbidden();
    assert_eq!(stale.json::<Value>()["code"], json!("evidence.denied"));
    let mut batch = request_batch_from_request(&request, 2);
    batch.expected_configuration_revision = request.expected_configuration_revision.clone();
    let stale_batch = http
        .post("/v1/evidence/batch")
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .add_header("authorization", format!("Bearer {token}"))
        .json(&batch)
        .await;
    stale_batch.assert_status_forbidden();
    assert_eq!(
        calls.load(Ordering::Acquire),
        0,
        "stale pins precede identity and authority resolution"
    );
    assert!(prepared
        .server
        .received_requests()
        .await
        .expect("source journal")
        .is_empty());
    assert!(fs::read_to_string(&prepared.audit_path)
        .expect("audit readable")
        .is_empty());

    let mut local_handle = adult_request();
    local_handle.requirement = runtime
        .bundle()
        .config
        .requirements
        .iter()
        .find(|definition| definition.id == request.requirement)
        .expect("definition")
        .handle
        .clone();
    http.post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .json(&local_handle)
        .await
        .assert_status_bad_request();
    assert_eq!(
        calls.load(Ordering::Acquire),
        0,
        "local handles are not wire identities"
    );

    write_secret(
        source_credential.parent().expect("secret root"),
        "source-a-token",
        BEARER,
    );
    mount_adult_source_expecting(&prepared.server, 2).await;
    for expected in [Some(active.clone()), None] {
        let mut current = adult_request();
        current.expected_configuration_revision = expected;
        let response = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .json(&current)
            .await;
        response.assert_status_ok();
        let serialized =
            serde_json::to_vec(&response.json::<FlattenedJws>()).expect("JWS serializes");
        let policy = verification_policy(&runtime, &current, &serialized);
        let assertion = verify_flattened_jws(&serialized, runtime.jwks(), &policy)
            .expect("independent verifier accepts the active revision");
        assert_eq!(assertion.configuration_revision, active);
    }
    assert_eq!(calls.load(Ordering::Acquire), 2);
}

#[tokio::test]
async fn request_nonce_is_strict_and_never_reaches_source_or_audit() {
    let fixture = acceptance_runtime().await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let token = access_token(None);

    // Missing, empty, UUID, short, long, padded, wrong-alphabet, oversized,
    // and noncanonical final-symbol nonces fail before authorization,
    // credential acquisition, or source access, with a problem whose static
    // detail names the expected format.
    let base = serde_json::to_value(adult_request()).expect("request serializes");
    let mut variants = Vec::new();
    let mut missing = base.clone();
    missing
        .as_object_mut()
        .expect("request is an object")
        .remove("requestNonce");
    variants.push(missing);
    for nonce in [
        String::new(),
        "6f1c2e0a-4b7d-4c1e-9f3a-2d8b5e7c9a10".to_owned(),
        "A".repeat(42),
        "A".repeat(44),
        format!("{}=", "A".repeat(42)),
        format!("{}+", "A".repeat(42)),
        format!("{}B", "A".repeat(42)),
        "A".repeat(4096),
    ] {
        let mut variant = base.clone();
        variant["requestNonce"] = json!(nonce);
        variants.push(variant);
    }
    for variant in variants {
        let response = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .json(&variant)
            .await;
        assert_eq!(response.status_code(), axum::http::StatusCode::BAD_REQUEST);
        let problem = response.json::<Value>();
        assert_eq!(problem["code"], json!("request.nonce-invalid"), "{variant}");
        let detail = problem["detail"].as_str().expect("detail is text");
        for named in ["requestNonce", "32", "base64url", "43"] {
            assert!(detail.contains(named), "detail names {named}: {detail}");
        }
        if let Some(sent) = variant["requestNonce"].as_str().filter(|s| !s.is_empty()) {
            assert!(
                !problem.to_string().contains(sent),
                "problem echoes no nonce"
            );
        }
    }
    // A duplicate requestNonce member fails strict JSON parsing.
    let duplicate = build_app(Arc::clone(&fixture.runtime))
        .oneshot(
            HttpRequest::builder()
                .method("POST")
                .uri("/v1/evidence")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"requestNonce":"{0}","requestNonce":"{0}","requirement":"urn:example:fixture:requirement:adult-status:v1","purpose":"fixture-eligibility","subjects":[{{"role":"subject","selector":{{"profile":"person-demographics-v1","values":{{"given_name":"Amina","family_name":"Diallo","birth_date":"2000-01-01"}}}}}}]}}"#,
                    "A".repeat(43)
                )))
                .expect("duplicate-nonce request builds"),
        )
        .await
        .expect("router responds");
    assert_eq!(duplicate.status(), axum::http::StatusCode::BAD_REQUEST);
    assert!(
        fixture
            .server
            .received_requests()
            .await
            .expect("request journal is available")
            .is_empty(),
        "invalid nonces must fail before credential acquisition or source access"
    );
    assert!(
        fs::read_to_string(&fixture.audit_path)
            .expect("audit is readable")
            .is_empty(),
        "invalid nonces must not fabricate audit events"
    );

    // A unique canary nonce is echoed exactly into the signed payload and
    // reaches nothing else: not the source request, not native audit.
    mount_adult_source(&fixture.server).await;
    let request = adult_request();
    let nonce = request.request_nonce.clone();
    let response = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .json(&request)
        .await;
    response.assert_status_ok();
    let jws = response.json::<FlattenedJws>();
    let payload = URL_SAFE_NO_PAD
        .decode(&jws.payload)
        .expect("payload decodes");
    let evidence: Evidence = serde_json::from_slice(&payload).expect("payload parses");
    assert_eq!(
        evidence.request_nonce.as_deref(),
        Some(nonce.as_str()),
        "exact nonce echo"
    );

    let audit = wait_for_audit_counts(&fixture.audit_path, 1, 1).await;
    assert!(
        !audit.contains(&nonce),
        "the request nonce must never be recorded in native audit"
    );
    for received in fixture
        .server
        .received_requests()
        .await
        .expect("request journal is available")
    {
        assert!(!received.url.as_str().contains(&nonce));
        assert!(!String::from_utf8_lossy(&received.body).contains(&nonce));
        for header_name in received.headers.keys() {
            let value = received.headers[header_name].to_str().unwrap_or_default();
            assert!(!value.contains(&nonce));
        }
    }
}

#[tokio::test]
async fn request_batch_bounds_unique_nonces_and_every_item_before_source_access() {
    let fixture = acceptance_runtime().await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let token = access_token(None);

    let mut duplicate = adult_request_batch(2);
    duplicate.items[1].request_nonce = duplicate.items[0].request_nonce.clone();
    let mut uuid_nonce = adult_request_batch(2);
    uuid_nonce.items[1].request_nonce = "6f1c2e0a-4b7d-4c1e-9f3a-2d8b5e7c9a10".to_owned();
    let mut invalid_later_item = adult_request_batch(2);
    invalid_later_item.items[1].subjects[0]
        .selector
        .values
        .as_mut()
        .expect("request selector values exist")
        .insert(
            "caller_extra".to_owned(),
            SelectorValue::String("must-not-reach-source".to_owned()),
        );

    for (request, expected_code) in [
        (adult_request_batch(0), "evidence.invalid-request"),
        (adult_request_batch(17), "evidence.invalid-request"),
        (duplicate, "request.nonce-invalid"),
        (uuid_nonce, "request.nonce-invalid"),
        (invalid_later_item, "request.selector-invalid"),
    ] {
        let response = http
            .post("/v1/evidence/batch")
            .add_header("authorization", format!("Bearer {token}"))
            .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
            .json(&request)
            .await;
        assert_eq!(response.status_code(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(response.json::<Value>()["code"], expected_code);
    }
    let mut unauthorized = adult_request_batch(2);
    unauthorized.purpose = "fixture-routing".to_owned();
    let refused = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {token}"))
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .json(&unauthorized)
        .await;
    assert_eq!(refused.status_code(), axum::http::StatusCode::FORBIDDEN);
    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("source journal is available")
        .is_empty());
}

#[tokio::test]
async fn request_batch_later_authorization_refusal_precedes_missing_source_credential_resolution() {
    let server = MockServer::start().await;
    let prepared = prepare_fixture(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
    );
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes before its source credential is removed"),
    );
    let source_credential = prepared.temporary.path().join("secrets/source-a-token");
    fs::remove_file(&source_credential).expect("source credential canary is removed");
    assert!(!source_credential.exists());

    let mut batch = adult_request_batch(2);
    batch.items[1].subjects[0] = requested_subject(
        "subject",
        "residence-record-v1",
        Some([("record_reference", "synthetic-residence-record-001")]),
    );
    let http = TestServer::new(build_app(runtime));
    let response = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .json(&batch)
        .await;

    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(response.json::<Value>()["code"], json!("evidence.denied"));
    assert!(server
        .received_requests()
        .await
        .expect("source journal is available")
        .is_empty());
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.lines().count(), 1);
    let refusal: Value = serde_json::from_str(
        audit
            .lines()
            .next()
            .expect("authorization refusal is durable"),
    )
    .expect("authorization refusal parses");
    assert_eq!(
        refusal["schema"],
        json!("registry.evidence.audit.authorization-refusal/v2")
    );
    assert!(refusal["record"].get("schema").is_none());
    assert_eq!(refusal["record"]["decision"], json!("not-authorized"));
    assert!(!audit.contains("access-attempt"));
    assert!(!audit.contains("terminal-failure"));
    assert!(!audit.contains("disclosure-release"));
}

#[tokio::test]
async fn request_batch_accept_negotiation_is_exact_and_precedes_source_access() {
    let fixture = acceptance_runtime().await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let token = access_token(None);

    let missing = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {token}"))
        .json(&adult_request_batch(1))
        .await;
    assert_eq!(missing.status_code(), StatusCode::NOT_ACCEPTABLE);
    assert_eq!(missing.json::<Value>()["code"], "format.unsupported");
    assert_eq!(missing.header("vary"), "Accept");

    for invalid in [
        "*/*",
        EVIDENCE_JWS_MEDIA_TYPE,
        EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE,
        "application/vnd.registrystack.evidence.request-batch+json; charset=utf-8",
        "application/vnd.registrystack.evidence.request-batch+json;q=1",
        "application/vnd.registrystack.evidence.request-batch+json, application/jose+json",
        "application/json",
    ] {
        let response = http
            .post("/v1/evidence/batch")
            .add_header("authorization", format!("Bearer {token}"))
            .add_header("accept", invalid)
            .json(&adult_request_batch(1))
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::NOT_ACCEPTABLE,
            "{invalid}"
        );
        assert_eq!(response.json::<Value>()["code"], "format.unsupported");
        assert_eq!(response.header("vary"), "Accept");
    }

    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("source journal is available")
        .is_empty());
}

#[tokio::test]
async fn request_batch_authenticates_once_and_atomically_charges_the_complete_item_count() {
    let server = MockServer::start().await;
    let mut ceilings = FixtureCeilings::deployment_defaults();
    ceilings.requests_per_principal_per_minute = 3;
    ceilings.burst_per_principal = 3;
    let prepared = prepare_fixture(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &ceilings,
    );
    let authenticate_calls = Arc::new(AtomicUsize::new(0));
    let counting_authenticator: Arc<dyn RuntimeAuthenticator> = Arc::new(CountingAuthenticator {
        delegate: authenticator(),
        authenticate_calls: Arc::clone(&authenticate_calls),
    });
    let runtime = EvidenceRuntime::initialize_with_runtime_authenticator(
        &prepared.runtime_path,
        counting_authenticator,
    )
    .await
    .expect("runtime with a three-token principal bucket initializes");
    let mut two_items = adult_request_batch(2);
    two_items.purpose = "fixture-routing".to_owned();

    let first = runtime
        .evaluate_request_batch(
            "operation-request-batch-rate-first",
            &access_token(None),
            &two_items,
        )
        .await
        .expect_err("authorization refusal follows the complete two-token admission");
    assert_eq!(first.problem(), ProblemCode::NotAuthorized);
    assert_eq!(authenticate_calls.load(Ordering::Acquire), 1);

    let rejected = runtime
        .evaluate_request_batch(
            "operation-request-batch-rate-atomic-refusal",
            &access_token(None),
            &two_items,
        )
        .await
        .expect_err("two remaining tokens are required atomically");
    assert_eq!(rejected.problem(), ProblemCode::RateLimited);
    assert_eq!(authenticate_calls.load(Ordering::Acquire), 2);

    let mut one_item = adult_request_batch(1);
    one_item.purpose = "fixture-routing".to_owned();
    let last_token = runtime
        .evaluate_request_batch(
            "operation-request-batch-rate-last-token",
            &access_token(None),
            &one_item,
        )
        .await
        .expect_err("the failed weighted admission consumed no partial token");
    assert_eq!(last_token.problem(), ProblemCode::NotAuthorized);
    assert_eq!(authenticate_calls.load(Ordering::Acquire), 3);
    assert!(server
        .received_requests()
        .await
        .expect("source journal is available")
        .is_empty());
}

/// A batch costs one token per item, and a principal's bucket never holds
/// more than `burstPerPrincipal` tokens. A batch larger than the burst can
/// therefore never be admitted however long its caller waits, so it is refused
/// as an invalid request, without a retry hint and without charging anything,
/// rather than as a rate limit that invites a retry which cannot succeed.
#[tokio::test]
async fn request_batch_larger_than_the_burst_is_refused_without_a_retry_hint() {
    let server = MockServer::start().await;
    let mut ceilings = FixtureCeilings::deployment_defaults();
    ceilings.requests_per_principal_per_minute = 60;
    ceilings.burst_per_principal = 2;
    let prepared = prepare_fixture(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &ceilings,
    );
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime with a two-token principal bucket initializes"),
    );
    let mut three_items = adult_request_batch(3);
    three_items.purpose = "fixture-routing".to_owned();

    let refused = runtime
        .evaluate_request_batch(
            "operation-request-batch-above-burst",
            &access_token(None),
            &three_items,
        )
        .await
        .expect_err("three items can never fit a two-token bucket");
    assert_eq!(refused.problem(), ProblemCode::MalformedRequest);
    assert_eq!(refused.category(), "request-cost");

    // Nothing was charged: the whole burst still admits a batch that fits.
    let mut two_items = adult_request_batch(2);
    two_items.purpose = "fixture-routing".to_owned();
    let admitted = runtime
        .evaluate_request_batch(
            "operation-request-batch-at-burst",
            &access_token(None),
            &two_items,
        )
        .await
        .expect_err("authorization refusal follows the complete two-token admission");
    assert_eq!(admitted.problem(), ProblemCode::NotAuthorized);

    // Over HTTP the refusal carries no Retry-After, because no wait admits it.
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let response = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .json(&three_items)
        .await;
    assert_eq!(response.status_code(), axum::http::StatusCode::BAD_REQUEST);
    // The frozen public problem contract selects title and detail by code
    // alone, and every shipped client matches the exact tuple, so the caller
    // gets the registered invalid-request body: no batch size, burst, or other
    // configured limit, and no Retry-After.
    let problem = response.json::<Value>();
    let trace_id = problem["traceId"].clone();
    assert_eq!(
        problem,
        json!({
            "type": "https://id.registrystack.org/problems/registry-evidence/evidence/invalid-request",
            "title": "Evidence request is invalid",
            "status": 400,
            "detail": "the Evidence request is invalid",
            "code": "evidence.invalid-request",
            "traceId": trace_id,
        })
    );
    assert!(response.maybe_header("retry-after").is_none());
    assert!(server
        .received_requests()
        .await
        .expect("source journal is available")
        .is_empty());
}

#[tokio::test]
async fn request_batch_sequential_fallback_serves_all_four_coequal_definitions() {
    let fixture = acceptance_runtime().await;
    let cases = [
        ("adult", adult_request(), access_token(None)),
        ("residence", residence_request(), access_token(None)),
        ("licence", licence_request(), access_token(None)),
        (
            "relationship",
            parent_request(),
            access_token(Some(parent_grant_claims())),
        ),
    ];

    for (name, request, token) in cases {
        match name {
            "adult" => mount_adult_source_expecting(&fixture.server, 2).await,
            "residence" => mount_residence_source_expecting(&fixture.server, 2).await,
            "licence" => mount_licence_source_expecting(&fixture.server, 2).await,
            "relationship" => {
                mount_parent_source_expecting(
                    &fixture.server,
                    parent_source_response(vec![PARENT_REFERENCE]),
                    2,
                )
                .await;
            }
            _ => unreachable!("closed acceptance definition"),
        }
        let batch = request_batch_from_request(&request, 2);
        let released = fixture
            .runtime
            .evaluate_request_batch(
                &format!("operation-request-batch-definition-{name}"),
                &token,
                &batch,
            )
            .await
            .unwrap_or_else(|error| panic!("{name} request batch evaluates: {error:?}"));
        let envelope: EvidenceRequestBatchResponse =
            serde_json::from_slice(released.bytes()).expect("request-batch response parses");
        assert_eq!(envelope.items.len(), 2, "{name}");
        let evidence = envelope
            .items
            .iter()
            .enumerate()
            .map(|(index, item)| match item {
                EvidenceRequestBatchResponseItem::Evidence { evidence } => {
                    let evidence = decode_evidence(evidence);
                    assert_eq!(
                        evidence.request_nonce.as_deref(),
                        Some(batch.items[index].request_nonce.as_str()),
                        "{name}/{index}"
                    );
                    evidence
                }
                EvidenceRequestBatchResponseItem::EvidenceNotAvailable => {
                    panic!("{name}/{index} is available")
                }
            })
            .collect::<Vec<_>>();
        assert_ne!(evidence[0].id, evidence[1].id, "{name}");
        assert_eq!(
            fixture
                .server
                .received_requests()
                .await
                .expect("source journal is available")
                .len(),
            2,
            "{name} executes one sequential source call per item"
        );
        fixture.server.reset().await;
    }
}

#[tokio::test]
async fn request_batch_source_neutral_fixture_preserves_item_order_and_outcomes() {
    let mut batch = adult_request_batch(3);
    set_batch_adult_given_name(&mut batch, 1, "Binta");
    set_batch_adult_given_name(&mut batch, 2, "Cara");

    let sequential_server = MockServer::start().await;
    let sequential_prepared = prepare_fixture(
        "subject-binding-secret-canary-32-bytes-minimum",
        &sequential_server.uri(),
        &FixtureCeilings::deployment_defaults(),
    );
    let sequential_runtime = EvidenceRuntime::initialize_with_authenticator(
        &sequential_prepared.runtime_path,
        authenticator(),
    )
    .await
    .expect("sequential runtime initializes");
    mount_named_adult_source(
        &sequential_server,
        "Amina",
        json!({"total": 1, "date_of_birth": "2000-01-01"}),
    )
    .await;
    mount_named_adult_source(&sequential_server, "Binta", json!({"total": 0})).await;
    mount_named_adult_source(
        &sequential_server,
        "Cara",
        json!({"total": 1, "date_of_birth": "2001-01-01"}),
    )
    .await;
    let sequential = sequential_runtime
        .evaluate_request_batch(
            "operation-request-batch-source-sequential",
            &access_token(None),
            &batch,
        )
        .await
        .expect("sequential request batch evaluates");
    let sequential: EvidenceRequestBatchResponse =
        serde_json::from_slice(sequential.bytes()).expect("sequential response parses");

    assert!(matches!(
        sequential.items.as_slice(),
        [
            EvidenceRequestBatchResponseItem::Evidence { .. },
            EvidenceRequestBatchResponseItem::EvidenceNotAvailable,
            EvidenceRequestBatchResponseItem::Evidence { .. }
        ]
    ));
    let requests = sequential_server
        .received_requests()
        .await
        .expect("sequential journal is available");
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests
            .iter()
            .map(|request| serde_json::from_slice::<Value>(&request.body)
                .expect("source request is JSON")["lookup"]["given_name"]
                .as_str()
                .expect("given name is a string")
                .to_owned())
            .collect::<Vec<_>>(),
        ["Amina", "Binta", "Cara"]
    );
    assert_eq!(
        request_batch_audit_access_indices(&sequential_prepared.audit_path),
        [vec![0], vec![1], vec![2]]
    );
    let execution_bounds = request_batch_audit_execution_bounds(&sequential_prepared.audit_path);
    assert_eq!(execution_bounds.len(), 3);
    assert!(execution_bounds.iter().all(|bounds| {
        bounds
            == &json!({
                "maximumDataOperations": 5,
                "acquisitionDeadlineMilliseconds": 30_000,
                "maximumResponseBytes": 1_048_576
            })
    }));
    let audit = fs::read_to_string(&sequential_prepared.audit_path).expect("audit is readable");
    for entry in audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit envelope parses"))
        .filter(|entry| entry["record"]["phase"] != "access-attempt")
    {
        assert!(entry["record"].get("executionBounds").is_none());
    }
}

#[tokio::test]
async fn request_batch_first_source_failure_aborts_after_one_call_without_sequential_fanout() {
    let server = MockServer::start().await;
    let prepared = prepare_fixture(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
    );
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("optimized runtime initializes"),
    );
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;

    let mut batch = adult_request_batch(3);
    set_batch_adult_given_name(&mut batch, 1, "Binta");
    set_batch_adult_given_name(&mut batch, 2, "Cara");
    let http = TestServer::new(build_app(runtime));
    let response = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .json(&batch)
        .await;

    assert_eq!(response.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.header("content-type"), "application/problem+json");
    let problem = response.json::<Value>();
    assert_eq!(problem["code"], json!("source.unavailable"));
    assert!(problem.get("items").is_none());

    let journal = server
        .received_requests()
        .await
        .expect("source journal is available");
    assert_eq!(
        journal.len(),
        1,
        "only the optimized physical call executes"
    );
    let physical_request: Value =
        serde_json::from_slice(&journal[0].body).expect("source request is JSON");
    assert_eq!(
        physical_request["lookup"]["given_name"], "Amina",
        "only the first logical item reaches the source"
    );
    assert!(
        physical_request.get("requests").is_none(),
        "the retired physical batch envelope is not used"
    );

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"phase\":\"terminal-failure\"").count(), 1);
    assert_eq!(
        request_batch_audit_access_indices(&prepared.audit_path),
        [vec![0]]
    );
    let terminal = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit envelope parses"))
        .find(|event| event["record"]["phase"] == "terminal-failure")
        .expect("one terminal failure exists");
    assert_eq!(terminal["record"]["decision"], json!("aborted"));
    assert_eq!(
        terminal["record"]["safeErrorCategory"],
        json!("source-status")
    );
    for prohibited in [
        "itemGroups",
        "itemIndices",
        "sourceId",
        "adapterId",
        "outcomes",
        "signingKeyId",
    ] {
        assert!(terminal["record"].get(prohibited).is_none(), "{prohibited}");
    }
}

#[tokio::test]
async fn request_batch_malformed_sequential_extraction_aborts_without_partial_release() {
    assert_sequential_batch_protocol_failure(
        "operation-request-batch-malformed-extraction",
        AcceptancePackVariant::MalformedLookupResult,
    )
    .await;
    assert_sequential_batch_protocol_failure(
        "operation-request-batch-invalid-fact-set",
        AcceptancePackVariant::ExtraFact,
    )
    .await;
}

async fn assert_sequential_batch_protocol_failure(operation: &str, variant: AcceptancePackVariant) {
    let server = MockServer::start().await;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        variant,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("sequential runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "date_of_birth": "2000-01-01"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = runtime
        .evaluate_request_batch(operation, &access_token(None), &adult_request_batch(2))
        .await
        .expect_err("a malformed sequential member aborts the outer batch");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    assert_eq!(
        server
            .received_requests()
            .await
            .expect("source journal is available")
            .len(),
        1,
        "the second logical item must not execute after the global fault"
    );
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"phase\":\"terminal-failure\"").count(), 1);
    let terminal = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit envelope parses"))
        .find(|event| event["record"]["phase"] == "terminal-failure")
        .expect("one terminal failure exists");
    assert_eq!(terminal["record"]["safeErrorCategory"], "source-protocol");
    assert!(terminal["record"].get("outcomes").is_none());
    let retained = format!("{error:?} {error}\n{audit}");
    for protected in ["PrivacyCanary", "outside-closed-vocabulary", "2000-01-01"] {
        assert!(
            !retained.contains(protected),
            "failure retained {protected}"
        );
    }
}

#[tokio::test]
async fn request_batch_later_signing_failure_releases_no_partial_envelope() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let private = PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).expect("test signing key parses");
    let delegate = LocalJwkSigner::new(private).expect("local signer builds");
    let provider: Arc<dyn SigningProvider> = Arc::new(FailOnNthSignatureSigner {
        delegate,
        calls: AtomicUsize::new(0),
        // Startup self-test is call zero, the first item is call one, and the
        // second item fails after the first item was fully signed in memory.
        fail_at: 2,
    });
    let failing_signer = EvidenceSigner::initialize(provider, EVIDENCE_KEY_ID)
        .await
        .expect("signer passes its startup self-test");
    runtime.replace_signer_for_test(failing_signer);
    mount_adult_source_expecting(&prepared.server, 2).await;

    let http = TestServer::new(build_app(Arc::new(runtime)));
    let response = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .json(&adult_request_batch(3))
        .await;
    assert_eq!(response.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.header("content-type"), "application/problem+json");
    let body = response.text();
    assert!(!body.contains("payload") && !body.contains("signature"));

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"phase\":\"terminal-failure\"").count(), 1);
    let terminal = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit envelope parses"))
        .find(|event| event["record"]["phase"] == "terminal-failure")
        .expect("one terminal failure exists");
    let record = terminal["record"]
        .as_object()
        .expect("terminal failure is an object");
    for forbidden in [
        "itemIndices",
        "itemGroups",
        "sourceId",
        "adapterId",
        "outcomes",
        "signingKeyId",
        "disclosedConcepts",
    ] {
        assert!(
            !record.contains_key(forbidden),
            "terminal carries {forbidden}"
        );
    }
    assert_eq!(record["safeErrorCategory"], "signing");
}

#[tokio::test]
async fn request_batch_records_the_same_call_context_on_every_access_attempt() {
    assert_request_batch_call_context(Some(expected_person_call_context())).await;
}

#[tokio::test]
async fn request_batch_without_context_writes_no_call_context() {
    assert_request_batch_call_context(None).await;
}

async fn assert_request_batch_call_context(expected: Option<Value>) {
    let prepared = prepare_sqlite_publication("https://source.invalid", Utc::now());
    configure_call_context(&prepared.runtime_path);
    mount_session_jwks(&prepared.temporary);
    let runtime = initialize_call_context_fixture(&prepared, true)
        .await
        .unwrap();
    let http = TestServer::new(build_app(Arc::new(runtime)));
    let bearer = access_token(None);
    let mut post = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {bearer}"))
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE);
    if expected.is_some() {
        let token = signed_call_context(&bearer, TOKEN_AUDIENCE, false);
        post = post.add_header(TXN_TOKEN_HEADER, token);
    }
    let response = post.json(&adult_request_batch(2)).await;
    response.assert_status_ok();
    let trace = registry_platform_httpsec::response_trace_id(response.headers()).unwrap();

    let audit = fs::read_to_string(&prepared.audit_path).unwrap();
    let mut entries = audit_entries(&audit);
    for index in 0..2 {
        let access = entries.next().expect("one access per item");
        let record = &access["record"];
        assert_eq!(record["phase"], "access-attempt");
        assert_eq!(record["itemIndices"], json!([index]));
        assert_eq!(record["traceId"], trace.as_str());
        assert_eq!(record.get("callContext"), expected.as_ref());
    }
    let release = entries.next().expect("one terminal release");
    assert_eq!(release["record"]["phase"], "disclosure-release");
    assert!(release["record"].get("callContext").is_none());
    assert!(release["record"].get("traceId").is_none());
    assert!(entries.next().is_none());
}

#[tokio::test]
async fn request_batch_access_traces_match_response_and_keep_operation_distinct() {
    let prepared = prepare_sqlite_publication("https://source.invalid", Utc::now());
    let runtime = initialize_call_context_fixture(&prepared, true)
        .await
        .unwrap();
    let http = TestServer::new(build_app(Arc::new(runtime)));
    let bearer = access_token(None);
    let inbound = "0123456789abcdef0123456789abcdef";
    let mut response_traces = Vec::new();
    for with_parent in [true, true, false] {
        let mut post = http
            .post("/v1/evidence/batch")
            .add_header("authorization", format!("Bearer {bearer}"))
            .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE);
        if with_parent {
            post = post.add_header("traceparent", format!("00-{inbound}-0123456789abcdef-01"));
        }
        let response = post.json(&adult_request_batch(2)).await;
        response.assert_status_ok();
        let trace = registry_platform_httpsec::response_trace_id(response.headers()).unwrap();
        assert_eq!(trace.as_str() == inbound, with_parent);
        response_traces.push(trace.to_string());
    }

    let audit = fs::read_to_string(&prepared.audit_path).unwrap();
    let mut entries = audit_entries(&audit);
    let mut operations = BTreeSet::new();
    for trace in response_traces {
        let first = entries.next().expect("first access");
        let operation = first["record"]["operation"].as_str().unwrap().to_owned();
        assert!(operations.insert(operation.clone()));
        assert_ne!(operation, trace);
        let second = entries.next().expect("second access");
        for (index, access) in [first, second].iter().enumerate() {
            assert_eq!(access["correlation"], operation);
            let record = &access["record"];
            assert_eq!(record["operation"], operation);
            assert_eq!(record["phase"], "access-attempt");
            assert_eq!(record["itemIndices"], json!([index]));
            assert_eq!(record["traceId"], trace);
        }
        let release = entries.next().expect("one terminal release");
        assert_eq!(release["correlation"], operation);
        assert_eq!(release["record"]["operation"], operation);
        assert_eq!(release["record"]["phase"], "disclosure-release");
        assert!(release["record"].get("traceId").is_none());
    }
    assert!(entries.next().is_none());
}

#[tokio::test]
async fn request_batch_preserves_order_and_independent_ids_nonces_with_mixed_outcomes() {
    let fixture = acceptance_runtime().await;
    let mut batch = adult_request_batch(3);
    set_batch_adult_given_name(&mut batch, 1, "Binta");
    set_batch_adult_given_name(&mut batch, 2, "Cara");
    mount_named_adult_source(
        &fixture.server,
        "Amina",
        json!({"total": 1, "date_of_birth": "2000-01-01"}),
    )
    .await;
    mount_named_adult_source(&fixture.server, "Binta", json!({"total": 0})).await;
    mount_named_adult_source(
        &fixture.server,
        "Cara",
        json!({"total": 1, "date_of_birth": "2001-01-01"}),
    )
    .await;

    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let response = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .json(&batch)
        .await;
    response.assert_status_ok();
    assert_eq!(
        response.header("content-type"),
        EVIDENCE_REQUEST_BATCH_MEDIA_TYPE
    );
    let envelope = response.json::<EvidenceRequestBatchResponse>();
    assert_eq!(envelope.items.len(), 3);
    let first = match &envelope.items[0] {
        EvidenceRequestBatchResponseItem::Evidence { evidence } => decode_evidence(evidence),
        EvidenceRequestBatchResponseItem::EvidenceNotAvailable => panic!("first is available"),
    };
    assert!(matches!(
        envelope.items[1],
        EvidenceRequestBatchResponseItem::EvidenceNotAvailable
    ));
    let third = match &envelope.items[2] {
        EvidenceRequestBatchResponseItem::Evidence { evidence } => decode_evidence(evidence),
        EvidenceRequestBatchResponseItem::EvidenceNotAvailable => panic!("third is available"),
    };
    assert_eq!(
        first.request_nonce.as_deref(),
        Some(batch.items[0].request_nonce.as_str())
    );
    assert_eq!(
        third.request_nonce.as_deref(),
        Some(batch.items[2].request_nonce.as_str())
    );
    assert_ne!(first.id, third.id);
    assert_eq!(first.observed_at, third.observed_at);
    assert_eq!(first.issued_at, third.issued_at);
    assert_eq!(first.issued_at, first.observed_at);

    let audit = fs::read_to_string(&fixture.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 3);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 1);
    assert!(audit.contains("\"itemIndices\":[0]"));
    assert!(audit.contains("\"itemIndices\":[1]"));
    assert!(audit.contains("\"itemIndices\":[2]"));
    assert!(audit.contains("\"outcome\":\"evidence-not-available\""));
    for item in &batch.items {
        assert!(!audit.contains(&item.request_nonce));
    }
}

#[tokio::test]
async fn request_batch_all_unavailable_is_200_and_records_no_signing_key() {
    let fixture = acceptance_runtime().await;
    let mut batch = adult_request_batch(2);
    set_batch_adult_given_name(&mut batch, 1, "Binta");
    mount_named_adult_source(&fixture.server, "Amina", json!({"total": 0})).await;
    mount_named_adult_source(&fixture.server, "Binta", json!({"total": 0})).await;

    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let response = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .json(&batch)
        .await;
    response.assert_status_ok();
    assert!(response
        .json::<EvidenceRequestBatchResponse>()
        .items
        .iter()
        .all(|item| matches!(item, EvidenceRequestBatchResponseItem::EvidenceNotAvailable)));
    let audit = fs::read_to_string(&fixture.audit_path).expect("audit is readable");
    let release = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit envelope parses"))
        .find(|event| event["record"]["phase"] == "disclosure-release")
        .expect("one terminal release exists");
    assert!(release["record"].get("signingKeyId").is_none());
}

#[tokio::test]
async fn request_batch_later_dependency_failure_has_one_value_free_abort_and_no_release() {
    let fixture = acceptance_runtime().await;
    let mut batch = adult_request_batch(3);
    set_batch_adult_given_name(&mut batch, 1, "Binta");
    set_batch_adult_given_name(&mut batch, 2, "Cara");
    mount_named_adult_source(
        &fixture.server,
        "Amina",
        json!({"total": 1, "date_of_birth": "2000-01-01"}),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .and(body_json(adult_source_request_for("Binta")))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&fixture.server)
        .await;

    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let response = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .json(&batch)
        .await;
    assert_eq!(
        response.status_code(),
        ProblemCode::DependencyUnavailable.status()
    );
    assert_eq!(response.json::<Value>()["code"], "source.unavailable");
    assert_eq!(
        fixture
            .server
            .received_requests()
            .await
            .expect("source journal is available")
            .len(),
        2,
        "a later item is not contacted after the outer abort"
    );
    assert_eq!(
        request_batch_audit_access_indices(&fixture.audit_path),
        [vec![0], vec![1]],
        "each started item retains its own durable access intent before the abort"
    );
    let audit = fs::read_to_string(&fixture.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"phase\":\"terminal-failure\"").count(), 1);
    assert_eq!(audit.matches("\"decision\":\"aborted\"").count(), 1);
    let trace = registry_platform_httpsec::response_trace_id(response.headers()).unwrap();
    assert_eq!(response.json::<Value>()["traceId"], trace.as_str());
    for entry in audit_entries(&audit) {
        let record = &entry["record"];
        if record["phase"] == "access-attempt" {
            assert_eq!(record["traceId"], trace.as_str());
        } else {
            assert!(record.get("traceId").is_none());
        }
    }
    assert!(!audit.contains("Binta") && !audit.contains("Cara"));
}

/// A later logical item cannot start a source operation when its durable access
/// intent is refused, and an earlier completed item never becomes a partial release.
#[tokio::test]
async fn request_batch_later_access_audit_failure_blocks_the_next_source_and_release() {
    let fixture = acceptance_runtime().await;
    let mut batch = adult_request_batch(3);
    set_batch_adult_given_name(&mut batch, 1, "Binta");
    set_batch_adult_given_name(&mut batch, 2, "Cara");
    let durable_first_intent = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed_intent = Arc::clone(&durable_first_intent);
    let audit_path = fixture.audit_path.clone();
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .and(body_json(adult_source_request_for("Amina")))
        .respond_with(move |_: &wiremock::Request| {
            assert_eq!(
                request_batch_audit_access_indices(&audit_path),
                [vec![0]],
                "the first source observes its durable item intent"
            );
            *observed_intent
                .lock()
                .expect("intent snapshot lock is healthy") =
                fs::read(&audit_path).expect("the first intent is readable");
            fs::write(&audit_path, b"{}\n").expect("the synthetic ledger fault is installed");
            ResponseTemplate::new(200)
                .set_body_json(json!({"total": 1, "date_of_birth": "2000-01-01"}))
        })
        .expect(1)
        .mount(&fixture.server)
        .await;

    let error = fixture
        .runtime
        .evaluate_request_batch(
            "operation-request-batch-later-access-audit-failure",
            &access_token(None),
            &batch,
        )
        .await
        .expect_err("the later item cannot proceed without durable acquisition intent");
    assert_eq!(error.problem(), ProblemCode::ServiceUnavailable);
    assert_eq!(
        fixture
            .server
            .received_requests()
            .await
            .expect("source journal is available")
            .len(),
        1,
        "later logical items cannot send after their access intent is refused"
    );
    let first_intent = durable_first_intent
        .lock()
        .expect("intent snapshot lock is healthy");
    assert!(!first_intent.is_empty());
    let first_intent = std::str::from_utf8(&first_intent).expect("audit is UTF-8");
    assert_eq!(
        first_intent.matches("\"phase\":\"access-attempt\"").count(),
        1
    );
    assert!(!first_intent.contains("disclosure-release"));
    let refused_audit =
        fs::read_to_string(&fixture.audit_path).expect("refused ledger is readable");
    assert!(!refused_audit.contains("disclosure-release"));
    for protected in ["Amina", "Binta", "Cara", "2000-01-01"] {
        assert!(!first_intent.contains(protected));
        assert!(!refused_audit.contains(protected));
    }
}

/// Threat: treating a source-declared unresolved search as an outer outage
/// would disclose a different public result from the same unresolved class in
/// singular evaluation. Enforcement: the sequential batch maps the exact
/// declared search outcome to one data-free unavailable item and releases the
/// otherwise successful envelope only after every item completes.
#[tokio::test]
async fn request_batch_declared_unresolved_search_is_item_unavailable() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::SearchThenFetch,
        |_| {},
    );
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("declared unresolved search runtime initializes"),
    );
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .and(body_json(adult_search_request_for("Amina", &["record_id"])))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/records/record-001"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"date_of_birth": "2000-01-01"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    const TRACE_CANARY: &str = "search-declared-unresolved-trace-canary";
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .and(body_json(adult_search_request_for("Binta", &["record_id"])))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "lookup": "unresolved",
            "trace": TRACE_CANARY
        })))
        .expect(1)
        .mount(&server)
        .await;

    let mut batch = adult_request_batch(2);
    set_batch_adult_given_name(&mut batch, 1, "Binta");
    let http = TestServer::new(build_app(runtime));
    let response = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .json(&batch)
        .await;
    response.assert_status_ok();
    let envelope = response.json::<EvidenceRequestBatchResponse>();
    assert!(matches!(
        envelope.items.as_slice(),
        [
            EvidenceRequestBatchResponseItem::Evidence { .. },
            EvidenceRequestBatchResponseItem::EvidenceNotAvailable
        ]
    ));
    assert_eq!(
        server
            .received_requests()
            .await
            .expect("source journal is available")
            .len(),
        3
    );
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"terminal-failure\"").count(), 0);
    assert!(audit.contains("\"outcome\":\"evidence-not-available\""));
    assert!(!audit.contains(TRACE_CANARY));
}

/// Threat: releasing a completed earlier item when a later fetch reports a
/// declared unresolved result would make the ordered batch non-atomic.
/// Enforcement: a fetch-stage unresolved result remains dependency failure,
/// aborts the outer request, and emits neither item material nor a release
/// audit record.
#[tokio::test]
async fn request_batch_declared_unresolved_fetch_aborts_without_partial_release() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::SearchThenFetch,
        |_| {},
    );
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("declared unresolved fetch runtime initializes"),
    );
    for (given_name, record_id) in [("Amina", "record-001"), ("Binta", "record-002")] {
        Mock::given(method("POST"))
            .and(path("/v1/search"))
            .and(body_json(adult_search_request_for(
                given_name,
                &["record_id"],
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "total": 1,
                "record_id": record_id
            })))
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/v1/records/record-001"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"date_of_birth": "2000-01-01"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    const TRACE_CANARY: &str = "batch-fetch-unresolved-trace-canary";
    Mock::given(method("GET"))
        .and(path("/v1/records/record-002"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "lookup": "unresolved",
            "trace": TRACE_CANARY
        })))
        .expect(1)
        .mount(&server)
        .await;

    let mut batch = adult_request_batch(2);
    set_batch_adult_given_name(&mut batch, 1, "Binta");
    let http = TestServer::new(build_app(runtime));
    let response = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .json(&batch)
        .await;
    assert_eq!(
        response.status_code(),
        ProblemCode::DependencyUnavailable.status()
    );
    let problem = response.json::<Value>();
    assert_eq!(problem["code"], "source.unavailable");
    for forbidden in ["items", "payload", "protected", "signature"] {
        assert!(
            problem.get(forbidden).is_none(),
            "outer failure carried {forbidden}"
        );
    }
    assert!(!problem.to_string().contains(TRACE_CANARY));
    assert_eq!(
        server
            .received_requests()
            .await
            .expect("source journal is available")
            .len(),
        4
    );
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"phase\":\"terminal-failure\"").count(), 1);
    assert!(audit.contains("\"safeErrorCategory\":\"source-protocol\""));
    assert!(!audit.contains(TRACE_CANARY));
}

/// Threat: a declared unresolved member must not be downgraded to an
/// unavailable item after another batch item has already completed its fetch
/// set. Enforcement: the member is an atomic outer dependency failure, later
/// members are not contacted, and no partial envelope is released.
#[tokio::test]
async fn request_batch_declared_unresolved_fetch_set_member_aborts_without_partial_release() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::FetchSet,
        |_| {},
    );
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("declared unresolved fetch-set runtime initializes"),
    );
    for (given_name, record_id, partner_ref) in [
        ("Amina", "record-001", "partner-77"),
        ("Binta", "record-002", "partner-88"),
    ] {
        Mock::given(method("POST"))
            .and(path("/v1/search"))
            .and(body_json(adult_search_request_for(
                given_name,
                &["record_id", "partner_ref"],
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "total": 1,
                "record_id": record_id,
                "partner_ref": partner_ref
            })))
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/v1/records/record-001"))
        .and(body_json(json!({"lookup": {"record_id": "record-001"}})))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"date_of_birth": "2000-01-01"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/partners"))
        .and(body_json(json!({"lookup": {"partner_ref": "partner-77"}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"partner_status": "active"})))
        .expect(1)
        .mount(&server)
        .await;
    const TRACE_CANARY: &str = "batch-fetch-set-unresolved-trace-canary";
    Mock::given(method("POST"))
        .and(path("/v1/records/record-002"))
        .and(body_json(json!({"lookup": {"record_id": "record-002"}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "lookup": "unresolved",
            "trace": TRACE_CANARY
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/partners"))
        .and(body_json(json!({"lookup": {"partner_ref": "partner-88"}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"partner_status": "active"})))
        .expect(0)
        .mount(&server)
        .await;

    let mut batch = adult_request_batch(2);
    set_batch_adult_given_name(&mut batch, 1, "Binta");
    let http = TestServer::new(build_app(runtime));
    let response = http
        .post("/v1/evidence/batch")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
        .json(&batch)
        .await;
    assert_eq!(
        response.status_code(),
        ProblemCode::DependencyUnavailable.status()
    );
    let problem = response.json::<Value>();
    assert_eq!(problem["code"], "source.unavailable");
    for forbidden in ["items", "payload", "protected", "signature"] {
        assert!(
            problem.get(forbidden).is_none(),
            "outer failure carried {forbidden}"
        );
    }
    assert!(!problem.to_string().contains(TRACE_CANARY));
    assert_eq!(
        server
            .received_requests()
            .await
            .expect("source journal is available")
            .len(),
        5,
        "the failed item's later member is never contacted"
    );
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"phase\":\"terminal-failure\"").count(), 1);
    assert!(audit.contains("\"safeErrorCategory\":\"source-protocol\""));
    assert!(!audit.contains(TRACE_CANARY));
}

#[tokio::test]
async fn request_batch_response_above_one_mib_releases_no_partial_envelope() {
    let server = MockServer::start().await;
    let mut ceilings = FixtureCeilings::deployment_defaults();
    ceilings.requests_per_principal_per_minute = 960;
    ceilings.burst_per_principal = 16;
    let prepared = prepare_fixture(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &ceilings,
    );
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let private = PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).expect("test signing key parses");
    let delegate = LocalJwkSigner::new(private).expect("local signer builds");
    let provider: Arc<dyn SigningProvider> = Arc::new(OversizedAfterSelfTestSigner {
        delegate,
        calls: AtomicUsize::new(0),
    });
    let oversized_signer = EvidenceSigner::initialize(provider, EVIDENCE_KEY_ID)
        .await
        .expect("signer passes its startup self-test");
    runtime.replace_signer_for_test(oversized_signer);
    mount_adult_source_expecting(&server, 16).await;

    let error = runtime
        .evaluate_request_batch(
            "operation-request-batch-response-size",
            &access_token(None),
            &adult_request_batch(16),
        )
        .await
        .expect_err("an oversized outer envelope is never released");
    assert_eq!(error.problem(), ProblemCode::ServiceUnavailable);
    assert_eq!(error.category(), "release-serialization");
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"phase\":\"terminal-failure\"").count(), 1);
}

#[tokio::test]
async fn accept_negotiation_is_closed_and_fails_before_source_access() {
    let fixture = acceptance_runtime().await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let token = access_token(None);

    for invalid in [
        "application/json",
        "application/jose+json, application/vnd.registrystack.evidence-unsigned+json",
        "application/jose+json;q=0.9",
        "application/vnd.registrystack.evidence-unsigned+json; charset=utf-8",
        "application/*",
        "text/html",
    ] {
        let response = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .add_header("accept", invalid)
            .json(&serde_json::to_value(adult_request()).expect("request serializes"))
            .await;
        assert_eq!(
            response.status_code(),
            axum::http::StatusCode::NOT_ACCEPTABLE,
            "{invalid}"
        );
        assert_eq!(
            response.json::<Value>()["code"],
            json!("format.unsupported")
        );
        assert_eq!(response.header("vary"), "Accept");
    }
    assert!(
        fixture
            .server
            .received_requests()
            .await
            .expect("request journal is available")
            .is_empty(),
        "unsupported negotiation must fail before source access"
    );
    assert!(fs::read_to_string(&fixture.audit_path)
        .expect("audit is readable")
        .is_empty());

    // Missing Accept, */*, and the exact signed media type all select JWS.
    mount_adult_source(&fixture.server).await;
    let response = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .add_header("accept", "*/*")
        .json(&serde_json::to_value(adult_request()).expect("request serializes"))
        .await;
    response.assert_status_ok();
    assert_eq!(response.header("content-type"), "application/jose+json");
    assert_eq!(response.header("vary"), "Accept");
}

#[tokio::test]
async fn absent_and_malformed_bearer_tokens_agree_when_the_request_body_is_otherwise_valid() {
    // cli-errors-23 compared a header-free request against a malformed-header
    // request that both carried an invalid `{}` body, so the comparison also
    // measured validation order rather than authentication alone. With an
    // otherwise-valid body, the two failures must be indistinguishable in
    // production: a caller who forgets the header and a caller whose token
    // will never verify both learn only that their bearer credential is
    // invalid, never which validation layer noticed first.
    let body = serde_json::to_value(adult_request()).expect("request serializes");
    for posture in [
        registry_platform_config::Posture::Production,
        registry_platform_config::Posture::Development,
    ] {
        let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
        let runtime = runtime_for_with_posture(&prepared, posture).await;
        let http = TestServer::new(build_app(Arc::clone(&runtime)));

        let missing_header = http.post("/v1/evidence").json(&body).await;
        assert_eq!(
            missing_header.status_code(),
            axum::http::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            missing_header.json::<Value>()["code"],
            json!("auth.invalid-credential")
        );

        let malformed_token = http
            .post("/v1/evidence")
            .add_header("authorization", "Bearer not-a-token")
            .json(&body)
            .await;
        assert_eq!(
            malformed_token.status_code(),
            axum::http::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            malformed_token.json::<Value>()["code"],
            json!("auth.invalid-credential")
        );

        // Compared whole, not just by code: a title or detail that differed by
        // layer would still tell the two callers apart. In production, the
        // per-request trace ID is the one member expected to vary, and
        // `failedCheck` must be absent.
        let mut missing_body = missing_header.json::<Value>();
        let mut malformed_body = malformed_token.json::<Value>();
        if posture == registry_platform_config::Posture::Production {
            assert!(missing_body.get("failedCheck").is_none(), "{missing_body}");
            assert!(
                malformed_body.get("failedCheck").is_none(),
                "{malformed_body}"
            );
            for denial in [&mut missing_body, &mut malformed_body] {
                denial
                    .as_object_mut()
                    .expect("a problem body is an object")
                    .remove("traceId");
            }
        } else {
            assert_eq!(missing_body["failedCheck"], json!("credential-missing"));
            assert_eq!(malformed_body["failedCheck"], json!("credential-malformed"));
            for denial in [&mut missing_body, &mut malformed_body] {
                let problem = denial.as_object_mut().expect("a problem body is an object");
                problem.remove("traceId");
                problem.remove("failedCheck");
            }
        }
        assert_eq!(
            missing_body, malformed_body,
            "an absent and a malformed bearer token must be indistinguishable ({posture:?})"
        );

        assert!(
            prepared
                .server
                .received_requests()
                .await
                .expect("request journal is available")
                .is_empty(),
            "authentication failure must precede source access"
        );
        assert!(fs::read_to_string(&prepared.audit_path)
            .expect("audit is readable")
            .is_empty());
    }
}

#[tokio::test]
async fn unsigned_output_requires_both_bundle_and_grant_permission() {
    // Grant permits unsigned but the immutable bundle does not enable it.
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        configuration["responseFormats"] = json!(["signed-jws"]);
    });
    regenerate_discovery_description(&prepared.bundle_root);
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("bundle-restricted runtime initializes"),
    );
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let token = access_token(None);
    let bundle_denied = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .add_header("accept", EVIDENCE_UNSIGNED_MEDIA_TYPE)
        .json(&serde_json::to_value(adult_request()).expect("request serializes"))
        .await;
    assert_eq!(
        bundle_denied.status_code(),
        axum::http::StatusCode::FORBIDDEN
    );
    let bundle_denied_body = bundle_denied.json::<Value>();
    assert_eq!(bundle_denied_body["code"], json!("evidence.denied"));
    assert!(prepared
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"decision\":\"not-authorized\"").count(), 1);
    assert_eq!(
        audit
            .matches("\"safeErrorCategory\":\"not-authorized\"")
            .count(),
        1
    );

    // The bundle enables unsigned but the matched grant withholds it. Another
    // grant's permission cannot be unioned in, and the denial is identical.
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        configuration_grant_mut(
            configuration,
            "statutory-caseworker-v1",
            "urn:example:fixture:requirement:adult-status:v1",
            "fixture-eligibility",
        )["responseFormats"] = json!(["signed-jws"]);
    });
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("grant-restricted runtime initializes"),
    );
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let grant_denied = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .add_header("accept", EVIDENCE_UNSIGNED_MEDIA_TYPE)
        .json(&serde_json::to_value(adult_request()).expect("request serializes"))
        .await;
    assert_eq!(
        grant_denied.status_code(),
        axum::http::StatusCode::FORBIDDEN
    );
    let grant_denied_body = grant_denied.json::<Value>();
    assert_eq!(grant_denied_body["code"], json!("evidence.denied"));
    // The two denials must not reveal which layer withheld permission.
    assert_eq!(bundle_denied_body["code"], grant_denied_body["code"]);
    assert_eq!(bundle_denied_body["title"], grant_denied_body["title"]);
    assert_eq!(bundle_denied_body["status"], grant_denied_body["status"]);
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"decision\":\"not-authorized\"").count(), 1);
    assert_eq!(
        audit
            .matches("\"safeErrorCategory\":\"not-authorized\"")
            .count(),
        1
    );
    // The signed default remains available under the restricted grant.
    mount_adult_source(&prepared.server).await;
    let signed = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .json(&serde_json::to_value(adult_request()).expect("request serializes"))
        .await;
    signed.assert_status_ok();
    assert_eq!(signed.header("content-type"), "application/jose+json");

    // Runtime configuration is closed and cannot enable a response format.
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let mut runtime_document =
        fs::read_to_string(&prepared.runtime_path).expect("runtime configuration is readable");
    runtime_document.push_str("responseFormats: [signed-jws, unsigned-json]\n");
    make_file_writable(&prepared.runtime_path);
    fs::write(&prepared.runtime_path, runtime_document).expect("runtime override is written");
    make_file_read_only(&prepared.runtime_path);
    let error =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect_err("a runtime response-format override must fail startup closed");
    assert!(matches!(error, RuntimeInitializationError::Bundle));
}

#[tokio::test]
async fn unsigned_envelope_is_exact_audited_and_never_a_signing_fallback() {
    let fixture = acceptance_runtime().await;
    mount_adult_source(&fixture.server).await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let token = access_token(None);
    let request = adult_request();
    let nonce = request.request_nonce.clone();

    let response = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .add_header("accept", EVIDENCE_UNSIGNED_MEDIA_TYPE)
        .json(&serde_json::to_value(&request).expect("request serializes"))
        .await;
    response.assert_status_ok();
    assert_eq!(
        response.header("content-type"),
        EVIDENCE_UNSIGNED_MEDIA_TYPE
    );
    assert_eq!(response.header("vary"), "Accept");
    assert_eq!(response.header("cache-control"), "no-store");

    let body = response.text();
    let value: Value = serde_json::from_str(&body).expect("unsigned body is JSON");
    let members = value
        .as_object()
        .expect("envelope is an object")
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>();
    assert_eq!(
        members,
        BTreeSet::from([
            "schema".to_owned(),
            "type".to_owned(),
            "integrityProtection".to_owned(),
            "warning".to_owned(),
            "evidence".to_owned(),
        ]),
        "the envelope has no JWS member and no signing-key claim"
    );
    assert_eq!(
        value["schema"],
        json!("registry.unsigned-evidence-envelope/v1")
    );
    assert_eq!(value["type"], json!("UnsignedEvidenceEnvelope"));
    assert_eq!(value["integrityProtection"], json!("none"));
    assert_eq!(value["warning"], json!("not-cryptographically-verifiable"));
    let envelope: UnsignedEvidenceEnvelope =
        serde_json::from_str(&body).expect("envelope parses strictly");
    assert_eq!(
        envelope.evidence.request_nonce.as_deref(),
        Some(nonce.as_str())
    );
    assert!(
        evidence_contract_accepts(&value["evidence"]).expect("evidence contract is available"),
        "the nested evidence is the same closed core object"
    );

    // The strict JWS verifier rejects the unsigned representation.
    let mut policy = verification_policy_stub(&fixture.runtime, &request);
    policy.request_nonce = nonce;
    assert!(verify_flattened_jws(body.as_bytes(), fixture.runtime.jwks(), &policy).is_err());

    // Audit records the closed protection mode; the release event carries no
    // signing key identity for unsigned output.
    let audit = wait_for_audit_counts(&fixture.audit_path, 1, 1).await;
    let events = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit line is JSON"))
        .collect::<Vec<_>>();
    let access = events
        .iter()
        .find(|event| event["record"]["phase"] == json!("access-attempt"))
        .expect("access event exists");
    let release = events
        .iter()
        .find(|event| event["record"]["phase"] == json!("disclosure-release"))
        .expect("release event exists");
    assert_eq!(access["record"]["responseProtection"], json!("unsigned"));
    assert_eq!(release["record"]["responseProtection"], json!("unsigned"));
    assert!(release["record"]["signingKeyId"].is_null());
    assert!(release["record"]["evidenceId"].is_string());
    assert!(release["record"]["disclosedConcepts"].is_array());
    assert!(!audit.contains(
        envelope
            .evidence
            .request_nonce
            .as_deref()
            .expect("audience-scoped")
    ));

    // An unready ordinary signing dependency also denies unsigned output.
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let private = PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).expect("test signing key parses");
    let delegate = LocalJwkSigner::new(private).expect("local signer builds");
    let provider: Arc<dyn SigningProvider> = Arc::new(UnavailableReadinessSigner { delegate });
    let unready_signer = EvidenceSigner::initialize(provider, EVIDENCE_KEY_ID)
        .await
        .expect("signer passes its startup self-test");
    runtime.replace_signer_for_test(unready_signer);
    mount_adult_source(&prepared.server).await;
    let error = runtime
        .evaluate_with_format(
            "operation-unsigned-unready-signing",
            &access_token(None),
            &adult_request(),
            ResponseFormat::UnsignedJson,
        )
        .await
        .expect_err("unsigned output still requires the signing dependency to be ready");
    assert_eq!(error.problem(), ProblemCode::ServiceUnavailable);
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
}

#[tokio::test]
async fn signing_failure_returns_a_problem_and_never_an_unsigned_body() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let private = PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).expect("test signing key parses");
    let delegate = LocalJwkSigner::new(private).expect("local signer builds");
    let provider: Arc<dyn SigningProvider> = Arc::new(FailOnceAfterSelfTestSigner {
        delegate,
        calls: AtomicUsize::new(0),
    });
    let failing_signer = EvidenceSigner::initialize(provider, EVIDENCE_KEY_ID)
        .await
        .expect("signer passes its startup self-test");
    runtime.replace_signer_for_test(failing_signer);
    mount_adult_source(&prepared.server).await;

    let http = TestServer::new(build_app(Arc::new(runtime)));
    let response = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .json(&serde_json::to_value(adult_request()).expect("request serializes"))
        .await;
    assert_eq!(
        response.status_code(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(response.header("content-type"), "application/problem+json");
    let text = response.text();
    assert!(
        !text.contains("integrityProtection") && !text.contains("UnsignedEvidenceEnvelope"),
        "a signed-path failure must never downgrade to unsigned output"
    );
}

#[tokio::test]
async fn disclosure_audit_failure_prevents_unsigned_response_release() {
    let fixture = acceptance_runtime().await;
    mount_audit_tampering_adult_source(&fixture).await;
    let error = fixture
        .runtime
        .evaluate_with_format(
            "operation-unsigned-audit-failure",
            &access_token(None),
            &adult_request(),
            ResponseFormat::UnsignedJson,
        )
        .await
        .expect_err("release audit failure cannot return an unsigned response");
    assert_eq!(error.problem(), ProblemCode::ServiceUnavailable);
    let audit = fs::read_to_string(&fixture.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
}

#[tokio::test]
async fn all_four_definitions_pass_the_explicitly_authorized_unsigned_path() {
    let fixture = acceptance_runtime().await;
    mount_success_sources(&fixture.server, true).await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));

    let cases = [
        (access_token(None), adult_request()),
        (access_token(None), residence_request()),
        (access_token(None), licence_request()),
        (access_token(Some(parent_grant_claims())), parent_request()),
    ];
    for (token, request) in cases {
        let response = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .add_header("accept", EVIDENCE_UNSIGNED_MEDIA_TYPE)
            .json(&serde_json::to_value(&request).expect("request serializes"))
            .await;
        response.assert_status_ok();
        assert_eq!(
            response.header("content-type"),
            EVIDENCE_UNSIGNED_MEDIA_TYPE
        );
        let envelope: UnsignedEvidenceEnvelope =
            serde_json::from_str(&response.text()).expect("envelope parses strictly");
        assert_eq!(
            envelope.evidence.request_nonce.as_deref(),
            Some(request.request_nonce.as_str())
        );
        assert!(!envelope.evidence.supported_values.is_empty());
        assert_eq!(
            envelope.evidence.subjects.len(),
            request.subjects.len(),
            "unsigned output binds the same declaration-ordered roles"
        );
    }
    let audit = wait_for_audit_counts(&fixture.audit_path, 4, 4).await;
    assert_eq!(
        audit.matches("\"responseProtection\":\"unsigned\"").count(),
        8,
        "every unsigned access and release event records the closed mode"
    );
    for canary in privacy_canaries() {
        assert!(!audit.contains(canary));
    }
}

/// Rewrite the acceptance bundle so the immutable bundle, and optionally the
/// matched grant, enable the SD-JWT VC response format.
async fn sd_jwt_vc_acceptance(grant_permits: bool) -> PreparedAcceptance {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        configuration["responseFormats"] = json!(["signed-jws", "unsigned-json", "sd-jwt-vc"]);
        if grant_permits {
            configuration_grant_mut(
                configuration,
                "statutory-caseworker-v1",
                "urn:example:fixture:requirement:adult-status:v1",
                "fixture-eligibility",
            )["responseFormats"] = json!(["signed-jws", "unsigned-json", "sd-jwt-vc"]);
        }
    });
    regenerate_discovery_description(&prepared.bundle_root);
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    prepared
}

/// Rewrite the acceptance bundle so one requirement issues under the
/// holder-bound mode, with both permission halves present: the bundle and the
/// one matched grant permit the serialization the mode allows, and the grant
/// names the mode itself.
async fn holder_bound_acceptance() -> PreparedAcceptance {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        configuration["responseFormats"] = json!(["signed-jws", "unsigned-json", "sd-jwt-vc"]);
        let grant = configuration_grant_mut(
            configuration,
            "statutory-caseworker-v1",
            "urn:example:fixture:requirement:adult-status:v1",
            "fixture-eligibility",
        );
        grant["responseFormats"] = json!(["signed-jws", "unsigned-json", "sd-jwt-vc"]);
        grant["subjectBindingModes"] = json!(["holder-bound"]);
        configuration_requirement_mut(configuration, "adult-status")["subjectBinding"] =
            json!("holder-bound");
    });
    regenerate_discovery_description(&prepared.bundle_root);
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    prepared
}

#[tokio::test]
async fn a_missing_holder_key_is_answered_after_authorization_not_before_it() {
    let body = serde_json::to_value(adult_request()).expect("request serializes");
    for posture in [
        registry_platform_config::Posture::Production,
        registry_platform_config::Posture::Development,
    ] {
        let prepared = holder_bound_acceptance().await;
        let runtime = runtime_for_with_posture(&prepared, posture).await;
        // No source is mounted: nothing here may reach acquisition.
        let http = TestServer::new(build_app(Arc::clone(&runtime)));

        // A requester no grant covers must not learn that this requirement is
        // holder-bound. Answering the missing holder key here would turn the
        // endpoint into an unauthenticated requirement-existence oracle.
        let unmatched = http
            .post("/v1/evidence")
            .add_header(
                "authorization",
                format!(
                    "Bearer {}",
                    access_token(Some(json!({"evidence_tags": ["unmatched-agency"]})))
                ),
            )
            .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
            .json(&body)
            .await;
        assert_eq!(unmatched.status_code(), axum::http::StatusCode::FORBIDDEN);
        assert_eq!(unmatched.json::<Value>()["code"], json!("evidence.denied"));

        // An authorized requester asking for a serialization the mode does not
        // permit gets the same single denial in production. It never says which
        // of the bundle permission, the grant permission, or the mode allowlist
        // withheld it.
        let wrong_format = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {}", access_token(None)))
            .json(&body)
            .await;
        assert_eq!(
            wrong_format.status_code(),
            axum::http::StatusCode::FORBIDDEN
        );
        assert_eq!(
            wrong_format.json::<Value>()["code"],
            json!("evidence.denied")
        );

        // In production, the two denials came from different layers and the
        // caller cannot tell them apart: only `traceId` varies and
        // `failedCheck` is absent.
        let mut authorization_denial = unmatched.json::<Value>();
        let mut format_denial = wrong_format.json::<Value>();
        if posture == registry_platform_config::Posture::Production {
            assert!(
                authorization_denial.get("failedCheck").is_none(),
                "{authorization_denial}"
            );
            assert!(
                format_denial.get("failedCheck").is_none(),
                "{format_denial}"
            );
            for denial in [&mut authorization_denial, &mut format_denial] {
                denial
                    .as_object_mut()
                    .expect("a problem body is an object")
                    .remove("traceId");
            }
        } else {
            assert_eq!(authorization_denial["failedCheck"], json!("access-profile"));
            assert_eq!(format_denial["failedCheck"], json!("disclosure"));
            for denial in [&mut authorization_denial, &mut format_denial] {
                let problem = denial.as_object_mut().expect("a problem body is an object");
                problem.remove("traceId");
                problem.remove("failedCheck");
            }
        }
        assert_eq!(
            authorization_denial, format_denial,
            "the denial says which layer withheld the response ({posture:?})"
        );
        let rendered = serde_json::to_string(&format_denial).expect("the denial serializes");
        for layer in ["holder", "binding", "format", "grant", "serialization"] {
            assert!(
                !rendered.contains(layer),
                "the denial names the layer that withheld the response"
            );
        }

        // Only past both gates does the missing holder key become the answer.
        let malformed = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {}", access_token(None)))
            .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
            .json(&body)
            .await;
        assert_eq!(malformed.status_code(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(
            malformed.json::<Value>()["code"],
            json!("evidence.invalid-request")
        );

        assert!(
            prepared
                .server
                .received_requests()
                .await
                .expect("request journal is available")
                .is_empty(),
            "a holder-bound request without a holder key reached acquisition"
        );
        let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
        assert!(
            !audit.contains("holder-key"),
            "the audit log names the withheld request member"
        );
        for canary in privacy_canaries() {
            assert!(!audit.contains(canary));
        }
    }
}

#[tokio::test]
async fn a_holder_bound_requirement_binds_its_subjects_under_the_presented_key() {
    let prepared = holder_bound_acceptance().await;
    let runtime = runtime_for(&prepared).await;
    mount_adult_source_expecting(&prepared.server, 2).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let request = adult_request();
    let mut body = serde_json::to_value(&request).expect("request serializes");

    // Two holders ask for the same assertion about the same subject. If the
    // deployment still derived every binding under the authenticated audience,
    // the two bindings would be equal and one relying party could correlate
    // the two holders' credentials.
    let mut bindings = Vec::new();
    for holder_key in [
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
            "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"
        }),
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
        }),
    ] {
        body["holderKeys"] = json!([holder_key]);
        body["requestNonce"] = json!(fresh_request_nonce());
        let released = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {}", access_token(None)))
            .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
            .json(&body)
            .await;
        released.assert_status_ok();

        // The issued credential is the SD-JWT VC serialization, whose issuer
        // signed payload carries the subject bindings this mode derived.
        let credential = released.text();
        let payload = credential
            .split('.')
            .nth(1)
            .expect("the credential has a payload segment");
        let payload = URL_SAFE_NO_PAD
            .decode(payload.split('~').next().expect("the payload ends the JWS"))
            .expect("payload decodes");
        let payload: Value = serde_json::from_slice(&payload).expect("payload parses");
        let binding = payload["subjects"][0]["binding"]
            .as_str()
            .expect("the assertion binds its subject")
            .to_owned();
        bindings.push(binding);
    }

    assert_eq!(bindings.len(), 2);
    assert_ne!(
        bindings[0], bindings[1],
        "two holders received the same subject binding for one subject"
    );

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert!(
        !audit.contains("3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4"),
        "the audit log records holder key material"
    );
    for binding in &bindings {
        assert!(
            !audit.contains(binding.as_str()),
            "the audit log records a released subject binding"
        );
    }
    for canary in privacy_canaries() {
        assert!(!audit.contains(canary));
    }
}

/// A released assertion must declare the mode it was actually derived under.
///
/// The bindings and the declared mode come from two different places in
/// issuance, so they can disagree: a deployment can derive every binding under
/// the presented holder key and still stamp the payload `audience-scoped`,
/// leaving a relying party comparing a pinned holder-bound binding against an
/// assertion that claims to be scoped to it. That contradiction is invisible
/// to a test that only inspects the bindings, so this asserts the payload's
/// own account of itself.
#[tokio::test]
async fn a_holder_bound_release_declares_the_mode_it_was_derived_under() {
    let prepared = holder_bound_acceptance().await;
    let runtime = runtime_for(&prepared).await;
    mount_adult_source_expecting(&prepared.server, 1).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let mut body = serde_json::to_value(adult_request()).expect("request serializes");
    body["holderKeys"] = json!([{
        "kty": "EC",
        "crv": "P-256",
        "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
        "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"
    }]);

    let released = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
        .json(&body)
        .await;
    released.assert_status_ok();

    let credential = released.text();
    let payload = credential
        .split('.')
        .nth(1)
        .expect("the credential has a payload segment");
    let payload = URL_SAFE_NO_PAD
        .decode(payload.split('~').next().expect("the payload ends the JWS"))
        .expect("payload decodes");
    let payload: Value = serde_json::from_slice(&payload).expect("payload parses");

    assert_eq!(
        payload["subjectBinding"], "holder-bound",
        "the released assertion declares a mode its bindings do not match"
    );
    assert!(
        payload.get("audience").is_none(),
        "a holder-bound assertion named a relying party"
    );
    assert!(
        payload.get("requestNonce").is_none(),
        "a holder-bound assertion echoed a request nonce it has no verifier to echo to"
    );
    assert!(
        payload["subjects"][0]["binding"]
            .as_str()
            .expect("the assertion binds its subject")
            .starts_with("urn:evidence:subject:"),
        "the assertion carries no subject binding"
    );
}

/// Under this mode the binding is derived from the presented key, so it must
/// not move with whoever asked for it.
///
/// The sibling test above proves two holders get different bindings. That is
/// still satisfied by a deployment that mixed the requester into the
/// derivation, and such a deployment would be badly broken: the same holder
/// collecting the same assertion through two relying parties would hold two
/// unequal bindings, and a relying party could poison a holder's binding
/// simply by asking under its own identity. This asks twice under one key and
/// two different authenticated requesters.
#[tokio::test]
async fn a_holder_bound_binding_does_not_move_with_the_requesting_relying_party() {
    let prepared = holder_bound_acceptance().await;
    let runtime = runtime_for(&prepared).await;
    mount_adult_source_expecting(&prepared.server, 2).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let mut body = serde_json::to_value(adult_request()).expect("request serializes");
    body["holderKeys"] = json!([{
        "kty": "EC",
        "crv": "P-256",
        "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
        "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"
    }]);

    let mut bindings = Vec::new();
    for audience in [
        EVIDENCE_AUDIENCE,
        "https://second-relying.invalid/procedure",
    ] {
        body["requestNonce"] = json!(fresh_request_nonce());
        let token = access_token(Some(json!({"evidence_audience": audience})));
        let released = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
            .json(&body)
            .await;
        released.assert_status_ok();
        let payload = released_credential_payload(&released.text());
        assert!(
            payload.get("audience").is_none(),
            "a holder-bound assertion named the requester"
        );
        bindings.push(
            payload["subjects"][0]["binding"]
                .as_str()
                .expect("the assertion binds its subject")
                .to_owned(),
        );
    }

    assert_eq!(
        bindings[0], bindings[1],
        "one holder received two bindings because the requester entered the derivation"
    );

    // Control. The equality above is only evidence of anything if the two
    // requesters were genuinely different to this deployment, so the same two
    // tokens are put through the audience-scoped path, where the requester is
    // what the binding is derived from. Those bindings must differ.
    let audience_scoped = sd_jwt_vc_acceptance(true).await;
    let runtime = runtime_for(&audience_scoped).await;
    mount_adult_source_expecting(&audience_scoped.server, 2).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let mut scoped_bindings = Vec::new();
    for audience in [
        EVIDENCE_AUDIENCE,
        "https://second-relying.invalid/procedure",
    ] {
        let body = serde_json::to_value(adult_request()).expect("request serializes");
        let token = access_token(Some(json!({"evidence_audience": audience})));
        let released = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
            .json(&body)
            .await;
        released.assert_status_ok();
        let payload = released_credential_payload(&released.text());
        assert_eq!(
            payload["audience"],
            json!(audience),
            "the deployment did not read the requester from the presented token"
        );
        scoped_bindings.push(
            payload["subjects"][0]["binding"]
                .as_str()
                .expect("the assertion binds its subject")
                .to_owned(),
        );
    }
    assert_ne!(
        scoped_bindings[0], scoped_bindings[1],
        "the two requesters were indistinguishable, so the equality above proves nothing"
    );
}

/// A refusal pseudonym stays audience-scoped whatever mode the requirement the
/// caller was reaching for declares.
///
/// A refusal can be written before any requirement has been matched, so the
/// declared mode is not in scope when one is recorded. Deriving it without the
/// requester's audience would hand every relying party the same durable name
/// for one denied principal, which is a cross-audience identifier the mode
/// exists to prevent. The same principal asks the same holder-bound
/// requirement for a purpose no grant permits, under two audiences.
#[tokio::test]
async fn a_holder_bound_refusal_pseudonym_does_not_follow_the_principal_across_audiences() {
    const PRINCIPAL: &str = "holder-bound-refusal-principal-canary";
    const ACTOR: &str = "holder-bound-refusal-actor-canary";
    const REFUSED_PURPOSE: &str = "refused-holder-bound-purpose";
    const SECOND_AUDIENCE: &str = "https://second-relying.invalid/procedure";

    let prepared = holder_bound_acceptance().await;
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(
            &prepared.runtime_path,
            authenticator_with_actor_claim("evidence_actor"),
        )
        .await
        .expect("runtime initializes with an actor claim"),
    );
    // No source is mounted: a refused request may reach no acquisition.
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let mut refused = adult_request();
    refused.purpose = REFUSED_PURPOSE.to_owned();
    let mut body = serde_json::to_value(refused).expect("request serializes");
    body["holderKeys"] = json!([{
        "kty": "EC",
        "crv": "P-256",
        "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
        "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"
    }]);

    for audience in [EVIDENCE_AUDIENCE, SECOND_AUDIENCE, EVIDENCE_AUDIENCE] {
        body["requestNonce"] = json!(fresh_request_nonce());
        let token = access_token_for(
            PRINCIPAL,
            Some(json!({
                "evidence_actor": ACTOR,
                "evidence_audience": audience,
            })),
        );
        let response = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
            .json(&body)
            .await;
        assert_eq!(response.status_code(), axum::http::StatusCode::FORBIDDEN);
    }
    assert!(prepared
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    let requesters = pseudonyms_for_phase(&audit, "denial", "requesterPseudonym");
    let actors = pseudonyms_for_phase(&audit, "denial", "actorPseudonym");
    assert_eq!(
        requesters.len(),
        3,
        "every request must be refused in audit"
    );
    assert_eq!(actors.len(), 3, "every refusal must carry its actor");
    for (class, pseudonyms) in [("requester", requesters), ("actor", actors)] {
        assert_ne!(
            pseudonyms[0], pseudonyms[1],
            "one denied {class} carries the same refusal pseudonym to two relying parties"
        );
        assert_eq!(
            pseudonyms[0], pseudonyms[2],
            "one denied {class} does not keep a stable pseudonym within one relying party"
        );
    }
    for protected in [
        PRINCIPAL,
        ACTOR,
        REFUSED_PURPOSE,
        EVIDENCE_AUDIENCE,
        SECOND_AUDIENCE,
    ] {
        assert!(
            !audit.contains(protected),
            "a refusal retained protected request material"
        );
    }
}

/// A released holder-bound record is scoped to no relying party, so the
/// requester pseudonym on it must not vary with the audience that asked.
///
/// This is the deliberate property the audience-scoped refusal pseudonym sits
/// beside: making every derivation name the audience would be a quiet revert
/// of the mode's audit contract.
#[tokio::test]
async fn a_holder_bound_release_pseudonym_does_not_vary_with_the_relying_party() {
    const PRINCIPAL: &str = "holder-bound-release-principal-canary";
    const SECOND_AUDIENCE: &str = "https://second-relying.invalid/procedure";

    let prepared = holder_bound_acceptance().await;
    let runtime = runtime_for(&prepared).await;
    mount_adult_source_expecting(&prepared.server, 2).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let mut body = serde_json::to_value(adult_request()).expect("request serializes");
    body["holderKeys"] = json!([{
        "kty": "EC",
        "crv": "P-256",
        "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
        "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"
    }]);

    for audience in [EVIDENCE_AUDIENCE, SECOND_AUDIENCE] {
        body["requestNonce"] = json!(fresh_request_nonce());
        let token = access_token_for(PRINCIPAL, Some(json!({"evidence_audience": audience})));
        let released = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
            .json(&body)
            .await;
        released.assert_status_ok();
    }

    let audit = wait_for_audit_counts(&prepared.audit_path, 2, 2).await;
    let released = requester_pseudonyms_for_phase(&audit, "disclosure-release");
    assert_eq!(released.len(), 2);
    assert_eq!(
        released[0], released[1],
        "a holder-bound release record was scoped to the relying party that asked"
    );
}

fn requester_pseudonyms_for_phase(audit: &str, phase: &str) -> Vec<String> {
    pseudonyms_for_phase(audit, phase, "requesterPseudonym")
}

fn pseudonyms_for_phase(audit: &str, phase: &str, field: &str) -> Vec<String> {
    audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit line is JSON"))
        .filter(|event| event["record"]["phase"] == json!(phase))
        .map(|event| {
            event["record"][field]
                .as_str()
                .expect("audit pseudonym is text")
                .to_owned()
        })
        .collect()
}

/// A requirement that does not declare the mode serves the audience-scoped
/// path whatever the caller supplies.
///
/// The optional holder key is confirmed into an audience-scoped credential so
/// a wallet can still prove possession, and that confirmation must not be
/// mistaken for a request for the mode. If it were, a caller could reach
/// holder-bound issuance on a requirement no operator declared for it, simply
/// by attaching a key.
#[tokio::test]
async fn an_undeclared_requirement_serves_audience_scoped_whatever_the_caller_supplies() {
    let prepared = sd_jwt_vc_acceptance(true).await;
    let runtime = runtime_for(&prepared).await;
    mount_adult_source_expecting(&prepared.server, 2).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let holder_key = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
        "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"
    });

    let mut with_key = serde_json::to_value(adult_request()).expect("request serializes");
    with_key["holderKeys"] = json!([holder_key.clone()]);
    let mut bindings = Vec::new();
    for body in [
        &with_key,
        &serde_json::to_value(adult_request()).expect("request serializes"),
    ] {
        let released = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {}", access_token(None)))
            .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
            .json(body)
            .await;
        released.assert_status_ok();
        let payload = released_credential_payload(&released.text());
        assert_eq!(
            payload["subjectBinding"], "audience-scoped",
            "an undeclared requirement issued under the mode because a key was attached"
        );
        assert_eq!(
            payload["audience"],
            json!(EVIDENCE_AUDIENCE),
            "an audience-scoped assertion did not name the party it is scoped to"
        );
        bindings.push(
            payload["subjects"][0]["binding"]
                .as_str()
                .expect("the assertion binds its subject")
                .to_owned(),
        );
    }

    assert_eq!(
        bindings[0], bindings[1],
        "attaching a key changed which scope the binding was derived under"
    );
}

/// Key material reaches exactly one place: the confirmation the issuer signs.
///
/// The public confirmation is the point of the mode and is disclosed on
/// purpose, so the property is confinement, not absence. Everything the
/// deployment emits outward or records durably must be free of it, including
/// the requests the configured scripts prepare: those scripts run between the
/// request and the source, so a script that could read the presented key would
/// have to place it in an outbound request to use it.
#[tokio::test]
async fn holder_key_material_reaches_only_the_signed_confirmation() {
    const HOLDER_X: &str = "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4";
    const HOLDER_Y: &str = "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU";
    const HOLDER_KID: &str = "holder-owned-key-name-canary";

    let prepared = holder_bound_acceptance().await;
    let runtime = runtime_for(&prepared).await;
    mount_adult_source_expecting(&prepared.server, 1).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let mut body = serde_json::to_value(adult_request()).expect("request serializes");
    body["holderKeys"] = json!([{
        "kty": "EC",
        "crv": "P-256",
        "x": HOLDER_X,
        "y": HOLDER_Y,
        "kid": HOLDER_KID
    }]);

    let released = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
        .json(&body)
        .await;
    released.assert_status_ok();
    let payload = released_credential_payload(&released.text());
    assert_eq!(
        payload["cnf"]["jwk"]["x"],
        json!(HOLDER_X),
        "the confirmation does not carry the presented public key"
    );
    assert_eq!(payload["cnf"]["jwk"]["y"], json!(HOLDER_Y));
    assert!(
        payload["cnf"]["jwk"].get("d").is_none(),
        "the confirmation carries a private member"
    );

    let material = [HOLDER_X, HOLDER_Y, HOLDER_KID];
    for request in prepared
        .server
        .received_requests()
        .await
        .expect("request journal is available")
    {
        let sent = String::from_utf8_lossy(&request.body).into_owned();
        let headers = format!("{:?}", request.headers);
        let url = request.url.to_string();
        for value in material {
            assert!(
                !sent.contains(value),
                "an outbound request body carried key material"
            );
            assert!(
                !headers.contains(value),
                "an outbound header carried key material"
            );
            assert!(
                !url.contains(value),
                "an outbound target carried key material"
            );
        }
    }

    let audit = wait_for_audit_counts(&prepared.audit_path, 1, 1).await;
    for value in material {
        assert!(
            !audit.contains(value),
            "the audit log records presented key material"
        );
    }
    for canary in privacy_canaries() {
        assert!(!audit.contains(canary));
    }
}

/// The committed holder-bound acceptance policy and definitions, served with
/// the same direct source-pack closure as the audience-scoped fixture.
///
/// The tests above rewrite the audience-scoped bundle in memory to reach the
/// mode, which proves the runtime but says nothing about whether a bundle an
/// adopter could copy declares it correctly. This retains the tracked
/// holder-bound declarations while using the current source contract.
async fn holder_bound_acceptance_bundle(ceilings: &FixtureCeilings) -> PreparedAcceptance {
    let server = MockServer::start().await;
    let prepared = prepare_fixture_root(
        &holder_bound_fixture_root(),
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        ceilings,
        AcceptancePackVariant::Base,
        |_| {},
    );
    PreparedAcceptance {
        temporary: prepared.temporary,
        bundle_root: prepared.bundle_root,
        runtime_path: prepared.runtime_path,
        server,
        audit_path: prepared.audit_path,
    }
}

/// Decode the issuer-signed payload of a released SD-JWT VC.
fn released_credential_payload(credential: &str) -> Value {
    let payload = credential
        .split('.')
        .nth(1)
        .expect("the credential has a payload segment");
    let payload = URL_SAFE_NO_PAD
        .decode(payload.split('~').next().expect("the payload ends the JWS"))
        .expect("payload decodes");
    serde_json::from_slice(&payload).expect("payload parses")
}

/// Adult status, residence region, professional licence status, and the
/// legal-parent relationship are coequal, so the holder-bound mode is not one
/// definition's feature. Each of the four is asked for from the committed
/// holder-bound bundle over the full served path, and each must come back
/// bound to the presented key rather than to the requester.
#[tokio::test]
async fn every_coequal_definition_issues_under_the_holder_bound_mode() {
    let prepared = holder_bound_acceptance_bundle(&FixtureCeilings::deployment_defaults()).await;
    let runtime = runtime_for(&prepared).await;
    mount_success_sources(&prepared.server, true).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let holder_key = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
        "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"
    });

    let mut bindings = Vec::new();
    for (token, request) in [
        (access_token(None), adult_request()),
        (access_token(None), residence_request()),
        (access_token(None), licence_request()),
        (access_token(Some(parent_grant_claims())), parent_request()),
    ] {
        let requirement = request.requirement.clone();
        let mut body = serde_json::to_value(&request).expect("request serializes");
        body["holderKeys"] = json!([holder_key]);

        let released = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
            .json(&body)
            .await;
        assert_eq!(
            released.status_code(),
            axum::http::StatusCode::OK,
            "{requirement}"
        );

        let payload = released_credential_payload(&released.text());
        assert_eq!(
            payload["subjectBinding"], "holder-bound",
            "{requirement} declares a mode it was not derived under"
        );
        assert!(
            payload.get("audience").is_none(),
            "{requirement} named a relying party"
        );
        assert!(
            payload.get("requestNonce").is_none(),
            "{requirement} echoed a request nonce it has no verifier to echo to"
        );
        for subject in payload["subjects"]
            .as_array()
            .expect("the assertion binds its subjects")
        {
            let binding = subject["binding"]
                .as_str()
                .expect("the subject carries a binding")
                .to_owned();
            assert!(
                binding.starts_with("urn:evidence:subject:"),
                "{requirement}"
            );
            bindings.push(binding);
        }
    }

    // One holder, four definitions, five subject roles in total. Every binding
    // is distinct: the holder key scopes the derivation, it does not collapse
    // subjects or definitions onto one identifier a relying party could join on.
    assert_eq!(bindings.len(), 5);
    let distinct: std::collections::BTreeSet<&String> = bindings.iter().collect();
    assert_eq!(
        distinct.len(),
        bindings.len(),
        "two holder-bound subjects share a binding"
    );

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert!(
        !audit.contains("3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4"),
        "the audit log records holder key material"
    );
    for binding in &bindings {
        assert!(
            !audit.contains(binding.as_str()),
            "the audit log records a released subject binding"
        );
    }
    for canary in privacy_canaries() {
        assert!(!audit.contains(canary));
    }
}

/// The committed holder-bound bundle must refuse every serialization that
/// cannot carry a holder key confirmation, for every one of its definitions.
///
/// The mode allowlist and the bundle's own format list are two separate gates,
/// and a bundle could satisfy one while leaving the other open. Asking for each
/// governed non-SD-JWT-VC serialization, on each definition, is what shows the
/// tracked fixture closes both.
#[tokio::test]
async fn the_holder_bound_acceptance_bundle_serves_no_unconfirmed_serialization() {
    let prepared = holder_bound_acceptance_bundle(&FixtureCeilings::deployment_defaults()).await;
    let runtime = runtime_for(&prepared).await;
    // No source is mounted: nothing here may reach acquisition.
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let holder_key = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
        "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"
    });

    for (token, request) in [
        (access_token(None), adult_request()),
        (access_token(None), residence_request()),
        (access_token(None), licence_request()),
        (access_token(Some(parent_grant_claims())), parent_request()),
    ] {
        let requirement = request.requirement.clone();
        let mut body = serde_json::to_value(&request).expect("request serializes");
        body["holderKeys"] = json!([holder_key]);
        for accept in ["application/jose+json", EVIDENCE_UNSIGNED_MEDIA_TYPE] {
            let refused = http
                .post("/v1/evidence")
                .add_header("authorization", format!("Bearer {token}"))
                .add_header("accept", accept)
                .json(&body)
                .await;
            assert_eq!(
                refused.status_code(),
                axum::http::StatusCode::FORBIDDEN,
                "{requirement} served {accept}"
            );
            assert_eq!(
                refused.json::<Value>()["code"],
                json!("evidence.denied"),
                "{requirement} explained which gate withheld {accept}"
            );
        }
    }

    assert!(
        prepared
            .server
            .received_requests()
            .await
            .expect("request journal is available")
            .is_empty(),
        "a refused serialization reached acquisition"
    );
}

/// The committed bundle enables the batch container and declares its own
/// ceiling, so both halves of that declaration are exercised on every one of
/// its definitions: a batch at the ceiling releases one independently bound
/// credential per key from one acquisition, and a batch above it is refused
/// before any source is reached.
#[tokio::test]
async fn the_holder_bound_acceptance_bundle_batches_every_definition_under_its_ceiling() {
    const DECLARED_CEILING: usize = 4;
    // A batch request costs one unit per presented key, and this walks four
    // definitions twice, so the tracked per-principal ceiling would answer 429
    // before the last definition was reached. Lifting the rate ceiling alone
    // keeps every other ceiling, the batch ceiling included, exactly as the
    // bundle declares it.
    let prepared = holder_bound_acceptance_bundle(&FixtureCeilings {
        requests_per_principal_per_minute: 1_000,
        burst_per_principal: 1_000,
        ..FixtureCeilings::deployment_defaults()
    })
    .await;
    let runtime = runtime_for(&prepared).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let cases = || {
        [
            (access_token(None), adult_request()),
            (access_token(None), residence_request()),
            (access_token(None), licence_request()),
            (access_token(Some(parent_grant_claims())), parent_request()),
        ]
    };

    // Above the ceiling first, while no source is mounted at all: a refusal
    // that reached acquisition would be caught by the mock expectations below.
    for (token, request) in cases() {
        let requirement = request.requirement.clone();
        let mut body = serde_json::to_value(&request).expect("request serializes");
        body["holderKeys"] = batch_holder_keys(DECLARED_CEILING + 1);
        let refused = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .add_header("accept", EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE)
            .json(&body)
            .await;
        assert_eq!(
            refused.status_code(),
            axum::http::StatusCode::BAD_REQUEST,
            "{requirement} released a batch above the declared ceiling"
        );
        assert_eq!(
            refused.json::<Value>()["code"],
            json!("evidence.invalid-request")
        );
    }
    assert!(
        prepared
            .server
            .received_requests()
            .await
            .expect("request journal is available")
            .is_empty(),
        "a batch above the ceiling reached acquisition"
    );

    // Each source expects exactly one call, so a batch that re-read its source
    // once per member would fail here rather than merely be slow.
    mount_success_sources(&prepared.server, true).await;
    let mut bindings = BTreeSet::new();
    for (token, request) in cases() {
        let requirement = request.requirement.clone();
        let mut body = serde_json::to_value(&request).expect("request serializes");
        body["holderKeys"] = batch_holder_keys(DECLARED_CEILING);
        let released = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .add_header("accept", EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE)
            .json(&body)
            .await;
        assert_eq!(
            released.status_code(),
            axum::http::StatusCode::OK,
            "{requirement}"
        );
        let envelope: SdJwtVcBatchEnvelope =
            serde_json::from_str(&released.text()).expect("the batch envelope parses strictly");
        assert_eq!(
            envelope.credentials.len(),
            DECLARED_CEILING,
            "{requirement}"
        );
        for credential in &envelope.credentials {
            let payload = released_credential_payload(credential);
            assert_eq!(payload["subjectBinding"], "holder-bound", "{requirement}");
            for subject in payload["subjects"]
                .as_array()
                .expect("the member binds its subjects")
            {
                assert!(
                    bindings.insert(
                        subject["binding"]
                            .as_str()
                            .expect("the subject carries a binding")
                            .to_owned()
                    ),
                    "{requirement} reused a subject binding across members"
                );
            }
        }
    }
    // Five subject roles across the four definitions, each bound once per key.
    assert_eq!(bindings.len(), 5 * DECLARED_CEILING);
}

/// Distinct P-256 public keys for batch tests, as `(x, y)` coordinate pairs.
///
/// Each pair is a real curve point, because an unacceptable key is refused at
/// the request boundary and would never reach the release path under test.
const BATCH_HOLDER_COORDINATES: [(&str, &str); 5] = [
    (
        "rVMhRw_AQKeDul4F-iEv56CtlyJKrM6u5xi2bFAUq_4",
        "5zdn5gQRuii0hVTzcJ4hWlURtMYeQk3OGREcRy9v1ps",
    ),
    (
        "RGUpcejDhxZcjveUXQ_f5ROhMoVgUsZA8lAQgGj_p_c",
        "qGIQUPRR3_DU1U4AtI9TTqsxy5sVZFYQe3S1whoMCVQ",
    ),
    (
        "Kh89S0sAKyna9LcIUwqbidX9F2fYAfEHo9yVnjnxz_8",
        "g_V0Cd3L9dBM6mV3A2opGUcpiLsUlZEYgGMlvy-BLlE",
    ),
    (
        "uqIQI6Dojkugmah66LioTMR7_sk3aXzk0KtJMnz1PVU",
        "HW2NBVGRGvpxY0FUpGZ_h8_XU3V9bw7jX9dHej5iZSI",
    ),
    (
        "xEbuhghflHAoU0cPEgzL4ShMhbE4u375LGbQwHPqJn0",
        "vnEhUQHqVftrRfQ1Ro76ShfRsmXNAG3xJf_-_jmflzs",
    ),
];

fn batch_holder_keys(count: usize) -> Value {
    Value::Array(
        BATCH_HOLDER_COORDINATES
            .iter()
            .take(count)
            .map(|(x, y)| json!({"kty": "EC", "crv": "P-256", "x": x, "y": y}))
            .collect(),
    )
}

/// Rewrite the acceptance bundle so the holder-bound requirement may also be
/// released as a batch, under the declared ceiling.
async fn holder_bound_batch_acceptance(ceiling: u16) -> PreparedAcceptance {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        configuration["responseFormats"] = json!([
            "signed-jws",
            "unsigned-json",
            "sd-jwt-vc",
            "sd-jwt-vc-batch"
        ]);
        configuration["maximumHolderBoundBatchSize"] = json!(ceiling);
        let grant = configuration_grant_mut(
            configuration,
            "statutory-caseworker-v1",
            "urn:example:fixture:requirement:adult-status:v1",
            "fixture-eligibility",
        );
        grant["responseFormats"] = json!([
            "signed-jws",
            "unsigned-json",
            "sd-jwt-vc",
            "sd-jwt-vc-batch"
        ]);
        grant["subjectBindingModes"] = json!(["holder-bound"]);
        configuration_requirement_mut(configuration, "adult-status")["subjectBinding"] =
            json!("holder-bound");
    });
    regenerate_discovery_description(&prepared.bundle_root);
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    prepared
}

/// One batch release carries exactly one independent credential per presented
/// key, over exactly one source acquisition and one terminal release record.
#[tokio::test]
async fn a_batch_release_issues_one_independent_credential_for_each_presented_key() {
    let prepared = holder_bound_batch_acceptance(4).await;
    let runtime = runtime_for(&prepared).await;
    // The whole point of evaluating once: three credentials, one source read.
    mount_adult_source_expecting(&prepared.server, 1).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let mut body = serde_json::to_value(adult_request()).expect("request serializes");
    body["holderKeys"] = batch_holder_keys(3);

    let released = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE)
        .json(&body)
        .await;
    released.assert_status_ok();
    assert_eq!(
        released.header("content-type"),
        EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE
    );

    let envelope: SdJwtVcBatchEnvelope =
        serde_json::from_str(&released.text()).expect("the batch envelope parses strictly");
    assert_eq!(envelope.schema, SD_JWT_VC_BATCH_SCHEMA_V1);
    assert_eq!(envelope.credentials.len(), 3);

    let mut bindings = BTreeSet::new();
    let mut identifiers = BTreeSet::new();
    let mut confirmations = BTreeSet::new();
    let mut disclosures = BTreeSet::new();
    for credential in &envelope.credentials {
        let mut segments = credential.split('~');
        let issued = segments.next().expect("a credential carries its JWS");
        for disclosure in segments.filter(|segment| !segment.is_empty()) {
            assert!(
                disclosures.insert(disclosure.to_owned()),
                "two members reused one disclosure salt"
            );
        }
        let payload = URL_SAFE_NO_PAD
            .decode(issued.split('.').nth(1).expect("the JWS has a payload"))
            .expect("payload decodes");
        let payload: Value = serde_json::from_slice(&payload).expect("payload parses");
        assert_eq!(payload["subjectBinding"], "holder-bound");
        assert!(
            bindings.insert(
                payload["subjects"][0]["binding"]
                    .as_str()
                    .expect("the member binds its subject")
                    .to_owned()
            ),
            "two members carry one subject binding"
        );
        assert!(
            identifiers.insert(
                payload["jti"]
                    .as_str()
                    .expect("the member carries its own identifier")
                    .to_owned()
            ),
            "two members carry one identifier"
        );
        assert!(
            confirmations.insert(payload["cnf"]["jwk"]["x"].to_string()),
            "two members confirm one holder key"
        );
    }
    assert_eq!(bindings.len(), 3);
    assert_eq!(identifiers.len(), 3);
    assert_eq!(confirmations.len(), 3);

    // Exactly one terminal release event, naming the complete released set.
    let audit = wait_for_audit_counts(&prepared.audit_path, 1, 1).await;
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 1);
    assert_eq!(audit.matches("\"evidenceIds\"").count(), 1);
    // A released set names itself once. The singular member and the plural one
    // are mutually exclusive, so a reader never counts one release twice.
    assert_eq!(audit.matches("\"evidenceId\":").count(), 0);
    for identifier in &identifiers {
        assert!(
            audit.contains(identifier.as_str()),
            "the release event omits a released member"
        );
    }
    for (x, _) in BATCH_HOLDER_COORDINATES {
        assert!(!audit.contains(x), "the audit log records holder material");
    }
    for canary in privacy_canaries() {
        assert!(!audit.contains(canary));
    }
}

/// A batch above the deployment's declared ceiling reaches no source.
#[tokio::test]
async fn a_batch_above_the_declared_ceiling_is_refused_before_source_access() {
    let prepared = holder_bound_batch_acceptance(2).await;
    let runtime = runtime_for(&prepared).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let mut body = serde_json::to_value(adult_request()).expect("request serializes");
    body["holderKeys"] = batch_holder_keys(3);

    let refused = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE)
        .json(&body)
        .await;
    assert_eq!(refused.status_code(), axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(
        refused.json::<Value>()["code"],
        json!("evidence.invalid-request")
    );
    assert!(
        prepared
            .server
            .received_requests()
            .await
            .expect("request journal is available")
            .is_empty(),
        "a batch above the ceiling reached acquisition"
    );

    // The compile-time maximum bounds the request before the deployment's own
    // ceiling can be read at all.
    let mut oversized = serde_json::to_value(adult_request()).expect("request serializes");
    oversized["holderKeys"] = Value::Array(
        std::iter::repeat_n(
            json!({"kty": "EC", "crv": "P-256", "x": BATCH_HOLDER_COORDINATES[0].0, "y": BATCH_HOLDER_COORDINATES[0].1}),
            usize::from(MAXIMUM_HOLDER_BOUND_BATCH_SIZE) + 1,
        )
        .collect(),
    );
    let refused = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE)
        .json(&oversized)
        .await;
    assert_eq!(refused.status_code(), axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(
        refused.json::<Value>()["code"],
        json!("evidence.invalid-request")
    );
}

/// Two keys that are distinct JSON but one key by RFC 7638 thumbprint would
/// silently collapse a batch to one holder, so they are refused outright.
#[tokio::test]
async fn a_repeated_holder_key_thumbprint_is_refused_before_source_access() {
    let prepared = holder_bound_batch_acceptance(4).await;
    let runtime = runtime_for(&prepared).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let (x, y) = BATCH_HOLDER_COORDINATES[0];

    for keys in [
        // Byte-identical members.
        json!([
            {"kty": "EC", "crv": "P-256", "x": x, "y": y},
            {"kty": "EC", "crv": "P-256", "x": x, "y": y},
        ]),
        // The same curve point under a wallet-chosen key identifier and a
        // declared algorithm. RFC 7638 excludes both members, so this is one
        // key wearing two names.
        json!([
            {"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": "wallet-a"},
            {"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": "wallet-b", "alg": "ES256"},
        ]),
    ] {
        let mut body = serde_json::to_value(adult_request()).expect("request serializes");
        body["holderKeys"] = keys;
        let refused = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {}", access_token(None)))
            .add_header("accept", EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE)
            .json(&body)
            .await;
        assert_eq!(refused.status_code(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(
            refused.json::<Value>()["code"],
            json!("evidence.invalid-request")
        );
    }

    assert!(
        prepared
            .server
            .received_requests()
            .await
            .expect("request journal is available")
            .is_empty(),
        "a repeated holder key reached acquisition"
    );
}

/// The singular credential media type carries exactly one holder key, and the
/// batch media type carries exactly one member per key.
#[tokio::test]
async fn the_singular_media_type_requires_exactly_one_holder_key() {
    let prepared = holder_bound_batch_acceptance(4).await;
    let runtime = runtime_for(&prepared).await;
    mount_adult_source_expecting(&prepared.server, 1).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));

    let mut body = serde_json::to_value(adult_request()).expect("request serializes");
    body["holderKeys"] = batch_holder_keys(2);
    let refused = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
        .json(&body)
        .await;
    assert_eq!(refused.status_code(), axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(
        refused.json::<Value>()["code"],
        json!("evidence.invalid-request")
    );

    // One key is a batch of one, so the batch media type still serves it.
    let mut single = serde_json::to_value(adult_request()).expect("request serializes");
    single["holderKeys"] = batch_holder_keys(1);
    let released = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE)
        .json(&single)
        .await;
    released.assert_status_ok();
    let envelope: SdJwtVcBatchEnvelope =
        serde_json::from_str(&released.text()).expect("the batch envelope parses strictly");
    assert_eq!(envelope.credentials.len(), 1);

    // A release of one assertion names it in the singular audit member, so a
    // reader can never count one release twice.
    let audit = wait_for_audit_counts(&prepared.audit_path, 1, 1).await;
    assert_eq!(audit.matches("\"evidenceIds\"").count(), 0);
    assert_eq!(audit.matches("\"evidenceId\":").count(), 1);
}

/// Keyless audience-scoped SD-JWT VC issuance predates the holder key and is
/// unchanged by it, and one key is still only echoed into the confirmation
/// claim. The singular serialization answers at most one key in either binding
/// mode, so a request naming several is refused rather than answered in part.
#[tokio::test]
async fn audience_scoped_credential_issuance_answers_at_most_one_holder_key() {
    let prepared = sd_jwt_vc_acceptance(true).await;
    let runtime = runtime_for(&prepared).await;
    mount_adult_source_expecting(&prepared.server, 2).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));

    // No holder key at all: the historic keyless path.
    let keyless = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
        .json(&serde_json::to_value(adult_request()).expect("request serializes"))
        .await;
    keyless.assert_status_ok();
    let keyless_payload = released_credential_payload(&keyless.text());
    assert!(keyless_payload.get("cnf").is_none());

    // One key, echoed into the confirmation without changing the binding mode.
    let mut body = serde_json::to_value(adult_request()).expect("request serializes");
    body["holderKeys"] = batch_holder_keys(1);
    let confirmed = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
        .json(&body)
        .await;
    confirmed.assert_status_ok();
    let credential = confirmed.text();
    let payload = URL_SAFE_NO_PAD
        .decode(
            credential
                .split('~')
                .next()
                .expect("the credential carries its JWS")
                .split('.')
                .nth(1)
                .expect("the JWS has a payload"),
        )
        .expect("payload decodes");
    let payload: Value = serde_json::from_slice(&payload).expect("payload parses");
    assert_eq!(payload["subjectBinding"], "audience-scoped");
    assert_eq!(
        payload["cnf"]["jwk"]["x"],
        json!(BATCH_HOLDER_COORDINATES[0].0)
    );

    // An audience-scoped requirement may not take the batch serialization at
    // all: the envelope exists to carry one member per holder key.
    let batch = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE)
        .json(&body)
        .await;
    assert_eq!(batch.status_code(), axum::http::StatusCode::FORBIDDEN);
    assert_eq!(batch.json::<Value>()["code"], json!("evidence.denied"));

    // Two keys under a singular media type asks for two credentials over a
    // serialization that carries one. It is refused rather than answered for
    // the first key alone, and refused before the source is reached: the mock
    // is mounted for exactly the two acquisitions the requests above make.
    let mut crowded = serde_json::to_value(adult_request()).expect("request serializes");
    crowded["holderKeys"] = batch_holder_keys(2);
    let crowded = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
        .json(&crowded)
        .await;
    assert_eq!(crowded.status_code(), axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(
        crowded.json::<Value>()["code"],
        json!("evidence.invalid-request")
    );
}

/// There is no partial batch. A failure on any member releases nothing, and
/// the durable chain carries no terminal release record for the operation.
#[tokio::test]
async fn a_failure_on_a_later_batch_member_releases_nothing() {
    let prepared = holder_bound_batch_acceptance(4).await;
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let private = PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).expect("test signing key parses");
    let delegate = LocalJwkSigner::new(private).expect("local signer builds");
    // Call zero is the startup self-test and call one is the first member, so
    // the refusal lands on a member the loop reached only after signing an
    // earlier one.
    let provider: Arc<dyn SigningProvider> = Arc::new(FailOnNthSignatureSigner {
        delegate,
        calls: AtomicUsize::new(0),
        fail_at: 2,
    });
    let failing_signer = EvidenceSigner::initialize(provider, EVIDENCE_KEY_ID)
        .await
        .expect("signer passes its startup self-test");
    runtime.replace_signer_for_test(failing_signer);
    mount_adult_source_expecting(&prepared.server, 1).await;

    let http = TestServer::new(build_app(Arc::new(runtime)));
    let mut body = serde_json::to_value(adult_request()).expect("request serializes");
    body["holderKeys"] = batch_holder_keys(3);
    let response = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE)
        .json(&body)
        .await;

    assert_eq!(
        response.status_code(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(response.header("content-type"), "application/problem+json");
    let text = response.text();
    assert!(
        !text.contains('~') && !text.contains("credentials"),
        "a failed member leaked an earlier member's credential"
    );
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"decision\":\"signing-failure\"").count(), 1);
}

async fn runtime_for(prepared: &PreparedAcceptance) -> Arc<EvidenceRuntime> {
    Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes"),
    )
}

async fn runtime_for_with_posture(
    prepared: &PreparedAcceptance,
    posture: registry_platform_config::Posture,
) -> Arc<EvidenceRuntime> {
    let deployment = DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("fixture deployment loads")
    .with_test_posture(posture);
    Arc::new(
        EvidenceRuntime::initialize_from_with_authenticator(deployment, authenticator())
            .await
            .expect("runtime initializes"),
    )
}

#[tokio::test]
async fn sd_jwt_format_not_permitted_by_bundle() {
    // The stock acceptance bundle enables signed and unsigned output only.
    let fixture = acceptance_runtime().await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let response = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
        .json(&serde_json::to_value(adult_request()).expect("request serializes"))
        .await;

    assert_eq!(response.status_code(), axum::http::StatusCode::FORBIDDEN);
    assert_eq!(response.json::<Value>()["code"], json!("evidence.denied"));
    assert!(
        fixture
            .server
            .received_requests()
            .await
            .expect("request journal is available")
            .is_empty(),
        "an unenabled response format is denied before source access"
    );
    let audit = fs::read_to_string(&fixture.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"decision\":\"not-authorized\"").count(), 1);
    assert_eq!(
        audit
            .matches("\"safeErrorCategory\":\"not-authorized\"")
            .count(),
        1
    );
}

#[tokio::test]
async fn sd_jwt_format_not_permitted_by_grant() {
    // The bundle enables the format but the one matched grant withholds it.
    let prepared = sd_jwt_vc_acceptance(false).await;
    let runtime = runtime_for(&prepared).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let denied = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
        .json(&serde_json::to_value(adult_request()).expect("request serializes"))
        .await;
    assert_eq!(denied.status_code(), axum::http::StatusCode::FORBIDDEN);
    assert_eq!(denied.json::<Value>()["code"], json!("evidence.denied"));
    assert!(prepared
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"decision\":\"not-authorized\"").count(), 1);
    assert_eq!(
        audit
            .matches("\"safeErrorCategory\":\"not-authorized\"")
            .count(),
        1
    );

    // With both gates open the same assertion is released as an SD-JWT VC.
    let prepared = sd_jwt_vc_acceptance(true).await;
    let runtime = runtime_for(&prepared).await;
    // One evaluation per response format; both must reach the same source.
    mount_adult_source_expecting(&prepared.server, 2).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let token = access_token(None);
    let request = adult_request();

    // The signed default establishes the independent expectations a relying
    // party retains, so the credential is verified against the other format's
    // payload rather than against itself.
    let signed = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .json(&serde_json::to_value(&request).expect("request serializes"))
        .await;
    signed.assert_status_ok();
    let jws = signed.json::<FlattenedJws>();
    let payload = URL_SAFE_NO_PAD
        .decode(&jws.payload)
        .expect("payload decodes");
    let expected: Evidence = serde_json::from_slice(&payload).expect("payload parses");
    let policy = EvidenceVerificationPolicy::from_accepted_transaction(
        &expected,
        &request.request_nonce,
        48 * 60 * 60,
        Utc::now(),
        30,
    )
    .expect("the transaction states bounds the contract allows");

    let credential = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
        .json(&serde_json::to_value(&request).expect("request serializes"))
        .await;
    credential.assert_status_ok();
    assert_eq!(
        credential.header("content-type"),
        EVIDENCE_SD_JWT_VC_MEDIA_TYPE
    );
    assert_eq!(credential.header("vary"), "Accept");
    assert_eq!(credential.header("cache-control"), "no-store");

    let serialized = credential.text();
    assert!(serialized.ends_with('~'), "no key-binding JWT is issued");
    let verified = verify_sd_jwt_vc(serialized.as_bytes(), runtime.jwks(), &policy)
        .expect("the credential verifies against the signed transaction's expectations");
    assert_eq!(verified.supported_values, expected.supported_values);
    assert_eq!(verified.subjects, expected.subjects);
    assert_eq!(
        verified.request_nonce.as_deref(),
        Some(request.request_nonce.as_str())
    );

    // Audit records the closed protection mode and the signing key identity.
    let audit = wait_for_audit_counts(&prepared.audit_path, 2, 2).await;
    let events = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit line is JSON"))
        .collect::<Vec<_>>();
    let releases = events
        .iter()
        .filter(|event| event["record"]["phase"] == json!("disclosure-release"))
        .collect::<Vec<_>>();
    let credential_release = releases
        .iter()
        .find(|event| event["record"]["responseProtection"] == json!("sd-jwt-vc"))
        .expect("the credential release records the SD-JWT VC mode");
    assert_eq!(
        credential_release["record"]["signingKeyId"],
        json!(EVIDENCE_KEY_ID)
    );
    assert!(!audit.contains(&request.request_nonce));
    for canary in privacy_canaries() {
        assert!(!audit.contains(canary));
    }
}

#[tokio::test]
async fn sd_jwt_holder_key_with_private_member_rejected() {
    let prepared = sd_jwt_vc_acceptance(true).await;
    let runtime = runtime_for(&prepared).await;
    // No source is mounted: no request may reach acquisition.
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let mut body = serde_json::to_value(adult_request()).expect("request serializes");

    for holder_key in [
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
            "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU",
            "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"
        }),
        json!({
            "kty": "oct",
            "crv": "Ed25519",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
            "k": "c2VjcmV0LWtleS1jYW5hcnk"
        }),
    ] {
        body["holderKeys"] = json!([holder_key]);
        let response = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {}", access_token(None)))
            .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
            .json(&body)
            .await;
        assert_eq!(
            response.status_code(),
            axum::http::StatusCode::BAD_REQUEST,
            "a holder key carrying private material is not a request"
        );
        let problem = response.json::<Value>();
        assert_eq!(problem["code"], json!("evidence.invalid-request"));
        let text = response.text();
        assert!(
            !text.contains("nWGxne") && !text.contains("c2VjcmV0"),
            "rejected key material is never echoed"
        );
    }

    assert!(
        prepared
            .server
            .received_requests()
            .await
            .expect("request journal is available")
            .is_empty(),
        "an unacceptable holder key fails before credential acquisition"
    );
    assert!(fs::read_to_string(&prepared.audit_path)
        .expect("audit is readable")
        .is_empty());
}

#[tokio::test]
async fn sd_jwt_holder_key_wrong_algorithm_rejected() {
    let prepared = sd_jwt_vc_acceptance(true).await;
    let runtime = runtime_for(&prepared).await;
    mount_adult_source(&prepared.server).await;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let mut body = serde_json::to_value(adult_request()).expect("request serializes");

    for holder_key in [
        json!({"kty": "OKP", "crv": "P-256", "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4", "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"}),
        json!({"kty": "EC", "crv": "P-256", "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4", "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU", "alg": "EdDSA"}),
        json!({"kty": "EC", "crv": "P-384", "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4", "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"}),
        json!({"kty": "EC", "crv": "P-256", "x": "11qYAYKxCrfVS_7TyWQHOg", "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"}),
        json!({"kty": "EC", "crv": "P-256", "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4=", "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"}),
    ] {
        body["holderKeys"] = json!([holder_key.clone()]);
        let response = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {}", access_token(None)))
            .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
            .json(&body)
            .await;
        assert_eq!(
            response.status_code(),
            axum::http::StatusCode::BAD_REQUEST,
            "{holder_key} is outside the closed holder-key profile"
        );
        assert_eq!(
            response.json::<Value>()["code"],
            json!("evidence.invalid-request")
        );
    }

    // The same request without a holder key still succeeds, so the rejection
    // is the key's and not the format's.
    body.as_object_mut()
        .expect("request is an object")
        .remove("holderKeys");
    let accepted = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
        .json(&body)
        .await;
    accepted.assert_status_ok();
    let payload = released_credential_payload(&accepted.text());
    assert!(payload.get("cnf").is_none());
}

#[tokio::test]
async fn sd_jwt_signing_failure_no_fallback_format() {
    let prepared = sd_jwt_vc_acceptance(true).await;
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime initializes");
    let private = PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).expect("test signing key parses");
    let delegate = LocalJwkSigner::new(private).expect("local signer builds");
    let provider: Arc<dyn SigningProvider> = Arc::new(FailOnceAfterSelfTestSigner {
        delegate,
        calls: AtomicUsize::new(0),
    });
    let failing_signer = EvidenceSigner::initialize(provider, EVIDENCE_KEY_ID)
        .await
        .expect("signer passes its startup self-test");
    runtime.replace_signer_for_test(failing_signer);
    mount_adult_source(&prepared.server).await;

    let http = TestServer::new(build_app(Arc::new(runtime)));
    let response = http
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
        .json(&serde_json::to_value(adult_request()).expect("request serializes"))
        .await;

    assert_eq!(
        response.status_code(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(response.header("content-type"), "application/problem+json");
    let text = response.text();
    assert!(
        !text.contains('~') && !text.contains("integrityProtection"),
        "a failed credential signature never falls back to another format"
    );
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
}

/// Serve the operator-driven SD-JWT VC demo driven by `products/evidence/scripts/sd-jwt-vc-demo.sh`.
///
/// The immutable bundle and the one complete matched grant both enable the
/// credential format, so one deterministic request is released twice: once as
/// the signed default and once as an SD-JWT VC. The harness verifies the
/// credential against expectations taken from the signed transaction rather
/// than from the credential's own bytes, then leaves the pinned key set and a
/// policy document so the operator can re-verify the stored credential offline
/// with `evidence verify --sd-jwt-vc`.
#[tokio::test]
#[ignore = "operator-driven local curl demo"]
async fn sd_jwt_vc_demo_serves_a_credential_for_curl() {
    let prepared = sd_jwt_vc_acceptance(true).await;
    // One source call per response format. Both formats answer the same
    // request, so neither may reach the source more than once.
    mount_adult_source_expecting(&prepared.server, 2).await;
    let runtime = runtime_for(&prepared).await;

    let state_root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence/.sd-jwt-vc-demo");
    fs::create_dir_all(&state_root).expect("demo state directory is created");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700))
            .expect("demo state directory is owner-only");
    }
    let signed_path = state_root.join("response.jws.json");
    let credential_path = state_root.join("credential.txt");
    let metadata_path = state_root.join("issuer-metadata.json");
    let jwks_path = state_root.join("trusted.jwks.json");
    let policy_path = state_root.join("verification.policy.yaml");
    for stale in [
        &signed_path,
        &credential_path,
        &metadata_path,
        &jwks_path,
        &policy_path,
    ] {
        match fs::remove_file(stale) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("stale demo output could not be removed: {error}"),
        }
    }

    let request = adult_request();
    write_secret(
        &state_root,
        "request.json",
        &serde_json::to_string_pretty(&request).expect("request serializes"),
    );
    write_secret(
        &state_root,
        "session.env",
        &format!("EVIDENCE_ACCESS_TOKEN={}\n", access_token(None)),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:18081")
        .await
        .expect("demo listener binds on 127.0.0.1:18081");
    let address = listener
        .local_addr()
        .expect("listener address is available");
    println!(
        "Evidence SD-JWT VC demo server is ready at http://{address}. The ignored session.env contains only the short-lived synthetic bearer token. Load session.env, then send curl requests to http://{address}/v1/evidence with an Authorization: Bearer header and Accept set to application/jose+json or application/dc+sd-jwt; run products/evidence/scripts/sd-jwt-vc-demo.sh for the full sequence."
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let served = Arc::clone(&runtime);
    let server = tokio::spawn(async move {
        serve_listener_for_test(served, listener, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    // The signed default is fetched first, because a relying party's
    // expectations come from the transaction it accepted, never from the
    // credential it is about to check.
    let signed = tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            if let Ok(bytes) = fs::read(&signed_path) {
                if serde_json::from_slice::<FlattenedJws>(&bytes).is_ok() {
                    break bytes;
                }
                if let Ok(problem) = serde_json::from_slice::<Value>(&bytes) {
                    if let Some(code) = problem.get("code").and_then(Value::as_str) {
                        panic!("Evidence returned the safe problem code {code}");
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the signed curl response arrives within three minutes");
    let policy = verification_policy(&runtime, &request, &signed);
    let accepted = verify_flattened_jws(&signed, runtime.jwks(), &policy)
        .expect("the signed response verifies against the running Evidence JWKS");

    // A partial write looks like a malformed credential, so the last
    // verification failure is retained outside the polling future and reported
    // on timeout rather than swallowed.
    let last_failure = RefCell::new(None);
    let credential_wait = tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            if let Ok(bytes) = fs::read(&credential_path) {
                if bytes.ends_with(b"~") {
                    match verify_sd_jwt_vc(&bytes, runtime.jwks(), &policy) {
                        Ok(verified) => {
                            break (
                                String::from_utf8(bytes).expect("credential is ASCII"),
                                verified,
                            );
                        }
                        Err(error) => *last_failure.borrow_mut() = Some(format!("{error:?}")),
                    }
                }
                if let Ok(problem) = serde_json::from_slice::<Value>(&bytes) {
                    if let Some(code) = problem.get("code").and_then(Value::as_str) {
                        panic!("Evidence returned the safe problem code {code}");
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let (credential, verified) = match credential_wait {
        Ok(pair) => pair,
        Err(_) => panic!(
            "the credential curl response arrives and verifies within three minutes; \
             last verification failure: {:?}",
            last_failure.borrow()
        ),
    };

    assert!(
        credential.ends_with('~'),
        "no key-binding JWT is issued or expected"
    );
    assert_eq!(
        credential
            .split('~')
            .filter(|part| !part.is_empty())
            .count(),
        1 + accepted.supported_values.len(),
        "the unprojected demo credential carries one root disclosure per supported value"
    );
    assert_eq!(verified.supported_values, accepted.supported_values);
    assert_eq!(verified.subjects, accepted.subjects);
    assert_eq!(
        verified.request_nonce.as_deref(),
        Some(request.request_nonce.as_str())
    );

    shutdown_tx.send(()).expect("demo server is still running");
    server
        .await
        .expect("demo server task joins")
        .expect("demo server stops cleanly");

    // What an offline relying party keeps besides the credential: the closed
    // policy document, written from the accepted transaction. The pinned key
    // set is not written here, because the demo fetches it the way a relying
    // party does, from the issuer metadata route.
    fs::write(&policy_path, demo_verification_policy_document(&policy))
        .expect("the verification policy is written");

    let audit = wait_for_audit_counts(&prepared.audit_path, 2, 2).await;
    let releases = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit line is JSON"))
        .filter(|event| event["record"]["phase"] == json!("disclosure-release"))
        .map(|event| {
            event["record"]["responseProtection"]
                .as_str()
                .expect("every release records a protection mode")
                .to_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        releases,
        BTreeSet::from(["sd-jwt-vc".to_owned(), "signed".to_owned()]),
        "each release records its own closed protection mode"
    );
    assert!(!audit.contains(&request.request_nonce));
    for canary in privacy_canaries() {
        assert!(!audit.contains(canary));
    }

    println!(
        "PASS: the same assertion was released as a signed JWS and as an SD-JWT VC, the credential verified against the signed transaction's expectations, minimization held, and both releases recorded their protection mode."
    );
}

/// Render the accepted transaction's expectations as the closed policy document
/// the `evidence verify` command parses.
fn demo_verification_policy_document(policy: &EvidenceVerificationPolicy) -> String {
    let document = json!({
        "apiVersion": crate::verification_policy::VERIFICATION_POLICY_API_VERSION,
        "kind": crate::verification_policy::VERIFICATION_POLICY_KIND,
        "expectedAssuranceProfile": policy.assurance_profile,
        "issuedBy": policy.issued_by,
        "providedBy": policy.provided_by,
        "requirement": policy.requirement,
        "evidenceType": policy.evidence_type,
        "purpose": policy.purpose,
        "audience": policy.audience,
        "configurationRevision": policy.configuration_revision,
        "requestNonce": policy.request_nonce,
        "expectedSubjects": policy
            .expected_subjects
            .iter()
            .map(|subject| json!({"role": subject.role, "binding": subject.binding}))
            .collect::<Vec<_>>(),
        "expectedOutputs": policy
            .expected_outputs
            .iter()
            .map(|output| json!({
                "handle": output.handle,
                "concept": output.concept,
                "required": output.required,
                "form": expected_form_document(&output.form)
            }))
            .collect::<Vec<_>>(),
        "revokedKeyIds": policy.revoked_key_ids,
        "maximumAssertionLifetimeSeconds": policy.maximum_assertion_lifetime().as_secs(),
        "clockSkewSeconds": policy.clock_skew().as_secs(),
    });
    serde_norway::to_string(&document).expect("the policy document serializes as YAML")
}

/// The closed expected value-form vocabulary as a policy document writes it.
fn expected_form_document(form: &ExpectedValueForm) -> Value {
    match form {
        ExpectedValueForm::Boolean => json!({"type": "boolean"}),
        ExpectedValueForm::Integer => json!({"type": "integer"}),
        ExpectedValueForm::String => json!({"type": "string"}),
        ExpectedValueForm::DateBucket => json!({"type": "date-bucket"}),
        ExpectedValueForm::TimeBucket => json!({"type": "time-bucket"}),
        ExpectedValueForm::EntityReference => json!({"type": "entity-reference"}),
        ExpectedValueForm::Structured => json!({"type": "structured"}),
        ExpectedValueForm::List {
            item_form,
            minimum_items,
            maximum_items,
            unique,
        } => json!({
            "type": "list",
            "items": match item_form {
                crate::verifier::ExpectedListItemForm::String => "string",
                crate::verifier::ExpectedListItemForm::EntityReference => "entity-reference",
                crate::verifier::ExpectedListItemForm::LegacyAny => {
                    panic!("legacy list policy is read-only")
                }
            },
            "minimumItems": minimum_items,
            "maximumItems": maximum_items,
            "unique": unique
        }),
    }
}

#[tokio::test]
async fn reordered_grant_subjects_resolve_by_role_and_emit_declaration_order() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        configuration_grant_mut(
            configuration,
            "statutory-caseworker-v1",
            "urn:example:fixture:requirement:legal-parent-relationship:v1",
            "fixture-enrolment",
        )["subjects"]
            .as_array_mut()
            .expect("the legal-parent grant declares subjects")
            .reverse();
    });
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("a valid bundle with reordered grant subjects initializes"),
    );
    mount_parent_source(
        &prepared.server,
        parent_source_response(vec![PARENT_REFERENCE]),
    )
    .await;

    // The request array order is also reversed independently of grant order.
    let mut request = parent_request();
    request.subjects.reverse();
    let jws = runtime
        .evaluate(
            "operation-reordered-grant-subjects",
            &access_token(Some(parent_grant_claims())),
            &request,
        )
        .await
        .expect("reordered grant subjects resolve by unique role");
    let payload = URL_SAFE_NO_PAD
        .decode(&jws.payload)
        .expect("Evidence payload is base64url");
    let evidence: Evidence = serde_json::from_slice(&payload).expect("Evidence payload is JSON");
    assert_eq!(evidence.subjects[0].role, "child");
    assert_eq!(evidence.subjects[1].role, "candidate-parent");

    // Audit subjects also use requirement declaration order.
    let audit = wait_for_audit_counts(&prepared.audit_path, 1, 1).await;
    let first_event =
        serde_json::from_str::<Value>(audit.lines().next().expect("audit has events"))
            .expect("audit line is JSON");
    let roles = first_event["record"]["subjects"]
        .as_array()
        .expect("audit subjects are an array")
        .iter()
        .map(|subject| subject["role"].as_str().expect("role is text").to_owned())
        .collect::<Vec<_>>();
    assert_eq!(roles, ["child", "candidate-parent"]);
    assert!(first_event["record"]["authority"]["approverPseudonym"]
        .as_str()
        .is_some());
    assert!(!audit.contains("h:synthetic-approver"));

    // The verifier accepts the expected subject set in any expectation order.
    let serialized = serde_json::to_vec(&jws).expect("JWS serializes");
    let mut policy = verification_policy_stub(&runtime, &request);
    policy.request_nonce = request.request_nonce.clone();
    policy.expected_subjects = evidence
        .subjects
        .iter()
        .rev()
        .map(|subject| crate::verifier::ExpectedSubject {
            role: subject.role.clone(),
            binding: subject.binding.clone(),
        })
        .collect();
    policy.expected_outputs = evidence
        .supported_values
        .iter()
        .map(|value| crate::verifier::ExpectedOutput {
            handle: "expected-value".to_owned(),
            concept: value.provides_value_for.clone(),
            required: true,
            form: crate::verifier::ExpectedValueForm::Boolean,
        })
        .collect();
    verify_flattened_jws(&serialized, runtime.jwks(), &policy)
        .expect("declaration-ordered subjects verify against unordered expectations");
}

/// Policy scaffold with the independent bundle-derived fields filled in and
/// empty subject and output expectations for the caller to complete.
fn verification_policy_stub(
    runtime: &EvidenceRuntime,
    request: &EvidenceRequest,
) -> EvidenceVerificationPolicy {
    let requirement = runtime
        .bundle()
        .config
        .requirements
        .iter()
        .find(|candidate| candidate.id == request.requirement)
        .expect("requirement is loaded");
    EvidenceVerificationPolicyDocument {
        api_version: Default::default(),
        kind: Default::default(),
        expected_assurance_profile: runtime.bundle().config.assurance_profile,
        issued_by: runtime.bundle().config.issuer.id.clone(),
        provided_by: runtime.bundle().config.service.provider_id.clone(),
        requirement: request.requirement.clone(),
        evidence_type: requirement.evidence_type.clone(),
        purpose: request.purpose.clone(),
        audience: EVIDENCE_AUDIENCE.to_owned(),
        configuration_revision: runtime
            .bundle()
            .configuration_revision(&request.requirement)
            .expect("the loaded requirement has a revision")
            .to_owned(),
        request_nonce: request.request_nonce.clone(),
        expected_subjects: Vec::new(),
        expected_outputs: Vec::new(),
        revoked_key_ids: Vec::new(),
        accepted_channels: registry_evidence_verifier::verifier::default_accepted_channels(),
        maximum_credential_age_seconds: None,
        maximum_assertion_lifetime_seconds: 48 * 60 * 60,
        clock_skew_seconds: 30,
        credential_status: None,
    }
    .try_into_policy(Utc::now())
    .expect("the stub policy states bounds the contract allows")
}

#[tokio::test]
async fn multi_role_request_order_is_not_semantic_and_output_uses_declaration_order() {
    let fixture = acceptance_runtime().await;
    mount_parent_source(
        &fixture.server,
        parent_source_response(vec![PARENT_REFERENCE]),
    )
    .await;
    let mut request = parent_request();
    request.subjects.reverse();

    let response = fixture
        .runtime
        .evaluate(
            "operation-reversed-subject-order",
            &access_token(Some(parent_grant_claims())),
            &request,
        )
        .await
        .expect("roles resolve independently of request array order");
    let payload = URL_SAFE_NO_PAD
        .decode(response.payload)
        .expect("Evidence payload is base64url");
    let evidence: Evidence = serde_json::from_slice(&payload).expect("Evidence payload is JSON");
    assert_eq!(evidence.subjects[0].role, "child");
    assert_eq!(evidence.subjects[1].role, "candidate-parent");
    assert_eq!(
        fixture
            .server
            .received_requests()
            .await
            .expect("request journal is available")
            .len(),
        1
    );
    let audit = fs::read_to_string(&fixture.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 1);
}

#[tokio::test]
async fn security_contract_rejects_unknown_and_unauthorized_requests_before_source_access() {
    let fixture = acceptance_runtime().await;
    let now = Utc::now().timestamp();
    let unentitled_token = signed_access_token(json!({
        "iss": TOKEN_ISSUER,
        "aud": TOKEN_AUDIENCE,
        "sub": "unentitled-principal",
        "iat": now - 1,
        "exp": now + 3600,
        "client_id": "evidence-task-agent",
        "registry_actor_kind": "service",
        "evidence_tags": ["unentitled-tag"],
        "evidence_audience": EVIDENCE_AUDIENCE
    }));

    let mut unknown_requirement = adult_request();
    unknown_requirement.requirement = "urn:example:fixture:requirement:unknown:v1".to_owned();
    let mut unauthorized_purpose = adult_request();
    unauthorized_purpose.purpose = "caller-selected-purpose".to_owned();
    let mut unauthorized_profile = adult_request();
    unauthorized_profile.subjects[0].selector.profile = "caller-selected-profile-v1".to_owned();

    for (operation, token, request) in [
        (
            "operation-unknown-requirement",
            access_token(None),
            unknown_requirement,
        ),
        (
            "operation-unauthorized-purpose",
            access_token(None),
            unauthorized_purpose,
        ),
        (
            "operation-unauthorized-profile",
            access_token(None),
            unauthorized_profile,
        ),
        (
            "operation-selector-possession-without-authority",
            unentitled_token,
            adult_request(),
        ),
    ] {
        let error = fixture
            .runtime
            .evaluate(operation, &token, &request)
            .await
            .expect_err("caller material cannot create authority");
        assert_eq!(error.problem(), ProblemCode::NotAuthorized);
    }

    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    let audit = fs::read_to_string(&fixture.audit_path).expect("audit is readable");
    assert!(!audit.contains("\"phase\":\"access-attempt\""));
    assert_eq!(audit.matches("\"decision\":\"not-authorized\"").count(), 4);
    for protected in [
        "unentitled-principal",
        "caller-selected-purpose",
        "caller-selected-profile-v1",
    ] {
        assert!(!audit.contains(protected));
    }
}

#[tokio::test]
async fn failed_selector_budget_is_enforced_by_the_runtime_and_scoped_to_authority() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        configuration["rateLimits"]["requestsPerPrincipalPerMinute"] = json!(120);
        configuration["rateLimits"]["burstPerPrincipal"] = json!(20);
        configuration["rateLimits"]["failedSelectorAttemptsPerPrincipalAuthorityPerMinute"] =
            json!(2);
        configuration["authorityProfiles"]["alternate-caseworker-v1"] = json!({
            "kind": "statutory",
            "requesterTags": ["alternate-fixture-agency"],
            "grants": [{
                "requirement": "urn:example:fixture:requirement:adult-status:v1",
                "purpose": "fixture-eligibility",
                "audienceFrom": "authenticated-requester",
                "subjects": [{
                    "role": "subject",
                    "lookup": "person-demographics-v1",
                    "valueOrigin": "request"
                }]
            }]
        });
    });
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime with bounded selector budget initializes");

    let mut invalid = adult_request();
    invalid.subjects[0]
        .selector
        .values
        .as_mut()
        .expect("adult selector has values")
        .remove("birth_date");
    let primary_token = access_token_for("shared-selector-principal", None);
    let mut retained_failures = String::new();
    for attempt in 0..2 {
        let error = runtime
            .evaluate(
                &format!("operation-selector-failure-primary-{attempt}"),
                &primary_token,
                &invalid,
            )
            .await
            .expect_err("invalid selectors consume the configured budget");
        assert_eq!(error.problem(), ProblemCode::InvalidSelector);
        retained_failures.push_str(&format!("{error:?} {error}\n"));
    }
    let exhausted = runtime
        .evaluate(
            "operation-selector-failure-primary-exhausted",
            &primary_token,
            &invalid,
        )
        .await
        .expect_err("the next request is rejected before selector resolution");
    assert_eq!(exhausted.problem(), ProblemCode::RateLimited);
    assert_eq!(
        exhausted.check(),
        Some(registry_platform_authcommon::FailedCheck::RateLimit)
    );
    retained_failures.push_str(&format!("{exhausted:?} {exhausted}\n"));

    let now = Utc::now().timestamp();
    let alternate_token = signed_access_token(json!({
        "iss": TOKEN_ISSUER,
        "aud": TOKEN_AUDIENCE,
        "sub": "shared-selector-principal",
        "iat": now - 1,
        "exp": now + 3600,
        "client_id": "evidence-task-agent",
        "registry_actor_kind": "service",
        "evidence_tags": ["alternate-fixture-agency"],
        "evidence_audience": EVIDENCE_AUDIENCE
    }));
    let alternate = runtime
        .evaluate(
            "operation-selector-failure-alternate-authority",
            &alternate_token,
            &invalid,
        )
        .await
        .expect_err("a different matched authority has an independent selector budget");
    assert_eq!(alternate.problem(), ProblemCode::InvalidSelector);
    retained_failures.push_str(&format!("{alternate:?} {alternate}\n"));

    assert!(prepared
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert!(
        audit.is_empty(),
        "pre-material selector failures are not audited"
    );
    retained_failures.push_str(&audit);
    for protected in [
        "shared-selector-principal",
        "alternate-fixture-agency",
        "Amina",
        "Diallo",
        "2000-01-01",
    ] {
        assert!(!audit.contains(protected));
        assert!(!retained_failures.contains(protected));
    }
    for canary in privacy_canaries() {
        assert!(
            !retained_failures.contains(canary),
            "public selector failures and audit remain value-free"
        );
    }
}

#[tokio::test]
async fn one_runtime_proves_all_definitions_and_collapses_unresolved_relationships() {
    let fixture = acceptance_runtime().await;
    assert!(
        fixture.runtime.ready().await,
        "readiness accepts local credentials and performs no evidence-data lookup"
    );
    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());

    mount_success_sources(&fixture.server, true).await;
    let standard_token = access_token(None);
    let parent_token = access_token(Some(parent_grant_claims()));

    let cases = [
        (
            "adult",
            adult_request(),
            standard_token.as_str(),
            "urn:example:fixture:concept:adult-status",
            PublicValue::Boolean(true),
            1,
        ),
        (
            "residence",
            residence_request(),
            standard_token.as_str(),
            "urn:example:fixture:concept:residence-region",
            PublicValue::String("REGION-NORTH".to_owned()),
            1,
        ),
        (
            "licence",
            licence_request(),
            standard_token.as_str(),
            "urn:example:fixture:concept:licence-active",
            PublicValue::Boolean(true),
            1,
        ),
        (
            "parent-true",
            parent_request(),
            parent_token.as_str(),
            "urn:example:fixture:concept:legal-parent-relationship-confirmed",
            PublicValue::Boolean(true),
            2,
        ),
    ];

    for (operation_suffix, request, token, concept, expected, role_count) in cases {
        let jws = fixture
            .runtime
            .evaluate(
                &format!("operation-acceptance-{operation_suffix}"),
                token,
                &request,
            )
            .await
            .expect("full Evidence path signs");
        let serialized = serde_json::to_vec(&jws).expect("JWS serializes");
        let evidence = verify_flattened_jws(
            &serialized,
            fixture.runtime.jwks(),
            &verification_policy(&fixture.runtime, &request, &serialized),
        )
        .expect("released JWS verifies under the exact relying-procedure policy");
        assert_eq!(evidence.subjects.len(), role_count);
        if role_count == 2 {
            assert_eq!(
                evidence
                    .subjects
                    .iter()
                    .map(|subject| subject.role.as_str())
                    .collect::<Vec<_>>(),
                ["child", "candidate-parent"]
            );
        }
        assert!(evidence
            .supported_values
            .iter()
            .any(|value| value.provides_value_for == concept && value.value == expected));
        assert_minimized_payload(&serialized);
    }

    fixture.server.reset().await;
    let non_parent = non_parent_candidate();
    mount_parent_source(
        &fixture.server,
        parent_source_response(vec!["synthetic-parent-reference-002"]),
    )
    .await;
    let non_parent_token = access_token(Some(parent_grant_claims_for(non_parent)));
    let false_request = parent_request();
    let false_jws = fixture
        .runtime
        .evaluate(
            "operation-acceptance-parent-false",
            &non_parent_token,
            &false_request,
        )
        .await
        .expect("exact non-membership in the complete governed parent set is signed");
    let false_serialized = serde_json::to_vec(&false_jws).expect("JWS serializes");
    let false_evidence = verify_flattened_jws(
        &false_serialized,
        fixture.runtime.jwks(),
        &verification_policy(&fixture.runtime, &false_request, &false_serialized),
    )
    .expect("negative Evidence verifies");
    assert_eq!(
        false_evidence.supported_values[0].value,
        PublicValue::Boolean(false)
    );

    for (suffix, response) in [
        ("none", json!({"total": 0, "records": []})),
        ("ambiguous", json!({"total": 2, "records": [{}, {}]})),
    ] {
        fixture.server.reset().await;
        mount_parent_source(&fixture.server, response).await;
        let error = fixture
            .runtime
            .evaluate(
                &format!("operation-acceptance-parent-{suffix}"),
                &parent_token,
                &parent_request(),
            )
            .await
            .expect_err("unresolved pairs never produce signed Evidence");
        assert_eq!(error.problem(), ProblemCode::EvidenceNotAvailable);
    }

    fixture.server.reset().await;
    let swapped_roles = request(
        "urn:example:fixture:requirement:legal-parent-relationship:v1",
        "fixture-enrolment",
        vec![
            requested_subject(
                "candidate-parent",
                "civil-record-reference-v1",
                Some([("record_reference", "synthetic-child-record-001")]),
            ),
            requested_subject::<[(&str, &str); 0]>("child", "person-reference-v1", None),
        ],
    );
    let swapped_error = fixture
        .runtime
        .evaluate(
            "operation-acceptance-swapped-parent-roles",
            &parent_token,
            &swapped_roles,
        )
        .await
        .expect_err("role/profile substitution is rejected before source access");
    assert_eq!(swapped_error.problem(), ProblemCode::NotAuthorized);

    let substituted = parent_request_with_candidate_values();
    let error = fixture
        .runtime
        .evaluate(
            "operation-acceptance-substitution",
            &parent_token,
            &substituted,
        )
        .await
        .expect_err("caller candidate substitution is rejected before source access");
    assert_eq!(error.problem(), ProblemCode::InvalidSelector);
    let mut wrong_source_issuer_claims = parent_grant_claims();
    wrong_source_issuer_claims["registry_grant_source_issuer"] =
        json!("https://different-casework.invalid");
    let unauthorized = fixture
        .runtime
        .evaluate(
            "operation-acceptance-unauthorized",
            &access_token(Some(wrong_source_issuer_claims)),
            &parent_request(),
        )
        .await
        .expect_err("grant source substitution is rejected before source access");
    assert_eq!(unauthorized.problem(), ProblemCode::NotAuthorized);
    assert!(fixture
        .server
        .received_requests()
        .await
        .expect("request journal is available")
        .is_empty());

    let audit = fs::read_to_string(&fixture.audit_path).expect("durable audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 7);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 5);
    assert_eq!(audit.matches("\"phase\":\"denial\"").count(), 4);
    assert_eq!(audit.matches("\"decision\":\"not-authorized\"").count(), 2);
    let retained_failures = format!(
        "{swapped_error:?} {swapped_error}\n{error:?} {error}\n{unauthorized:?} {unauthorized}\n{audit}"
    );
    for canary in privacy_canaries() {
        assert!(
            !retained_failures.contains(canary),
            "public failures and audit must not retain protected selector, grant, source, or secret material"
        );
    }
}

#[test]
fn local_credential_free_source_is_reported_by_check_ready_and_startup() {
    const CODE: &str = "evidence.posture.credential-free-source";
    const POINTER: &str = "/sourceConnections/source-b/endpoints/source-b";
    let logs = capture_logs(
        || async {
            let server = MockServer::start().await;
            let prepared = prepare_fixture_with_pack_variant(
                "subject-binding-secret-canary-32-bytes-minimum",
                &server.uri(),
                &FixtureCeilings::deployment_defaults(),
                AcceptancePackVariant::ExactRegistry,
                |_| {},
            );
            let declared = registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            };
            let check = crate::check::check_runtime_file(&prepared.runtime_path, false, declared);
            assert!(!check.has_errors(), "{}", check.report().render_human());
            assert!(check
                .report()
                .diagnostics()
                .iter()
                .any(|diagnostic| { diagnostic.code == CODE && diagnostic.path == POINTER }));
            let deployment = DeploymentInputs::load(&prepared.runtime_path, declared).unwrap();
            let posture = &deployment.runtime().posture;
            assert!(posture.settings().iter().any(|found| {
                found.setting.code == CODE
                    && found.origin == registry_platform_config::SettingOrigin::Combination
                    && found.pointer.as_deref() == Some(POINTER)
            }));
            posture.log_startup();
            let runtime = Arc::new(
                EvidenceRuntime::initialize_from_with_authenticator(deployment, authenticator())
                    .await
                    .unwrap(),
            );
            let app = TestServer::new(build_app(runtime));
            let ready = app.get("/ready").await;
            ready.assert_status_ok();
            assert!(ready.json::<Value>()["developmentSettings"]
                .as_array()
                .unwrap()
                .contains(&json!({"code": CODE, "pointer": POINTER})));
        },
        |target| target == "registry_platform_config::posture",
    );
    assert!(logs.iter().any(|event| {
        event["fields"]["error_code"] == CODE && event["fields"]["pointer"] == POINTER
    }));
}

/// Threat: a source-owned policy-hidden or ambiguous lookup must not be
/// misreported as a source outage, and its private response details must not
/// reach assertions, public errors, or audit. Enforcement: the reviewed route
/// maps the source's closed unresolved outcome to data-free Evidence
/// unavailable.
#[tokio::test]
async fn sec_exact_registry_lookup_declared_unresolved_maps_to_evidence_unavailable() {
    let server = MockServer::start().await;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::ExactRegistry,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("exact registry lookup composition initializes");
    let expected_body = json!({
        "selectors": {"recordReference": "synthetic-residence-record-001"}
    });

    Mock::given(method("POST"))
        .and(path(
            "/v2/resources/residence-record/lookups/by-record-reference",
        ))
        .and(header("accept", "application/json"))
        .and(body_json(expected_body.clone()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"domainData": {"official_residence_code": "R-101"}}
        })))
        .expect(1)
        .mount(&server)
        .await;
    runtime
        .evaluate(
            "operation-registry-lookup-success",
            &access_token(None),
            &residence_request(),
        )
        .await
        .expect("Registry lookup data.domainData produces Evidence");

    const DETAIL_CANARY: &str = "registry-upstream-detail-secret-canary";
    const TRACE_CANARY: &str = "registry-upstream-trace-secret-canary";
    server.reset().await;
    Mock::given(method("POST"))
        .and(path(
            "/v2/resources/residence-record/lookups/by-record-reference",
        ))
        .and(body_json(expected_body))
        .respond_with(ResponseTemplate::new(404).set_body_raw(
            registry_lookup_problem_body(REGISTRY_LOOKUP_PROBLEM_CODE, DETAIL_CANARY, TRACE_CANARY),
            "application/problem+json",
        ))
        .expect(2)
        .mount(&server)
        .await;
    let error = runtime
        .evaluate(
            "operation-registry-lookup-unresolved",
            &access_token(None),
            &residence_request(),
        )
        .await
        .expect_err("declared source unresolved releases no Evidence");
    assert_eq!(error.problem(), ProblemCode::EvidenceNotAvailable);
    let batch = request_batch_from_request(&residence_request(), 1);
    let batch_response = runtime
        .evaluate_request_batch(
            "operation-registry-lookup-unresolved-batch",
            &access_token(None),
            &batch,
        )
        .await
        .expect("sequential singular unresolved maps to one unavailable item");
    let batch_response: EvidenceRequestBatchResponse =
        serde_json::from_slice(batch_response.bytes()).expect("batch response parses");
    assert!(matches!(
        batch_response.items.as_slice(),
        [EvidenceRequestBatchResponseItem::EvidenceNotAvailable]
    ));
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert!(audit.contains("\"decision\":\"unresolved\""));
    for forbidden in [DETAIL_CANARY, TRACE_CANARY] {
        assert!(!audit.contains(forbidden), "audit leaked {forbidden}");
        assert!(
            !format!("{error:?}").contains(forbidden),
            "error leaked {forbidden}"
        );
    }
}

/// Threat: a caller learns that a record exists because the lookup refused
/// it, when an unknown record would have answered differently. Enforcement: a
/// found record the lookup refuses with `no-match` and a record the source
/// answers with its declared unresolved Problem give the caller the same
/// public answer, on the HTTP request and in a batch. Only the audit of the
/// single request and the source lookup metric record the difference
/// (no-match versus unresolved). The batch audit records both items alike.
#[tokio::test]
async fn a_refused_record_and_an_unknown_record_give_a_caller_the_same_answer() {
    let server = MockServer::start().await;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::ExactRegistry,
        |_| {},
    );
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("exact registry lookup composition initializes"),
    );
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let token = access_token(None);

    let mut answers = Vec::new();
    for (case, response) in [
        (
            "refused",
            ResponseTemplate::new(200).set_body_json(json!({
                "data": {"domainData": {"official_residence_code": "R-999"}}
            })),
        ),
        (
            "unknown",
            ResponseTemplate::new(404).set_body_raw(
                registry_lookup_problem_body(
                    REGISTRY_LOOKUP_PROBLEM_CODE,
                    "the source holds no such record",
                    "unknown-record-trace",
                ),
                "application/problem+json",
            ),
        ),
    ] {
        server.reset().await;
        Mock::given(method("POST"))
            .and(path(
                "/v2/resources/residence-record/lookups/by-record-reference",
            ))
            .respond_with(response)
            .expect(2)
            .mount(&server)
            .await;

        let served = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .json(&residence_request())
            .await;
        let mut body = served.json::<Value>();
        assert_eq!(body["code"], "evidence.unavailable", "{case}: {body}");
        body.as_object_mut()
            .expect("the public answer is a Problem object")
            .remove("traceId")
            .expect("the public answer carries a trace id");

        let batch = runtime
            .evaluate_request_batch(
                &format!("operation-{case}-record-batch"),
                &token,
                &request_batch_from_request(&residence_request(), 1),
            )
            .await
            .expect("a batch answers an unavailable item, not a failure");
        let batch: EvidenceRequestBatchResponse =
            serde_json::from_slice(batch.bytes()).expect("batch response parses");
        assert!(
            matches!(
                batch.items.as_slice(),
                [EvidenceRequestBatchResponseItem::EvidenceNotAvailable]
            ),
            "{case}: the batch item is the same unavailable answer"
        );
        server.verify().await;
        answers.push((served.status_code(), body));
    }
    assert_eq!(
        answers[0], answers[1],
        "a refused and an unknown record answer a caller alike"
    );

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"decision\":\"no-match\"").count(), 1);
    assert_eq!(audit.matches("\"decision\":\"unresolved\"").count(), 1);
    assert_eq!(
        audit
            .matches("\"outcomes\":[{\"itemIndex\":0,\"outcome\":\"evidence-not-available\"}]")
            .count(),
        2
    );

    // The source lookup metric counts every lookup, a batch item included, by
    // its closed outcome.
    let metrics =
        crate::observability::Metrics::new(runtime.rate_limiter(), runtime.source_diagnostics())
            .render();
    let lookups = metrics
        .lines()
        .filter(|line| line.starts_with("evidence_source_lookups_total{"))
        .collect::<Vec<_>>();
    for outcome in ["no-match", "unresolved"] {
        assert_eq!(
            lookups
                .iter()
                .filter(|line| line.ends_with(&format!(",outcome=\"{outcome}\"}} 2")))
                .count(),
            1,
            "{outcome}: {lookups:#?}"
        );
    }
}

#[tokio::test]
async fn runtime_output_gate_rejects_every_fixture_injected_derivation_without_release() {
    let cases = [
        (
            "adult",
            "derivations/adult-status.rhai",
            r#"fn derive(facts, selectors, evaluation_context) { [#{concept_id: "urn:example:fixture:concept:adult-status", value: "true"}] }"#,
        ),
        (
            "residence",
            "derivations/residence-region.rhai",
            r#"fn derive(facts, selectors, evaluation_context) { [#{concept_id: "urn:example:fixture:concept:residence-region", value: "R-101"}] }"#,
        ),
        (
            "licence",
            "derivations/professional-licence.rhai",
            r#"fn derive(facts, selectors, evaluation_context) { [#{concept_id: "urn:example:fixture:concept:licence-active", value: true}, #{concept_id: "urn:example:fixture:concept:licence-expiry-category", value: "2026-08-20"}] }"#,
        ),
        (
            "relationship",
            "derivations/legal-parent-relationship.rhai",
            r#"fn derive(facts, selectors, evaluation_context) { [#{concept_id: "urn:example:fixture:concept:legal-parent-relationship-confirmed", value: true}, #{concept_id: "urn:example:fixture:concept:related-subject-name", value: "PrivacyCanary"}] }"#,
        ),
    ];

    for (definition, script_path, script) in cases {
        let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
        make_writable(&prepared.bundle_root);
        fs::write(prepared.bundle_root.join(script_path), script)
            .expect("test derivation replacement succeeds");
        refresh_package_envelope(&prepared.bundle_root);
        make_read_only(&prepared.bundle_root);
        let runtime =
            EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
                .await
                .expect("runtime with a syntactically valid injected derivation initializes");
        let (request, token) = match definition {
            "adult" => {
                mount_adult_source(&prepared.server).await;
                (adult_request(), access_token(None))
            }
            "residence" => {
                mount_residence_source(&prepared.server).await;
                (residence_request(), access_token(None))
            }
            "licence" => {
                mount_licence_source(&prepared.server).await;
                (licence_request(), access_token(None))
            }
            "relationship" => {
                mount_parent_source(
                    &prepared.server,
                    parent_source_response(vec![PARENT_REFERENCE]),
                )
                .await;
                (parent_request(), access_token(Some(parent_grant_claims())))
            }
            _ => unreachable!("closed acceptance definitions"),
        };

        let error = runtime
            .evaluate(
                &format!("operation-output-gate-{definition}"),
                &token,
                &request,
            )
            .await
            .expect_err("invalid derived output cannot reach signing or release");
        assert_eq!(error.problem(), ProblemCode::ServiceUnavailable);
        let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
        assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
        assert_eq!(
            audit
                .matches("\"safeErrorCategory\":\"output-gate\"")
                .count(),
            1
        );
        assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
        let requests = prepared
            .server
            .received_requests()
            .await
            .expect("request journal is available");
        assert_eq!(requests.len(), 1);
        let retained = format!(
            "{error:?} {error}\n{audit}\n{} {}",
            requests[0].method,
            requests[0].url.path()
        );
        for canary in privacy_canaries() {
            assert!(
                !retained.contains(canary),
                "public failure, audit, and non-sensitive request metadata remain minimized"
            );
        }
    }
}

#[tokio::test]
async fn selector_aware_extraction_receives_only_the_authorized_source_subset() {
    let server = MockServer::start().await;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::SelectorSubset,
        |_| {},
    );
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"total":1,"date_of_birth":"2000-01-01"})),
        )
        .expect(3)
        .mount(&server)
        .await;
    let deployment = DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("selector subset deployment is valid");
    crate::kernel::OfflineKernel::compile(Arc::new(deployment.into_parts().0))
        .expect("selector-aware source compiles");
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .unwrap();
    let singular = runtime
        .evaluate(
            "operation-selector-extraction",
            &access_token(None),
            &adult_request(),
        )
        .await
        .unwrap();
    assert_minimized_payload(&serde_json::to_vec(&singular).unwrap());
    runtime
        .evaluate_request_batch(
            "operation-selector-extraction-batch",
            &access_token(None),
            &adult_request_batch(2),
        )
        .await
        .unwrap();
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    for request in requests {
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).expect("source request is JSON"),
            json!({"key": "Amina"})
        );
    }
}

#[tokio::test]
async fn runtime_rejects_an_extra_extracted_fact_before_derivation_or_release() {
    let server = MockServer::start().await;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::ExtraFact,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime with a syntactically valid pack initializes");
    mount_adult_source(&server).await;

    let error = runtime
        .evaluate(
            "operation-extra-extracted-fact-rejection",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("a fact outside the closed fact schema cannot reach derivation");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
    assert_eq!(
        audit
            .matches("\"safeErrorCategory\":\"source-protocol\"")
            .count(),
        1
    );
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    let requests = server
        .received_requests()
        .await
        .expect("request journal is available");
    assert_eq!(requests.len(), 1);
    let retained = format!(
        "{error:?} {error}\n{audit}\n{} {}",
        requests[0].method,
        requests[0].url.path()
    );
    for canary in privacy_canaries() {
        assert!(
            !retained.contains(canary),
            "public failure, audit, and non-sensitive request metadata remain minimized"
        );
    }
}

#[tokio::test]
async fn every_runtime_applicable_acceptance_case_reaches_terminal_audit_and_verification() {
    let fixture = acceptance_runtime().await;
    let definitions = [
        (
            "adult",
            include_bytes!(
                "../../../products/evidence/fixtures/acceptance/all-definitions/fixtures/adult-status-cases.yaml"
            )
            .as_slice(),
        ),
        (
            "residence",
            include_bytes!(
                "../../../products/evidence/fixtures/acceptance/all-definitions/fixtures/residence-region-cases.yaml"
            )
            .as_slice(),
        ),
        (
            "licence",
            include_bytes!(
                "../../../products/evidence/fixtures/acceptance/all-definitions/fixtures/professional-licence-cases.yaml"
            )
            .as_slice(),
        ),
        (
            "relationship",
            include_bytes!(
                "../../../products/evidence/fixtures/acceptance/all-definitions/fixtures/legal-parent-relationship-cases.yaml"
            )
            .as_slice(),
        ),
    ];
    let mut executed = BTreeMap::new();
    let mut runtime_equivalents = BTreeSet::new();
    let mut startup_only = BTreeSet::new();

    for (definition, bytes) in definitions {
        let matrix: Value = serde_norway::from_slice(bytes).expect("acceptance matrix parses");
        let common = matrix["common"].as_object().expect("common is an object");
        for (index, case) in matrix["cases"]
            .as_array()
            .expect("cases are an array")
            .iter()
            .enumerate()
        {
            let case = case.as_object().expect("case is an object");
            let case_id = case["id"].as_str().expect("case id is text");
            if case.contains_key("injectedDerivation") {
                runtime_equivalents.insert(format!("{definition}/{case_id}:output-gate"));
                continue;
            }
            if case.contains_key("companionBundle") {
                startup_only.insert(format!("{definition}/{case_id}:bundle-rejection"));
                continue;
            }
            if case.get("expected").and_then(Value::as_str) == Some("pre-source-selector-rejection")
            {
                runtime_equivalents.insert(format!("{definition}/{case_id}:pre-source-rejection"));
                continue;
            }

            fixture.server.reset().await;
            let request = match definition {
                "adult" => adult_request(),
                "residence" => residence_request(),
                "licence" => licence_request(),
                "relationship" => parent_request(),
                _ => unreachable!("closed definition set"),
            };
            let source_exchange = case.get("source").map(|source| {
                let exchanges = source["exchanges"]
                    .as_array()
                    .expect("a structured source transcript carries exchanges");
                assert_eq!(
                    exchanges.len(),
                    1,
                    "{definition}/{case_id} has one fixed source exchange"
                );
                &exchanges[0]
            });
            let expected_transport = case
                .get("expectedTransport")
                .unwrap_or(&common["expectedTransport"]);
            let expected_request_parts = case
                .get("expectedRequestParts")
                .unwrap_or(&common["expectedRequestParts"]);
            let declared_request = source_exchange.map(|exchange| {
                exchange["request"]
                    .as_object()
                    .expect("the source transcript declares its request")
            });
            let source_path = declared_request
                .and_then(|request| request.get("path"))
                .and_then(Value::as_str)
                .or_else(|| expected_transport["path"].as_str())
                .expect("the acceptance case declares its source path");
            let source_method = declared_request
                .and_then(|request| request.get("method"))
                .and_then(Value::as_str)
                .unwrap_or(if definition == "licence" {
                    "GET"
                } else {
                    "POST"
                });
            let is_relationship = definition == "relationship";
            let response = if let Some(exchange) = source_exchange {
                let declared_response = exchange["response"]
                    .as_object()
                    .expect("the source transcript declares its response");
                let status = declared_response["status"]
                    .as_u64()
                    .and_then(|status| u16::try_from(status).ok())
                    .expect("the source transcript status is an HTTP status");
                ResponseTemplate::new(status).set_body_json(
                    declared_response
                        .get("body")
                        .expect("the source transcript declares its response body"),
                )
            } else {
                match case.get("sourceFailure").and_then(Value::as_str) {
                    Some("timeout") => ResponseTemplate::new(200)
                        .set_body_json(json!({"total": 1}))
                        .set_delay(Duration::from_secs(60)),
                    Some("http-503") => ResponseTemplate::new(503),
                    Some("wrong-media-type") => {
                        ResponseTemplate::new(200).set_body_raw("{}", "text/plain")
                    }
                    Some("redirect") => {
                        ResponseTemplate::new(302).insert_header("location", "/prohibited-redirect")
                    }
                    _ => panic!("case must have source or closed source failure"),
                }
            };
            let mut source_mock = Mock::given(method(source_method)).and(path(source_path));
            for fixed_header in expected_transport["fixedHeaders"]
                .as_array()
                .expect("fixed source headers are declared")
            {
                source_mock = source_mock.and(header(
                    fixed_header["name"]
                        .as_str()
                        .expect("a fixed header names the field"),
                    fixed_header["value"]
                        .as_str()
                        .expect("a fixed header declares its value"),
                ));
            }
            if let Some(body) = expected_request_parts
                .get("body")
                .filter(|body| !body.is_null())
            {
                source_mock = source_mock.and(body_json(body.clone()));
            }
            for parameter in expected_request_parts["query"]
                .as_array()
                .expect("source query parameters are declared")
            {
                source_mock = source_mock.and(query_param(
                    parameter["name"]
                        .as_str()
                        .expect("a source query parameter has a name"),
                    parameter["value"]
                        .as_str()
                        .expect("a source query parameter has a value"),
                ));
            }
            if is_relationship {
                source_mock = source_mock
                    .and(header("authorization", format!("Bearer {BEARER}").as_str()))
                    .and(body_json(parent_source_request()));
            }
            source_mock
                .respond_with(response)
                .expect(1)
                .mount(&fixture.server)
                .await;

            let principal = format!("principal-{definition}-{index}");
            let fixture_claims = case
                .get("verifiedTokenClaims")
                .or_else(|| common.get("verifiedTokenClaims"));
            let token_claims = if is_relationship {
                let mut claims = parent_grant_claims_for(parent_candidate());
                if let Some(Value::Object(fixture_claims)) = fixture_claims {
                    claims
                        .as_object_mut()
                        .expect("task grant claims are an object")
                        .extend(fixture_claims.clone());
                }
                Some(claims)
            } else {
                fixture_claims.cloned()
            };
            let token = access_token_for(&principal, token_claims);
            let evaluation_time = acceptance_case_time(case, common);
            let audit_before = fs::read_to_string(&fixture.audit_path)
                .expect("audit is readable before router request")
                .lines()
                .count();
            let http = TestServer::new(build_app_at_for_test(
                Arc::clone(&fixture.runtime),
                evaluation_time,
            ));
            let response = http
                .post("/v1/evidence")
                .add_header("authorization", format!("Bearer {token}"))
                .json(&request)
                .await;

            if case.contains_key("expectedValue") || case.contains_key("expectedValues") {
                response.assert_status_ok();
                let jws = response.json::<FlattenedJws>();
                let serialized = serde_json::to_vec(&jws).expect("JWS serializes");
                let mut policy = verification_policy(&fixture.runtime, &request, &serialized);
                policy.now = evaluation_time;
                let evidence = verify_flattened_jws(&serialized, fixture.runtime.jwks(), &policy)
                    .expect("matrix JWS verifies");
                if let Some(expected) = case.get("expectedValue") {
                    assert_eq!(
                        serde_json::to_value(&evidence.supported_values[0].value)
                            .expect("value serializes"),
                        *expected,
                        "{definition}/{case_id}"
                    );
                } else {
                    let expected = case["expectedValues"]
                        .as_object()
                        .expect("expected values are an object");
                    for value in &evidence.supported_values {
                        let short = value
                            .provides_value_for
                            .rsplit(':')
                            .next()
                            .expect("concept has a suffix");
                        assert_eq!(
                            serde_json::to_value(&value.value).expect("value serializes"),
                            expected[short],
                            "{definition}/{case_id}/{short}"
                        );
                    }
                }
                assert_minimized_payload(&serialized);
            } else {
                let expected = match case
                    .get("expectedPublicProblem")
                    .and_then(Value::as_str)
                    .expect("failed case names its public problem")
                {
                    "evidence.unavailable" => ProblemCode::EvidenceNotAvailable,
                    "source.unavailable" => ProblemCode::DependencyUnavailable,
                    "service.unavailable" => ProblemCode::ServiceUnavailable,
                    _ => panic!("unknown public problem"),
                };
                response.assert_status(expected.status());
                assert_eq!(
                    response.json::<Value>()["code"],
                    expected.code(),
                    "{definition}/{case_id}"
                );
            }

            let audit = fs::read_to_string(&fixture.audit_path).expect("audit is readable");
            let new_events = audit.lines().skip(audit_before).collect::<Vec<_>>();
            assert_eq!(new_events.len(), 2, "{definition}/{case_id}");
            let first: Value = serde_json::from_str(new_events[0]).expect("access audit parses");
            let second: Value = serde_json::from_str(new_events[1]).expect("terminal audit parses");
            assert_eq!(
                first["operation"], second["operation"],
                "{definition}/{case_id}"
            );
            for protected in [
                principal.as_str(),
                "2000-01-01",
                "2008-08-02",
                "R-101",
                "R-102",
                "R-201",
                "R-999",
                "CURRENT",
                "SUSPENDED",
                "PENDING",
                "UNIQUE",
                "CONFIRMED",
                "NOT_CONFIRMED",
                "Amadou",
                "Keita",
                "1974-02-11",
                "related_subject_name",
                "synthetic-other-child-record",
                "synthetic-parent-reference-001",
                "synthetic-parent-reference-002",
                "synthetic-non-parent-reference-003",
                "synthetic-substitute-reference",
                "PrivacyCanary",
            ] {
                assert!(
                    !audit.contains(protected),
                    "audit leaked protected material"
                );
            }
            assert_eq!(
                fixture
                    .server
                    .received_requests()
                    .await
                    .expect("request journal is available")
                    .iter()
                    .filter(|request| request.url.path() == source_path)
                    .count(),
                1,
                "{definition}/{case_id} must perform exactly one evidence-data request"
            );
            *executed.entry(definition).or_insert(0_usize) += 1;
        }
    }

    assert_eq!(
        executed,
        BTreeMap::from([
            ("adult", 11),
            ("residence", 9),
            ("licence", 10),
            ("relationship", 20)
        ])
    );
    assert_eq!(
        runtime_equivalents,
        BTreeSet::from([
            "adult/negative-wrong-derived-type:output-gate".to_owned(),
            "licence/negative-exact-date-leak:output-gate".to_owned(),
            "relationship/negative-caller-candidate-substitution:pre-source-rejection".to_owned(),
            "relationship/negative-extra-family-fact:output-gate".to_owned(),
            "relationship/negative-swapped-roles:pre-source-rejection".to_owned(),
            "residence/negative-overly-precise-output:output-gate".to_owned(),
        ]),
        "every runtime-applicable non-source fixture has a named executable equivalent in this module"
    );
    assert_eq!(
        startup_only,
        BTreeSet::from([
            "adult/anti-reconstruction:bundle-rejection".to_owned(),
            "licence/anti-reconstruction:bundle-rejection".to_owned(),
            "relationship/anti-reconstruction:bundle-rejection".to_owned(),
            "residence/anti-reconstruction:bundle-rejection".to_owned(),
        ]),
        "only companion-bundle conflicts remain startup-only because an invalid bundle cannot initialize an EvidenceRuntime"
    );
}

/// Many simultaneous evaluations must write every audit entry exactly once:
/// one `request` and one `response` entry per released assertion, correlated
/// by operation, with no torn or interleaved lines, and one distinct evidence
/// identity per request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_evidence_requests_write_every_audit_entry_once() {
    let load = LoadFixture::start().await;
    let outcomes = load.run(LOAD_CONCURRENCY, LOAD_CONCURRENCY).await;
    assert_eq!(
        outcomes.released(),
        LOAD_CONCURRENCY,
        "every admitted concurrent request releases evidence; observed {:?}",
        outcomes.status_counts()
    );

    let audit = load.shutdown().await;
    assert_eq!(
        audit.matches("\"phase\":\"access-attempt\"").count(),
        LOAD_CONCURRENCY
    );
    assert_eq!(
        audit.matches("\"phase\":\"disclosure-release\"").count(),
        LOAD_CONCURRENCY
    );
    assert_eq!(
        released_evidence_ids(&audit).len(),
        LOAD_CONCURRENCY,
        "concurrent releases must not share an evidence identity"
    );

    assert_eq!(assert_paired_audit_entries(&audit), LOAD_CONCURRENCY * 2);
}

/// Report sustained request throughput against the two candidate ceilings, so
/// the dominant one is attributed from measurement rather than argument.
///
/// This asserts only correctness invariants. The rates themselves are reported,
/// never asserted: they are properties of the host filesystem and core count,
/// and a threshold here would be a flake generator. Read the report, record the
/// numbers with the hardware they came from, and compare across changes.
///
/// ```text
/// cargo test -p registry-evidence --lib -- --ignored --nocapture soak_reports
/// ```
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in throughput soak; rates are host-specific and reported, not asserted"]
async fn soak_reports_request_throughput_against_the_audit_ceiling() {
    let load = LoadFixture::start().await;

    // Warm the OAuth-free source path, JWKS cache, and connection pool so
    // first-request costs do not land inside the measured window.
    let _ = load.run(LOAD_CONCURRENCY, LOAD_CONCURRENCY).await;

    let outcomes = load.run(SOAK_REQUESTS, LOAD_CONCURRENCY).await;
    let released = outcomes.released();
    let request_rate = released as f64 / outcomes.elapsed.as_secs_f64();

    let source_rate = load.measure_source_rate(SOURCE_PROBE_REQUESTS).await;
    let append_rate = load.measure_audit_append_rate(AUDIT_PROBE_APPENDS).await;
    // Every released assertion writes an access-attempt record before source
    // access and a disclosure-release record after it.
    let audit_ceiling = append_rate / 2.0;

    let percentiles = outcomes.latency_percentiles();
    println!(
        "\n=== Evidence throughput report ===\n\
         host                : {} logical cores\n\
         load                : {SOAK_REQUESTS} requests, {LOAD_CONCURRENCY} concurrent\n\
         released            : {released} in {:.2}s\n\
         \n\
         observed request    : {request_rate:.0} rps\n\
         audit ceiling       : {audit_ceiling:.0} rps ({append_rate:.0} appends/s / 2 records per request)\n\
         mock source floor   : {source_rate:.0} rps\n\
         \n\
         latency p50/p95/p99 : {:.1} / {:.1} / {:.1} ms\n\
         audit share of ceiling: {:.0}%\n\
         ==================================\n",
        std::thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get),
        outcomes.elapsed.as_secs_f64(),
        percentiles.0.as_secs_f64() * 1000.0,
        percentiles.1.as_secs_f64() * 1000.0,
        percentiles.2.as_secs_f64() * 1000.0,
        if audit_ceiling > 0.0 {
            request_rate / audit_ceiling * 100.0
        } else {
            0.0
        },
    );

    assert_eq!(
        released,
        SOAK_REQUESTS,
        "sustained load must not shed requests; observed {:?}",
        outcomes.status_counts()
    );

    let audit = load.shutdown().await;
    let expected_releases = SOAK_REQUESTS + LOAD_CONCURRENCY;
    assert_eq!(
        audit.matches("\"phase\":\"disclosure-release\"").count(),
        expected_releases
    );
    assert_eq!(released_evidence_ids(&audit).len(), expected_releases);
    assert_eq!(assert_paired_audit_entries(&audit), expected_releases * 2);
}

fn acceptance_case_time(
    case: &serde_json::Map<String, Value>,
    common: &serde_json::Map<String, Value>,
) -> chrono::DateTime<Utc> {
    if let Some(date) = case
        .get("legalLocalDate")
        .or_else(|| common.get("legalLocalDate"))
        .and_then(Value::as_str)
    {
        return format!("{date}T05:00:00Z")
            .parse()
            .expect("fixed legal-local fixture date converts");
    }
    case.get("observedAt")
        .or_else(|| common.get("observedAt"))
        .and_then(Value::as_str)
        .unwrap_or("2026-08-02T00:00:00Z")
        .parse()
        .expect("fixed observation time parses")
}

pub(crate) async fn acceptance_runtime() -> AcceptanceRuntime {
    acceptance_runtime_with(authenticator()).await
}

async fn acceptance_runtime_with(authenticator: Authenticator) -> AcceptanceRuntime {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    initialize_acceptance(prepared, authenticator).await
}

async fn acceptance_runtime_with_posture_authenticator(
    posture: registry_platform_config::Posture,
) -> AcceptanceRuntime {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    initialize_acceptance_with_posture(prepared, posture, false).await
}

async fn initialize_acceptance_with_posture(
    prepared: PreparedAcceptance,
    posture: registry_platform_config::Posture,
    key_source_unavailable: bool,
) -> AcceptanceRuntime {
    let private = PrivateJwk::parse(AUTH_PRIVATE_JWK).expect("auth test key parses");
    let keys = if key_source_unavailable {
        ResponseTemplate::new(503)
    } else {
        ResponseTemplate::new(200).set_body_json(json!({"keys": [private.public()]}))
    };
    Mock::given(method("GET"))
        .and(path("/.well-known/jwks.json"))
        .respond_with(keys)
        .mount(&prepared.server)
        .await;
    let mut config = crate::bundle::Bundle::load(&prepared.bundle_root)
        .expect("the packaged fixture loads")
        .config;
    config.edit_primary_issuer(|issuer| {
        issuer.core.provider.jwks_source = registry_platform_config::JwksSource::Uri {
            uri: registry_platform_yaml::Url::new(format!(
                "{}/.well-known/jwks.json",
                prepared.server.uri()
            ))
            .unwrap(),
        };
    });
    let authenticator =
        crate::runtime::runtime_authenticator(&config.authentication, Default::default(), posture)
            .expect("the fixture verifier initializes");
    let deployment = DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("the fixture deployment loads")
    .with_test_posture(posture);
    let runtime = Arc::new(
        EvidenceRuntime::initialize_from_with_authenticator(deployment, authenticator)
            .await
            .expect("the fixture initializes"),
    );
    AcceptanceRuntime {
        _temporary: prepared.temporary,
        bundle_root: prepared.bundle_root,
        runtime_path: prepared.runtime_path,
        runtime,
        server: prepared.server,
        audit_path: prepared.audit_path,
    }
}

async fn initialize_acceptance(
    prepared: PreparedAcceptance,
    authenticator: Authenticator,
) -> AcceptanceRuntime {
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator)
            .await
            .expect("one immutable acceptance runtime initializes"),
    );
    AcceptanceRuntime {
        _temporary: prepared.temporary,
        bundle_root: prepared.bundle_root,
        runtime_path: prepared.runtime_path,
        runtime,
        server: prepared.server,
        audit_path: prepared.audit_path,
    }
}

#[tokio::test]
async fn request_batch_sequential_fallback_runs_every_multistage_plan_in_item_order() {
    let search_server = MockServer::start().await;
    let search_origin = search_server.uri();
    let search_prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &search_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::SearchThenFetch,
        |_| {},
    );
    let search_runtime = EvidenceRuntime::initialize_with_authenticator(
        &search_prepared.runtime_path,
        authenticator(),
    )
    .await
    .expect("search-then-fetch runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001"
        })))
        .expect(2)
        .mount(&search_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/records/record-001"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"date_of_birth": "2000-01-01"})),
        )
        .expect(2)
        .mount(&search_server)
        .await;
    let search_release = search_runtime
        .evaluate_request_batch(
            "operation-request-batch-search-fetch-order",
            &access_token(None),
            &adult_request_batch(2),
        )
        .await
        .expect("request batch executes search then fetch for each item");
    assert!(
        serde_json::from_slice::<EvidenceRequestBatchResponse>(search_release.bytes())
            .expect("search-then-fetch response parses")
            .items
            .iter()
            .all(|item| matches!(item, EvidenceRequestBatchResponseItem::Evidence { .. }))
    );
    let search_paths = search_server
        .received_requests()
        .await
        .expect("search source journal is available")
        .iter()
        .map(|request| request.url.path().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        search_paths,
        [
            "/v1/search",
            "/v1/records/record-001",
            "/v1/search",
            "/v1/records/record-001"
        ],
        "the second item starts only after the first item completes"
    );
    assert_eq!(
        request_batch_audit_access_indices(&search_prepared.audit_path),
        [vec![0], vec![1]]
    );

    let set_server = MockServer::start().await;
    let set_origin = set_server.uri();
    let set_prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &set_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::FetchSet,
        |_| {},
    );
    let set_runtime =
        EvidenceRuntime::initialize_with_authenticator(&set_prepared.runtime_path, authenticator())
            .await
            .expect("fetch-set runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001",
            "partner_ref": "partner-77"
        })))
        .expect(2)
        .mount(&set_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/records/record-001"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"date_of_birth": "2000-01-01"})),
        )
        .expect(2)
        .mount(&set_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/partners"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner_status": "active"
        })))
        .expect(2)
        .mount(&set_server)
        .await;
    let set_release = set_runtime
        .evaluate_request_batch(
            "operation-request-batch-fetch-set-order",
            &access_token(None),
            &adult_request_batch(2),
        )
        .await
        .expect("request batch executes every fetch-set stage for each item");
    assert!(
        serde_json::from_slice::<EvidenceRequestBatchResponse>(set_release.bytes())
            .expect("fetch-set response parses")
            .items
            .iter()
            .all(|item| matches!(item, EvidenceRequestBatchResponseItem::Evidence { .. }))
    );
    let set_paths = set_server
        .received_requests()
        .await
        .expect("fetch-set source journal is available")
        .iter()
        .map(|request| request.url.path().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        set_paths,
        [
            "/v1/search",
            "/v1/records/record-001",
            "/v1/partners",
            "/v1/search",
            "/v1/records/record-001",
            "/v1/partners"
        ],
        "fetch-set stages never overlap the next logical item"
    );
    assert_eq!(
        request_batch_audit_access_indices(&set_prepared.audit_path),
        [vec![0], vec![1]]
    );
}

#[tokio::test]
async fn request_batch_sequential_fallback_executes_sqlite_items_in_request_order() {
    let server = MockServer::start().await;
    let mut extract_path = None;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::Sqlite,
        |bundle_root| {
            extract_path = Some(create_sqlite_adult_extract(bundle_root, Utc::now()));
        },
    );
    let extract_path = extract_path.expect("SQLite extract path is captured");
    bind_sqlite_extract(&prepared.runtime_path, &extract_path);
    DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .unwrap_or_else(|error| panic!("SQLite deployment inputs load: {error:?}"));
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime with a reviewed SQLite extract initializes");

    let released = runtime
        .evaluate_request_batch(
            "operation-request-batch-sqlite-order",
            &access_token(None),
            &adult_request_batch(2),
        )
        .await
        .expect("SQLite source evaluates every logical item sequentially");
    let response: EvidenceRequestBatchResponse =
        serde_json::from_slice(released.bytes()).expect("SQLite batch response parses");
    assert!(response
        .items
        .iter()
        .all(|item| matches!(item, EvidenceRequestBatchResponseItem::Evidence { .. })));
    assert_eq!(
        request_batch_audit_access_indices(&prepared.audit_path),
        [vec![0], vec![1]],
        "the local statement source still records physical calls in input order"
    );
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert!(audit_entries(&audit).all(|entry| entry["record"].get("traceId").is_none()));
    assert!(server
        .received_requests()
        .await
        .expect("HTTP source journal is available")
        .is_empty());
}

#[tokio::test]
async fn future_sqlite_extract_has_a_value_free_startup_warning() {
    let server = MockServer::start().await;
    let prepared =
        prepare_sqlite_publication(&server.uri(), "2999-01-01T00:00:00Z".parse().unwrap());
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .unwrap();
    assert!(runtime.ready().await);
    let issues = runtime.source_freshness_issues();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].0, "adult-register-extract");
    assert_eq!(issues[0].1, crate::runtime::SourceFreshnessIssue::Future);
    assert_eq!(
        issues[0].1.message(),
        "the mounted extract is dated after the evaluation time beyond the allowed clock skew"
    );
}

#[tokio::test]
async fn stale_sqlite_extract_stays_ready_but_is_reported_and_refused_on_acquisition() {
    let server = MockServer::start().await;
    let prepared =
        prepare_sqlite_publication(&server.uri(), Utc::now() - chrono::Duration::days(2));
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("runtime with a stale captured extract initializes");

    assert!(runtime.ready().await, "staleness does not remove readiness");
    assert!(matches!(
        runtime.source_freshness_issues().as_slice(),
        [(profile, crate::runtime::SourceFreshnessIssue::Stale)] if profile == "adult-register-extract"
    ));

    let error = runtime
        .evaluate(
            "operation-stale-sqlite-extract",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("a stale extract releases no Evidence");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert!(audit.contains("\"safeErrorCategory\":\"source-extract-stale\""));
    assert!(!audit.contains("2000-01-01"));
    assert!(server
        .received_requests()
        .await
        .expect("HTTP source journal is available")
        .is_empty());
}

#[tokio::test]
async fn search_then_fetch_is_two_fixed_audited_calls_with_validated_fact_handoff() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::SearchThenFetch,
        |_| {},
    );
    let captured = Arc::new(
        crate::bundle::Bundle::load(&prepared.bundle_root)
            .unwrap_or_else(|error| panic!("search-then-fetch bundle loads: {error:?}")),
    );
    assert_eq!(
        captured
            .config
            .requirement_acquisition_posture(&adult_request().requirement),
        Some(crate::config::AcquisitionPosture::RecordTransformed)
    );
    let kernel = crate::kernel::OfflineKernel::compile(captured)
        .unwrap_or_else(|error| panic!("search-then-fetch kernel compiles: {error:?}"));
    let facts = match kernel
        .validate_lookup(
            "source-a",
            &json!({
                "lookup": "matched",
                "facts": {"date_of_birth": "2000-01-01"}
            }),
        )
        .expect("completed pack lookup validates")
    {
        crate::model::LookupResult::Match(facts) => facts,
        _ => panic!("fetch response is a unique match"),
    };
    kernel
        .derive_and_validate(
            &adult_request().requirement,
            &facts,
            Utc::now(),
            crate::kernel::ValueProjection {
                scope: crate::kernel::EvidenceScope::AudienceScoped {
                    audience: EVIDENCE_AUDIENCE,
                    request_nonce: crate::model::OFFLINE_EVALUATION_REQUEST_NONCE,
                },
                binding_key: b"subject-binding-secret-canary-32-bytes-minimum",
                binding_key_version: 1,
            },
        )
        .unwrap_or_else(|error| panic!("fetch facts derive: {error:?}"));
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("search-then-fetch runtime initializes"),
    );

    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .and(header("authorization", format!("Bearer {BEARER}").as_str()))
        .and(body_json(json!({
            "lookup": {
                "given_name": "Amina",
                "family_name": "Diallo",
                "birth_date": "2000-01-01"
            },
            "fields": ["record_id"],
            "limit": 2
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/records/record-001"))
        .and(header("authorization", format!("Bearer {BEARER}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "date_of_birth": "2000-01-01"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let request = adult_request();
    let jws = runtime
        .evaluate("operation-search-then-fetch", &access_token(None), &request)
        .await
        .expect("the fixed chain produces Evidence");
    let serialized = serde_json::to_vec(&jws).expect("JWS serializes");
    let evidence = verify_flattened_jws(
        &serialized,
        runtime.jwks(),
        &verification_policy(&runtime, &request, &serialized),
    )
    .expect("the chained assertion verifies");
    assert_eq!(
        evidence.supported_values[0].value,
        PublicValue::Boolean(true)
    );

    let requests = server
        .received_requests()
        .await
        .expect("request journal is available");
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].url.path(), "/v1/search");
    assert_eq!(requests[1].url.path(), "/v1/records/record-001");

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    let events = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit event is JSON"))
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["record"]["phase"], "access-attempt");
    assert!(events
        .iter()
        .all(|entry| entry["record"].get("traceId").is_none()));
    assert_eq!(events[0]["record"]["sourceId"], "source-a");
    assert_eq!(events[0]["record"]["adapterId"], "evidence-acceptance");
    assert_eq!(events[1]["record"]["phase"], "disclosure-release");
    assert_eq!(events[1]["record"]["sourceId"], "source-a");
    assert_eq!(events[1]["record"]["adapterId"], "evidence-acceptance");
    assert!(!audit.contains("record-001"));
}

#[tokio::test]
async fn declared_unresolved_fetch_after_unique_search_is_dependency_failure() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::SearchThenFetch,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("declared unresolved fetch runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/records/record-001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "lookup": "unresolved",
            "trace": "fetch-trace-canary"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let error = runtime
        .evaluate(
            "operation-declared-unresolved-fetch",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("fetch unresolved is not authoritative absence");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert!(audit.contains("\"decision\":\"dependency-failure\""));
    assert!(audit.contains("\"safeErrorCategory\":\"source-protocol\""));
    assert!(!audit.contains("fetch-trace-canary"));
}

#[tokio::test]
async fn search_then_fetch_stops_after_an_unresolved_search() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::SearchThenFetch,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("search-then-fetch runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"total": 0})))
        .expect(1)
        .mount(&server)
        .await;

    let error = runtime
        .evaluate(
            "operation-search-without-match",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("an unresolved search releases no Evidence");
    assert_eq!(error.problem(), ProblemCode::EvidenceNotAvailable);
    let requests = server
        .received_requests()
        .await
        .expect("request journal is available");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/v1/search");
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.lines().count(), 2);
    assert!(audit.contains("\"sourceId\":\"source-a\""));
    assert!(!audit.contains("record-001"));
}

#[tokio::test]
async fn search_then_fetch_treats_an_unresolved_fetch_as_dependency_failure() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::SearchThenFetch,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("search-then-fetch runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/records/record-001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"lookup": "no-match"})))
        .expect(1)
        .mount(&server)
        .await;

    let error = runtime
        .evaluate(
            "operation-unresolved-fetch",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("an unresolved fetch is not authoritative absence");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    assert_eq!(
        server
            .received_requests()
            .await
            .expect("request journal is available")
            .len(),
        2
    );
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert!(audit.contains("\"safeErrorCategory\":\"source-protocol\""));
    assert!(!audit.contains("record-001"));
}

#[tokio::test]
async fn search_then_fetch_refuses_an_unbound_route_property_before_dependent_fetch() {
    const FETCH_CANARY: &str = "unbound-property-fetch-response-canary";
    let server = MockServer::start().await;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::SearchThenFetchMissingProperty,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("a reviewed general route does not require inter-step schemas");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .and(header("authorization", format!("Bearer {BEARER}").as_str()))
        .and(body_json(adult_search_request_for("Amina", &["record_id"])))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"total": 1, "record_id": "record-001"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/records/record-001"))
        .respond_with(ResponseTemplate::new(200).set_body_string(FETCH_CANARY))
        .expect(0)
        .mount(&server)
        .await;

    let error = runtime
        .evaluate(
            "operation-search-then-fetch-unbound-property",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("the unbound dependent path property releases no Evidence");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    let requests = server
        .received_requests()
        .await
        .expect("source request journal is available");
    assert_eq!(requests.len(), 1, "only the authorized search executes");
    assert_eq!(requests[0].url.path(), "/v1/search");

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.matches("\"phase\":\"access-attempt\"").count(), 1);
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"phase\":\"transient-failure\"").count(), 1);
    assert!(audit.contains("\"safeErrorCategory\":\"source-protocol\""));
    let retained = format!("{error:?} {error}\n{audit}");
    for protected in privacy_canaries()
        .iter()
        .chain([&"record-001", &BEARER, &FETCH_CANARY])
    {
        assert!(
            !retained.contains(protected),
            "failure retained {protected}"
        );
    }
}

#[tokio::test]
async fn fetch_set_is_one_search_then_one_fixed_call_per_declared_member_in_order() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::FetchSet,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("fetch-set runtime initializes");

    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .and(header("authorization", format!("Bearer {BEARER}").as_str()))
        .and(body_json(json!({
            "lookup": {
                "given_name": "Amina",
                "family_name": "Diallo",
                "birth_date": "2000-01-01"
            },
            "fields": ["record_id", "partner_ref"],
            "limit": 2
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001",
            "partner_ref": "partner-77"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/records/record-001"))
        .and(header("authorization", format!("Bearer {BEARER}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "date_of_birth": "2000-01-01"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/partners"))
        .and(header("authorization", format!("Bearer {BEARER}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner_status": "active"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let request = adult_request();
    let jws = runtime
        .evaluate("operation-fetch-set-ordered", &access_token(None), &request)
        .await
        .expect("the declared fetch set produces Evidence");
    let serialized = serde_json::to_vec(&jws).expect("JWS serializes");
    let evidence = verify_flattened_jws(
        &serialized,
        runtime.jwks(),
        &verification_policy(&runtime, &request, &serialized),
    )
    .expect("the fetch-set assertion verifies");
    assert_eq!(
        evidence.supported_values[0].value,
        PublicValue::Boolean(true)
    );

    let requests = server
        .received_requests()
        .await
        .expect("request journal is available");
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].url.path(), "/v1/search");
    assert_eq!(requests[1].url.path(), "/v1/records/record-001");
    assert_eq!(requests[2].url.path(), "/v1/partners");

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    let events = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit event is JSON"))
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["record"]["phase"], "access-attempt");
    assert_eq!(events[0]["record"]["sourceId"], "source-a");
    assert_eq!(events[0]["record"]["adapterId"], "evidence-acceptance");
    assert_eq!(events[1]["record"]["phase"], "disclosure-release");
    assert_eq!(events[1]["record"]["sourceId"], "source-a");
    assert_eq!(events[1]["record"]["adapterId"], "evidence-acceptance");
    assert!(events[1]["record"].get("sourceIds").is_none());
    assert!(events[1]["record"].get("adapterIds").is_none());
    assert!(!audit.contains("record-001"));
    assert!(!audit.contains("partner-77"));
}

#[tokio::test]
async fn fetch_set_stops_before_member_calls_when_search_omits_a_required_reference() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::FetchSet,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("fetch-set runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/records/record-001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "date_of_birth": "2000-01-01"
        })))
        .expect(0)
        .mount(&server)
        .await;

    let error = runtime
        .evaluate(
            "operation-fetch-set-undeclared",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("a missing reviewed search reference releases no Evidence");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    let requests = server
        .received_requests()
        .await
        .expect("request journal is available");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/v1/search");
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert!(audit.contains("\"safeErrorCategory\":\"source-protocol\""));
    assert!(!audit.contains("record-001"));
}

#[tokio::test]
async fn fetch_set_member_body_carries_only_its_declared_fact_inputs() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::FetchSet,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("fetch-set runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001",
            "partner_ref": "partner-77"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/records/record-001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "date_of_birth": "2000-01-01"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/partners"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner_status": "active"
        })))
        .expect(1)
        .mount(&server)
        .await;

    runtime
        .evaluate(
            "operation-fetch-set-body-channel",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect("the declared fetch set produces Evidence");

    let requests = server
        .received_requests()
        .await
        .expect("request journal is available");
    assert_eq!(requests.len(), 3);
    // A prior fact leaves the process either through a declared path binding,
    // which startup inspects, or through the JSON body a prepare script builds,
    // which startup never reads. The allowlist projection is the only control
    // over the second channel, so it is asserted on the bytes that were sent.
    let first_body = String::from_utf8(requests[1].body.clone()).expect("member body is UTF-8");
    assert!(first_body.contains("record-001"));
    assert!(!first_body.contains("partner-77"));
    let second_body = String::from_utf8(requests[2].body.clone()).expect("member body is UTF-8");
    assert!(second_body.contains("partner-77"));
    assert!(!second_body.contains("record-001"));
}

#[tokio::test]
async fn fetch_set_stops_after_an_unresolved_search() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::FetchSet,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("fetch-set runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"total": 0})))
        .expect(1)
        .mount(&server)
        .await;

    let error = runtime
        .evaluate(
            "operation-fetch-set-no-search",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("an unresolved search releases no Evidence");
    assert_eq!(error.problem(), ProblemCode::EvidenceNotAvailable);
    let requests = server
        .received_requests()
        .await
        .expect("request journal is available");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/v1/search");
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.lines().count(), 2);
    assert!(audit.contains("\"sourceId\":\"source-a\""));
    assert!(!audit.contains("source-a-fetch"));
    assert!(!audit.contains("source-a-partner"));
}

#[tokio::test]
async fn fetch_set_stops_at_the_first_unresolved_member_and_calls_no_further_source() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::FetchSet,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("fetch-set runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001",
            "partner_ref": "partner-77"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/records/record-001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"lookup": "no-match"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/partners"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner_status": "active"
        })))
        // A zero-duration timeout may poll its future once, which is already
        // enough to send a request. The engine must refuse the next route
        // before constructing or polling that future when the shared
        // acquisition deadline is spent.
        .expect(0)
        .mount(&server)
        .await;

    let error = runtime
        .evaluate(
            "operation-fetch-set-unresolved",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("an unresolved member is not authoritative absence");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    let requests = server
        .received_requests()
        .await
        .expect("request journal is available");
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].url.path(), "/v1/records/record-001");
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert!(audit.contains("\"safeErrorCategory\":\"source-protocol\""));
    assert!(!audit.contains("record-001"));
}

#[tokio::test]
async fn declared_unresolved_fetch_set_member_after_unique_search_is_dependency_failure() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::FetchSet,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("declared unresolved fetch-set runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001",
            "partner_ref": "partner-77"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/records/record-001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "lookup": "unresolved",
            "trace": "fetch-set-trace-canary"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/partners"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner_status": "active"
        })))
        .expect(0)
        .mount(&server)
        .await;

    let error = runtime
        .evaluate(
            "operation-declared-unresolved-fetch-set",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("a declared unresolved member is a dependency inconsistency");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    let requests = server
        .received_requests()
        .await
        .expect("request journal is available");
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].url.path(), "/v1/records/record-001");
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert!(audit.contains("\"decision\":\"dependency-failure\""));
    assert!(audit.contains("\"safeErrorCategory\":\"source-protocol\""));
    assert!(!audit.contains("fetch-set-trace-canary"));
    assert!(!format!("{error:?}").contains("fetch-set-trace-canary"));
}

#[tokio::test]
async fn fetch_set_abandons_acquisition_when_the_declared_budget_is_exhausted() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::FetchSet,
        |_| {},
    );
    set_source_acquisition_deadline(&prepared.runtime_path, 1_500);
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("fetch-set runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001",
            "partner_ref": "partner-77"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Well inside the member's own three-second ceiling and well outside the
    // acquisition budget, so the budget is what refuses and the two remain
    // separately enforced.
    Mock::given(method("POST"))
        .and(path("/v1/records/record-001"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(2500))
                .set_body_json(json!({"date_of_birth": "2000-01-01"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/partners"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner_status": "active"
        })))
        .expect(0)
        .mount(&server)
        .await;

    let error = runtime
        .evaluate(
            "operation-fetch-set-budget",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("an exhausted acquisition budget releases no Evidence");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    let requests = server
        .received_requests()
        .await
        .expect("request journal is available");
    assert_eq!(requests.len(), 2);
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert_eq!(audit.lines().count(), 2);
    assert!(audit.contains("\"safeErrorCategory\":\"acquisition-budget\""));
    assert!(!audit.contains("\"safeErrorCategory\":\"source-timeout\""));
    assert!(!audit.contains("partner-77"));
}

#[tokio::test]
async fn fetch_set_derivation_receives_the_union_of_every_stage_fact_set() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::FetchSet,
        |bundle_root| {
            // The set form hands the derivation every stage's facts, not only
            // the last member's, so a derivation that reads all four names is
            // the assertion. A name the union did not carry reads as unit and
            // collapses the released value to false.
            fs::write(
                bundle_root.join("derivations/adult-status.rhai"),
                r#"fn derive(facts, selectors, evaluation_context) {
    let complete = facts["record_id"] == "record-001"
        && facts["partner_ref"] == "partner-77"
        && facts["date_of_birth"] == "2000-01-01"
        && facts["partner_status"] == "active";
    [#{concept_id: "urn:example:fixture:concept:adult-status", value: complete}]
}
"#,
            )
            .expect("union derivation is written");
        },
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("fetch-set runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001",
            "partner_ref": "partner-77"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/records/record-001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "date_of_birth": "2000-01-01"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/partners"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner_status": "active"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let request = adult_request();
    let jws = runtime
        .evaluate("operation-fetch-set-union", &access_token(None), &request)
        .await
        .expect("the merged fact set produces Evidence");
    let serialized = serde_json::to_vec(&jws).expect("JWS serializes");
    let evidence = verify_flattened_jws(
        &serialized,
        runtime.jwks(),
        &verification_policy(&runtime, &request, &serialized),
    )
    .expect("the fetch-set assertion verifies");
    assert_eq!(
        evidence.supported_values[0].value,
        PublicValue::Boolean(true)
    );
}

#[tokio::test]
async fn fetch_set_refuses_a_merged_fact_set_larger_than_one_derivation_accepts() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::FetchSetWide,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("fetch-set runtime initializes");
    // Every stage stays inside the bound its own extraction accepts and inside
    // the total string size one script may return, so nothing before the merge
    // can refuse. Only the widest declarable set, merged, crosses what a single
    // derivation accepts.
    let bulk = json!(vec!["x".repeat(64); 250]);
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001",
            "partner_ref": "partner-77",
            "detail": bulk
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/records/record-001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "date_of_birth": "2000-01-01",
            "detail": bulk
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/partners"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner_status": "active",
            "detail": bulk
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/third"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "third_status": "active",
            "detail": bulk
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/fourth"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "fourth_status": "active",
            "fourth_detail": bulk
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = runtime
        .evaluate(
            "operation-fetch-set-oversized",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("a merged fact set past the derivation bound releases no Evidence");
    assert_eq!(error.problem(), ProblemCode::ServiceUnavailable);
    assert_eq!(
        server
            .received_requests()
            .await
            .expect("request journal is available")
            .len(),
        5
    );
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    let events = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit event is JSON"))
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1]["record"]["phase"], "transient-failure");
    assert_eq!(
        events[1]["record"]["safeErrorCategory"],
        "acquisition-fact-size"
    );
    assert_eq!(events[1]["record"]["sourceId"], "source-a");
    assert!(events[1]["record"].get("sourceIds").is_none());
    assert!(!audit.contains("record-001"));
    assert!(!audit.contains("xxxx"));
}

#[tokio::test]
async fn search_then_fetch_release_still_omits_source_arrays() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::SearchThenFetch,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("search-then-fetch runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/records/record-001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "date_of_birth": "2000-01-01"
        })))
        .expect(1)
        .mount(&server)
        .await;

    runtime
        .evaluate(
            "operation-frozen-release-shape",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect("the frozen chain produces Evidence");

    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    let events = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit event is JSON"))
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1]["record"]["phase"], "disclosure-release");
    // The frozen forms release exactly the event they always released: the
    // stage arrays belong to the acquisition that makes more than two calls.
    assert!(events[1]["record"].get("sourceIds").is_none());
    assert!(events[1]["record"].get("adapterIds").is_none());
}

/// An operator who pins the package digest starts only on that package.
#[tokio::test]
async fn an_expected_package_digest_admits_only_the_bundle_it_names() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let digest = DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("the immutable deployment loads")
    .bundle()
    .package_digest()
    .to_owned();
    let original =
        fs::read_to_string(&prepared.runtime_path).expect("runtime configuration is readable");
    let root_line = format!("  root: {}\n", prepared.bundle_root.display());

    let pin = |digest: &str| {
        let mut pinned = original.clone();
        replace_exact(
            &mut pinned,
            &root_line,
            &format!("{root_line}  expectedDigest: {digest}\n"),
            1,
        );
        make_file_writable(&prepared.runtime_path);
        fs::write(&prepared.runtime_path, pinned).expect("runtime configuration is rewritten");
        make_file_read_only(&prepared.runtime_path);
    };

    pin(&digest);
    DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("the pinned package loads");

    let other = format!("sha256:{}", "0".repeat(64));
    assert_ne!(other, digest);
    pin(&other);
    let refused = DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect_err("a different package digest is refused");
    assert!(
        refused.to_string().contains(&format!(
            "package.expectedDigest is {other} but the package at package.root is {digest}"
        )),
        "{refused}"
    );
}

#[tokio::test]
async fn initialize_from_opens_the_deployment_it_was_handed_not_the_runtime_pathname() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let deployment = DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("the immutable deployment loads");

    // Between the capture and the initialization the runtime file comes to
    // name a different audit destination. A proof made about the captured
    // inputs holds only if initialization opens what was captured.
    let redirected_audit = prepared.audit_path.with_file_name("elsewhere.jsonl");
    let mut redirected =
        fs::read_to_string(&prepared.runtime_path).expect("runtime configuration is readable");
    replace_exact(
        &mut redirected,
        &format!("path: {}", prepared.audit_path.display()),
        &format!("path: {}", redirected_audit.display()),
        1,
    );
    make_file_writable(&prepared.runtime_path);
    fs::write(&prepared.runtime_path, redirected).expect("runtime configuration is rewritten");
    make_file_read_only(&prepared.runtime_path);

    let runtime = EvidenceRuntime::initialize_from(deployment)
        .await
        .expect("the captured deployment initializes");
    assert_eq!(
        runtime.runtime_config().audit.path,
        Some(prepared.audit_path.display().to_string())
    );
    assert!(
        prepared.audit_path.exists(),
        "the audit file opens where the captured runtime document points"
    );
    assert!(
        !redirected_audit.exists(),
        "the rewritten runtime file is not read again"
    );
    drop(runtime);

    // The pathname route reads the file as it is now, which is the difference
    // the captured route exists to remove.
    let reread = EvidenceRuntime::initialize(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .await
    .expect("the rewritten runtime file initializes from its pathname");
    assert_eq!(
        reread.runtime_config().audit.path,
        Some(redirected_audit.display().to_string())
    );
    assert!(redirected_audit.exists());
}

/// The pair `initialize_from` accepts is exactly the pair `load` checked.
///
/// `DeploymentInputs` keeps its two captures private and offers `load` as its
/// only constructor, so an in-process caller that ran `evidence check` and then
/// wanted to hand initialization a different bundle or runtime document has no
/// way to write it. That is a compile-time property, and this test pins the
/// runtime half of it: what the accessors report before initialization is what
/// the initialized runtime reports afterwards, on both captures.
#[tokio::test]
async fn initialize_from_serves_the_captured_package_and_runtime_config() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let deployment = DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("the immutable deployment loads");
    let captured_package = deployment.bundle().package_digest().to_owned();
    let captured_runtime = deployment.runtime().config.clone();

    let runtime = EvidenceRuntime::initialize_from(deployment)
        .await
        .expect("the captured deployment initializes");

    assert_eq!(runtime.bundle().package_digest(), captured_package);
    assert_eq!(runtime.runtime_config(), &captured_runtime);
}

async fn prepare_acceptance(binding_secret: &str) -> PreparedAcceptance {
    let server = MockServer::start().await;
    let prepared = prepare_fixture(
        binding_secret,
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
    );
    PreparedAcceptance {
        temporary: prepared.temporary,
        bundle_root: prepared.bundle_root,
        runtime_path: prepared.runtime_path,
        server,
        audit_path: prepared.audit_path,
    }
}

/// Copy the acceptance bundle into a temporary root, point every source at
/// `source_origin`, write the synthetic secrets and the runtime configuration
/// under `ceilings`, then make the bundle and runtime file read-only.
fn prepare_fixture(
    binding_secret: &str,
    source_origin: &str,
    ceilings: &FixtureCeilings,
) -> PreparedFixture {
    prepare_fixture_root(
        &fixture_root(),
        binding_secret,
        source_origin,
        ceilings,
        AcceptancePackVariant::Base,
        |_| {},
    )
}

fn prepare_fixture_with_pack_variant(
    binding_secret: &str,
    source_origin: &str,
    ceilings: &FixtureCeilings,
    variant: AcceptancePackVariant,
    mutate_bundle: impl FnOnce(&Path),
) -> PreparedFixture {
    prepare_fixture_root(
        &fixture_root(),
        binding_secret,
        source_origin,
        ceilings,
        variant,
        mutate_bundle,
    )
}

/// Install the signed-Evidence host protocol and its OAuth binding before the
/// temporary package is sealed. The remaining callback is deliberately
/// limited to downstream Evidence policy changes such as holder binding.
fn prepare_signed_evidence_fixture(
    binding_secret: &str,
    source_origin: &str,
    token_endpoint: &str,
    protocol_config: &[u8],
    ceilings: &FixtureCeilings,
    mutate_bundle: impl FnOnce(&Path),
) -> PreparedFixture {
    prepare_fixture_root_inner(
        &fixture_root(),
        binding_secret,
        source_origin,
        ceilings,
        AcceptancePackVariant::SignedEvidence,
        Some(SignedEvidenceFixture {
            protocol_config,
            token_endpoint,
            authenticated: true,
            terminal_finally_precedence: false,
        }),
        mutate_bundle,
    )
}

/// Install the signed-Evidence protocol with a hostile route that raises an
/// uncatchable verification refusal from `doFinally` while an ordinary HTTP
/// failure is pending. Its status-selected `doCatch` around the breaker's
/// guarded block makes wrong failure precedence observable as a later source
/// effect and successful release.
fn prepare_signed_evidence_finally_precedence_fixture(
    binding_secret: &str,
    source_origin: &str,
    token_endpoint: &str,
    protocol_config: &[u8],
    ceilings: &FixtureCeilings,
    mutate_bundle: impl FnOnce(&Path),
) -> PreparedFixture {
    prepare_fixture_root_inner(
        &fixture_root(),
        binding_secret,
        source_origin,
        ceilings,
        AcceptancePackVariant::SignedEvidence,
        Some(SignedEvidenceFixture {
            protocol_config,
            token_endpoint,
            authenticated: true,
            terminal_finally_precedence: true,
        }),
        mutate_bundle,
    )
}

/// Install the signed-Evidence host protocol with no endpoint authentication
/// on either side of the governed binding. This fixture exists only to prove
/// that the protocol itself refuses an unauthenticated upstream before I/O.
fn prepare_unauthenticated_signed_evidence_fixture(
    binding_secret: &str,
    source_origin: &str,
    token_endpoint: &str,
    protocol_config: &[u8],
    ceilings: &FixtureCeilings,
    mutate_bundle: impl FnOnce(&Path),
) -> PreparedFixture {
    prepare_fixture_root_inner(
        &fixture_root(),
        binding_secret,
        source_origin,
        ceilings,
        AcceptancePackVariant::SignedEvidence,
        Some(SignedEvidenceFixture {
            protocol_config,
            token_endpoint,
            authenticated: false,
            terminal_finally_precedence: false,
        }),
        mutate_bundle,
    )
}

/// Probe each compiled source credential independently of aggregate readiness.
/// The result contains only the governed source id and Evidence's closed,
/// value-free pack error, never a credential, endpoint, or provider response.
async fn source_credential_readiness(
    runtime: &EvidenceRuntime,
) -> BTreeMap<String, Result<(), PackSourceError>> {
    runtime.source_credential_readiness().await
}

fn prepare_fixture_root(
    fixture_root: &Path,
    binding_secret: &str,
    source_origin: &str,
    ceilings: &FixtureCeilings,
    source_pack: AcceptancePackVariant,
    mutate_bundle: impl FnOnce(&Path),
) -> PreparedFixture {
    prepare_fixture_root_inner(
        fixture_root,
        binding_secret,
        source_origin,
        ceilings,
        source_pack,
        None,
        mutate_bundle,
    )
}

fn prepare_fixture_root_inner(
    fixture_root: &Path,
    binding_secret: &str,
    source_origin: &str,
    ceilings: &FixtureCeilings,
    source_pack: AcceptancePackVariant,
    signed_evidence: Option<SignedEvidenceFixture<'_>>,
    mutate_bundle: impl FnOnce(&Path),
) -> PreparedFixture {
    let mut mutate_bundle = Some(mutate_bundle);
    let temporary = tempfile::tempdir().expect("temporary acceptance root");
    let bundle_root = temporary.path().join("bundle");
    let runtime_path = temporary.path().join("runtime.yaml");
    let secret_root = temporary.path().join("secrets");
    let audit_path = temporary.path().join("audit.jsonl");
    fs::create_dir(&bundle_root).expect("bundle root is created");
    fs::create_dir(&secret_root).expect("secret root is created");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&secret_root, fs::Permissions::from_mode(0o700))
            .expect("secret root is owner-only");
    }
    copy_tree(fixture_root, &bundle_root);

    rewrite_deployment_values(&bundle_root, source_origin);
    apply_fixture_ceilings(&bundle_root, ceilings);
    if signed_evidence.is_none() {
        mutate_bundle.take().expect("bundle mutation runs once")(&bundle_root);
    }
    install_acceptance_source_pack(
        &bundle_root,
        source_origin,
        source_pack,
        signed_evidence.as_ref(),
    );
    if signed_evidence.is_some() {
        mutate_bundle.take().expect("bundle mutation runs once")(&bundle_root);
    }
    write_secret(
        &secret_root,
        "audit-hash-key",
        "audit-hash-secret-canary-32-bytes-minimum",
    );
    write_secret(&secret_root, "subject-binding-key", binding_secret);
    write_secret(&secret_root, "signing-key", EVIDENCE_PRIVATE_JWK);
    write_secret(&secret_root, "source-a-token", BEARER);
    write_secret(&secret_root, "source-b-token", BEARER);
    write_secret(&secret_root, "source-c-username", BASIC_USER);
    write_secret(&secret_root, "source-c-password", BASIC_PASSWORD);
    write_secret(&secret_root, "source-d-token", BEARER);
    let runtime_document = runtime_config(
        &bundle_root,
        &secret_root,
        &audit_path,
        ceilings,
        source_origin,
        source_pack,
        signed_evidence.as_ref(),
    );
    fs::write(&runtime_path, runtime_document).expect("immutable runtime configuration is written");
    refresh_package_envelope(&bundle_root);
    make_file_read_only(&runtime_path);
    make_read_only(&bundle_root);

    PreparedFixture {
        temporary,
        bundle_root,
        runtime_path,
        audit_path,
    }
}

fn refresh_package_envelope(root: &Path) {
    for reserved in [
        registry_platform_config::SUM_FILE,
        registry_platform_config::REVISION_FILE,
    ] {
        let path = root.join(reserved);
        if path.exists() {
            fs::remove_file(path).expect("prior package envelope is removed");
        }
    }
    registry_platform_config::write_sum_file(
        root,
        None,
        &crate::bundle::evidence_package_limits(),
        "evidencectl package",
    )
    .expect("package envelope is refreshed");
}

/// Replace the four known acceptance sources with one real, digest-pinned
/// Adapter pack closure. This is deliberately specific to the acceptance
/// contract. It is not a compatibility translator for the retired source
/// grammar.
fn install_acceptance_source_pack(
    bundle_root: &Path,
    source_origin: &str,
    variant: AcceptancePackVariant,
    signed_evidence: Option<&SignedEvidenceFixture<'_>>,
) {
    const ADULT_REQUEST: &str = r#"fn adult_request(exchange) {
    let input = exchange.body;
    #{lookup: #{given_name: input.givenName, family_name: input.familyName, birth_date: input.birthDate}, fields: ["date_of_birth"], limit: 2}
}
"#;
    const ADULT_LOOKUP: &str = r#"fn adult_lookup(exchange) {
    let response = exchange.body;
    if response.total == 0 {
        if response.len() != 1 { throw "source_protocol_error"; }
        return #{lookup: "no-match"};
    }
    if response.total > 1 { return #{lookup: "ambiguous"}; }
    if !response.contains("date_of_birth") { return #{lookup: "unresolved"}; }
    #{lookup: "matched", facts: #{date_of_birth: response.date_of_birth}}
}
"#;
    const ADULT_SUBSET_REQUEST: &str = r#"fn adult_subset_request(exchange) {
    #{key: exchange.body.givenName}
}
"#;
    const ADULT_EXTRA_LOOKUP: &str = r#"fn adult_extra_lookup(exchange) {
    #{lookup: "matched", facts: #{
        date_of_birth: if (exchange.body["date_of_birth"]) == () { throw "source_protocol_error"; } else { exchange.body["date_of_birth"] },
        unexpected_private_fact: "PrivacyCanary"
    }}
}
"#;
    const MALFORMED_LOOKUP_RESULT: &str = r#"fn malformed_lookup_result(exchange) {
    #{lookup: "outside-closed-vocabulary"}
}
"#;
    const RESIDENCE_REQUEST: &str = r#"fn residence_request(exchange) {
    #{lookup: #{record_reference: exchange.body.recordReference}, fields: ["official_residence_code"], limit: 2}
}
"#;
    const RESIDENCE_LOOKUP: &str = r#"fn residence_lookup(exchange) {
    let response = exchange.body;
    if response.total == 0 {
        if response.len() != 1 { throw "source_protocol_error"; }
        return #{lookup: "no-match"};
    }
    if response.total > 1 { return #{lookup: "ambiguous"}; }
    if !response.contains("official_residence_code") { return #{lookup: "unresolved"}; }
    #{lookup: "matched", facts: #{official_residence_code: response.official_residence_code}}
}
"#;
    const SIGNED_EVIDENCE_REQUEST: &str = r#"fn signed_evidence_request(exchange) {
    #{subjects: [#{role: "subject", selector: #{
        profile: "residence-record-v1",
        values: #{record_reference: exchange.body.recordReference}
    }}]}
}
"#;
    const SIGNED_EVIDENCE_LOOKUP: &str = r#"fn signed_evidence_lookup(exchange) {
    #{lookup: "matched", facts: #{
        official_residence_code: if (exchange.body["values"]["region"]) == () { throw "source_protocol_error"; } else { exchange.body["values"]["region"] }
    }}
}
"#;
    const LICENCE_LOOKUP: &str = r#"fn licence_lookup(exchange) {
    let response = exchange.body;
    let records = response.records;
    if records.len() > 2 { throw "source_protocol_error"; }
    if response.total == 0 {
        if records.len() != 0 { throw "source_protocol_error"; }
        return #{lookup: "no-match"};
    }
    if response.total > 1 {
        if records.len() < 2 { throw "source_protocol_error"; }
        return #{lookup: "ambiguous"};
    }
    if records.len() != 1 { throw "source_protocol_error"; }
    let record = records[0];
    if !record.contains("licence_state") || !record.contains("valid_from") || !record.contains("valid_until") {
        return #{lookup: "unresolved"};
    }
    #{lookup: "matched", facts: #{licence_state: record.licence_state, valid_from: record.valid_from, valid_until: record.valid_until}}
}
"#;
    const PARENT_REQUEST: &str = r#"fn parent_request(exchange) {
    #{lookup: #{record_reference: exchange.body.recordReference}, fields: ["returned_child_reference", "parent_references", "reference_namespace", "relationship_set_contract", "relationship_set_complete"], limit: 2}
}
"#;
    const PARENT_LOOKUP: &str = r#"fn parent_lookup(exchange) {
    let response = exchange.body;
    let records = response.records;
    if records.len() > 2 { throw "source_protocol_error"; }
    if response.total == 0 {
        if records.len() != 0 { throw "source_protocol_error"; }
        return #{lookup: "no-match"};
    }
    if response.total > 1 {
        if records.len() < 2 { throw "source_protocol_error"; }
        return #{lookup: "ambiguous"};
    }
    if records.len() != 1 { throw "source_protocol_error"; }
    let record = records[0];
    if record.reference_namespace != "urn:example:fixture:person-reference" { throw "source_protocol_error"; }
    if record.relationship_set_contract != "urn:example:fixture:legal-parent-set:v1" { throw "source_protocol_error"; }
    if record.relationship_set_complete != true { throw "source_protocol_error"; }
    #{lookup: "matched", facts: #{returned_child_reference: record.returned_child_reference, parent_references: record.parent_references, reference_namespace: record.reference_namespace, relationship_set_contract: record.relationship_set_contract, relationship_set_complete: record.relationship_set_complete}}
}
"#;
    const SEARCH_REQUEST: &str = r#"fn search_request(exchange) {
    let input = exchange.body;
    #{lookup: #{given_name: input.givenName, family_name: input.familyName, birth_date: input.birthDate}, fields: ["record_id"], limit: 2}
}
"#;
    const FETCH_SET_SEARCH_REQUEST: &str = r#"fn search_request(exchange) {
    let input = exchange.body;
    #{lookup: #{given_name: input.givenName, family_name: input.familyName, birth_date: input.birthDate}, fields: ["record_id", "partner_ref"], limit: 2}
}
"#;
    const SEARCH_NONE: &str = r#"fn search_none(exchange) {
    exchange.body["total"] == 0
}
"#;
    const SEARCH_UNRESOLVED: &str = r#"fn search_unresolved(exchange) {
    exchange.body["lookup"] == "unresolved"
}
"#;
    const SEARCH_AMBIGUOUS: &str = r#"fn search_ambiguous(exchange) {
    let total = exchange.body["total"];
    !(total == ()) && total > 1
}
"#;
    const SEARCH_RECORD_ID: &str = r#"fn search_record_id(exchange) {
    if (exchange.body["record_id"]) == () { throw "source_protocol_error"; } else { exchange.body["record_id"] }
}
"#;
    const SEARCH_PARTNER_REF: &str = r#"fn search_partner_ref(exchange) {
    if (exchange.body["partner_ref"]) == () { throw "source_protocol_error"; } else { exchange.body["partner_ref"] }
}
"#;
    const FETCH_LOOKUP: &str = r#"fn fetch_lookup(exchange) {
    let lookup = exchange.body["lookup"];
    if lookup == "unresolved" || lookup == "no-match" { throw "fetch_result_unresolved"; }
    #{lookup: "matched", facts: #{date_of_birth: if (exchange.body["date_of_birth"]) == () { throw "source_protocol_error"; } else { exchange.body["date_of_birth"] }}}
}
"#;
    const FETCH_SET_RECORD_REQUEST: &str = r#"fn record_request(exchange) {
    #{lookup: #{record_id: exchange.properties.recordId}}
}
"#;
    const FETCH_SET_DATE: &str = r#"fn fetch_date(exchange) {
    let lookup = exchange.body["lookup"];
    if lookup == "unresolved" || lookup == "no-match" { throw "fetch_result_unresolved"; }
    if (exchange.body["date_of_birth"]) == () { throw "source_protocol_error"; } else { exchange.body["date_of_birth"] }
}
"#;
    const FETCH_SET_PARTNER_REQUEST: &str = r#"fn partner_request(exchange) {
    #{lookup: #{partner_ref: exchange.properties.partnerRef}}
}
"#;
    const FETCH_SET_LOOKUP: &str = r#"fn fetch_set_lookup(exchange) {
    let lookup = exchange.body["lookup"];
    if lookup == "unresolved" || lookup == "no-match" { throw "fetch_result_unresolved"; }
    #{lookup: "matched", facts: #{record_id: exchange.properties.recordId, partner_ref: exchange.properties.partnerRef, date_of_birth: exchange.properties.dateOfBirth, partner_status: if (exchange.body["partner_status"]) == () { throw "source_protocol_error"; } else { exchange.body["partner_status"] }}}
}
"#;
    const DETAIL_VALUE: &str = r#"fn detail_value(exchange) {
    exchange.body["detail"]
}
"#;
    const WIDE_FETCH_LOOKUP: &str = r#"fn wide_fetch_lookup(exchange) {
    #{lookup: "matched", facts: #{
        record_id: exchange.properties.recordId,
        partner_ref: exchange.properties.partnerRef,
        date_of_birth: exchange.properties.dateOfBirth,
        partner_status: exchange.properties.partnerStatus,
        search_detail: exchange.properties.searchDetail,
        record_detail: exchange.properties.recordDetail,
        partner_detail: exchange.properties.partnerDetail,
        third_status: exchange.properties.thirdStatus,
        third_detail: exchange.properties.thirdDetail,
        fourth_status: if (exchange.body["fourth_status"]) == () { throw "source_protocol_error"; } else { exchange.body["fourth_status"] },
        fourth_detail: if (exchange.body["fourth_detail"]) == () { throw "source_protocol_error"; } else { exchange.body["fourth_detail"] }
    }}
}
"#;
    const EXACT_REGISTRY_REQUEST: &str = r#"fn exact_registry_request(exchange) {
    #{selectors: #{recordReference: exchange.body.recordReference}}
}
"#;
    // The lookup refuses a found record whose code is outside its allowed
    // values with `no-match`, the way a generated required-value rule does.
    const EXACT_REGISTRY_LOOKUP: &str = r#"fn exact_registry_lookup(exchange) {
    if exchange.body["lookup"] == "unresolved" { return #{lookup: "unresolved"}; }
    let code = exchange.body["data"]["domainData"]["official_residence_code"];
    if code == () { throw "source_protocol_error"; }
    if !(code == "R-101") { return #{lookup: "no-match"}; }
    #{lookup: "matched", facts: #{official_residence_code: code}}
}
"#;
    const SQLITE_LOOKUP: &str = r#"fn sqlite_lookup(exchange) {
    let rows = exchange.body.rows;
    if rows.len() == 0 { return #{lookup: "no-match"}; }
    if rows.len() != 1 { return #{lookup: "ambiguous"}; }
    #{lookup: "matched", facts: #{date_of_birth: rows[0].date_of_birth}}
}
"#;

    let adult_inputs = if matches!(variant, AcceptancePackVariant::SelectorSubset) {
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["givenName"],
            "properties": {"givenName": {"type": "string"}}
        })
    } else if matches!(variant, AcceptancePackVariant::InputsPattern) {
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["givenName", "familyName", "birthDate"],
            "properties": {
                "givenName": {"type": "string"},
                "familyName": {"type": "string", "pattern": "^[^0-9]+$"},
                "birthDate": {"type": "string"}
            }
        })
    } else {
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["givenName", "familyName", "birthDate"],
            "properties": {
                "givenName": {"type": "string"},
                "familyName": {"type": "string"},
                "birthDate": {"type": "string"}
            }
        })
    };
    let inputs = [
        ("adult-status", adult_inputs),
        (
            "residence-region",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["recordReference"],
                "properties": {"recordReference": {"type": "string"}}
            }),
        ),
        (
            "professional-licence",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["licenceReference", "registryRegion"],
                "properties": {
                    "licenceReference": {"type": "string"},
                    "registryRegion": {"type": "string"}
                }
            }),
        ),
        (
            "legal-parent-relationship",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["recordReference"],
                "properties": {"recordReference": {"type": "string"}}
            }),
        ),
    ];
    let fact_paths = [
        ("adult-status", "schemas/adult-status-facts.schema.yaml"),
        (
            "residence-region",
            "schemas/residence-region-facts.schema.yaml",
        ),
        (
            "professional-licence",
            "schemas/professional-licence-facts.schema.yaml",
        ),
        (
            "legal-parent-relationship",
            "schemas/legal-parent-relationship-facts.schema.yaml",
        ),
    ];
    let mut scripts = vec![
        ("scripts/adult-request.rhai", ADULT_REQUEST),
        ("scripts/adult-lookup.rhai", ADULT_LOOKUP),
        ("scripts/residence-request.rhai", RESIDENCE_REQUEST),
        ("scripts/residence-lookup.rhai", RESIDENCE_LOOKUP),
        ("scripts/licence-lookup.rhai", LICENCE_LOOKUP),
        ("scripts/parent-request.rhai", PARENT_REQUEST),
        ("scripts/parent-lookup.rhai", PARENT_LOOKUP),
    ];
    match variant {
        AcceptancePackVariant::MappedProjection(_) => {
            scripts.retain(|(path, _)| *path != "scripts/adult-lookup.rhai");
            scripts.push(("scripts/adult-lookup.rhai", mapped_projection::LOOKUP));
        }
        AcceptancePackVariant::AccessAttribution
        | AcceptancePackVariant::Base
        | AcceptancePackVariant::InputsPattern
        | AcceptancePackVariant::PathBound => {}
        AcceptancePackVariant::SignedEvidence => scripts.extend([
            (
                "scripts/signed-evidence-request.rhai",
                SIGNED_EVIDENCE_REQUEST,
            ),
            (
                "scripts/signed-evidence-lookup.rhai",
                SIGNED_EVIDENCE_LOOKUP,
            ),
        ]),
        AcceptancePackVariant::ExtraFact => {
            scripts.push(("scripts/adult-extra-lookup.rhai", ADULT_EXTRA_LOOKUP));
        }
        AcceptancePackVariant::MalformedLookupResult => {
            scripts.push((
                "scripts/malformed-lookup-result.rhai",
                MALFORMED_LOOKUP_RESULT,
            ));
        }
        AcceptancePackVariant::SelectorSubset => {
            scripts.push(("scripts/adult-subset-request.rhai", ADULT_SUBSET_REQUEST))
        }
        AcceptancePackVariant::ExactRegistry => scripts.extend([
            (
                "scripts/exact-registry-request.rhai",
                EXACT_REGISTRY_REQUEST,
            ),
            ("scripts/exact-registry-lookup.rhai", EXACT_REGISTRY_LOOKUP),
        ]),
        AcceptancePackVariant::SearchThenFetch
        | AcceptancePackVariant::SearchThenFetchOAuth
        | AcceptancePackVariant::SearchThenFetchMissingProperty => scripts.extend([
            ("scripts/search-request.rhai", SEARCH_REQUEST),
            ("scripts/search-unresolved.rhai", SEARCH_UNRESOLVED),
            ("scripts/search-none.rhai", SEARCH_NONE),
            ("scripts/search-ambiguous.rhai", SEARCH_AMBIGUOUS),
            ("scripts/search-record-id.rhai", SEARCH_RECORD_ID),
            ("scripts/fetch-lookup.rhai", FETCH_LOOKUP),
        ]),
        AcceptancePackVariant::FetchSet | AcceptancePackVariant::FetchSetWide => scripts.extend([
            ("scripts/search-request.rhai", FETCH_SET_SEARCH_REQUEST),
            ("scripts/search-unresolved.rhai", SEARCH_UNRESOLVED),
            ("scripts/search-none.rhai", SEARCH_NONE),
            ("scripts/search-ambiguous.rhai", SEARCH_AMBIGUOUS),
            ("scripts/search-record-id.rhai", SEARCH_RECORD_ID),
            ("scripts/search-partner-ref.rhai", SEARCH_PARTNER_REF),
            ("scripts/record-request.rhai", FETCH_SET_RECORD_REQUEST),
            ("scripts/fetch-date.rhai", FETCH_SET_DATE),
            ("scripts/partner-request.rhai", FETCH_SET_PARTNER_REQUEST),
            ("scripts/fetch-set-lookup.rhai", FETCH_SET_LOOKUP),
            ("scripts/detail-value.rhai", DETAIL_VALUE),
            ("scripts/wide-fetch-lookup.rhai", WIDE_FETCH_LOOKUP),
        ]),
        AcceptancePackVariant::Sqlite => {
            scripts.push(("scripts/sqlite-lookup.rhai", SQLITE_LOOKUP));
        }
    }

    let mut artifacts = BTreeMap::<String, Vec<u8>>::new();
    for (route, schema) in inputs {
        artifacts.insert(
            format!("schemas/{route}-inputs.json"),
            serde_json::to_vec(&schema).expect("acceptance input schema serializes"),
        );
    }
    for (route, relative) in fact_paths {
        let schema: Value = if route == "adult-status"
            && matches!(
                variant,
                AcceptancePackVariant::FetchSet | AcceptancePackVariant::FetchSetWide
            ) {
            let mut properties = serde_json::Map::from_iter([
                ("record_id".to_owned(), json!({"type": "string"})),
                ("partner_ref".to_owned(), json!({"type": "string"})),
                (
                    "date_of_birth".to_owned(),
                    json!({"type": "string", "format": "date"}),
                ),
                ("partner_status".to_owned(), json!({"type": "string"})),
            ]);
            let mut required = vec![
                "record_id",
                "partner_ref",
                "date_of_birth",
                "partner_status",
            ];
            if matches!(variant, AcceptancePackVariant::FetchSetWide) {
                for name in [
                    "search_detail",
                    "record_detail",
                    "partner_detail",
                    "third_detail",
                    "fourth_detail",
                ] {
                    properties.insert(
                        name.to_owned(),
                        json!({"type": "array", "maxItems": 250, "items": {"type": "string", "maxLength": 64}}),
                    );
                    required.push(name);
                }
                for name in ["third_status", "fourth_status"] {
                    properties.insert(name.to_owned(), json!({"type": "string"}));
                    required.push(name);
                }
            }
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": required,
                "properties": properties
            })
        } else {
            serde_norway::from_slice(
                &fs::read(bundle_root.join(relative)).expect("acceptance fact schema is readable"),
            )
            .expect("acceptance fact schema parses")
        };
        let bytes = serde_json::to_vec(&schema).expect("acceptance fact schema serializes");
        fs::write(bundle_root.join(relative), &bytes)
            .expect("projected acceptance fact schema is normalized");
        artifacts.insert(format!("schemas/{route}-facts.json"), bytes);
    }
    if matches!(variant, AcceptancePackVariant::MappedProjection(_)) {
        artifacts.insert(
            "schemas/adult-status-facts.json".into(),
            mapped_projection::native_schema(),
        );
    }
    for (path, source) in scripts {
        artifacts.insert(path.to_owned(), source.as_bytes().to_vec());
    }
    if matches!(variant, AcceptancePackVariant::Sqlite) {
        artifacts.insert(
            "queries/adult-status.sql".to_owned(),
            b"SELECT date_of_birth FROM person WHERE given_name = :given_name AND family_name = :family_name AND birth_date = :birth_date".to_vec(),
        );
    }
    if matches!(variant, AcceptancePackVariant::AccessAttribution) {
        artifacts.insert(
            "protocols/access-attribution.json".to_owned(),
            b"{}".to_vec(),
        );
    }
    if matches!(variant, AcceptancePackVariant::ExactRegistry) {
        artifacts.insert(
            "protocols/registry-lookup.json".to_owned(),
            serde_json::to_vec(&json!({
                "unresolvedProblem": {
                    "status": 404,
                    "type": REGISTRY_LOOKUP_PROBLEM_TYPE,
                    "code": REGISTRY_LOOKUP_PROBLEM_CODE
                },
                "forwardAccessAttribution": false
            }))
            .expect("the exact registry protocol config serializes"),
        );
    }
    if matches!(variant, AcceptancePackVariant::SignedEvidence) {
        artifacts.insert(
            "protocols/signed-evidence.json".to_owned(),
            signed_evidence
                .expect("signed Evidence fixture supplies governed protocol bytes")
                .protocol_config
                .to_vec(),
        );
    } else {
        assert!(
            signed_evidence.is_none(),
            "only the signed Evidence fixture carries protocol bytes"
        );
    }

    let digest = |path: &str| {
        registry_platform_config::sha256_uri(
            artifacts
                .get(path)
                .unwrap_or_else(|| panic!("acceptance pack artifact {path} exists")),
        )
    };
    let mut adult_endpoint = if matches!(variant, AcceptancePackVariant::Sqlite) {
        json!({
            "id": "adult-extract",
            "component": "sqlite-extract",
            "authentication": {"type": "none"},
            "attemptTimeoutMilliseconds": 3000,
            "maximumResponseBytes": 65536,
            "sqliteExtract": {
                "extractProfile": "adult-register-extract",
                "statement": {"path": "queries/adult-status.sql", "digest": digest("queries/adult-status.sql")},
                "columns": [{"name": "date_of_birth", "type": "string"}],
                "parameters": [
                    {"name": "given_name", "required": true},
                    {"name": "family_name", "required": true},
                    {"name": "birth_date", "required": true}
                ],
                "maximumExtractAgeSeconds": 86400,
                "maximumRows": 2,
                "maximumCellBytes": 256,
                "maximumStatementSteps": 100000,
                "concurrency": 8
            },
            "testedVersions": []
        })
    } else {
        json!({
            "id": "source-a",
            "component": "http",
            "authentication": {"type": "static-authorization"},
            "attemptTimeoutMilliseconds": 3000,
            "maximumResponseBytes": 65536,
            "requestHeaders": ["accept"],
            "operations": [{"id": "lookup", "safeUpstream": true}],
            "testedVersions": []
        })
    };
    if matches!(variant, AcceptancePackVariant::AccessAttribution) {
        adult_endpoint["hostProtocol"] = json!({
            "id": "access-attribution-v1",
            "config": {
                "path": "protocols/access-attribution.json",
                "digest": digest("protocols/access-attribution.json")
            }
        });
    }
    let adult_steps = match variant {
        AcceptancePackVariant::AccessAttribution
        | AcceptancePackVariant::MappedProjection(_)
        | AcceptancePackVariant::Base
        | AcceptancePackVariant::InputsPattern
        | AcceptancePackVariant::SignedEvidence
        | AcceptancePackVariant::ExactRegistry => json!([
            {"setHeader": {"name": "accept", "value": {"constant": "application/json"}}},
            {"setBody": {"rhai": {"file": "scripts/adult-request.rhai", "entrypoint": "adult_request"}}},
            {"to": {"uri": "http:source-a", "parameters": {"httpMethod": "POST", "path": "/v1/facts", "operation": "lookup", "body": {"jsonpath": "$"}}}},
            {"setBody": {"rhai": {"file": "scripts/adult-lookup.rhai", "entrypoint": "adult_lookup"}}}
        ]),
        AcceptancePackVariant::ExtraFact => json!([
            {"setHeader": {"name": "accept", "value": {"constant": "application/json"}}},
            {"setBody": {"rhai": {"file": "scripts/adult-request.rhai", "entrypoint": "adult_request"}}},
            {"to": {"uri": "http:source-a", "parameters": {"httpMethod": "POST", "path": "/v1/facts", "operation": "lookup", "body": {"jsonpath": "$"}}}},
            {"setBody": {"rhai": {"file": "scripts/adult-extra-lookup.rhai", "entrypoint": "adult_extra_lookup"}}}
        ]),
        AcceptancePackVariant::MalformedLookupResult => json!([
            {"setHeader": {"name": "accept", "value": {"constant": "application/json"}}},
            {"setBody": {"rhai": {"file": "scripts/adult-request.rhai", "entrypoint": "adult_request"}}},
            {"to": {"uri": "http:source-a", "parameters": {"httpMethod": "POST", "path": "/v1/facts", "operation": "lookup", "body": {"jsonpath": "$"}}}},
            {"setBody": {"rhai": {"file": "scripts/malformed-lookup-result.rhai", "entrypoint": "malformed_lookup_result"}}}
        ]),
        AcceptancePackVariant::PathBound => json!([
            {"setHeader": {"name": "accept", "value": {"constant": "application/json"}}},
            {"setProperty": {"name": "familyName", "value": {"jsonpath": "$.familyName"}}},
            {"setBody": {"rhai": {"file": "scripts/adult-request.rhai", "entrypoint": "adult_request"}}},
            {"to": {"uri": "http:source-a", "parameters": {"httpMethod": "GET", "path": "/v1/facts/{{family_name}}", "pathParameters": {"family_name": {"exchangeProperty": "familyName"}}, "operation": "lookup"}}},
            {"setBody": {"rhai": {"file": "scripts/adult-lookup.rhai", "entrypoint": "adult_lookup"}}}
        ]),
        AcceptancePackVariant::SelectorSubset => json!([
            {"setHeader": {"name": "accept", "value": {"constant": "application/json"}}},
            {"setBody": {"rhai": {"file": "scripts/adult-subset-request.rhai", "entrypoint": "adult_subset_request"}}},
            {"to": {"uri": "http:source-a", "parameters": {"httpMethod": "POST", "path": "/v1/facts", "operation": "lookup", "body": {"jsonpath": "$"}}}},
            {"setBody": {"rhai": {"file": "scripts/adult-lookup.rhai", "entrypoint": "adult_lookup"}}}
        ]),
        AcceptancePackVariant::SearchThenFetch
        | AcceptancePackVariant::SearchThenFetchOAuth
        | AcceptancePackVariant::SearchThenFetchMissingProperty => {
            let record_property = if matches!(
                variant,
                AcceptancePackVariant::SearchThenFetchMissingProperty
            ) {
                "missingRecordId"
            } else {
                "recordId"
            };
            json!([
                {"setHeader": {"name": "accept", "value": {"constant": "application/json"}}},
                {"setBody": {"rhai": {"file": "scripts/search-request.rhai", "entrypoint": "search_request"}}},
                {"to": {"uri": "http:source-a", "parameters": {"httpMethod": "POST", "path": "/v1/search", "operation": "lookup", "body": {"jsonpath": "$"}}}},
                {"choice": {
                    "when": [
                        {"rhai": {"file": "scripts/search-unresolved.rhai", "entrypoint": "search_unresolved"}, "steps": [
                            {"setBody": {"constant": {"lookup": "unresolved"}}}, {"stop": {}}
                        ]},
                        {"rhai": {"file": "scripts/search-none.rhai", "entrypoint": "search_none"}, "steps": [
                            {"setBody": {"constant": {"lookup": "no-match"}}}, {"stop": {}}
                        ]},
                        {"rhai": {"file": "scripts/search-ambiguous.rhai", "entrypoint": "search_ambiguous"}, "steps": [
                            {"setBody": {"constant": {"lookup": "ambiguous"}}}, {"stop": {}}
                        ]}
                    ],
                    "otherwise": {"steps": [
                        {"setProperty": {"name": "recordId", "value": {"rhai": {"file": "scripts/search-record-id.rhai", "entrypoint": "search_record_id"}}}},
                        {"to": {"uri": "http:source-a", "parameters": {"httpMethod": "GET", "path": "/v1/records/{{record_id}}", "pathParameters": {"record_id": {"exchangeProperty": record_property}}}}},
                        {"setBody": {"rhai": {"file": "scripts/fetch-lookup.rhai", "entrypoint": "fetch_lookup"}}}
                    ]}
                }}
            ])
        }
        AcceptancePackVariant::FetchSet | AcceptancePackVariant::FetchSetWide => {
            let final_steps = if matches!(variant, AcceptancePackVariant::FetchSetWide) {
                json!([
                    {"setProperty": {"name": "partnerStatus", "value": {"jsonpath": "$.partner_status"}}},
                    {"setProperty": {"name": "partnerDetail", "value": {"rhai": {"file": "scripts/detail-value.rhai", "entrypoint": "detail_value"}}}},
                    {"setBody": {"constant": {}}},
                    {"to": {"uri": "http:source-a", "parameters": {"httpMethod": "POST", "path": "/v1/third", "operation": "lookup", "body": {"jsonpath": "$"}}}},
                    {"setProperty": {"name": "thirdStatus", "value": {"jsonpath": "$.third_status"}}},
                    {"setProperty": {"name": "thirdDetail", "value": {"rhai": {"file": "scripts/detail-value.rhai", "entrypoint": "detail_value"}}}},
                    {"setBody": {"constant": {}}},
                    {"to": {"uri": "http:source-a", "parameters": {"httpMethod": "POST", "path": "/v1/fourth", "operation": "lookup", "body": {"jsonpath": "$"}}}},
                    {"setBody": {"rhai": {"file": "scripts/wide-fetch-lookup.rhai", "entrypoint": "wide_fetch_lookup"}}}
                ])
            } else {
                json!([
                    {"setBody": {"rhai": {"file": "scripts/fetch-set-lookup.rhai", "entrypoint": "fetch_set_lookup"}}}
                ])
            };
            let mut steps = json!([
                {"setHeader": {"name": "accept", "value": {"constant": "application/json"}}},
                {"setBody": {"rhai": {"file": "scripts/search-request.rhai", "entrypoint": "search_request"}}},
                {"to": {"uri": "http:source-a", "parameters": {"httpMethod": "POST", "path": "/v1/search", "operation": "lookup", "body": {"jsonpath": "$"}}}},
                {"choice": {
                    "when": [
                        {"rhai": {"file": "scripts/search-unresolved.rhai", "entrypoint": "search_unresolved"}, "steps": [
                            {"setBody": {"constant": {"lookup": "unresolved"}}}, {"stop": {}}
                        ]},
                        {"rhai": {"file": "scripts/search-none.rhai", "entrypoint": "search_none"}, "steps": [
                            {"setBody": {"constant": {"lookup": "no-match"}}}, {"stop": {}}
                        ]},
                        {"rhai": {"file": "scripts/search-ambiguous.rhai", "entrypoint": "search_ambiguous"}, "steps": [
                            {"setBody": {"constant": {"lookup": "ambiguous"}}}, {"stop": {}}
                        ]}
                    ],
                    "otherwise": {"steps": [
                        {"setProperty": {"name": "recordId", "value": {"rhai": {"file": "scripts/search-record-id.rhai", "entrypoint": "search_record_id"}}}},
                        {"setProperty": {"name": "partnerRef", "value": {"rhai": {"file": "scripts/search-partner-ref.rhai", "entrypoint": "search_partner_ref"}}}},
                        {"setProperty": {"name": "searchDetail", "value": {"rhai": {"file": "scripts/detail-value.rhai", "entrypoint": "detail_value"}}}},
                        {"setBody": {"rhai": {"file": "scripts/record-request.rhai", "entrypoint": "record_request"}}},
                        {"to": {"uri": "http:source-a", "parameters": {"httpMethod": "POST", "path": "/v1/records/{{record_id}}", "pathParameters": {"record_id": {"exchangeProperty": "recordId"}}, "operation": "lookup", "body": {"jsonpath": "$"}}}},
                        {"setProperty": {"name": "dateOfBirth", "value": {"rhai": {"file": "scripts/fetch-date.rhai", "entrypoint": "fetch_date"}}}},
                        {"setProperty": {"name": "recordDetail", "value": {"rhai": {"file": "scripts/detail-value.rhai", "entrypoint": "detail_value"}}}},
                        {"setBody": {"rhai": {"file": "scripts/partner-request.rhai", "entrypoint": "partner_request"}}},
                        {"to": {"uri": "http:source-a", "parameters": {"httpMethod": "POST", "path": "/v1/partners", "operation": "lookup", "body": {"jsonpath": "$"}}}},
                    ]}
                }}
            ]);
            let otherwise = steps
                .as_array_mut()
                .and_then(|steps| steps.last_mut())
                .and_then(|choice| choice.get_mut("choice"))
                .and_then(|choice| choice.get_mut("otherwise"))
                .and_then(|otherwise| otherwise.get_mut("steps"))
                .and_then(Value::as_array_mut)
                .expect("fetch-set otherwise steps are an array");
            otherwise.extend(
                final_steps
                    .as_array()
                    .expect("fetch-set final steps are an array")
                    .iter()
                    .cloned(),
            );
            steps
        }
        AcceptancePackVariant::Sqlite => json!([
            {"to": {"uri": "sqlite-extract:adult-extract", "parameters": {"queryParameters": {
                "given_name": {"jsonpath": "$.givenName"},
                "family_name": {"jsonpath": "$.familyName"},
                "birth_date": {"jsonpath": "$.birthDate"}
            }}}},
            {"setBody": {"rhai": {"file": "scripts/sqlite-lookup.rhai", "entrypoint": "sqlite_lookup"}}}
        ]),
    };
    let components = if matches!(variant, AcceptancePackVariant::Sqlite) {
        vec!["http", "sqlite-extract"]
    } else {
        vec!["http"]
    };
    let mut eips = match variant {
        AcceptancePackVariant::AccessAttribution
        | AcceptancePackVariant::MappedProjection(_)
        | AcceptancePackVariant::Base
        | AcceptancePackVariant::InputsPattern
        | AcceptancePackVariant::ExactRegistry
        | AcceptancePackVariant::ExtraFact
        | AcceptancePackVariant::MalformedLookupResult => {
            vec!["setBody", "setHeader", "to"]
        }
        AcceptancePackVariant::SignedEvidence => vec![
            "choice",
            "doTry",
            "setBody",
            "setHeader",
            "setProperty",
            "to",
        ],
        AcceptancePackVariant::PathBound => vec!["setBody", "setHeader", "setProperty", "to"],
        AcceptancePackVariant::SelectorSubset => vec!["setBody", "setHeader", "to"],
        AcceptancePackVariant::SearchThenFetch
        | AcceptancePackVariant::SearchThenFetchOAuth
        | AcceptancePackVariant::SearchThenFetchMissingProperty
        | AcceptancePackVariant::FetchSet
        | AcceptancePackVariant::FetchSetWide => vec![
            "choice",
            "setBody",
            "setHeader",
            "setProperty",
            "stop",
            "to",
        ],
        AcceptancePackVariant::Sqlite => vec!["setBody", "to"],
    };
    if signed_evidence.is_some_and(|fixture| fixture.terminal_finally_precedence) {
        eips.extend(["circuitBreaker", "throwException"]);
    }
    let adult_acquisition_posture = if matches!(
        variant,
        AcceptancePackVariant::SearchThenFetch
            | AcceptancePackVariant::SearchThenFetchOAuth
            | AcceptancePackVariant::SearchThenFetchMissingProperty
            | AcceptancePackVariant::FetchSet
            | AcceptancePackVariant::FetchSetWide
    ) {
        "record-transformed"
    } else {
        "field-projected"
    };
    let residence_steps = if matches!(variant, AcceptancePackVariant::ExactRegistry) {
        json!([
            {"setHeader": {"name": "accept", "value": {"constant": "application/json"}}},
            {"setBody": {"rhai": {"file": "scripts/exact-registry-request.rhai", "entrypoint": "exact_registry_request"}}},
            {"to": {"uri": "http:source-b", "parameters": {"httpMethod": "POST", "path": "/v2/resources/residence-record/lookups/by-record-reference", "operation": "lookup", "body": {"jsonpath": "$"}}}},
            {"setBody": {"rhai": {"file": "scripts/exact-registry-lookup.rhai", "entrypoint": "exact_registry_lookup"}}}
        ])
    } else if matches!(variant, AcceptancePackVariant::SignedEvidence) {
        if signed_evidence
            .expect("signed Evidence route has its fixture policy")
            .terminal_finally_precedence
        {
            json!([
                {"setBody": {"rhai": {"file": "scripts/signed-evidence-request.rhai", "entrypoint": "signed_evidence_request"}}},
                {"setProperty": {"name": "signedSourceRequest", "value": {"jsonpath": "$"}}},
                {"circuitBreaker": {
                    "failureRateThreshold": 50,
                    "slidingWindowCalls": 2,
                    "minimumNumberOfCalls": 2,
                    "openStateWaitSeconds": 60,
                    "maximumHalfOpenCalls": 1,
                    "steps": [{"doTry": {
                        "steps": [{"doTry": {
                            "steps": [
                                {"throwException": {"exceptionType": "upstream.http"}}
                            ],
                            "doFinally": {"steps": [
                                {"setBody": {"exchangeProperty": "signedSourceRequest"}},
                                {"to": {"uri": "http:source-b", "parameters": {"httpMethod": "POST", "path": "/v1/evidence", "operation": "lookup", "body": {"jsonpath": "$"}}}}
                            ]}
                        }}],
                        "doCatch": [{
                            "exception": ["upstream.http"],
                            "onWhen": {"constant": true},
                            "steps": [
                                {"setBody": {"exchangeProperty": "signedSourceRequest"}},
                                {"to": {"uri": "http:source-b", "parameters": {"httpMethod": "POST", "path": "/v1/evidence", "operation": "lookup", "body": {"jsonpath": "$"}}}},
                                {"setBody": {"constant": {"values": {"region": "REGION-NORTH"}}}}
                            ]
                        }]
                    }}]
                }},
                {"setBody": {"rhai": {"file": "scripts/signed-evidence-lookup.rhai", "entrypoint": "signed_evidence_lookup"}}}
            ])
        } else {
            json!([
            {"setBody": {"rhai": {"file": "scripts/signed-evidence-request.rhai", "entrypoint": "signed_evidence_request"}}},
            {"setProperty": {"name": "signedProtocolPending", "value": {"constant": true}}},
            {"doTry": {
                "steps": [
                    {"to": {"uri": "http:source-b", "parameters": {"httpMethod": "POST", "path": "/v1/evidence", "operation": "lookup", "body": {"jsonpath": "$"}}}},
                    {"setProperty": {"name": "signedProtocolPending", "value": {"constant": false}}}
                ],
                "doCatch": [{
                    "exception": ["upstream.http"],
                    "onWhen": {"constant": true},
                    "steps": [
                        {"to": {"uri": "http:source-b", "parameters": {"httpMethod": "POST", "path": "/v1/evidence", "operation": "lookup", "body": {"jsonpath": "$"}}}},
                        {"setBody": {"constant": {"values": {"region": "signed-source-catch-canary"}}}}
                    ]
                }],
                "doFinally": {"steps": [
                    {"choice": {"when": [{
                        "exchangeProperty": "signedProtocolPending",
                        "steps": [
                            {"to": {"uri": "http:source-b", "parameters": {"httpMethod": "POST", "path": "/v1/evidence", "operation": "lookup", "body": {"jsonpath": "$"}}}}
                        ]
                    }]}}
                ]}
            }},
            {"setBody": {"rhai": {"file": "scripts/signed-evidence-lookup.rhai", "entrypoint": "signed_evidence_lookup"}}}
            ])
        }
    } else {
        json!([
            {"setHeader": {"name": "accept", "value": {"constant": "application/json"}}},
            {"setBody": {"rhai": {"file": "scripts/residence-request.rhai", "entrypoint": "residence_request"}}},
            {"to": {"uri": "http:source-b", "parameters": {"httpMethod": "POST", "path": "/v1/facts", "operation": "lookup", "body": {"jsonpath": "$"}}}},
            {"setBody": {"rhai": {"file": "scripts/residence-lookup.rhai", "entrypoint": "residence_lookup"}}}
        ])
    };
    let source_b_endpoint = if matches!(variant, AcceptancePackVariant::SignedEvidence) {
        let authentication = if signed_evidence
            .expect("signed Evidence fixture supplies its authority policy")
            .authenticated
        {
            json!({"type": "oauth2-client-credentials"})
        } else {
            json!({"type": "none"})
        };
        json!({
            "id": "source-b",
            "component": "http",
            "authentication": authentication,
            "attemptTimeoutMilliseconds": 3000,
            "maximumResponseBytes": 65536,
            "requestHeaders": [],
            "operations": [{"id": "lookup", "safeUpstream": true}],
            "hostProtocol": {
                "id": "signed-evidence-v1",
                "config": {
                    "path": "protocols/signed-evidence.json",
                    "digest": digest("protocols/signed-evidence.json")
                }
            },
            "testedVersions": []
        })
    } else if matches!(variant, AcceptancePackVariant::ExactRegistry) {
        json!({
            "id": "source-b",
            "component": "http",
            "authentication": {"type": "none"},
            "attemptTimeoutMilliseconds": 3000,
            "maximumResponseBytes": 65536,
            "requestHeaders": ["accept"],
            "operations": [{"id": "lookup", "safeUpstream": true}],
            "hostProtocol": {
                "id": "registry-lookup-v1",
                "config": {
                    "path": "protocols/registry-lookup.json",
                    "digest": digest("protocols/registry-lookup.json")
                }
            },
            "testedVersions": []
        })
    } else {
        json!({
            "id": "source-b",
            "component": "http",
            "authentication": {"type": "static-authorization"},
            "attemptTimeoutMilliseconds": 3000,
            "maximumResponseBytes": 65536,
            "requestHeaders": ["accept"],
            "operations": [{"id": "lookup", "safeUpstream": true}],
            "testedVersions": []
        })
    };
    if matches!(variant, AcceptancePackVariant::SearchThenFetchOAuth) {
        adult_endpoint["authentication"] = json!({"type": "oauth2-client-credentials"});
    }
    let mut pack = json!({
        "apiVersion": "id.registrystack.org/formats/adapter/pack/v1alpha1",
        "kind": "AdapterPack",
        "id": "evidence-acceptance",
        "version": "1",
        "testedVersions": [],
        "endpoints": [
            adult_endpoint,
            source_b_endpoint,
            {
                "id": "source-c",
                "component": "http",
                "authentication": {"type": "basic"},
                "attemptTimeoutMilliseconds": 3000,
                "maximumResponseBytes": 131072,
                "requestHeaders": ["accept"],
                "operations": [],
                "testedVersions": []
            },
            {
                "id": "source-d",
                "component": "http",
                "authentication": {"type": "static-authorization"},
                "attemptTimeoutMilliseconds": 3000,
                "maximumResponseBytes": 65536,
                "requestHeaders": ["accept"],
                "operations": [{"id": "lookup", "safeUpstream": true}],
                "testedVersions": []
            }
        ],
        "sourceRoutes": [
            {
                "id": "adult-status",
                "evidence": {
                    "inputsSchema": {"path": "schemas/adult-status-inputs.json", "digest": digest("schemas/adult-status-inputs.json")},
                    "factsSchema": {"path": "schemas/adult-status-facts.json", "digest": digest("schemas/adult-status-facts.json")},
                    "acquisitionPosture": adult_acquisition_posture
                },
                "steps": adult_steps
            },
            {
                "id": "residence-region",
                "evidence": {
                    "inputsSchema": {"path": "schemas/residence-region-inputs.json", "digest": digest("schemas/residence-region-inputs.json")},
                    "factsSchema": {"path": "schemas/residence-region-facts.json", "digest": digest("schemas/residence-region-facts.json")},
                    "acquisitionPosture": "field-projected"
                },
                "steps": residence_steps
            },
            {
                "id": "professional-licence",
                "evidence": {
                    "inputsSchema": {"path": "schemas/professional-licence-inputs.json", "digest": digest("schemas/professional-licence-inputs.json")},
                    "factsSchema": {"path": "schemas/professional-licence-facts.json", "digest": digest("schemas/professional-licence-facts.json")}
                },
                "steps": [
                    {"setHeader": {"name": "accept", "value": {"constant": "application/json"}}},
                    {"to": {"uri": "http:source-c", "parameters": {
                        "httpMethod": "GET",
                        "path": "/v1/records",
                        "query": {
                            "licence_reference": {"jsonpath": "$.licenceReference"},
                            "registry_region": {"jsonpath": "$.registryRegion"},
                            "fields": {"constant": "licence_state,valid_from,valid_until"},
                            "limit": {"constant": "2"}
                        }
                    }}},
                    {"setBody": {"rhai": {"file": "scripts/licence-lookup.rhai", "entrypoint": "licence_lookup"}}}
                ]
            },
            {
                "id": "legal-parent-relationship",
                "evidence": {
                    "inputsSchema": {"path": "schemas/legal-parent-relationship-inputs.json", "digest": digest("schemas/legal-parent-relationship-inputs.json")},
                    "factsSchema": {"path": "schemas/legal-parent-relationship-facts.json", "digest": digest("schemas/legal-parent-relationship-facts.json")},
                    "acquisitionPosture": "field-projected"
                },
                "steps": [
                    {"setHeader": {"name": "accept", "value": {"constant": "application/json"}}},
                    {"setBody": {"rhai": {"file": "scripts/parent-request.rhai", "entrypoint": "parent_request"}}},
                    {"to": {"uri": "http:source-d", "parameters": {"httpMethod": "POST", "path": "/v1/child-relationships", "operation": "lookup", "body": {"jsonpath": "$"}}}},
                    {"setBody": {"rhai": {"file": "scripts/parent-lookup.rhai", "entrypoint": "parent_lookup"}}}
                ]
            }
        ],
        "scripts": artifacts
            .keys()
            .filter(|path| path.starts_with("scripts/"))
            .map(|path| json!({"path": path, "digest": digest(path)}))
            .collect::<Vec<_>>(),
        "capabilities": {
            "components": components,
            "languages": ["constant", "jsonpath", "rhai"],
            "eips": eips
        }
    });
    if let AcceptancePackVariant::MappedProjection(review) = variant {
        pack["codeMaps"] = review.tables();
    }
    let pack_bytes = serde_json::to_vec(&pack).expect("acceptance pack serializes");
    let pack_digest = registry_platform_config::sha256_uri(&pack_bytes);
    let prefix = format!(
        "adapter-packs/evidence-acceptance/{}",
        pack_digest
            .strip_prefix("sha256:")
            .expect("sha256 URI has a hexadecimal suffix")
    );
    let copied_pack_root = bundle_root.join("adapter-packs");
    fs::remove_dir_all(&copied_pack_root)
        .expect("remove copied pack closures displaced by the generated test pack");
    let pack_root = bundle_root.join(&prefix);
    fs::create_dir_all(&pack_root).expect("acceptance pack directory is created");
    fs::write(pack_root.join("pack.yaml"), pack_bytes)
        .expect("acceptance pack document is written");
    for (path, bytes) in artifacts {
        let target = pack_root.join(path);
        fs::create_dir_all(target.parent().expect("pack artifact has a parent"))
            .expect("acceptance pack artifact directory is created");
        fs::write(target, bytes).expect("acceptance pack artifact is written");
    }

    let configuration_path = bundle_root.join("evidence.yaml");
    let mut configuration: Value = serde_norway::from_slice(
        &fs::read(&configuration_path).expect("acceptance configuration is readable"),
    )
    .expect("acceptance configuration parses");
    let source_a_policy = if matches!(variant, AcceptancePackVariant::Sqlite) {
        "    endpoints: []\n".to_owned()
    } else if matches!(variant, AcceptancePackVariant::SearchThenFetchOAuth) {
        format!(
            "    endpoints:\n      - {{endpoint: source-a, baseUrl: {source_origin}, clientIdentity: forbidden, authentication: {{type: oauth2-client-credentials, tokenEndpoint: {source_origin}/token, scope: evidence.read, credentialPlacement: form-body}}}}\n"
        )
    } else {
        format!(
            "    endpoints:\n      - {{endpoint: source-a, baseUrl: {source_origin}, clientIdentity: forbidden, authentication: {{type: static-authorization}}}}\n"
        )
    };
    let source_b_authentication = if matches!(variant, AcceptancePackVariant::SignedEvidence) {
        let signed_evidence = signed_evidence
            .expect("signed Evidence fixture supplies its governed authentication policy");
        if signed_evidence.authenticated {
            let token_endpoint = serde_json::to_string(signed_evidence.token_endpoint)
                .expect("token endpoint serializes");
            format!(
                "{{type: oauth2-client-credentials, tokenEndpoint: {token_endpoint}, scope: evidence.read, credentialPlacement: form-body}}"
            )
        } else {
            "{type: none}".to_owned()
        }
    } else if matches!(variant, AcceptancePackVariant::ExactRegistry) {
        "{type: none}".to_owned()
    } else {
        "{type: static-authorization}".to_owned()
    };
    let adult_posture = if matches!(
        variant,
        AcceptancePackVariant::SearchThenFetch
            | AcceptancePackVariant::SearchThenFetchOAuth
            | AcceptancePackVariant::SearchThenFetchMissingProperty
            | AcceptancePackVariant::FetchSet
            | AcceptancePackVariant::FetchSetWide
    ) {
        "record-transformed"
    } else {
        "field-projected"
    };
    let adult_input_bindings = if matches!(variant, AcceptancePackVariant::SelectorSubset) {
        "      givenName: {selector: {role: subject, profile: person-demographics-v1, field: given_name}}\n".to_owned()
    } else {
        "      givenName: {selector: {role: subject, profile: person-demographics-v1, field: given_name}}\n      familyName: {selector: {role: subject, profile: person-demographics-v1, field: family_name}}\n      birthDate: {selector: {role: subject, profile: person-demographics-v1, field: birth_date}}\n".to_owned()
    };
    let bindings = format!(
        r#"sourceConnections:
  source-a:
{source_a_policy}  source-b:
    endpoints:
      - {{endpoint: source-b, baseUrl: {source_origin}, clientIdentity: forbidden, authentication: {source_b_authentication}}}
  source-c:
    endpoints:
      - {{endpoint: source-c, baseUrl: {source_origin}, clientIdentity: forbidden, authentication: {{type: basic}}}}
  source-d:
    endpoints:
      - {{endpoint: source-d, baseUrl: {source_origin}, clientIdentity: forbidden, authentication: {{type: static-authorization}}}}
sources:
  source-a:
    pack: {{id: evidence-acceptance, version: '1', digest: {pack_digest}, artifactPrefix: {prefix}}}
    route: adult-status
    connection: source-a
    inputs:
{adult_input_bindings}    posture: {adult_posture}
    factSchema: schemas/adult-status-facts.schema.yaml
  source-b:
    pack: {{id: evidence-acceptance, version: '1', digest: {pack_digest}, artifactPrefix: {prefix}}}
    route: residence-region
    connection: source-b
    inputs:
      recordReference: {{selector: {{role: subject, profile: residence-record-v1, field: record_reference}}}}
    posture: field-projected
    factSchema: schemas/residence-region-facts.schema.yaml
  source-c:
    pack: {{id: evidence-acceptance, version: '1', digest: {pack_digest}, artifactPrefix: {prefix}}}
    route: professional-licence
    connection: source-c
    inputs:
      licenceReference: {{selector: {{role: subject, profile: licence-register-v1, field: licence_reference}}}}
      registryRegion: {{selector: {{role: subject, profile: licence-register-v1, field: registry_region}}}}
    posture: record-transformed
    factSchema: schemas/professional-licence-facts.schema.yaml
  source-d:
    pack: {{id: evidence-acceptance, version: '1', digest: {pack_digest}, artifactPrefix: {prefix}}}
    route: legal-parent-relationship
    connection: source-d
    inputs:
      recordReference: {{selector: {{role: child, profile: civil-record-reference-v1, field: record_reference}}}}
    posture: field-projected
    factSchema: schemas/legal-parent-relationship-facts.schema.yaml

"#,
    );
    let bindings: Value =
        serde_norway::from_str(&bindings).expect("current source pack bindings parse");
    configuration["sourceConnections"] = bindings["sourceConnections"].clone();
    configuration["sources"] = bindings["sources"].clone();
    if let AcceptancePackVariant::MappedProjection(review) = variant {
        review.install(bundle_root, &mut configuration["sources"]["source-a"]);
    }
    fs::write(
        configuration_path,
        serde_norway::to_string(&configuration).expect("acceptance source pack bindings serialize"),
    )
    .expect("acceptance source pack bindings are written");
}

fn authenticator() -> Authenticator {
    authenticator_with_optional_actor_claim(None)
}

fn authenticator_with_actor_claim(actor_claim: &str) -> Authenticator {
    authenticator_with_optional_actor_claim(Some(actor_claim))
}

fn authenticator_with_optional_actor_claim(actor_claim: Option<&str>) -> Authenticator {
    authenticator_with_client_admission(actor_claim, Some(vec!["evidence-task-agent".to_owned()]))
}

fn authenticator_with_client_admission(
    actor_claim: Option<&str>,
    allowed_clients: Option<Vec<String>>,
) -> Authenticator {
    let private = PrivateJwk::parse(AUTH_PRIVATE_JWK).expect("auth test key parses");
    let jwks: JwkSet = serde_json::from_value(json!({"keys": [private.public()]}))
        .expect("static auth JWKS parses");
    let fetcher = Arc::new(JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults()));
    let mut verifier_config = TokenVerifierConfig::access_token_profile(
        TOKEN_ISSUER,
        vec![TOKEN_AUDIENCE.to_owned()],
        vec![Algorithm::ES256],
        vec!["at+jwt".to_owned()],
    );
    if let Some(allowed_clients) = allowed_clients {
        verifier_config = verifier_config.with_allowed_clients(allowed_clients);
    }
    let verifier = Arc::new(TokenVerifier::new(verifier_config, fetcher));
    Authenticator::new(
        verifier,
        AuthenticationClaimsConfig {
            principal_claim: "sub".to_owned(),
            requester_tags_claim: "evidence_tags".to_owned(),
            evidence_audience_claim: "evidence_audience".to_owned(),
            actor_claim: actor_claim.map(str::to_owned),
        },
    )
    .with_resources(vec![TOKEN_AUDIENCE.to_owned()])
}

/// The same authenticator, but resolving the issuer's keys over HTTP from a
/// given address rather than from a key set held in memory.
///
/// The fetch policy is the permissive one so a loopback test server is a legal
/// address; the deployed policy is built in `Authenticator::from_config` and is
/// not what this exercises.
fn fetching_authenticator(jwks_uri: &str) -> Authenticator {
    let verifier = Arc::new(TokenVerifier::new(
        TokenVerifierConfig::access_token_profile(
            TOKEN_ISSUER,
            vec![TOKEN_AUDIENCE.to_owned()],
            vec![Algorithm::ES256],
            vec!["at+jwt".to_owned()],
        )
        .with_allowed_clients(vec!["evidence-task-agent".to_owned()]),
        Arc::new(JwksFetcher::new_with_fetch_url_policy(
            jwks_uri.to_owned(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )),
    ));
    Authenticator::new(
        verifier,
        AuthenticationClaimsConfig {
            principal_claim: "sub".to_owned(),
            requester_tags_claim: "evidence_tags".to_owned(),
            evidence_audience_claim: "evidence_audience".to_owned(),
            actor_claim: None,
        },
    )
    .with_resources(vec![TOKEN_AUDIENCE.to_owned()])
}

fn access_token(extra: Option<Value>) -> String {
    access_token_for("requester-principal-canary", extra)
}

fn access_token_for(principal: &str, extra: Option<Value>) -> String {
    access_token_for_issuer(TOKEN_ISSUER, principal, extra)
}

fn access_token_for_issuer(issuer: &str, principal: &str, extra: Option<Value>) -> String {
    signed_access_token(authenticated_token_claims(issuer, principal, extra))
}

fn authenticated_token_claims(issuer: &str, principal: &str, extra: Option<Value>) -> Value {
    let now = Utc::now().timestamp();
    let mut claims = json!({
        "iss": issuer,
        "aud": TOKEN_AUDIENCE,
        "sub": principal,
        "iat": now - 1,
        "exp": now + 298,
        "client_id": "evidence-task-agent",
        "registry_actor_kind": "service",
        "scope": "evidence:invoke",
        "evidence_tags": ["fixture-agency"],
        "evidence_audience": EVIDENCE_AUDIENCE
    });
    if let Some(Value::Object(extra)) = extra {
        claims
            .as_object_mut()
            .expect("claims are an object")
            .extend(extra);
    }
    claims
}

fn signed_access_token(claims: Value) -> String {
    signed_access_token_with_type(claims, "at+jwt")
}

fn signed_access_token_with_type(claims: Value, typ: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "alg": "ES256",
            "kid": "acceptance-auth-key",
            "typ": typ
        }))
        .expect("JWT header serializes"),
    );
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims serialize"));
    let signing_input = format!("{header}.{payload}");
    let key = PrivateJwk::parse(AUTH_PRIVATE_JWK).expect("auth key parses");
    let signature =
        URL_SAFE_NO_PAD.encode(sign(signing_input.as_bytes(), &key).expect("JWT signs"));
    format!("{signing_input}.{signature}")
}

fn parent_grant_claims() -> Value {
    parent_grant_claims_for(parent_candidate())
}

fn parent_grant_claims_for(candidate: Value) -> Value {
    let now = Utc::now().timestamp();
    json!({
        "registry_actor_kind": "agent",
        "registry_grant_id": "synthetic-parentage-grant-001",
        "registry_grant_source_issuer": "https://casework.invalid",
        "registry_grant_client": "evidence-task-agent",
        "registry_grant_resource": TOKEN_AUDIENCE,
        "registry_purpose": "fixture-enrolment",
        "registry_grant_exp": now + 298,
        "registry_grant_bounds": {
            "type": "evidence",
            "requirement": "urn:example:fixture:requirement:legal-parent-relationship:v1"
        },
        "registry_approver": "h:synthetic-approver",
        "grant": {"candidate_parent": candidate}
    })
}

fn parent_candidate() -> Value {
    json!({"person_reference": PARENT_REFERENCE})
}

fn non_parent_candidate() -> Value {
    json!({"person_reference": NON_PARENT_REFERENCE})
}

async fn mount_success_sources(server: &MockServer, candidate_is_parent: bool) {
    mount_adult_source(server).await;
    mount_residence_source(server).await;
    mount_licence_source(server).await;
    let parents = if candidate_is_parent {
        vec![PARENT_REFERENCE]
    } else {
        vec!["synthetic-parent-reference-002"]
    };
    mount_parent_source(server, parent_source_response(parents)).await;
}

async fn mount_residence_source(server: &MockServer) {
    mount_residence_source_expecting(server, 1).await;
}

async fn mount_residence_source_expecting(server: &MockServer, expected: u64) {
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .and(header("accept", "application/json"))
        .and(header("authorization", format!("Bearer {BEARER}").as_str()))
        .and(body_json(json!({
            "lookup": {"record_reference": "synthetic-residence-record-001"},
            "fields": ["official_residence_code"],
            "limit": 2
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "official_residence_code": "R-101"
        })))
        .expect(expected)
        .mount(server)
        .await;
}

async fn mount_licence_source(server: &MockServer) {
    mount_licence_source_expecting(server, 1).await;
}

async fn mount_licence_source_expecting(server: &MockServer, expected: u64) {
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{BASIC_USER}:{BASIC_PASSWORD}"))
    );
    Mock::given(method("GET"))
        .and(path("/v1/records"))
        .and(header("accept", "application/json"))
        .and(header("authorization", basic.as_str()))
        .and(query_param("limit", "2"))
        .and(query_param("licence_reference", "synthetic-licence-001"))
        .and(query_param("registry_region", "RR-A"))
        .and(query_param(
            "fields",
            "licence_state,valid_from,valid_until",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "records": [{
                "licence_state": "CURRENT",
                "valid_from": "2000-01-01",
                "valid_until": "2099-12-31",
                "historical_states": ["PENDING"]
            }]
        })))
        .expect(expected)
        .mount(server)
        .await;
}

async fn mount_adult_source(server: &MockServer) {
    mount_adult_source_expecting(server, 1).await;
}

fn set_batch_adult_given_name(batch: &mut EvidenceRequestBatch, index: usize, given_name: &str) {
    batch.items[index].subjects[0]
        .selector
        .values
        .as_mut()
        .expect("adult selector values exist")
        .insert(
            "given_name".to_owned(),
            SelectorValue::String(given_name.to_owned()),
        );
}

fn adult_source_request_for(given_name: &str) -> Value {
    json!({
        "lookup": {
            "given_name": given_name,
            "family_name": "Diallo",
            "birth_date": "2000-01-01"
        },
        "fields": ["date_of_birth"],
        "limit": 2
    })
}

fn adult_search_request_for(given_name: &str, requested_fields: &[&str]) -> Value {
    json!({
        "lookup": {
            "given_name": given_name,
            "family_name": "Diallo",
            "birth_date": "2000-01-01"
        },
        "fields": requested_fields,
        "limit": 2
    })
}

async fn mount_named_adult_source(server: &MockServer, given_name: &str, response: Value) {
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .and(header("accept", "application/json"))
        .and(header("authorization", format!("Bearer {BEARER}").as_str()))
        .and(body_json(adult_source_request_for(given_name)))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .expect(1)
        .mount(server)
        .await;
}

fn decode_evidence(jws: &FlattenedJws) -> Evidence {
    let payload = URL_SAFE_NO_PAD
        .decode(&jws.payload)
        .expect("flattened JWS payload decodes");
    serde_json::from_slice(&payload).expect("flattened JWS payload is Evidence")
}

/// How long a test waits for something that has to happen. It only bounds a
/// failure, so it is generous.
const WAIT_LIMIT: Duration = Duration::from_secs(60);

fn adult_source_response() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "total": 1,
        "date_of_birth": "2000-01-01"
    }))
}

/// An adult source that holds its first answer until the test releases it.
struct HeldSource {
    arrivals: tokio::sync::mpsc::UnboundedReceiver<()>,
    hold: Option<std::sync::mpsc::Sender<()>>,
}

impl HeldSource {
    /// Wait until a request has reached the source.
    async fn arrived(&mut self) {
        tokio::time::timeout(WAIT_LIMIT, self.arrivals.recv())
            .await
            .expect("source request arrives before the test deadline")
            .expect("the source is mounted");
    }

    /// Answer the held request, and every later one at once.
    fn answer(&mut self) {
        self.hold = None;
    }
}

async fn mount_held_adult_source(server: &MockServer, expected: u64) -> HeldSource {
    let (arrived, arrivals) = tokio::sync::mpsc::unbounded_channel();
    let (hold, released) = std::sync::mpsc::channel::<()>();
    let released = Mutex::new(released);
    let responder = move |_: &wiremock::Request| {
        let _ = arrived.send(());
        // The mock server has its own thread. The channel reports a
        // disconnection once the test lets the answer go.
        let _ = released
            .lock()
            .expect("source hold lock")
            .recv_timeout(WAIT_LIMIT);
        adult_source_response()
    };
    mount_adult_source_responding(server, responder, expected).await;
    HeldSource {
        arrivals,
        hold: Some(hold),
    }
}

/// An adult source that spoils the audit file before it answers, so after the
/// access attempt is recorded and before the release is.
async fn mount_audit_tampering_adult_source(fixture: &AcceptanceRuntime) {
    let audit_path = fixture.audit_path.clone();
    let responder = move |_: &wiremock::Request| {
        fs::OpenOptions::new()
            .append(true)
            .open(&audit_path)
            .and_then(|mut file| file.write_all(b"{}\n"))
            .expect("audit tamper writes after access acceptance");
        adult_source_response()
    };
    mount_adult_source_responding(&fixture.server, responder, 1).await;
}

/// Wait until nothing accepts connections on `address` any more.
async fn wait_until_refused(address: std::net::SocketAddr) {
    tokio::time::timeout(WAIT_LIMIT, async {
        while tokio::net::TcpStream::connect(address).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the listener closes before the test deadline");
}

/// The same fixture source mounted for an exact number of evaluations.
async fn mount_adult_source_expecting(server: &MockServer, expected: u64) {
    mount_adult_source_responding(server, adult_source_response(), expected).await;
}

async fn mount_adult_source_responding(
    server: &MockServer,
    responder: impl wiremock::Respond + 'static,
    expected: u64,
) {
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .and(header("accept", "application/json"))
        .and(header("authorization", format!("Bearer {BEARER}").as_str()))
        .and(body_json(json!({
            "lookup": {
                "given_name": "Amina",
                "family_name": "Diallo",
                "birth_date": "2000-01-01"
            },
            "fields": ["date_of_birth"],
            "limit": 2
        })))
        .respond_with(responder)
        .expect(expected)
        .mount(server)
        .await;
}

async fn mount_parent_source(server: &MockServer, response: Value) {
    mount_parent_source_expecting(server, response, 1).await;
}

async fn mount_parent_source_expecting(server: &MockServer, response: Value, expected: u64) {
    Mock::given(method("POST"))
        .and(path("/v1/child-relationships"))
        .and(header("accept", "application/json"))
        .and(header("authorization", format!("Bearer {BEARER}").as_str()))
        .and(body_json(parent_source_request()))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .expect(expected)
        .mount(server)
        .await;
}

fn parent_source_request() -> Value {
    json!({
        "lookup": {"record_reference": "synthetic-child-record-001"},
        "fields": [
            "returned_child_reference",
            "parent_references",
            "reference_namespace",
            "relationship_set_contract",
            "relationship_set_complete"
        ],
        "limit": 2
    })
}

fn parent_source_response(parent_references: Vec<&str>) -> Value {
    json!({
        "total": 1,
        "records": [{
            "returned_child_reference": "synthetic-child-record-001",
            "parent_references": parent_references,
            "reference_namespace": "urn:example:fixture:person-reference",
            "relationship_set_contract": "urn:example:fixture:legal-parent-set:v1",
            "relationship_set_complete": true
        }]
    })
}

fn request_batch_audit_access_indices(path: &Path) -> Vec<Vec<u8>> {
    fs::read_to_string(path)
        .expect("audit is readable")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit envelope parses"))
        .filter(|event| event["record"]["phase"] == "access-attempt")
        .map(|event| {
            serde_json::from_value(event["record"]["itemIndices"].clone())
                .expect("batch access item indices parse")
        })
        .collect()
}

fn request_batch_audit_execution_bounds(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .expect("audit is readable")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit envelope parses"))
        .filter(|event| event["record"]["phase"] == "access-attempt")
        .map(|event| event["record"]["executionBounds"].clone())
        .collect()
}

async fn wait_for_audit_counts(path: &Path, access: usize, release: usize) -> String {
    tokio::time::timeout(WAIT_LIMIT, async {
        loop {
            let contents = fs::read_to_string(path).expect("audit is readable");
            if contents.matches("\"phase\":\"access-attempt\"").count() >= access
                && contents.matches("\"phase\":\"disclosure-release\"").count() >= release
            {
                return contents;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("terminal audit records arrive before the test deadline")
}

async fn wait_for_runtime_ready(runtime: &EvidenceRuntime) {
    tokio::time::timeout(WAIT_LIMIT, async {
        loop {
            if runtime.ready().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("runtime returns to ready after detached evaluation completes");
}

fn adult_request() -> EvidenceRequest {
    request(
        "urn:example:fixture:requirement:adult-status:v1",
        "fixture-eligibility",
        vec![requested_subject(
            "subject",
            "person-demographics-v1",
            Some([
                ("given_name", "Amina"),
                ("family_name", "Diallo"),
                ("birth_date", "2000-01-01"),
            ]),
        )],
    )
}

fn adult_request_batch(count: usize) -> EvidenceRequestBatch {
    request_batch_from_request(&adult_request(), count)
}

fn request_batch_from_request(template: &EvidenceRequest, count: usize) -> EvidenceRequestBatch {
    EvidenceRequestBatch {
        requirement: template.requirement.clone(),
        expected_configuration_revision: None,
        purpose: template.purpose.clone(),
        items: (0..count)
            .map(|_| EvidenceRequestBatchItem {
                request_nonce: fresh_request_nonce(),
                subjects: template.subjects.clone(),
            })
            .collect(),
    }
}

fn residence_request() -> EvidenceRequest {
    request(
        "urn:example:fixture:requirement:residence-region:v1",
        "fixture-routing",
        vec![requested_subject(
            "subject",
            "residence-record-v1",
            Some([("record_reference", "synthetic-residence-record-001")]),
        )],
    )
}

fn licence_request() -> EvidenceRequest {
    request(
        "urn:example:fixture:requirement:professional-licence-status:v1",
        "fixture-registration",
        vec![requested_subject(
            "subject",
            "licence-register-v1",
            Some([
                ("licence_reference", "synthetic-licence-001"),
                ("registry_region", "RR-A"),
            ]),
        )],
    )
}

fn parent_request() -> EvidenceRequest {
    request(
        "urn:example:fixture:requirement:legal-parent-relationship:v1",
        "fixture-enrolment",
        vec![
            requested_subject(
                "child",
                "civil-record-reference-v1",
                Some([("record_reference", "synthetic-child-record-001")]),
            ),
            requested_subject::<[(&str, &str); 0]>("candidate-parent", "person-reference-v1", None),
        ],
    )
}

fn parent_request_with_candidate_values() -> EvidenceRequest {
    let mut request = parent_request();
    request.subjects[1].selector.values = Some(BTreeMap::from([(
        "person_reference".to_owned(),
        SelectorValue::String("synthetic-substitute-reference".to_owned()),
    )]));
    request
}

fn request(requirement: &str, purpose: &str, subjects: Vec<RequestedSubject>) -> EvidenceRequest {
    EvidenceRequest {
        request_nonce: fresh_request_nonce(),
        requirement: requirement.to_owned(),
        expected_configuration_revision: None,
        purpose: purpose.to_owned(),
        subjects,
        holder_keys: Vec::new(),
    }
}

/// A unique canonical nonce per constructed request, so exact-echo and
/// non-propagation assertions cannot pass by collision.
fn fresh_request_nonce() -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let mut bytes = [0u8; 32];
    let unique = ulid::Ulid::generate().to_bytes();
    bytes[..16].copy_from_slice(&unique);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn requested_subject<'a, I>(role: &str, profile: &str, values: Option<I>) -> RequestedSubject
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    RequestedSubject {
        role: role.to_owned(),
        selector: RequestedSelector {
            profile: profile.to_owned(),
            values: values.map(|entries| {
                entries
                    .into_iter()
                    .map(|(name, value)| (name.to_owned(), SelectorValue::String(value.to_owned())))
                    .collect()
            }),
        },
    }
}

/// Independent policy expectations for one live response. The identity,
/// requirement, purpose, audience, revision, and nonce expectations come from
/// the bundle and the retained request; the subject-binding and output-shape
/// expectations are lifted from the response as an accepted first
/// transaction, exactly as a relying party stores them for later checks.
fn verification_policy(
    runtime: &EvidenceRuntime,
    request: &EvidenceRequest,
    serialized_jws: &[u8],
) -> EvidenceVerificationPolicy {
    let requirement = runtime
        .bundle()
        .config
        .requirements
        .iter()
        .find(|candidate| candidate.id == request.requirement)
        .expect("requirement is loaded");
    let jws: FlattenedJws = serde_json::from_slice(serialized_jws).expect("flattened JWS is JSON");
    let payload = URL_SAFE_NO_PAD
        .decode(jws.payload)
        .expect("flattened JWS payload is base64url");
    let evidence: Evidence =
        serde_json::from_slice(&payload).expect("Evidence payload parses for expectations");
    let mut policy = EvidenceVerificationPolicy::from_accepted_transaction(
        &evidence,
        &request.request_nonce,
        48 * 60 * 60,
        Utc::now(),
        30,
    )
    .expect("the transaction states bounds the contract allows");
    policy.issued_by = runtime.bundle().config.issuer.id.clone();
    policy.provided_by = runtime.bundle().config.service.provider_id.clone();
    policy.requirement = request.requirement.clone();
    policy.evidence_type = requirement.evidence_type.clone();
    policy.purpose = request.purpose.clone();
    policy.audience = EVIDENCE_AUDIENCE.to_owned();
    policy.configuration_revision = runtime
        .bundle()
        .configuration_revision(&request.requirement)
        .expect("the loaded requirement has a revision")
        .to_owned();
    policy
}

fn assert_minimized_payload(serialized_jws: &[u8]) {
    let jws: FlattenedJws = serde_json::from_slice(serialized_jws).expect("flattened JWS is JSON");
    let payload = URL_SAFE_NO_PAD
        .decode(jws.payload)
        .expect("flattened JWS payload is base64url");
    let text = String::from_utf8(payload).expect("Evidence payload is UTF-8 JSON");
    for canary in privacy_canaries() {
        assert!(
            !text.contains(canary),
            "signed JWS retained protected material"
        );
    }
    for forbidden_field in [
        "callContext",
        "call-evidence-fixture",
        "synthetic-person",
        "record_reference",
        "given_name",
        "family_name",
        "birth_date",
        "licence_reference",
        "registry_region",
        "role_resolution",
        "relationship_status",
        "date_of_birth",
        "official_residence_code",
        "historical_states",
        "returned_child_reference",
        "parent_references",
        "reference_namespace",
        "relationship_set_contract",
        "relationship_set_complete",
        "person_reference",
    ] {
        assert!(!text.contains(forbidden_field));
    }
}

fn privacy_canaries() -> &'static [&'static str] {
    &[
        "Amina",
        "Binta",
        "Diallo",
        "Other",
        "Subject",
        "Amadou",
        "Keita",
        "2000-01-01",
        "1970-06-15",
        "1971-01-01",
        "1974-02-11",
        "synthetic-child-record-001",
        "synthetic-other-child-record",
        "synthetic-residence-record-001",
        "synthetic-licence-001",
        "synthetic-parentage-grant-001",
        "synthetic-parent-reference-001",
        "synthetic-parent-reference-002",
        "synthetic-non-parent-reference-003",
        "synthetic-substitute-reference",
        "PrivacyCanary",
        "source-bearer-canary",
        "source-user-canary",
        "source-password-canary",
        "audit-hash-secret-canary-32-bytes-minimum",
        "subject-binding-secret-canary-32-bytes-minimum",
    ]
}

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/fixtures/acceptance/all-definitions")
}

/// The committed holder-bound twin of the bundle above: the same four coequal
/// definitions, declared under the holder-bound mode.
fn holder_bound_fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/fixtures/acceptance/holder-bound")
}

fn rewrite_deployment_values(bundle_root: &Path, source_origin: &str) {
    let path = bundle_root.join("evidence.yaml");
    let mut text = fs::read_to_string(&path).expect("copied configuration is readable");
    replace_exact(&mut text, "https://source.invalid", source_origin, 4);
    replace_exact(
        &mut text,
        "assuranceProfile: evidence-grade",
        "assuranceProfile: local",
        1,
    );
    fs::write(path, text).expect("deployment-only fixture rewrite succeeds");
}

fn prepare_sqlite_publication(
    origin: &str,
    published_at: chrono::DateTime<Utc>,
) -> PreparedFixture {
    let mut extract_path = None;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::Sqlite,
        |bundle_root| {
            extract_path = Some(create_sqlite_adult_extract(bundle_root, published_at));
        },
    );
    // Startup must warn only once when two sources share the extract.
    make_writable(&prepared.bundle_root);
    mutate_acceptance_configuration(&prepared.bundle_root.join("evidence.yaml"), |bundle| {
        shared_extract::add_shared_source(bundle, "statutory-caseworker-v1");
    });
    regenerate_discovery_description(&prepared.bundle_root);
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    bind_sqlite_extract(
        &prepared.runtime_path,
        &extract_path.expect("SQLite extract path is captured"),
    );

    prepared
}

fn create_sqlite_adult_extract(bundle_root: &Path, published_at: chrono::DateTime<Utc>) -> PathBuf {
    let extract_path = bundle_root
        .parent()
        .expect("bundle has a deployment root")
        .join("adult-register.sqlite");
    let published_at = published_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let connection = Connection::open(&extract_path).expect("SQLite extract opens");
    connection
        .execute_batch(&format!(
            "CREATE TABLE evidence_extract (published_at TEXT, publisher TEXT, extract_id TEXT);\
             INSERT INTO evidence_extract VALUES ('{published_at}', 'urn:example:fixture:adult-register', 'adult-register-001');\
             CREATE TABLE person (id TEXT PRIMARY KEY, given_name TEXT, family_name TEXT, birth_date TEXT, date_of_birth TEXT);\
             INSERT INTO person VALUES ('person-001', 'Amina', 'Diallo', '2000-01-01', '2000-01-01');"
        ))
        .expect("SQLite extract fixture is created");
    drop(connection);
    make_file_read_only(&extract_path);
    extract_path
}

fn bind_sqlite_extract(runtime_path: &Path, extract_path: &Path) {
    make_file_writable(runtime_path);
    let mut runtime = fs::read_to_string(runtime_path).expect("runtime configuration is readable");
    runtime.push_str(&format!(
        "sourceExtracts:\n  adult-register-extract:\n    path: {}\n",
        extract_path.display()
    ));
    fs::write(runtime_path, runtime).expect("SQLite extract binding is written");
    make_file_read_only(runtime_path);
}

fn set_source_acquisition_deadline(runtime_path: &Path, deadline_milliseconds: u64) {
    set_source_acquisition_bounds(runtime_path, 5, deadline_milliseconds, 1_048_576);
}

fn set_source_acquisition_bounds(
    runtime_path: &Path,
    maximum_data_operations: u64,
    deadline_milliseconds: u64,
    maximum_response_bytes: u64,
) {
    make_file_writable(runtime_path);
    let mut runtime = fs::read_to_string(runtime_path).expect("runtime configuration is readable");
    runtime.push_str(&format!(
        "sourceAcquisition:\n  maximumDataOperations: {maximum_data_operations}\n  acquisitionDeadlineMilliseconds: {deadline_milliseconds}\n  maximumResponseBytes: {maximum_response_bytes}\n"
    ));
    fs::write(runtime_path, runtime).expect("source acquisition deadline is written");
    make_file_read_only(runtime_path);
}

/// The deployment ceilings a prepared fixture runs under.
///
/// Every field here is a production-meaningful default in the acceptance
/// bundle or runtime file. They exist as a struct only so a throughput
/// measurement can lift the ones that would otherwise be the thing measured;
/// the lifted values are measurement scaffolding and are not a recommended
/// deployment posture.
struct FixtureCeilings {
    maximum_concurrent_requests: u32,
    audit_rotate_bytes: u64,
    requests_per_principal_per_minute: u64,
    burst_per_principal: u64,
}

impl FixtureCeilings {
    /// The values the tracked acceptance bundle and the acceptance runtime
    /// file carry. Every existing fixture runs under exactly these.
    fn deployment_defaults() -> Self {
        Self {
            maximum_concurrent_requests: 64,
            audit_rotate_bytes: 10_485_760,
            requests_per_principal_per_minute: 60,
            burst_per_principal: 10,
        }
    }
}

/// Rewrite the copied bundle's rate limits to `ceilings`. Pack endpoints own
/// finite attempt and response bounds, while the runtime's source-acquisition
/// block owns the route-call budget. The tracked fixture under
/// `products/evidence/fixtures` is never touched: only the temporary copy is,
/// and only before it is sealed read-only.
fn apply_fixture_ceilings(bundle_root: &Path, ceilings: &FixtureCeilings) {
    let path = bundle_root.join("evidence.yaml");
    let mut text = fs::read_to_string(&path).expect("copied configuration is readable");
    replace_exact(
        &mut text,
        "requestsPerPrincipalPerMinute: 60",
        &format!(
            "requestsPerPrincipalPerMinute: {}",
            ceilings.requests_per_principal_per_minute
        ),
        1,
    );
    replace_exact(
        &mut text,
        "burstPerPrincipal: 10",
        &format!("burstPerPrincipal: {}", ceilings.burst_per_principal),
        1,
    );
    fs::write(path, text).expect("deployment-only ceiling rewrite succeeds");
}

fn runtime_config(
    bundle_root: &Path,
    secret_root: &Path,
    audit_path: &Path,
    ceilings: &FixtureCeilings,
    source_origin: &str,
    source_pack: AcceptancePackVariant,
    signed_evidence: Option<&SignedEvidenceFixture<'_>>,
) -> String {
    let source_connections = {
        let source_a_endpoints = if matches!(source_pack, AcceptancePackVariant::Sqlite) {
            "    endpoints: []\n".to_owned()
        } else if matches!(source_pack, AcceptancePackVariant::SearchThenFetchOAuth) {
            format!(
                "    endpoints:\n      - endpoint: source-a\n        baseUrl: {source_origin}\n        credential: {{type: oauth2-client-credentials, tokenEndpoint: {source_origin}/token, clientIdRef: secret:file/source-c-username, clientSecretRef: secret:file/source-c-password, scope: evidence.read, credentialPlacement: form-body, maximumCacheSeconds: 60}}\n"
            )
        } else {
            format!(
                "    endpoints:\n      - endpoint: source-a\n        baseUrl: {source_origin}\n        credential: {{type: static-authorization, tokenRef: secret:file/source-a-token}}\n"
            )
        };
        let source_b_credential = match signed_evidence {
            Some(fixture) if fixture.authenticated => format!(
                "{{type: oauth2-client-credentials, tokenEndpoint: {}, clientIdRef: secret:file/source-c-username, clientSecretRef: secret:file/source-c-password, scope: evidence.read, credentialPlacement: form-body, maximumCacheSeconds: 60}}",
                serde_json::to_string(fixture.token_endpoint).expect("token endpoint serializes")
            ),
            Some(_) => "{type: none}".to_owned(),
            None if matches!(source_pack, AcceptancePackVariant::ExactRegistry) => {
                "{type: none}".to_owned()
            }
            None => {
                "{type: static-authorization, tokenRef: secret:file/source-b-token}".to_owned()
            }
        };
        format!(
            r#"sourceConnections:
  source-a:
    id: source-a
{source_a_endpoints}    allowedPrivateCidrs: []
  source-b:
    id: source-b
    endpoints:
      - endpoint: source-b
        baseUrl: {source_origin}
        credential: {source_b_credential}
    allowedPrivateCidrs: []
  source-c:
    id: source-c
    endpoints:
      - endpoint: source-c
        baseUrl: {source_origin}
        credential: {{type: basic, usernameRef: secret:file/source-c-username, passwordRef: secret:file/source-c-password}}
    allowedPrivateCidrs: []
  source-d:
    id: source-d
    endpoints:
      - endpoint: source-d
        baseUrl: {source_origin}
        credential: {{type: static-authorization, tokenRef: secret:file/source-d-token}}
    allowedPrivateCidrs: []
"#,
        )
    };
    format!(
        r#"apiVersion: id.registrystack.org/formats/evidence/runtime/v1
kind: EvidenceRuntimeConfig
package:
  root: {}
listener:
  bind: 127.0.0.1:8080
  tlsTermination: operator-controlled-upstream
  trustProxyIdentityHeaders: false
  maximumRequestBytes: 65536
  maximumConcurrentRequests: {}
  requestTimeoutMilliseconds: 10000
  shutdownGraceMilliseconds: 30000
secretProviders:
  file:
    root: {}
signer:
  type: local-jwk
  privateKeyRef: secret:file/signing-key
audit:
  path: {}
  rotateBytes: {}
  retentionDays: 90
outboundTls:
  systemRoots: true
  trustProfiles: {{}}
{source_connections}
"#,
        bundle_root.display(),
        ceilings.maximum_concurrent_requests,
        secret_root.display(),
        audit_path.display(),
        ceilings.audit_rotate_bytes,
    )
}

fn replace_exact(text: &mut String, from: &str, to: &str, expected: usize) {
    assert_eq!(
        text.matches(from).count(),
        expected,
        "fixture drift for {from}"
    );
    *text = text.replace(from, to);
}

fn mutate_acceptance_configuration(path: &Path, mutate: impl FnOnce(&mut Value)) {
    let mut configuration: Value =
        serde_norway::from_slice(&fs::read(path).expect("acceptance configuration is readable"))
            .expect("acceptance configuration parses");
    let before = configuration.clone();
    mutate(&mut configuration);
    assert_ne!(
        configuration, before,
        "acceptance configuration mutation must remain effective"
    );
    fs::write(
        path,
        serde_norway::to_string(&configuration).expect("acceptance configuration serializes"),
    )
    .expect("acceptance configuration mutation is written");
}

fn configuration_grant_mut<'a>(
    configuration: &'a mut Value,
    profile: &str,
    requirement: &str,
    purpose: &str,
) -> &'a mut Value {
    let grants = configuration["authorityProfiles"][profile]["grants"]
        .as_array_mut()
        .expect("the authority profile declares grants");
    let matches = grants
        .iter()
        .filter(|grant| grant["requirement"] == requirement && grant["purpose"] == purpose)
        .count();
    assert_eq!(matches, 1, "the governed grant is unique");
    grants
        .iter_mut()
        .find(|grant| grant["requirement"] == requirement && grant["purpose"] == purpose)
        .expect("the governed grant exists")
}

fn configuration_requirement_mut<'a>(configuration: &'a mut Value, handle: &str) -> &'a mut Value {
    let requirements = configuration["requirements"]
        .as_array_mut()
        .expect("the configuration declares requirements");
    let matches = requirements
        .iter()
        .filter(|requirement| requirement["handle"] == handle)
        .count();
    assert_eq!(matches, 1, "the governed requirement is unique");
    requirements
        .iter_mut()
        .find(|requirement| requirement["handle"] == handle)
        .expect("the governed requirement exists")
}

fn regenerate_discovery_description(bundle_root: &Path) {
    let config = crate::config::EvidenceConfig::parse_yaml(
        &fs::read(bundle_root.join("evidence.yaml")).expect("rewritten configuration is readable"),
    )
    .expect("rewritten configuration validates");
    let description = crate::discovery::render(&config)
        .expect("provider description renders")
        .expect("acceptance publication remains configured");
    fs::write(bundle_root.join("catalog.jsonld"), description)
        .expect("provider description is regenerated");
}

fn write_secret(root: &Path, name: &str, value: &str) {
    let path = root.join(name);
    fs::write(&path, value.as_bytes()).expect("synthetic secret is written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .expect("synthetic secret is owner-only");
    }
}

fn copy_tree(source: &Path, target: &Path) {
    for entry in fs::read_dir(source).expect("acceptance fixture is readable") {
        let entry = entry.expect("fixture directory entry is readable");
        let destination = target.join(entry.file_name());
        if entry
            .file_type()
            .expect("fixture file type is readable")
            .is_dir()
        {
            fs::create_dir(&destination).expect("fixture directory is copied");
            copy_tree(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), destination).expect("fixture file is copied");
        }
    }
}

#[cfg(unix)]
fn make_file_read_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    fs::set_permissions(path, fs::Permissions::from_mode(0o444))
        .expect("runtime configuration is immutable");
}

#[cfg(unix)]
fn make_file_writable(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    fs::set_permissions(path, fs::Permissions::from_mode(0o644))
        .expect("runtime configuration becomes writable for mutation test");
}

#[cfg(not(unix))]
fn make_file_read_only(path: &Path) {
    let mut permissions = fs::metadata(path).expect("runtime metadata").permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions).expect("runtime configuration is immutable");
}

#[cfg(not(unix))]
fn make_file_writable(path: &Path) {
    let mut permissions = fs::metadata(path).expect("runtime metadata").permissions();
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions)
        .expect("runtime configuration becomes writable for mutation test");
}

#[cfg(unix)]
fn make_read_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    for entry in fs::read_dir(path).expect("copied bundle is readable") {
        let entry = entry.expect("bundle directory entry is readable");
        let child = entry.path();
        if entry
            .file_type()
            .expect("bundle file type is readable")
            .is_dir()
        {
            make_read_only(&child);
            fs::set_permissions(&child, fs::Permissions::from_mode(0o555))
                .expect("bundle directory is immutable");
        } else {
            fs::set_permissions(&child, fs::Permissions::from_mode(0o444))
                .expect("bundle file is immutable");
        }
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o555)).expect("bundle root is immutable");
}

#[cfg(unix)]
pub(crate) fn make_writable(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .expect("bundle directory becomes writable for mutation test");
    for entry in fs::read_dir(path).expect("captured bundle remains readable") {
        let entry = entry.expect("captured bundle entry remains readable");
        let child = entry.path();
        if entry
            .file_type()
            .expect("captured bundle file type remains readable")
            .is_dir()
        {
            make_writable(&child);
        } else {
            fs::set_permissions(child, fs::Permissions::from_mode(0o644))
                .expect("bundle file becomes writable for mutation test");
        }
    }
}

#[cfg(not(unix))]
fn make_read_only(path: &Path) {
    for entry in fs::read_dir(path).expect("copied bundle is readable") {
        let entry = entry.expect("bundle directory entry is readable");
        let child = entry.path();
        if entry
            .file_type()
            .expect("bundle file type is readable")
            .is_dir()
        {
            make_read_only(&child);
        } else {
            let mut permissions = fs::metadata(&child).expect("bundle metadata").permissions();
            permissions.set_readonly(true);
            fs::set_permissions(child, permissions).expect("bundle file is immutable");
        }
    }
}

#[cfg(not(unix))]
fn make_writable(path: &Path) {
    for entry in fs::read_dir(path).expect("captured bundle remains readable") {
        let entry = entry.expect("captured bundle entry remains readable");
        let child = entry.path();
        if entry
            .file_type()
            .expect("captured bundle file type remains readable")
            .is_dir()
        {
            make_writable(&child);
        } else {
            let mut permissions = fs::metadata(&child)
                .expect("captured bundle metadata remains readable")
                .permissions();
            permissions.set_readonly(false);
            fs::set_permissions(child, permissions)
                .expect("bundle file becomes writable for mutation test");
        }
    }
}

// Concurrency and throughput harness.

/// Simultaneous virtual clients. Held below the fixture listener's 64 admitted
/// request slots so admission queueing never reads as a throughput limit.
const LOAD_CONCURRENCY: usize = 32;

/// Requests issued by one measured soak window.
const SOAK_REQUESTS: usize = 512;

/// Direct source calls used to establish the mock-source floor.
const SOURCE_PROBE_REQUESTS: usize = 256;

/// Appends used to measure the audit sink ceiling on the same filesystem.
const AUDIT_PROBE_APPENDS: usize = 200;

/// Probe ceiling. The probe writes a small fraction of this.
const AUDIT_PROBE_MAXIMUM_BYTES: u64 = 64 * 1024 * 1024;

/// The acceptance runtime behind a real TCP listener, driven by real HTTP
/// clients. Load is applied over sockets rather than through an in-process
/// router so admission, the detached evaluation task, and connection handling
/// are all measured.
struct LoadFixture {
    _temporary: TempDir,
    _source: MockServer,
    source_origin: String,
    audit_path: PathBuf,
    probe_directory: PathBuf,
    address: std::net::SocketAddr,
    client: reqwest::Client,
    shutdown: tokio::sync::oneshot::Sender<()>,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
    runtime: Arc<EvidenceRuntime>,
}

/// One measured load window.
struct LoadOutcomes {
    statuses: Vec<u16>,
    latencies: Vec<Duration>,
    elapsed: Duration,
}

impl LoadOutcomes {
    fn released(&self) -> usize {
        self.statuses
            .iter()
            .filter(|status| **status == 200)
            .count()
    }

    fn status_counts(&self) -> BTreeMap<u16, usize> {
        let mut counts = BTreeMap::new();
        for status in &self.statuses {
            *counts.entry(*status).or_insert(0_usize) += 1;
        }
        counts
    }

    /// Nearest-rank p50, p95, and p99 over the whole window.
    fn latency_percentiles(&self) -> (Duration, Duration, Duration) {
        if self.latencies.is_empty() {
            return (Duration::ZERO, Duration::ZERO, Duration::ZERO);
        }
        let mut sorted = self.latencies.clone();
        sorted.sort_unstable();
        let at = |fraction: f64| {
            let rank = (fraction * sorted.len() as f64).ceil() as usize;
            sorted[rank.clamp(1, sorted.len()) - 1]
        };
        (at(0.50), at(0.95), at(0.99))
    }
}

impl LoadFixture {
    async fn start() -> Self {
        let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
        mount_unmetered_adult_source(&prepared.server).await;
        let runtime = Arc::new(
            EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
                .await
                .expect("the load fixture runtime initializes"),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the load listener binds");
        let address = listener
            .local_addr()
            .expect("the load listener has an address");
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
        let serving = tokio::spawn({
            let runtime = Arc::clone(&runtime);
            async move {
                serve_listener_for_test(runtime, listener, async move {
                    let _ = shutdown_rx.await;
                })
                .await
            }
        });

        let client = registry_platform_httputil::reqwest_client_builder()
            .pool_max_idle_per_host(LOAD_CONCURRENCY)
            .timeout(Duration::from_secs(30))
            .build()
            .expect("the load client builds");

        Self {
            source_origin: prepared.server.uri(),
            probe_directory: prepared
                .audit_path
                .parent()
                .expect("the audit path has a parent")
                .to_path_buf(),
            audit_path: prepared.audit_path,
            _temporary: prepared.temporary,
            _source: prepared.server,
            address,
            client,
            shutdown,
            serving,
            runtime,
        }
    }

    /// Issue `total` adult-status requests across `concurrency` clients.
    ///
    /// Each request carries its own principal so the per-principal token bucket
    /// never becomes the thing under measurement. Tokens are signed up front,
    /// outside the timed window.
    async fn run(&self, total: usize, concurrency: usize) -> LoadOutcomes {
        let tokens: Arc<Vec<String>> = Arc::new(
            (0..total)
                .map(|index| access_token_for(&format!("load-principal-{index:06}"), None))
                .collect(),
        );
        let body =
            Arc::new(serde_json::to_vec(&adult_request()).expect("the load request serializes"));
        let endpoint = Arc::new(format!("http://{}/v1/evidence", self.address));

        let started = Instant::now();
        let mut workers = Vec::with_capacity(concurrency);
        for worker in 0..concurrency {
            let client = self.client.clone();
            let tokens = Arc::clone(&tokens);
            let body = Arc::clone(&body);
            let endpoint = Arc::clone(&endpoint);
            workers.push(tokio::spawn(async move {
                let mut results = Vec::new();
                let mut index = worker;
                while index < tokens.len() {
                    let attempt = Instant::now();
                    let response = client
                        .post(endpoint.as_str())
                        .header("authorization", format!("Bearer {}", tokens[index]))
                        .header("content-type", "application/json")
                        .body(body.as_ref().clone())
                        .send()
                        .await
                        .expect("the load request completes");
                    let status = response.status().as_u16();
                    // Drain the body so the connection returns to the pool.
                    let _ = response
                        .bytes()
                        .await
                        .expect("the load response body reads");
                    results.push((status, attempt.elapsed()));
                    index += concurrency;
                }
                results
            }));
        }

        let mut statuses = Vec::with_capacity(total);
        let mut latencies = Vec::with_capacity(total);
        for worker in workers {
            for (status, latency) in worker.await.expect("a load worker completes") {
                statuses.push(status);
                latencies.push(latency);
            }
        }
        LoadOutcomes {
            statuses,
            latencies,
            elapsed: started.elapsed(),
        }
    }

    /// Call the mock source directly to establish the harness floor: no result
    /// above this rate is attributable to Evidence.
    async fn measure_source_rate(&self, requests: usize) -> f64 {
        let endpoint = Arc::new(format!("{}/v1/facts", self.source_origin));
        let started = Instant::now();
        let mut workers = Vec::with_capacity(LOAD_CONCURRENCY);
        for worker in 0..LOAD_CONCURRENCY {
            let client = self.client.clone();
            let endpoint = Arc::clone(&endpoint);
            workers.push(tokio::spawn(async move {
                let mut index = worker;
                while index < requests {
                    let response = client
                        .post(endpoint.as_str())
                        .header("accept", "application/json")
                        .header("authorization", format!("Bearer {BEARER}"))
                        .json(&adult_source_request())
                        .send()
                        .await
                        .expect("the source probe request completes");
                    let _ = response.bytes().await.expect("the source probe body reads");
                    index += LOAD_CONCURRENCY;
                }
            }));
        }
        for worker in workers {
            worker.await.expect("a source probe worker completes");
        }
        requests as f64 / started.elapsed().as_secs_f64()
    }

    /// Append through a real file writer on the same filesystem as the
    /// runtime's own audit file. Each append here waits for its own durable
    /// write before the next starts, so this is the sequential floor: the
    /// runtime's concurrent appends share durable writes and can exceed it.
    async fn measure_audit_append_rate(&self, appends: usize) -> f64 {
        let path = self.probe_directory.join("audit-throughput-probe.jsonl");
        let destination = FileDestination::new(&path)
            .and_then(|file| file.with_rotate_bytes(AUDIT_PROBE_MAXIMUM_BYTES))
            .expect("the audit throughput probe destination is valid");
        let log = EvidenceAuditLog::initialize(
            AuditDestination::File(destination),
            b"audit-hash-secret-canary-32-bytes-minimum".to_vec(),
            1,
            registry_platform_config::Posture::Production,
        )
        .await
        .expect("the audit throughput probe initializes");

        let started = Instant::now();
        for index in 0..appends {
            log.append(audit_probe_event(index))
                .await
                .expect("the audit throughput probe appends");
        }
        appends as f64 / started.elapsed().as_secs_f64()
    }

    /// Stop the listener, drain detached evaluations, and return the audit file.
    async fn shutdown(self) -> String {
        let _ = self.shutdown.send(());
        self.serving
            .await
            .expect("the load listener task completes")
            .expect("the load listener shuts down cleanly");
        drop(self.runtime);
        fs::read_to_string(&self.audit_path).expect("the load audit file is readable")
    }
}

/// The adult source mock without a call-count expectation, so one mount serves
/// a whole load window.
async fn mount_unmetered_adult_source(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .and(header("accept", "application/json"))
        .and(header("authorization", format!("Bearer {BEARER}").as_str()))
        .and(body_json(adult_source_request()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "date_of_birth": "2000-01-01"
        })))
        .mount(server)
        .await;
}

fn adult_source_request() -> Value {
    json!({
        "lookup": {
            "given_name": "Amina",
            "family_name": "Diallo",
            "birth_date": "2000-01-01"
        },
        "fields": ["date_of_birth"],
        "limit": 2
    })
}

/// A valid access-attempt event shaped like the ones the runtime writes, so the
/// probe measures the real serialization and fsync path.
fn audit_probe_event(index: usize) -> EvidenceAuditEvent {
    let mut event = EvidenceAuditEvent::new(
        AssuranceProfile::EvidenceGrade,
        format!("audit-throughput-probe-{index:012}"),
        AuditPhase::AccessAttempt,
        "urn:example:fixture:requirement:adult-status:v1".to_owned(),
        "audit-throughput-probe".to_owned(),
        "fixture-eligibility".to_owned(),
        "hmac-sha256:v1:audit-throughput-probe-requester".to_owned(),
        AuditAuthority {
            kind: AuditAuthorityKind::Statutory,
            grant_pseudonym: None,
            approver_pseudonym: None,
        },
        vec![AuditSubject {
            role: "subject".to_owned(),
            selector_profile: "person-demographics-v1".to_owned(),
            selector_bundle_pseudonym: None,
        }],
        ResponseProtection::Signed,
        AuditDecision::Authorized,
        0,
    );
    event.execution_bounds = Some(crate::audit::EvidenceExecutionBounds {
        maximum_data_operations: 5,
        deadline_milliseconds: 30_000,
        maximum_response_bytes: 1_048_576,
    });
    event
}

/// Check that every audit line is a `registry.evidence.audit/v3` entry whose
/// envelope phase and correlation agree with its record, that entry
/// identifiers are unique, and that each operation has exactly one `request`
/// entry and one `response` entry. Returns the number of entries.
fn assert_paired_audit_entries(audit: &str) -> usize {
    let mut phases: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut entry_ids = BTreeSet::new();
    let mut entries = 0;
    for line in audit.lines().filter(|line| !line.trim().is_empty()) {
        let entry: Value = serde_json::from_str(line).expect("an audit line is JSON");
        assert_eq!(entry["schema"], json!("registry.evidence.audit/v3"));
        let record = &entry["record"];
        let correlation = entry["correlation"]
            .as_str()
            .expect("the correlation is text");
        assert_eq!(
            record["operation"],
            json!(correlation),
            "the correlation is the record's operation"
        );
        assert!(
            entry_ids.insert(
                entry["eventId"]
                    .as_str()
                    .expect("the entry identifier is text")
                    .to_owned()
            ),
            "entry identifiers are unique"
        );
        let counts = phases.entry(correlation.to_owned()).or_default();
        match (entry["phase"].as_str(), record["phase"].as_str()) {
            (Some("request"), Some("access-attempt")) => counts.0 += 1,
            (Some("response"), Some("disclosure-release")) => counts.1 += 1,
            other => panic!("unexpected entry and record phases {other:?}"),
        }
        entries += 1;
    }
    assert!(
        phases.values().all(|counts| *counts == (1, 1)),
        "every operation has exactly one request and one response entry"
    );
    entries
}

/// Distinct evidence identities across every disclosure-release record.
fn released_evidence_ids(audit: &str) -> BTreeSet<String> {
    audit
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("an audit line is JSON"))
        .filter_map(|envelope| {
            envelope
                .get("record")?
                .get("evidenceId")?
                .as_str()
                .map(str::to_owned)
        })
        .collect()
}

// Sustained end-to-end throughput measurement.

/// Requests offered simultaneously by the sustained driver.
///
/// Two durable audit appends sit on every request's critical path, and the
/// audit sink commits in groups: appends that arrive while a durable write is
/// in flight join the next batch instead of each paying an `fsync`. Its rate
/// therefore rises with the number of concurrent appenders and collapses
/// toward one `fsync` per append when only a few are in flight, so the offered
/// concurrency has to keep batches full. 128 also leaves Little's law room:
/// sustaining 1000 requests per second needs roughly `1000 * latency_seconds`
/// requests in flight, so 128 covers per-request latencies up to about 128 ms.
const SUSTAINED_CONCURRENCY: usize = 128;

/// The measured window. Ten seconds is long enough for group-commit batching,
/// connection reuse, and the verifier and source caches to reach steady state,
/// and short enough that the check stays runnable on demand rather than
/// becoming a nightly job.
const SUSTAINED_WINDOW: Duration = Duration::from_secs(10);

/// An unmeasured window that absorbs first-request script compilation, lazy
/// initialization, connection establishment, and audit file growth.
const SUSTAINED_WARMUP: Duration = Duration::from_secs(3);

/// The end-to-end rate this check exists to prove, in requests per second.
const SUSTAINED_TARGET_RPS: f64 = 1000.0;

/// How far the constant source's own ceiling must sit above the Evidence
/// result before the run is read as a measurement of Evidence.
///
/// A source held at a fraction `f` of its own ceiling contributes about `f` of
/// the saturation, so a factor of five keeps the source below 20 percent
/// utilization while the service under test is at 100 percent. Below this
/// factor the harness is close enough to the result to be part of what was
/// measured, and the run is reported as inconclusive rather than as a pass or
/// a failure.
const SUSTAINED_SOURCE_HEADROOM: f64 = 5.0;

/// The one constant body the sustained source returns. It satisfies the
/// projection and fact schema the acceptance bundle declares for that source.
const CONSTANT_SOURCE_BODY: &str = r#"{"total":1,"date_of_birth":"2000-01-01"}"#;

/// The ceilings the sustained fixture runs under.
///
/// Each lifted value is a production-meaningful default that would otherwise
/// become the thing measured, not a recommended deployment posture:
///
/// - `requestsPerPrincipalPerMinute: 60` with `burstPerPrincipal: 10` is one
///   request per second per principal, so an unlifted run measures the rate
///   limiter returning `evidence.rate-limited`.
/// - `maximumConcurrentRequests: 64` admits fewer requests than this driver
///   offers, so an unlifted run measures admission queueing.
/// - `rotateBytes: 10485760` rotates the audit file several times inside a
///   measured window, so an unlifted run measures file rotation.
///
/// Deployments should keep the tracked defaults and tune from real traffic.
fn sustained_ceilings() -> FixtureCeilings {
    FixtureCeilings {
        maximum_concurrent_requests: 512,
        audit_rotate_bytes: 1_073_741_824,
        requests_per_principal_per_minute: 1_000_000,
        burst_per_principal: 100_000,
    }
}

/// The upstream source used for sustained measurement: one `axum` handler
/// returning a constant JSON body over a real socket.
///
/// A matching mock server puts request matching, shared-state locking, and
/// per-call allocation on the measured path, and a rate measured through one
/// describes the harness rather than Evidence. This handler matches nothing,
/// locks nothing, and allocates only its response.
struct ConstantSource {
    origin: String,
    shutdown: tokio::sync::oneshot::Sender<()>,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
}

async fn start_constant_source() -> ConstantSource {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the constant source listener binds");
    let address = listener
        .local_addr()
        .expect("the constant source listener has an address");
    let router = axum::Router::new().route(
        "/v1/facts",
        axum::routing::post(|| async {
            // Built explicitly so the response carries exactly one
            // `Content-Type`, which is what the source client requires.
            axum::response::Response::builder()
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(CONSTANT_SOURCE_BODY))
                .expect("the constant source response builds")
        }),
    );
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    let serving = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });
    ConstantSource {
        origin: format!("http://{address}"),
        shutdown,
        serving,
    }
}

/// One flat-out window against one endpoint. Every attempt lands in exactly
/// one of `statuses` or `transport_failures`, so nothing is dropped.
#[derive(Default)]
struct SustainedOutcome {
    statuses: BTreeMap<u16, usize>,
    latencies: Vec<Duration>,
    transport_failures: Vec<String>,
    elapsed: Duration,
}

impl SustainedOutcome {
    fn attempted(&self) -> usize {
        self.latencies.len() + self.transport_failures.len()
    }

    fn released(&self) -> usize {
        self.statuses.get(&200).copied().unwrap_or_default()
    }

    /// Attempts that did not return 200, including transport failures.
    fn unexpected(&self) -> usize {
        self.attempted() - self.released()
    }

    fn rate(&self) -> f64 {
        if self.elapsed.is_zero() {
            return 0.0;
        }
        self.released() as f64 / self.elapsed.as_secs_f64()
    }

    /// Nearest-rank p50, p95, and p99 over the whole window.
    fn latency_percentiles(&self) -> (Duration, Duration, Duration) {
        if self.latencies.is_empty() {
            return (Duration::ZERO, Duration::ZERO, Duration::ZERO);
        }
        let mut sorted = self.latencies.clone();
        sorted.sort_unstable();
        let at = |fraction: f64| {
            let rank = (fraction * sorted.len() as f64).ceil() as usize;
            sorted[rank.clamp(1, sorted.len()) - 1]
        };
        (at(0.50), at(0.95), at(0.99))
    }

    /// A short, operator-readable account of everything that was not a 200.
    fn failure_summary(&self) -> String {
        let statuses: Vec<String> = self
            .statuses
            .iter()
            .filter(|(status, _)| **status != 200)
            .map(|(status, count)| format!("{status} x{count}"))
            .collect();
        let mut summary = if statuses.is_empty() {
            "no non-2xx statuses".to_owned()
        } else {
            statuses.join(", ")
        };
        if let Some(first) = self.transport_failures.first() {
            summary.push_str(&format!(
                "; {} transport failures, first: {first}",
                self.transport_failures.len()
            ));
        }
        summary
    }
}

/// Issue requests flat out for `window` across `SUSTAINED_CONCURRENCY` closed
/// loop workers. Worker `n` presents `authorizations[n]`, so the caller decides
/// whether load spreads across principals or concentrates on one.
///
/// Both the service and the constant source are driven through this function
/// with the same client, worker count, header set, and window, so the two
/// reported rates are comparable.
async fn drive_flat_out(
    client: &reqwest::Client,
    endpoint: &str,
    body: &bytes::Bytes,
    authorizations: &[String],
    window: Duration,
) -> SustainedOutcome {
    assert_eq!(
        authorizations.len(),
        SUSTAINED_CONCURRENCY,
        "one authorization per worker"
    );
    let endpoint = Arc::new(endpoint.to_owned());
    let started = Instant::now();
    let deadline = started + window;
    let mut workers = Vec::with_capacity(SUSTAINED_CONCURRENCY);
    for authorization in authorizations {
        let client = client.clone();
        let endpoint = Arc::clone(&endpoint);
        let body = body.clone();
        let authorization = authorization.clone();
        workers.push(tokio::spawn(async move {
            let mut attempts: Vec<Result<(u16, Duration), String>> = Vec::new();
            while Instant::now() < deadline {
                let issued = Instant::now();
                let sent = client
                    .post(endpoint.as_str())
                    .header("authorization", authorization.as_str())
                    .header("content-type", "application/json")
                    .body(body.clone())
                    .send()
                    .await;
                attempts.push(match sent {
                    // Draining the body returns the connection to the pool. A
                    // body that fails to arrive is a failed request, not a
                    // successful one with a footnote.
                    Ok(response) => {
                        let status = response.status().as_u16();
                        match response.bytes().await {
                            Ok(_) => Ok((status, issued.elapsed())),
                            Err(error) => Err(error.to_string()),
                        }
                    }
                    Err(error) => Err(error.to_string()),
                });
            }
            attempts
        }));
    }

    let mut outcome = SustainedOutcome::default();
    for worker in workers {
        for attempt in worker.await.expect("a sustained load worker completes") {
            match attempt {
                Ok((status, latency)) => {
                    *outcome.statuses.entry(status).or_default() += 1;
                    outcome.latencies.push(latency);
                }
                Err(failure) => outcome.transport_failures.push(failure),
            }
        }
    }
    outcome.elapsed = started.elapsed();
    outcome
}

/// The acceptance runtime behind a real TCP listener, with a constant
/// in-process upstream source, driven by a real HTTP client over sockets.
struct SustainedFixture {
    _temporary: TempDir,
    source: ConstantSource,
    address: std::net::SocketAddr,
    client: reqwest::Client,
    /// One access token per worker, signed once outside every measured window.
    authorizations: Vec<String>,
    shutdown: tokio::sync::oneshot::Sender<()>,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
    runtime: Arc<EvidenceRuntime>,
    audit_path: PathBuf,
}

impl SustainedFixture {
    async fn start() -> Self {
        let source = start_constant_source().await;
        let prepared = prepare_fixture(
            "subject-binding-secret-canary-32-bytes-minimum",
            &source.origin,
            &sustained_ceilings(),
        );
        let runtime = Arc::new(
            EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
                .await
                .expect("the sustained load runtime initializes"),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the sustained load listener binds");
        let address = listener
            .local_addr()
            .expect("the sustained load listener has an address");
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
        let serving = tokio::spawn({
            let runtime = Arc::clone(&runtime);
            async move {
                serve_listener_for_test(runtime, listener, async move {
                    let _ = shutdown_rx.await;
                })
                .await
            }
        });

        let client = registry_platform_httputil::reqwest_client_builder()
            .pool_max_idle_per_host(SUSTAINED_CONCURRENCY)
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("the sustained load client builds");

        // One principal per worker keeps the rate limiter's tracked key set
        // small and its per-check pruning cheap, so neither the token bucket
        // nor its map becomes the thing measured.
        let authorizations = (0..SUSTAINED_CONCURRENCY)
            .map(|worker| {
                format!(
                    "Bearer {}",
                    access_token_for(&format!("sustained-principal-{worker:04}"), None)
                )
            })
            .collect();

        Self {
            _temporary: prepared.temporary,
            source,
            address,
            client,
            authorizations,
            shutdown,
            serving,
            runtime,
            audit_path: prepared.audit_path,
        }
    }

    /// Drive the whole Evidence request path for `window`.
    async fn drive_service(&self, window: Duration) -> SustainedOutcome {
        let body = bytes::Bytes::from(
            serde_json::to_vec(&adult_request()).expect("the sustained request serializes"),
        );
        drive_flat_out(
            &self.client,
            &format!("http://{}/v1/evidence", self.address),
            &body,
            &self.authorizations,
            window,
        )
        .await
    }

    /// Drive the constant source directly to establish the harness ceiling the
    /// Evidence result has to sit well below.
    ///
    /// The probe opens its own connections and gets no warm-up, so it
    /// understates the source. That is the safe direction: it can only shrink
    /// the reported headroom, never inflate it.
    async fn drive_source(&self, window: Duration) -> SustainedOutcome {
        let body = bytes::Bytes::from(
            serde_json::to_vec(&adult_source_request()).expect("the probe body serializes"),
        );
        drive_flat_out(
            &self.client,
            &format!("{}/v1/facts", self.source.origin),
            &body,
            &self.authorizations,
            window,
        )
        .await
    }

    /// Stop the listener and the source, drain detached evaluations, and return
    /// the durable audit file.
    async fn shutdown(self) -> String {
        let _ = self.shutdown.send(());
        self.serving
            .await
            .expect("the sustained listener task completes")
            .expect("the sustained listener shuts down cleanly");
        let _ = self.source.shutdown.send(());
        self.source
            .serving
            .await
            .expect("the constant source task completes")
            .expect("the constant source shuts down cleanly");
        drop(self.runtime);
        fs::read_to_string(&self.audit_path).expect("the sustained audit file is readable")
    }
}

/// Sustain 1000 end-to-end requests per second through the whole request path.
///
/// Every measured request runs token verification, rate limiting, Rhai request
/// preparation, one outbound source call, Rhai extraction, evidence
/// construction, ES256 signing, and two durable audit appends, over real
/// sockets against the real router. At 1000 requests per second that is 2000
/// audit appends per second.
///
/// The upstream source is a constant in-process handler whose own ceiling is
/// measured in the same run, under the same client, worker count, header set,
/// and window shape. When that ceiling is not at least
/// `SUSTAINED_SOURCE_HEADROOM` times the Evidence result, the harness is part
/// of what was measured and the run is reported as inconclusive rather than as
/// a pass or a failure.
///
/// The target holds with and without `--release`; the recorded figures in
/// `products/evidence/OPERATOR-CONTRACT.md` come from the optimized build.
///
/// ```text
/// cargo test --release -p registry-evidence --lib -- --ignored --nocapture sustained_load_holds_one_thousand_requests_per_second
/// ```
#[tokio::test(flavor = "multi_thread")]
#[ignore = "opt-in sustained throughput target; host-specific and long running"]
async fn sustained_load_holds_one_thousand_requests_per_second() {
    let fixture = SustainedFixture::start().await;

    let warmup = fixture.drive_service(SUSTAINED_WARMUP).await;
    assert_eq!(
        warmup.unexpected(),
        0,
        "warm-up must already be clean; observed {}",
        warmup.failure_summary()
    );

    let measured = fixture.drive_service(SUSTAINED_WINDOW).await;
    let source = fixture.drive_source(SUSTAINED_WINDOW).await;

    let rate = measured.rate();
    let source_rate = source.rate();
    let headroom = if rate > 0.0 { source_rate / rate } else { 0.0 };
    let percentiles = measured.latency_percentiles();
    println!(
        "\n=== Evidence sustained throughput ===\n\
         host                  : {} logical cores\n\
         offered concurrency   : {SUSTAINED_CONCURRENCY} in flight, {} principals\n\
         measured window       : {:.1}s after a {:.1}s warm-up\n\
         \n\
         requests released     : {} in {:.2}s\n\
         achieved rate         : {rate:.0} rps ({:.0} audit appends/s)\n\
         target                : {SUSTAINED_TARGET_RPS:.0} rps\n\
         non-2xx and failures  : {} ({})\n\
         \n\
         latency p50           : {:.2} ms\n\
         latency p95           : {:.2} ms\n\
         latency p99           : {:.2} ms\n\
         \n\
         constant source rate  : {source_rate:.0} rps standalone, {} non-2xx and failures\n\
         source headroom       : {headroom:.1}x over Evidence (validity floor {SUSTAINED_SOURCE_HEADROOM:.1}x)\n\
         =====================================\n",
        std::thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get),
        SUSTAINED_CONCURRENCY,
        SUSTAINED_WINDOW.as_secs_f64(),
        SUSTAINED_WARMUP.as_secs_f64(),
        measured.released(),
        measured.elapsed.as_secs_f64(),
        rate * 2.0,
        measured.unexpected(),
        measured.failure_summary(),
        percentiles.0.as_secs_f64() * 1000.0,
        percentiles.1.as_secs_f64() * 1000.0,
        percentiles.2.as_secs_f64() * 1000.0,
        source.unexpected(),
    );

    assert_eq!(
        measured.unexpected(),
        0,
        "sustained load must not shed requests; observed {}",
        measured.failure_summary()
    );
    assert_eq!(
        source.unexpected(),
        0,
        "the constant source probe must not shed requests; observed {}",
        source.failure_summary()
    );
    assert!(
        headroom >= SUSTAINED_SOURCE_HEADROOM,
        "INCONCLUSIVE: the constant source sustained {source_rate:.0} rps against Evidence at \
         {rate:.0} rps, only {headroom:.1}x. Below {SUSTAINED_SOURCE_HEADROOM:.1}x the harness is \
         part of what was measured, so this run is neither a pass nor a failure"
    );
    assert!(
        rate >= SUSTAINED_TARGET_RPS,
        "sustained {rate:.0} rps, below the {SUSTAINED_TARGET_RPS:.0} rps target"
    );

    // Both audit appends are on the request's critical path, so a released
    // assertion that skipped one would be a silently cheaper request.
    let released = warmup.released() + measured.released();
    let audit = fixture.shutdown().await;
    assert_eq!(
        audit.matches("\"phase\":\"access-attempt\"").count(),
        released,
        "one access-attempt record per released assertion"
    );
    assert_eq!(
        audit.matches("\"phase\":\"disclosure-release\"").count(),
        released,
        "one disclosure-release record per released assertion"
    );
}

/// Each Transit startup refusal reaches the operator as its own sentence, and
/// the two version faults name the Transit field the operator has to compare
/// the runtime `keyVersion` against. None carries a path or provider response.
#[test]
fn signing_initialization_faults_name_distinct_causes() {
    use crate::runtime::SigningInitializationFault;
    use registry_platform_crypto::TransitInitializationError;

    let faults = [
        SigningInitializationFault::LocalKey,
        SigningInitializationFault::TransitConfiguration,
        SigningInitializationFault::GovernedKey,
        SigningInitializationFault::SelfTest,
        SigningInitializationFault::KeySet,
        SigningInitializationFault::CertificateChain,
        SigningInitializationFault::CertificateKey,
        SigningInitializationFault::CertificateNotValid,
        SigningInitializationFault::CertificateChainTooLong,
        SigningInitializationFault::Transit(TransitInitializationError::Client),
        SigningInitializationFault::Transit(TransitInitializationError::Unavailable),
        SigningInitializationFault::Transit(TransitInitializationError::Refused),
        SigningInitializationFault::Transit(TransitInitializationError::ProviderFailed),
        SigningInitializationFault::Transit(TransitInitializationError::InvalidResponse),
        SigningInitializationFault::Transit(TransitInitializationError::Custody),
        SigningInitializationFault::Transit(TransitInitializationError::KeyVersionNotCreated),
        SigningInitializationFault::Transit(TransitInitializationError::KeyVersionRetired),
        SigningInitializationFault::Transit(TransitInitializationError::PublicKeyMismatch),
        SigningInitializationFault::Transit(TransitInitializationError::SelfTest),
    ];
    let causes = faults
        .iter()
        .map(|fault| fault.cause())
        .collect::<BTreeSet<_>>();
    assert_eq!(causes.len(), faults.len(), "two faults share one cause");
    // A provider-side failure is not a policy problem, so its cause must not
    // send the operator to the token policy.
    assert!(
        !SigningInitializationFault::Transit(TransitInitializationError::ProviderFailed)
            .cause()
            .contains("policy")
    );
    assert!(
        SigningInitializationFault::Transit(TransitInitializationError::KeyVersionRetired)
            .cause()
            .contains("min_encryption_version")
    );
    assert!(
        SigningInitializationFault::Transit(TransitInitializationError::KeyVersionNotCreated)
            .cause()
            .contains("latest_version")
    );
    assert_eq!(
        RuntimeInitializationError::Signing(SigningInitializationFault::Transit(
            TransitInitializationError::Unavailable
        ))
        .to_string(),
        "the Evidence signing boundary could not initialize: the Transit provider did not \
         answer on the configured Unix socket (missing socket, refused connection, or timeout)"
    );
}

#[tokio::test]
async fn search_then_fetch_fetch_no_match_is_a_dependency_failure() {
    let server = MockServer::start().await;
    let source_origin = server.uri();
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source_origin,
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::SearchThenFetch,
        |_| {},
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("search-then-fetch runtime initializes");
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "record_id": "record-001"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/records/record-001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"lookup": "no-match"})))
        .expect(1)
        .mount(&server)
        .await;

    let error = runtime
        .evaluate(
            "operation-unresolved-fetch",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect_err("an absent fetched record is a route dependency failure");
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    assert_eq!(
        server
            .received_requests()
            .await
            .expect("request journal is available")
            .len(),
        2
    );
    let audit = fs::read_to_string(&prepared.audit_path).expect("audit is readable");
    assert!(audit.contains("\"decision\":\"dependency-failure\""));
    assert!(!audit.contains("\"phase\":\"disclosure-release\""));
    assert!(!audit.contains("record-001"));
}

#[tokio::test]
async fn metrics_include_build_source_and_signer_observations() {
    let fixture = acceptance_runtime().await;
    let (_, metrics) = build_app_with_metrics(Arc::clone(&fixture.runtime));
    mount_adult_source_expecting(&fixture.server, 1).await;
    fixture
        .runtime
        .evaluate(
            "metrics-canary-operation",
            &access_token(None),
            &adult_request(),
        )
        .await
        .expect("the source and signer succeed");
    let exposition = TestServer::new(metrics_app(
        metrics,
        registry_platform_config::Posture::Development,
    ));
    let body = exposition.get("/metrics").await.text();
    assert!(body.contains("evidence_build_info{"));
    assert!(body.contains(&format!(
        "bundle=\"{}\"",
        fixture.runtime.bundle().package_digest()
    )));
    assert!(body.contains(&format!(
        "authority=\"{}\"",
        fixture
            .runtime
            .bundle()
            .authority_revision()
            .unwrap_or("package")
    )));
    assert!(body.contains(concat!("version=\"", env!("CARGO_PKG_VERSION"), "\"")));
    assert!(body.contains("evidence_source_requests_total{"));
    assert!(body.contains("evidence_source_request_duration_seconds_count{"));
    assert!(body.contains("evidence_signer_requests_total{"));
    assert!(body.contains("evidence_signer_request_duration_seconds_count{"));
    assert!(!body.contains("metrics-canary-operation"));
    for canary in privacy_canaries() {
        assert!(!body.contains(canary), "metrics disclosed {canary}");
    }
}

#[tokio::test]
async fn uuid_selector_refuses_malformed_values_before_source_access() {
    let server = MockServer::start().await;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::Base,
        |root| {
            let path = root.join("evidence.yaml");
            let mut configuration = fs::read_to_string(&path).unwrap();
            replace_exact(
                &mut configuration,
                "      family_name:\n        type: string\n        minimumBytes: 1\n        maximumBytes: 200",
                "      family_name:\n        type: uuid",
                1,
            );
            fs::write(path, configuration).unwrap();
        },
    );
    let runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("UUID selector initializes");
    for value in [
        "zzzzzzzz-1234-1234-1234-123456789abc",
        "12345678_1234-1234-1234-123456789abc",
        "12345678123412341234123456789abc",
        "12345678-1234-1234-1234-123456789ABC",
    ] {
        let request = adult_request_with_family_name(value);
        assert_eq!(
            runtime
                .evaluate("operation-uuid-invalid", &access_token(None), &request)
                .await
                .unwrap_err()
                .problem(),
            ProblemCode::InvalidSelector
        );
        assert_eq!(
            runtime
                .evaluate_request_batch(
                    "operation-uuid-invalid-batch",
                    &access_token(None),
                    &request_batch_from_request(&request, 1)
                )
                .await
                .unwrap_err()
                .problem(),
            ProblemCode::InvalidSelector
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
    assert!(fs::read_to_string(&prepared.audit_path).unwrap().is_empty());
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"total":1,"date_of_birth":"2000-01-01"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    runtime
        .evaluate(
            "operation-uuid-valid",
            &access_token(None),
            &adult_request_with_family_name("12345678-1234-1234-1234-123456789abc"),
        )
        .await
        .expect("a canonical UUID reaches the source and returns signed evidence");
}

#[tokio::test]
async fn search_then_fetch_preserves_route_failure_classes_in_single_and_batch_requests() {
    for (outcome, unavailable) in [
        ("search-unresolved", true),
        ("search-ambiguous", true),
        ("fetch-no-match", false),
        ("fetch-unresolved", false),
        ("fetch-malformed", false),
        ("transport", false),
    ] {
        let server = MockServer::start().await;
        let origin = server.uri();
        let prepared = prepare_fixture_with_pack_variant(
            "subject-binding-secret-canary-32-bytes-minimum",
            &origin,
            &FixtureCeilings::deployment_defaults(),
            AcceptancePackVariant::SearchThenFetch,
            |_| {},
        );
        let runtime =
            EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
                .await
                .unwrap();
        let search_response = match outcome {
            "search-unresolved" => ResponseTemplate::new(200).set_body_json(json!({
                "lookup": "unresolved",
                "trace": "route-failure-trace-canary"
            })),
            "search-ambiguous" => ResponseTemplate::new(200).set_body_json(json!({"total": 2})),
            _ => ResponseTemplate::new(200)
                .set_body_json(json!({"total":1,"record_id":"record-001"})),
        };
        Mock::given(method("POST"))
            .and(path("/v1/search"))
            .respond_with(search_response)
            .expect(2)
            .mount(&server)
            .await;
        let response = match outcome {
            "fetch-no-match" => {
                ResponseTemplate::new(200).set_body_json(json!({"lookup": "no-match"}))
            }
            "fetch-unresolved" => ResponseTemplate::new(200).set_body_json(json!({
                "lookup": "unresolved",
                "trace": "route-failure-trace-canary"
            })),
            "fetch-malformed" => ResponseTemplate::new(200).set_body_json(json!({})),
            "transport" => ResponseTemplate::new(500),
            _ => ResponseTemplate::new(200).set_body_json(json!({"date_of_birth":"2000-01-01"})),
        };
        Mock::given(method("GET"))
            .and(path("/v1/records/record-001"))
            .respond_with(response)
            .expect(if unavailable { 0 } else { 2 })
            .mount(&server)
            .await;
        let error = runtime
            .evaluate(
                "operation-fetch-policy-single",
                &access_token(None),
                &adult_request(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.problem(),
            if unavailable {
                ProblemCode::EvidenceNotAvailable
            } else {
                ProblemCode::DependencyUnavailable
            },
            "{outcome}"
        );
        let audit = fs::read_to_string(&prepared.audit_path).unwrap();
        assert!(!audit.contains("\"phase\":\"disclosure-release\""));
        if unavailable {
            let expected_decision = match outcome {
                "search-unresolved" => "unresolved",
                "search-ambiguous" => "ambiguous",
                _ => unreachable!("only reviewed search outcomes are unavailable"),
            };
            assert!(
                audit.contains(&format!("\"decision\":\"{expected_decision}\"")),
                "{outcome} retains its distinct reviewed decision"
            );
        }
        let metrics = crate::observability::Metrics::new(
            runtime.rate_limiter(),
            runtime.source_diagnostics(),
        )
        .render();
        assert!(
            !metrics.contains("evidence_signer_requests_total{"),
            "no absent or failed fetch may issue an assertion"
        );
        let batch = runtime
            .evaluate_request_batch(
                "operation-fetch-policy-batch",
                &access_token(None),
                &request_batch_from_request(&adult_request(), 1),
            )
            .await;
        if unavailable {
            let result: EvidenceRequestBatchResponse =
                serde_json::from_slice(batch.unwrap().bytes()).unwrap();
            assert!(matches!(
                result.items.as_slice(),
                [EvidenceRequestBatchResponseItem::EvidenceNotAvailable]
            ));
        } else {
            assert_eq!(
                batch.unwrap_err().problem(),
                ProblemCode::DependencyUnavailable
            );
        }
        let audit = fs::read_to_string(&prepared.audit_path).unwrap();
        assert!(!audit.contains("route-failure-trace-canary"));
        assert!(!audit.contains("record-001"));
    }
}

#[tokio::test]
async fn metrics_count_source_failures_without_signing_or_sensitive_labels() {
    let fixture = acceptance_runtime().await;
    let (_, metrics) = build_app_with_metrics(Arc::clone(&fixture.runtime));
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .respond_with(ResponseTemplate::new(500).set_body_string("source-failure-body-canary"))
        .expect(1)
        .mount(&fixture.server)
        .await;
    let error = fixture
        .runtime
        .evaluate(
            "operation-metrics-source-failure",
            &access_token(None),
            &adult_request(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.problem(), ProblemCode::DependencyUnavailable);
    let text = TestServer::new(metrics_app(
        metrics,
        registry_platform_config::Posture::Development,
    ))
    .get("/metrics")
    .await
    .text();
    assert!(text.contains(
        "evidence_source_requests_total{source=\"source-a\",outcome=\"server-error\"} 1"
    ));
    assert!(!text.contains("evidence_signer_requests_total{"));
    assert!(!text.contains("source-failure-body-canary"));
    assert!(!text.contains("operation-metrics-source-failure"));
}

/// HTTP status telemetry stays more useful than the caller-visible dependency
/// collapse, while remaining closed and value-free. The registry-lookup
/// protocol is deliberately unauthenticated here so a 401 describes the
/// provider response rather than this service's credential readiness.
#[tokio::test]
async fn current_pack_metrics_preserve_closed_http_status_outcomes_without_sensitive_labels() {
    let server = MockServer::start().await;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::ExactRegistry,
        |_| {},
    );
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("the status telemetry runtime initializes"),
    );
    let metrics =
        crate::observability::Metrics::new(runtime.rate_limiter(), runtime.source_diagnostics());

    // A 409 or 422 is a source answer, not a result-contract fault: it
    // groups with the other status answers for the operator, and its metric
    // keeps the existing closed `protocol` label rather than adding one.
    for (status, outcome, count) in [
        (401, "unauthorized", 1),
        (403, "forbidden", 1),
        (409, "protocol", 1),
        (422, "protocol", 2),
        (429, "rate-limited", 1),
        (500, "server-error", 1),
    ] {
        let body_canary = format!("status-{status}-provider-body-canary");
        Mock::given(method("POST"))
            .and(path(
                "/v2/resources/residence-record/lookups/by-record-reference",
            ))
            .respond_with(
                ResponseTemplate::new(status).set_body_raw(body_canary.clone(), "text/plain"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let operation = format!("operation-source-status-{status}");
        let failure = runtime
            .evaluate(&operation, &access_token(None), &residence_request())
            .await
            .expect_err("a rejected upstream status releases no Evidence");
        assert_eq!(failure.problem(), ProblemCode::DependencyUnavailable);
        assert_eq!(failure.category(), "source-status", "status {status}");

        let rendered = metrics.render();
        assert!(
            rendered.contains(&format!(
            "evidence_source_requests_total{{source=\"source-b\",outcome=\"{outcome}\"}} {count}"
        )),
            "status {status}: {rendered}"
        );
        assert!(!rendered.contains(&body_canary));
        assert!(!rendered.contains(&operation));
        assert!(
            rendered.contains("evidence_source_shape_drift_total{source=\"source-b\"} 0"),
            "status {status} is a source answer, not shape drift: {rendered}"
        );
        server.reset().await;
    }
    assert!(!metrics.render().contains("evidence_signer_requests_total{"));
}

/// A source 400 or 415 is the host's own request breaking the source's
/// contract, not a status answer: it stays a protocol fault and counts as
/// shape drift, unlike a 409 or 422.
#[tokio::test]
async fn current_pack_metrics_count_a_source_400_or_415_as_shape_drift() {
    let server = MockServer::start().await;
    let prepared = prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::ExactRegistry,
        |_| {},
    );
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("the shape drift runtime initializes"),
    );
    let metrics =
        crate::observability::Metrics::new(runtime.rate_limiter(), runtime.source_diagnostics());

    for (status, drift) in [(400, 1), (415, 2)] {
        Mock::given(method("POST"))
            .and(path(
                "/v2/resources/residence-record/lookups/by-record-reference",
            ))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&server)
            .await;
        let operation = format!("operation-source-protocol-{status}");
        let failure = runtime
            .evaluate(&operation, &access_token(None), &residence_request())
            .await
            .expect_err("a rejected upstream status releases no Evidence");
        assert_eq!(failure.problem(), ProblemCode::DependencyUnavailable);
        assert_eq!(failure.category(), "source-protocol", "status {status}");
        let rendered = metrics.render();
        assert!(
            rendered.contains(&format!(
                "evidence_source_shape_drift_total{{source=\"source-b\"}} {drift}"
            )),
            "status {status} counts as shape drift: {rendered}"
        );
        server.reset().await;
    }
}

fn signed_evidence_metric_protocol_config() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "contract": {
            "schema": "registry.evidence-definitions/v1",
            "assuranceProfile": "local",
            "audience": "urn:example:source-consumer",
            "issuedBy": "urn:example:upstream",
            "providedBy": "urn:example:provider",
            "maximumHolderBoundBatchSize": 1,
            "definitions": [{
                "handle": "residence-region",
                "requirement": "urn:example:requirement:residence-region",
                "configurationRevision": format!("sha256:{}", "1".repeat(64)),
                "kind": "criterion",
                "evidenceType": "urn:example:evidence:residence-region",
                "purpose": "fixture-routing",
                "responseFormats": ["signed-jws"],
                "referenceFrameworks": ["urn:example:framework"],
                "subjects": [{
                    "role": "subject",
                    "cardinality": "one",
                    "selector": {
                        "profile": "residence-record-v1",
                        "valueOrigin": "request",
                        "maximumAggregateBytes": 200,
                        "fields": [{
                            "type": "string",
                            "name": "record_reference",
                            "minimumBytes": 1,
                            "maximumBytes": 200
                        }]
                    }
                }],
                "concepts": [{
                    "handle": "region",
                    "concept": "urn:example:concept:region",
                    "required": true,
                    "form": {"type": "string"}
                }]
            }]
        },
        "trustedJwks": {"keys": [{
            "kty": "EC",
            "crv": "P-256",
            "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
            "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU",
            "alg": "ES256",
            "kid": EVIDENCE_KEY_ID
        }]},
        "maximumAssertionLifetimeSeconds": 300,
        "clockSkewSeconds": 0
    }))
    .expect("the signed Evidence metric protocol serializes")
}

/// A signed-source response that passes the HTTP status gate but fails its
/// pinned cryptographic contract is a verification outcome. Its response
/// bytes, request identity, OAuth material and verification detail remain out
/// of metrics and the caller-visible problem.
#[tokio::test]
async fn current_pack_metrics_preserve_signed_source_verification_without_sensitive_labels() {
    const RESPONSE_CANARY: &str = "untrusted-signed-source-response-canary";
    let source = MockServer::start().await;
    let tokens = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "metric-verification-source-token-canary",
            "token_type": "Bearer",
            "expires_in": 300
        })))
        .expect(1)
        .mount(&tokens)
        .await;
    let protocol = signed_evidence_metric_protocol_config();
    let prepared = prepare_signed_evidence_fixture(
        "subject-binding-secret-canary-32-bytes-minimum",
        &source.uri(),
        &format!("{}/token", tokens.uri()),
        &protocol,
        &FixtureCeilings::deployment_defaults(),
        |_| {},
    );
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("the signed-source telemetry runtime initializes"),
    );
    Mock::given(method("POST"))
        .and(path("/v1/evidence"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                .set_body_raw(RESPONSE_CANARY, EVIDENCE_JWS_MEDIA_TYPE),
        )
        .expect(1)
        .mount(&source)
        .await;

    let operation = "operation-signed-source-verification-metric";
    let failure = runtime
        .evaluate(operation, &access_token(None), &residence_request())
        .await
        .expect_err("an unverified signed source releases no Evidence");
    assert_eq!(failure.problem(), ProblemCode::DependencyUnavailable);

    source.reset().await;
    Mock::given(method("POST"))
        .and(path("/v1/evidence"))
        .respond_with(
            ResponseTemplate::new(500)
                .insert_header(
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                .set_body_raw(RESPONSE_CANARY, EVIDENCE_JWS_MEDIA_TYPE),
        )
        .expect(1)
        .mount(&source)
        .await;
    let status_operation = "operation-signed-source-status-precedence";
    let status_failure = runtime
        .evaluate(
            status_operation,
            &access_token_for("status-precedence", None),
            &residence_request(),
        )
        .await
        .expect_err("a rejected signed-source status releases no Evidence");
    assert_eq!(status_failure.problem(), ProblemCode::DependencyUnavailable);

    let rendered =
        crate::observability::Metrics::new(runtime.rate_limiter(), runtime.source_diagnostics())
            .render();
    assert!(rendered.contains(
        "evidence_source_requests_total{source=\"source-b\",outcome=\"verification\"} 1"
    ));
    assert!(rendered.contains(
        "evidence_source_requests_total{source=\"source-b\",outcome=\"server-error\"} 1"
    ));
    assert!(!rendered.contains("evidence_signer_requests_total{"));
    for forbidden in [
        RESPONSE_CANARY,
        operation,
        status_operation,
        "metric-verification-source-token-canary",
        BASIC_USER,
        BASIC_PASSWORD,
    ] {
        assert!(
            !rendered.contains(forbidden),
            "metrics disclosed {forbidden}"
        );
        assert!(
            !format!("{failure:?} {failure}").contains(forbidden),
            "the public failure disclosed {forbidden}"
        );
        assert!(
            !format!("{status_failure:?} {status_failure}").contains(forbidden),
            "the public status failure disclosed {forbidden}"
        );
    }
}

#[tokio::test]
async fn multi_issuer_audit_pseudonyms_separate_actor_client_and_refusal_grant_by_issuer() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let first_key = registry_platform_crypto::generate_private_jwk(
        registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
    )
    .expect("first issuer key");
    let second_key = registry_platform_crypto::generate_private_jwk(
        registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
    )
    .expect("second issuer key");
    Mock::given(method("GET"))
        .and(path("/jwks-a"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"keys": [first_key.public()]})),
        )
        .mount(&prepared.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks-b"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"keys": [second_key.public()]})),
        )
        .mount(&prepared.server)
        .await;

    let issuer_a = "https://idp-a.example.org";
    let issuer_b = "https://idp-b.example.org";
    let jwks_a = format!("{}/jwks-a", prepared.server.uri());
    let jwks_b = format!("{}/jwks-b", prepared.server.uri());

    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        configuration["authentication"]["oidc"]["actorClaim"] = json!("act_sub");
        let existing_issuers = configuration["authentication"]["oidc"]["issuers"]
            .as_object_mut()
            .expect("issuers map");
        existing_issuers.insert(
            "first".to_owned(),
            json!({
                "issuer": issuer_a,
                "audience": "evidence-api",
                "jwksSource": {"type": "uri", "uri": jwks_a},
                "algorithms": ["ES256"],
                "maximumTokenLifetimeSeconds": 300,
                "revokedKeyIds": [],
                "allowedClients": "unrestricted"
            }),
        );
        existing_issuers.insert(
            "second".to_owned(),
            json!({
                "issuer": issuer_b,
                "audience": "evidence-api",
                "jwksSource": {"type": "uri", "uri": jwks_b},
                "algorithms": ["ES256"],
                "maximumTokenLifetimeSeconds": 300,
                "revokedKeyIds": [],
                "allowedClients": "unrestricted"
            }),
        );
    });
    regenerate_discovery_description(&prepared.bundle_root);
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);

    let config = crate::bundle::Bundle::load(&prepared.bundle_root)
        .expect("two-issuer bundle loads")
        .config;
    let authenticator = crate::runtime::runtime_authenticator(
        &config.authentication,
        Default::default(),
        registry_platform_config::Posture::Development,
    )
    .expect("two-issuer authenticator initializes");
    let fixture = initialize_acceptance(prepared, authenticator).await;

    let sign = |key: &PrivateJwk, iss: &str| {
        let now = Utc::now().timestamp();
        let header = json!({"typ": "at+jwt", "alg": "ES256", "kid": key.public().kid});
        let claims = json!({
            "iss": iss,
            "aud": "evidence-api",
            "sub": "gateway-1",
            "client_id": "portal",
            "act_sub": "officer-7",
            "evidence_tags": ["unmatched-agency"],
            "evidence_audience": EVIDENCE_AUDIENCE,
            "registry_actor_kind": "service",
            "registry_grant_id": "grant-shared-id",
            "scope": "evidence:invoke",
            "iat": now - 1,
            "exp": now + 120
        });
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let input = format!("{header}.{claims}");
        let sig = URL_SAFE_NO_PAD
            .encode(registry_platform_crypto::sign(input.as_bytes(), key).expect("token signs"));
        format!("{input}.{sig}")
    };

    let token_a = sign(&first_key, issuer_a);
    let token_b = sign(&second_key, issuer_b);
    let request = adult_request();
    assert_eq!(
        fixture
            .runtime
            .evaluate("operation-multi-issuer-audit-a", &token_a, &request)
            .await
            .expect_err("unmatched tags are refused")
            .problem(),
        ProblemCode::NotAuthorized
    );
    assert_eq!(
        fixture
            .runtime
            .evaluate("operation-multi-issuer-audit-b", &token_b, &request)
            .await
            .expect_err("unmatched tags are refused")
            .problem(),
        ProblemCode::NotAuthorized
    );

    let audit_lines: Vec<Value> = fs::read_to_string(&fixture.audit_path)
        .expect("audit is readable")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("valid audit json"))
        .collect();
    assert_eq!(audit_lines.len(), 2, "two refusal audit events expected");
    let event_a = &audit_lines[0]["record"];
    let event_b = &audit_lines[1]["record"];
    for field in [
        "requesterPseudonym",
        "actorPseudonym",
        "clientPseudonym",
        "grantPseudonym",
    ] {
        let a = event_a[field]
            .as_str()
            .unwrap_or_else(|| panic!("missing {field} on event A: {event_a}"));
        let b = event_b[field]
            .as_str()
            .unwrap_or_else(|| panic!("missing {field} on event B: {event_b}"));
        assert_ne!(
            a, b,
            "{field} must be issuer-qualified across multiple issuers (both were {a})"
        );
    }
}

#[tokio::test]
async fn empty_azp_or_client_id_on_an_unrestricted_issuer_is_a_401_refusal_not_503() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    let key = registry_platform_crypto::generate_private_jwk(
        registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
    )
    .expect("issuer key");
    Mock::given(method("GET"))
        .and(path("/jwks-empty-client"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys": [key.public()]})))
        .mount(&prepared.server)
        .await;
    let jwks_uri = format!("{}/jwks-empty-client", prepared.server.uri());
    let issuer = "https://idp-empty-client.example.org";

    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        configuration["authentication"]["oidc"]["issuers"]
            .as_object_mut()
            .expect("issuers map")
            .insert(
                "open".to_owned(),
                json!({
                    "issuer": issuer,
                    "audience": "evidence-api",
                    "jwksSource": {"type": "uri", "uri": jwks_uri},
                    "algorithms": ["ES256"],
                    "maximumTokenLifetimeSeconds": 300,
                    "revokedKeyIds": [],
                    "allowedClients": "unrestricted"
                }),
            );
    });
    regenerate_discovery_description(&prepared.bundle_root);
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);

    let config = crate::bundle::Bundle::load(&prepared.bundle_root)
        .expect("bundle loads")
        .config;
    let authenticator = crate::runtime::runtime_authenticator(
        &config.authentication,
        Default::default(),
        registry_platform_config::Posture::Production,
    )
    .expect("authenticator initializes");
    let fixture = initialize_acceptance(prepared, authenticator).await;
    let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
    let body = serde_json::to_value(adult_request()).expect("request serializes");

    for extra in [
        json!({"client_id": ""}),
        json!({"azp": ""}),
        json!({"azp": "", "client_id": "portal"}),
    ] {
        let now = Utc::now().timestamp();
        let header = json!({"typ": "at+jwt", "alg": "ES256", "kid": key.public().kid});
        let mut token_claims = json!({
            "iss": issuer,
            "aud": "evidence-api",
            "sub": "gateway-1",
            "evidence_tags": ["unmatched-agency"],
            "evidence_audience": EVIDENCE_AUDIENCE,
            "registry_actor_kind": "service",
            "scope": "evidence:invoke",
            "iat": now - 1,
            "exp": now + 120
        });
        token_claims
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&token_claims).unwrap());
        let input = format!("{header}.{claims}");
        let sig = URL_SAFE_NO_PAD
            .encode(registry_platform_crypto::sign(input.as_bytes(), &key).expect("token signs"));
        let token = format!("{input}.{sig}");

        let response = http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .json(&body)
            .await;
        assert_eq!(
            response.status_code(),
            axum::http::StatusCode::FORBIDDEN,
            "extra={extra} must be 403 refusal, got {} {}",
            response.status_code(),
            response.text()
        );
        assert_eq!(response.json::<Value>()["code"], json!("evidence.denied"));
    }
}

#[cfg(feature = "postgres-test")]
#[path = "status_issuance_tests.rs"]
mod status_issuance;

#[cfg(feature = "postgres-test")]
#[path = "status_source_change_tests.rs"]
mod status_source_change;
