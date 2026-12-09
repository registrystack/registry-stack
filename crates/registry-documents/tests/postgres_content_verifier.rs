// SPDX-License-Identifier: Apache-2.0

//! Content verification in the production posture, through the runtime's
//! own HTTP verifier transport, against a pinned verifier fixture.
//!
//! The runtime is loaded and activated in the production posture with an
//! `http` content verifier, so the development bypass
//! (`contentVerification.type: disabled`) cannot be configured and no
//! verifier is injected: the served verification worker sends the bytes to
//! a stub verifier this suite starts on loopback. The exchange follows the
//! external attachment verification protocol BReg shares: one `POST` of
//! the exact bytes with a bearer credential, the content's media type, and
//! `x-content-sha256`, answered by a `200` carrying `{"verdict": ...}`.
//! Production accepts plain HTTP to a loopback verifier, because the
//! credential never leaves the host; any other verifier must be HTTPS.
//!
//! The stub records each request it receives and answers the pinned
//! response. The test asserts the request matches the pinned shape under
//! `tests/fixtures/content-verifier/`: the method, path, every header but
//! `host` (whose port changes per run), and the body's length and digest.
//!
//! The database is named by `DOCUMENTS_TEST_DATABASE_URL`; without it the
//! suite fails on the spot.

mod support;

use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::{OriginalUri, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse as _, Response};
use registry_documents::runtime::{prepare_with_posture, Prepared};
use registry_documents_core::ProblemCode;
use registry_platform_config::DeclaredPosture;
use serde_json::{json, Value};
use support::{
    pdf, reservation, sha256, Api, Deployment, APP, CITIZEN, DATABASE_STORAGE, DISABLED_VERIFIER,
    READER,
};

const PDF: &str = "application/pdf";
const VERIFIER_TOKEN: &str = "synthetic-verifier-token";
const POLICY_ID: &str = "documents-default";
const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/content-verifier"
);

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{FIXTURES}/{name}");
    std::fs::read(&path).unwrap_or_else(|error| panic!("the fixture {path}: {error}"))
}

/// A stub verifier: it records every request and answers the pinned
/// response body.
struct Stub {
    received: Mutex<Vec<Value>>,
    answer: Vec<u8>,
}

async fn verify(
    State(stub): State<Arc<Stub>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let headers: serde_json::Map<String, Value> = headers
        .iter()
        .filter(|(name, _)| name.as_str() != "host")
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                Value::from(value.to_str().expect("an ASCII header value")),
            )
        })
        .collect();
    stub.received.lock().unwrap().push(json!({
        "method": method.as_str(),
        "path": uri.path(),
        "headers": headers,
        "body": {
            "length": body.len(),
            "sha256": sha256(&body),
        },
    }));
    (
        StatusCode::OK,
        [("content-type", "application/json")],
        Body::from(stub.answer.clone()),
    )
        .into_response()
}

/// Start a stub verifier answering `answer`; return its URL.
async fn start_stub(answer: Vec<u8>) -> (String, Arc<Stub>) {
    let stub = Arc::new(Stub {
        received: Mutex::new(Vec::new()),
        answer,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/verify", listener.local_addr().unwrap());
    let app = axum::Router::new()
        .route("/verify", axum::routing::post(verify))
        .with_state(Arc::clone(&stub));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, stub)
}

fn production() -> DeclaredPosture {
    registry_platform_config::declared_from(Some("production"), None).unwrap()
}

/// A deployment loaded, activated, and prepared in the production posture
/// with its content verifier at `url`.
async fn production_runtime(url: &str) -> (Deployment, Prepared, Api) {
    let verifier = format!(
        "contentVerification:\n  type: http\n  url: {url}\n  authorizationRef: secret:file/verifier-token\n  policyId: {POLICY_ID}\n"
    );
    let mut deployment = Deployment::new(DATABASE_STORAGE, DISABLED_VERIFIER).await;
    deployment.secret("verifier-token", VERIFIER_TOKEN);
    // The development bypass is refused in this posture at load.
    let bypass = registry_documents::config::RuntimeConfig::load_with_posture(
        &deployment.runtime,
        production(),
    )
    .expect_err("production refuses contentVerification.type: disabled");
    assert!(
        format!("{bypass:?}").contains("documents.posture.content-verification-disabled"),
        "{bypass:?}"
    );
    deployment.reconfigure(DATABASE_STORAGE, &verifier);
    let config = registry_documents::config::RuntimeConfig::load_with_posture(
        &deployment.runtime,
        production(),
    )
    .expect("the production runtime document loads");
    registry_documents::runtime::apply_activation(&config, &Default::default())
        .await
        .expect("the package applies in production");
    let prepared = prepare_with_posture(&deployment.runtime, production())
        .await
        .expect("the production runtime prepares");
    let api = Api::new(&prepared);
    let ready = api.get(CITIZEN, "/ready").await;
    assert_eq!(ready.status, 200);
    // Only a development runtime marks its responses with its posture.
    assert!(!ready.headers.contains_key("registry-posture"));
    assert_eq!(ready.json()["posture"], "production", "{}", ready.json());
    assert!(
        ready.json()["developmentSettings"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "{}",
        ready.json()
    );
    (deployment, prepared, api)
}

/// The binding digest the HTTP verifier at `url` records beside its
/// verdicts: never the development bypass's `disabled`.
fn http_binding(url: &str) -> String {
    let identity =
        serde_json::to_vec(&("documents-content-verification-http-v1", url, POLICY_ID)).unwrap();
    sha256(&identity).trim_start_matches("sha256:").to_owned()
}

/// Reserve and upload `content` into the citizen's custody, run the served
/// verification worker once, and assert the verifier received exactly the
/// pinned request named `request`.
async fn exchange(
    prepared: &Prepared,
    api: &Api,
    stub: &Stub,
    content: &[u8],
    request: &str,
) -> (String, String) {
    let reserved = api
        .reserve(APP, "citizen-delivery", CITIZEN.subject, content, PDF)
        .await;
    let (document, version, path) = reservation(&reserved);
    let put = api.put(APP, &path, PDF, Body::from(content.to_vec())).await;
    assert_eq!(put.status, 200, "{}", String::from_utf8_lossy(&put.body));
    assert!(
        stub.received.lock().unwrap().is_empty(),
        "nothing is sent before the worker runs"
    );

    assert_eq!(prepared.verify_due().await, 1);
    let pinned: Value = serde_json::from_slice(&fixture(request)).unwrap();
    assert_eq!(*stub.received.lock().unwrap(), [pinned]);
    (document, version)
}

async fn binding_of(deployment: &Deployment, version: &str) -> (String, Option<String>) {
    let row = deployment
        .admin
        .query_one(
            &format!(
                "SELECT verification_state, verified_binding_digest
                   FROM {}.documents_versions WHERE version_id = '{version}'",
                deployment.schema
            ),
            &[],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

#[tokio::test]
async fn a_production_runtime_releases_the_version_the_pinned_verifier_approves() {
    let (url, stub) = start_stub(fixture("approved-response.json")).await;
    let (deployment, prepared, api) = production_runtime(&url).await;
    let content = pdf(4096, 71);
    let (document, version) =
        exchange(&prepared, &api, &stub, &content, "approved-request.json").await;

    let view = api.read(CITIZEN, &document).await;
    assert_eq!(view.status, 200);
    assert_eq!(view.json()["version"]["status"], "ready");
    assert_eq!(
        binding_of(&deployment, &version).await,
        ("approved".to_owned(), Some(http_binding(&url)))
    );

    // Released: the custodian downloads it and a named recipient does too.
    let held = api.download(CITIZEN, &document, &version).await;
    assert_eq!(held.status, 200);
    assert_eq!(held.body, content);
    let grant = api
        .grant(CITIZEN, &document, &version, READER.subject, None)
        .await;
    assert_eq!(
        grant.status,
        201,
        "{}",
        String::from_utf8_lossy(&grant.body)
    );
    let shared = api.download(READER, &document, &version).await;
    assert_eq!(shared.status, 200);
    assert_eq!(shared.body, content);
    assert_eq!(
        stub.received.lock().unwrap().len(),
        1,
        "one verdict, asked once"
    );
}

#[tokio::test]
async fn a_production_runtime_never_releases_the_version_the_pinned_verifier_rejects() {
    let (url, stub) = start_stub(fixture("rejected-response.json")).await;
    let (deployment, prepared, api) = production_runtime(&url).await;
    let content = pdf(4096, 72);
    let (document, version) =
        exchange(&prepared, &api, &stub, &content, "rejected-request.json").await;

    let view = api.read(CITIZEN, &document).await;
    assert_eq!(view.status, 200);
    assert_eq!(view.json()["version"]["status"], "rejected");
    assert_eq!(
        binding_of(&deployment, &version).await.0,
        "rejected".to_owned()
    );

    // Never released: not to the custodian, and no grant can name it.
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
    api.grant(CITIZEN, &document, &version, READER.subject, None)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
    api.download(READER, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    let releasable: i64 = deployment
        .scalar("SELECT count(*) FROM documents_versions WHERE eligibility = 'releasable'")
        .await;
    assert_eq!(releasable, 0);

    // A rejection is terminal: the worker asks nothing again.
    assert_eq!(prepared.verify_due().await, 0);
    assert_eq!(stub.received.lock().unwrap().len(), 1);
}
