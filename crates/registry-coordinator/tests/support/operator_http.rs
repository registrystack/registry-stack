// SPDX-License-Identifier: Apache-2.0
//! The operator routes over a store and adapters that a test already drives.
use super::{config, private_file};
use axum::{
    body::{to_bytes, Body},
    http::Request,
};
use registry_coordinator::{
    deployment,
    http::{self, HttpState},
    protocol::AdapterSet,
    runtime::RuntimeConfig,
    store::Store,
};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use registry_platform_testing::{TestAuthorizationServer, TestClient};
use serde_json::{json, Value};
use std::{path::Path, sync::Arc};
use tower::ServiceExt;
use uuid::Uuid;

const AUDIENCE: &str = "urn:coordinator:operator-routes";

pub struct OperatorHttp {
    app: axum::Router,
    issuer: TestAuthorizationServer,
    _root: tempfile::TempDir,
}

impl OperatorHttp {
    /// Serve `workflow` from `project` to one operator who may recover its runs.
    pub async fn new(
        project: &Path,
        workflow: &str,
        store: Arc<Store>,
        adapters: Arc<dyn AdapterSet>,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let issuer = TestAuthorizationServer::builder()
            .with_signing_key(generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap())
            .client(TestClient::new("office"))
            .start()
            .await;
        let digest = deployment::package(project, &root.join("package")).unwrap();
        for (name, byte) in [("state-key", 61), ("admission-key", 62), ("audit-key", 63)] {
            private_file(&root.join(name), &[byte; 32]);
        }
        let unused = "http://127.0.0.1:1/";
        let mut document = config(&root, &issuer, unused, unused).document().unwrap();
        document["deployment"] = json!({
            "databaseId": "operator-routes", "runtimeRole": "unused",
            "operatorProfiles": [], "recoveryProfiles": [],
            "workflows": {workflow: {
                "package": {"root": root.join("package"), "expectedDigest": digest},
                "startingProfiles": [], "operatorProfiles": ["office"], "recoveryProfiles": ["office"]}},
            "listener": {"bind": "127.0.0.1:0", "tlsTermination": "loopback-plaintext"},
            "authentication": {
                "issuers": {"main": {"issuer": issuer.issuer(), "audience": AUDIENCE,
                    "scopeClaim": "scope", "jwksSource": {"type": "uri", "uri": issuer.jwks_uri()},
                    "allowedClients": "from-access-profiles"}},
                "accessProfiles": {"office": {"actsAs": "operator", "requesterClients": ["office"],
                    "subjects": ["officer"], "requiredScopes": ["coordinator:operate"]}}},
            "auditFile": root.join("audit/events.jsonl"), "auditKeyRef": "secret:file/audit-key",
            "activeStateKey": 1, "stateKeys": {"1": {"keyRef": "secret:file/state-key"}},
            "admissionKeyRef": "secret:file/admission-key"});
        private_file(
            &root.join("runtime.yaml"),
            serde_norway::to_string(&document).unwrap().as_bytes(),
        );
        let runtime = RuntimeConfig::load(&root.join("runtime.yaml")).unwrap();
        let served = deployment::config(&runtime).unwrap();
        let workflows = deployment::load_workflows(served).unwrap();
        let authenticator = served
            .authenticator(&runtime.secret_providers, runtime.development.as_ref())
            .await
            .unwrap();
        let app = http::router(HttpState {
            store,
            recovery_only: false,
            workflows: Arc::new(workflows),
            authenticator: Arc::new(authenticator),
            adapters,
            runtime: Arc::new(runtime.clone()),
        });
        Self {
            app,
            issuer,
            _root: directory,
        }
    }

    /// The JSON answer to one successful operator request.
    pub async fn post(&self, run: Uuid, route: &str, body: Value) -> Value {
        let token = self.issuer.issue_access_token(
            "office",
            "officer",
            AUDIENCE,
            "coordinator:operate",
            chrono::Utc::now().timestamp() + 300,
        );
        let request = Request::post(format!("/v1/runs/{run}/{route}"))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let answer: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status, 200, "{route}: {answer}");
        answer
    }
}
