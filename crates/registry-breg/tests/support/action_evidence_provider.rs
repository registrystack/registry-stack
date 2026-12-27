// SPDX-License-Identifier: Apache-2.0
//! Synthetic signed provider over explicitly permitted loopback HTTP.
use super::breg::action_evidence_client::{EvidenceActionClient, EvidenceProviderBinding};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use registry_evidence_client::{EvidenceClientConfig, JwksDocument, StaticToken};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

// Outage, malformed 503, valid 422, and a verified but unmet predicate.
pub const COMMIT_EVIDENCE_FAILURES: [(&str, u16, &str); 4] = [
    ("service-unavailable-problem", 503, "evidence_outage"),
    ("unavailable", 503, "evidence_not_accepted"),
    ("not-available-problem", 503, "evidence_not_satisfied"),
    ("inactive", 412, "evidence_not_satisfied"),
];

pub fn assert_commit_evidence_problem(mode: &str, expected_status: u16, status: u16, body: &Value) {
    assert_eq!(status, expected_status, "{mode}");
    let trace = body["traceId"].as_str().expect("BReg trace ID");
    assert_ne!(trace, TRACE_ID, "provider trace must stay private");
    assert_eq!(trace.len(), 32);
    assert!(trace.bytes().all(|b| b.is_ascii_hexdigit()));
    let (code, title, detail) = match expected_status {
        503 => (
            "action.evidence-failed",
            "Service Unavailable",
            "The declared Evidence dependency could not be accepted.",
        ),
        412 => (
            "precondition.failed",
            "Precondition Failed",
            "The mutation precondition failed.",
        ),
        _ => panic!("unexpected Evidence case {mode}"),
    };
    assert_eq!(
        body,
        &json!({
            "type": format!("https://id.registrystack.org/problems/registry-breg/{}", code.replace('.', "/")),
            "title": title,
            "status": expected_status,
            "detail": detail,
            "code": code,
            "traceId": trace,
        }),
        "{mode}"
    );
}

fn problem_response(
    status: axum::http::StatusCode,
    code: &str,
    title: &str,
    detail: &str,
) -> (
    axum::http::StatusCode,
    [(axum::http::HeaderName, &'static str); 2],
    String,
) {
    let body = json!({
        "type": format!(
            "https://id.registrystack.org/problems/registry-evidence/{}",
            code.replace('.', "/")
        ),
        "title": title,
        "status": status.as_u16(),
        "detail": detail,
        "code": code,
        "traceId": TRACE_ID,
    })
    .to_string();
    (
        status,
        [
            (axum::http::header::CONTENT_TYPE, "application/problem+json"),
            (
                axum::http::HeaderName::from_static("traceparent"),
                TRACEPARENT,
            ),
        ],
        body,
    )
}

pub struct EvidenceProvider {
    client: Arc<EvidenceActionClient>,
    requests: Arc<Mutex<Vec<Value>>>,
    last_assertion: Arc<Mutex<Option<Value>>>,
    paused: Arc<AtomicBool>,
    mode: Arc<Mutex<String>>,
    shutdown: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    server: Mutex<Option<tokio::task::JoinHandle<()>>>,
}
impl Drop for EvidenceProvider {
    fn drop(&mut self) {
        if let Ok(mut shutdown) = self.shutdown.lock() {
            shutdown.take();
        }
        if let Some(handle) = self.server.lock().ok().and_then(|mut server| server.take()) {
            handle.abort();
        }
    }
}
impl EvidenceProvider {
    pub async fn start() -> Self {
        let mut key = registry_platform_crypto::PrivateJwk::parse(r#"{"kty":"EC","crv":"P-256","d":"MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4","x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4","y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU","alg":"ES256"}"#).unwrap();
        key.kid = Some(key.public().jkt().unwrap());
        Self::start_with_key(key).await
    }

    pub async fn start_with_key(key: registry_platform_crypto::PrivateJwk) -> Self {
        let key = Arc::new(key);
        let public = serde_json::to_value(key.public()).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let last_assertion = Arc::new(Mutex::new(None));
        let signed = last_assertion.clone();
        let paused = Arc::new(AtomicBool::new(false));
        let gate = paused.clone();
        let mode = Arc::new(Mutex::new(String::new()));
        let behavior = mode.clone();
        let app = axum::Router::new().route("/v1/evidence", axum::routing::post(move |axum::Json(request): axum::Json<Value>| {
            let signed = signed.clone();
            let key = key.clone(); let captured = captured.clone(); let gate = gate.clone(); let behavior = behavior.clone();
            async move {
                // Fix the response before wait_for_calls can release a competing worker.
                let mode = behavior.lock().unwrap().clone();
                captured.lock().unwrap().push(request.clone());
                while gate.load(Ordering::Acquire) { tokio::time::sleep(Duration::from_millis(5)).await; }
                // Genuine registered Problem responses, distinct from
                // `mode == "unavailable"` which returns HTTP 503 with a JWS
                // body so the client classifies it as Protocol.
                match mode.as_str() {
                    "denied-problem" => {
                        return problem_response(
                            axum::http::StatusCode::FORBIDDEN,
                            "evidence.denied",
                            "Evidence request is not permitted",
                            "the Evidence request is not permitted",
                        );
                    }
                    "not-available-problem" => {
                        return problem_response(
                            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            "evidence.unavailable",
                            "Evidence could not be produced",
                            "evidence could not be produced for this request",
                        );
                    }
                    "service-unavailable-problem" => {
                        return problem_response(
                            axum::http::StatusCode::SERVICE_UNAVAILABLE,
                            "service.unavailable",
                            "Service is unavailable",
                            "the request could not be served",
                        );
                    }
                    "source-unavailable-problem" => {
                        return problem_response(
                            axum::http::StatusCode::SERVICE_UNAVAILABLE,
                            "source.unavailable",
                            "Authoritative source is unavailable",
                            "the authoritative source is unavailable",
                        );
                    }
                    "rate-limited-problem" => {
                        return problem_response(
                            axum::http::StatusCode::TOO_MANY_REQUESTS,
                            "evidence.rate-limited",
                            "Evidence request rate is exhausted",
                            "the Evidence request rate is exhausted",
                        );
                    }
                    _ => {}
                }
                let now = Utc::now() - chrono::Duration::seconds(1);
                let requirement = request["requirement"].as_str().unwrap();
                let category = requirement.ends_with("category-v1");
                let mut payload = json!({
                    "schema":registry_evidence_verifier::EVIDENCE_SCHEMA_V1,
                    "assuranceProfile":"local", "channel":"source", "subjectBinding":"audience-scoped", "requestNonce":request["requestNonce"],
                    "id":format!("urn:example:evidence:{}", uuid::Uuid::new_v4()), "type":"Evidence",
                    "supportsRequirement":requirement, "isConformantTo":if category {"urn:example:farmer:category-evidence"} else {"urn:example:farmer:status-evidence"},
                    "issuedBy":"urn:example:farmer-authority", "providedBy":"urn:example:farmer-registry", "purpose":"land-registration", "audience":"urn:example:landholding",
                    "configurationRevision":format!("sha256:{}", "1".repeat(64)),
                    "issuedAt":now.to_rfc3339(), "observedAt":now.to_rfc3339(), "validUntil":(now + chrono::Duration::seconds(120)).to_rfc3339(),
                    "subjects":[{"role":"farmer","binding":"urn:evidence:subject:v1_QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU"}],
                    "supportedValues":[{"providesValueFor":if category {"urn:example:farmer:category"} else {"urn:example:farmer:active"}, "value":if category {json!("smallholder")} else {json!(mode != "inactive")}}]
                });
                if mode == "nonce" { payload["requestNonce"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); }
                if mode == "revision" { payload["configurationRevision"] = json!(format!("sha256:{}", "2".repeat(64))); }
                if mode == "holder-presented" {
                    payload["channel"] = json!("holder-presented");
                    payload["presentedCredential"] = json!({
                        "trustEntry":"national-id", "issuer":"https://issuer.example",
                        "type":"https://credentials.example/identity",
                        "issuedAt":(now - chrono::Duration::seconds(30)).to_rfc3339(),
                        "subjectLink":"attribute-match"
                    });
                }
                if mode == "expired" { payload["validUntil"] = json!((now - chrono::Duration::seconds(1)).to_rfc3339()); }
                let protected = URL_SAFE_NO_PAD.encode(json!({"alg":"ES256","kid":key.kid,"typ":registry_evidence_verifier::EVIDENCE_JWS_TYP,"cty":registry_evidence_verifier::EVIDENCE_JWS_CTY}).to_string());
                let payload = URL_SAFE_NO_PAD.encode(payload.to_string());
                let signature = registry_platform_crypto::sign(format!("{protected}.{payload}").as_bytes(), &key).unwrap();
                let assertion = json!({"protected":protected,"payload":payload,"signature":URL_SAFE_NO_PAD.encode(signature)});
                *signed.lock().unwrap() = Some(assertion.clone());
                (if mode == "unavailable" { axum::http::StatusCode::SERVICE_UNAVAILABLE } else { axum::http::StatusCode::OK }, [(axum::http::header::CONTENT_TYPE, registry_evidence_verifier::EVIDENCE_JWS_MEDIA_TYPE), (axum::http::HeaderName::from_static("traceparent"), TRACEPARENT)], assertion.to_string())
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
        let config = EvidenceClientConfig::new_without_peer_policy(
            format!("http://{address}").parse().unwrap(),
            Arc::new(StaticToken::new("synthetic-test-token").unwrap()),
            JwksDocument { keys: vec![public] },
            vec![],
        );
        let binding = EvidenceProviderBinding::new("synthetic-trust-v1".into(), config).unwrap();
        Self {
            client: Arc::new(EvidenceActionClient::new(BTreeMap::from([(
                "farmer-registry".into(),
                binding,
            )]))),
            requests,
            last_assertion,
            paused,
            mode,
            shutdown: Mutex::new(Some(shutdown_tx)),
            server: Mutex::new(Some(server)),
        }
    }
    pub fn client(&self) -> Arc<EvidenceActionClient> {
        self.client.clone()
    }
    pub fn calls(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
    pub fn requests(&self) -> Vec<Value> {
        self.requests.lock().unwrap().clone()
    }
    pub fn pause(&self) {
        self.paused.store(true, Ordering::Release);
    }
    pub fn resume(&self) {
        self.paused.store(false, Ordering::Release);
    }
    pub fn mode(&self, mode: &str) {
        *self.last_assertion.lock().unwrap() = None;
        *self.mode.lock().unwrap() = mode.into();
    }

    pub fn assert_refusal_audit(
        &self,
        entries: &[Value],
        reason: Option<&str>,
        changed_selector: Option<&str>,
    ) {
        let mode = self.mode.lock().unwrap().clone();
        let request = self.requests().pop().expect("Evidence request");
        let selector = request["subjects"][0]["selector"]["values"]["farmer-number"]
            .as_str()
            .expect("selector");
        let nonce = request["requestNonce"].as_str().expect("nonce");
        let assertion = self.last_assertion.lock().unwrap();
        assert_eq!(
            assertion.is_some(),
            matches!(mode.as_str(), "" | "inactive" | "unavailable")
        );
        let serialized = serde_json::to_string(entries).unwrap();
        for value in [
            selector,
            nonce,
            TRACE_ID,
            "service.unavailable",
            "evidence.unavailable",
            "registry-evidence/",
            "Service is unavailable",
            "the request could not be served",
            "Evidence could not be produced",
            "evidence could not be produced for this request",
            "urn:example:",
            "urn:evidence:subject:",
            "farmer-status",
            "farmer-registry",
        ]
        .into_iter()
        .chain(changed_selector)
        {
            assert!(
                !serialized.contains(value),
                "private Evidence value in audit for {mode}"
            );
        }
        if let Some(jws) = assertion.as_ref() {
            for part in ["protected", "payload", "signature"] {
                assert!(
                    !serialized.contains(jws[part].as_str().unwrap()),
                    "JWS {part} in audit"
                );
            }
        }

        if reason.is_some() {
            assert_eq!(entries.len(), 2, "{mode}");
        }
        assert_eq!(entries[0]["record"]["phase"], "attempt");
        let refusal = entries.last().unwrap();
        assert_eq!(refusal["record"]["phase"], "refusal");
        for entry in entries {
            assert_eq!(entry["correlation"], entries[0]["correlation"]);
            let record = &entry["record"];
            match (record["phase"].as_str(), reason) {
                (Some("refusal"), Some(expected)) => {
                    assert_eq!(record["refusalReason"], expected, "{mode}")
                }
                _ => assert!(record.get("refusalReason").is_none(), "{mode}"),
            }
        }
    }
    /// Shut down the loopback listener and wait for its serving task to exit so
    /// subsequent requests deterministically fail with connection refused.
    pub async fn stop(&self) {
        self.resume();
        let shutdown = self.shutdown.lock().unwrap().take();
        if let Some(shutdown) = shutdown {
            let _ = shutdown.send(());
        }
        let handle = self.server.lock().unwrap().take();
        if let Some(handle) = handle {
            tokio::time::timeout(Duration::from_secs(30), handle)
                .await
                .expect("provider listener stops within timeout")
                .expect("provider listener task exits cleanly");
        }
    }
    pub async fn wait_for_calls(&self, count: usize) {
        tokio::time::timeout(Duration::from_secs(30), async {
            while self.calls() < count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("provider receives expected request");
    }
}
