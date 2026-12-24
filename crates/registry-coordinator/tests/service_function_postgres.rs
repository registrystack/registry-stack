// SPDX-License-Identifier: Apache-2.0
//! `service.invoke-function/v1` over real HTTP and durable PostgreSQL: the
//! run records the step and its typed result, the function host receives the
//! frozen request id and the function host credential, and nothing an operator
//! reads carries the request body, request id or credential.
#![cfg(feature = "postgres-test")]

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use registry_coordinator::{
    definition::Definition,
    external_http::{ExternalHttpConnection, ServiceFunctionConfig},
    protocol::{AdapterSet, CallOutcome, CallRequest, FunctionAttempt, Operation},
    runtime::ConnectionConfig,
    store::Store,
    worker::Worker,
};
use registry_platform_httputil::client::StaticToken;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use uuid::Uuid;
use wiremock::{
    matchers::{body_json, header, header_exists, method, path},
    Mock, MockServer, ResponseTemplate,
};

const REFERENCE: &str = "application-body-canary";
const TOKEN: &str = "synthetic-function-host-token-canary";
const BINDING: &str = "service-function-binding";

/// The runtime's service function adapter, recording each frozen request id.
struct FunctionAdapter {
    connection: ExternalHttpConnection,
    keys: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl AdapterSet for FunctionAdapter {
    fn binding_digest(&self) -> &str {
        BINDING
    }

    async fn call(&self, _request: &CallRequest) -> CallOutcome {
        panic!("the worker dispatches functions with attempt metadata")
    }

    async fn call_function_attempt(
        &self,
        request: &CallRequest,
        attempt: &FunctionAttempt<'_>,
        final_attempt: bool,
    ) -> CallOutcome {
        assert_eq!(request.operation, Operation::InvokeServiceFunction);
        assert_eq!(request.connection, "notices");
        let key = request
            .idempotency_key
            .clone()
            .expect("a function call carries its frozen request id");
        self.keys.lock().unwrap().push(key.clone());
        self.connection
            .function_command(&request.input, &key, final_attempt, attempt)
            .await
    }
}

struct Harness {
    _project: tempfile::TempDir,
    definition: Definition,
    store: Arc<Store>,
    keys: Arc<Mutex<Vec<String>>>,
    url: String,
    namespace: String,
}

impl Harness {
    async fn new() -> Self {
        let project = tempfile::tempdir().unwrap();
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/service-function");
        for name in ["workflow.yaml", "functions.rhai"] {
            std::fs::copy(source.join(name), project.path().join(name)).unwrap();
        }
        let definition = Definition::load(project.path()).expect("the function fixture compiles");
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("disposable PostgreSQL is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
        store.migrate().await.unwrap();
        Self {
            _project: project,
            definition,
            store,
            keys: Arc::default(),
            url,
            namespace,
        }
    }

    /// The operator's binding: the host, function and credential come only
    /// from here.
    fn worker(&self, base: &str) -> Worker {
        let config: ServiceFunctionConfig = serde_json::from_value(json!({
            "baseUrl":base, "function":"draft-notice",
            "responseSchema":{"type":"object"},
            "authorization":{
                "tokenEndpoint":"http://127.0.0.1:9999/token",
                "clientId":"coordinator-functions",
                "clientAssertionAudience":"http://127.0.0.1:9999",
                "signingKeyRef":"secret:file/function-client-key",
                "resource":"urn:example:notice-functions", "scopes":["functions:invoke"]
            }
        }))
        .unwrap();
        let tokens = Arc::new(StaticToken::new(TOKEN).unwrap());
        let adapters = Arc::new(FunctionAdapter {
            connection: ExternalHttpConnection::service_function(&config, tokens).unwrap(),
            keys: self.keys.clone(),
        });
        Worker::new(self.store.clone(), adapters)
    }

    async fn admit(&self) -> Uuid {
        self.store
            .admit(
                &self.definition,
                json!({"reference":REFERENCE}),
                "service-function-producer",
                &Uuid::new_v4().to_string(),
                BINDING,
            )
            .await
            .unwrap()
    }

    async fn due_on_final_attempt(&self, run: Uuid) {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        assert_eq!(
            client.execute(
                &format!("UPDATE {}.jobs SET next_attempt_at=clock_timestamp(), attempt=9 WHERE run_id=$1 AND state='pending'", self.namespace),
                &[&run],
            ).await.unwrap(),
            1
        );
    }

    async fn run(&self, base: &str) -> Value {
        let run = self.admit().await;
        let worker = self.worker(base);
        let mut quiet = false;
        for _ in 0..8 {
            if !worker.tick().await.unwrap() {
                quiet = true;
                break;
            }
        }
        assert!(quiet, "bounded workflow did not quiesce");
        let inspection =
            serde_json::to_value(self.store.inspect(run, BINDING).await.unwrap()).unwrap();
        let status = serde_json::to_string(&self.store.status(run).await.unwrap()).unwrap();
        let keys = self.keys.lock().unwrap().clone();
        assert_eq!(keys.len(), 1, "one frozen request is sent once");
        for text in [inspection.to_string(), status] {
            assert!(!text.contains(REFERENCE));
            assert!(!text.contains(TOKEN));
            assert!(!text.contains(keys[0].as_str()));
        }
        inspection
    }
}

#[tokio::test]
async fn an_accepted_function_call_records_the_step_and_its_typed_result() {
    let h = Harness::new().await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/functions/draft-notice"))
        .and(header_exists("idempotency-key"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(body_json(json!({"reference":REFERENCE})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"draftId":"draft-001"})))
        .expect(1)
        .mount(&server)
        .await;
    let inspection = h.run(&server.uri()).await;
    assert_eq!(inspection["run"]["state"], "finished");
    assert_eq!(inspection["run"]["outcome"], "drafted");
    assert_eq!(inspection["run"]["output"], json!({"draftId":"draft-001"}));
    let effect = &inspection["effects"][0];
    assert_eq!(effect["state"], "accepted");
    assert_eq!(effect["step"], "draft");
    assert_eq!(effect["operation"]["id"], "service.invoke-function/v1");
    assert_eq!(effect["operation"]["product"], "service-function");
    let received = server.received_requests().await.unwrap();
    assert_eq!(
        received[0].headers["idempotency-key"].to_str().unwrap(),
        h.keys.lock().unwrap()[0],
        "the function host receives the frozen request id"
    );
    let headers = &received[0].headers;
    assert_eq!(
        headers["registry-run-id"],
        inspection["run"]["runId"].as_str().unwrap()
    );
    assert_eq!(headers["registry-run-step"], "draft");
    assert_eq!(headers["registry-run-attempt"], "1");
    assert!(headers["registry-run-timeout"]
        .to_str()
        .unwrap()
        .parse::<u64>()
        .is_ok_and(|milliseconds| (2_001..=10_000).contains(&milliseconds)));
}

#[tokio::test]
async fn a_declared_refusal_takes_the_workflow_refusal_route() {
    for status in [409, 422] {
        let h = Harness::new().await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/draft-notice"))
            .respond_with(
                ResponseTemplate::new(status).set_body_json(json!({"reason":"not-eligible"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let inspection = h.run(&server.uri()).await;
        assert_eq!(inspection["run"]["outcome"], "not-drafted");
        assert_eq!(
            inspection["run"]["output"],
            json!({"refusalCode":"not-eligible"})
        );
        assert_eq!(
            inspection["effects"],
            json!([]),
            "a refusal claims no effect"
        );
    }
}

#[tokio::test]
async fn a_function_conflict_cannot_settle_a_lost_reply() {
    for (reply_body, expected_failure_code) in [
        (
            r#"{"draftId":"draft-001"}"#,
            "external-interpretation-failed",
        ),
        (r#"{"reason":"not-eligible"}"#, "product-refused"),
    ] {
        let h = Harness::new().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let host = tokio::spawn(async move {
            let mut keys = Vec::new();
            for answer in [false, true] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut request = BufReader::new(socket);
                let mut line = String::new();
                request.read_line(&mut line).await.unwrap();
                assert_eq!(line, "POST /functions/draft-notice HTTP/1.1\r\n");
                let mut length = None;
                loop {
                    line.clear();
                    assert!(request.read_line(&mut line).await.unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    let (name, value) = line.split_once(':').unwrap();
                    if name.eq_ignore_ascii_case("idempotency-key") {
                        keys.push(value.trim().to_owned());
                    }
                    if name.eq_ignore_ascii_case("content-length") {
                        length = Some(value.trim().parse().unwrap());
                    }
                }
                let mut body = vec![0; length.expect("the command declares its length")];
                request.read_exact(&mut body).await.unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap(),
                    json!({"reference":REFERENCE})
                );
                // The first command reached the host, but Coordinator gets no reply.
                if answer {
                    let response = format!(
                        "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_body}",
                        reply_body.len()
                    );
                    request
                        .get_mut()
                        .write_all(response.as_bytes())
                        .await
                        .unwrap();
                    request.get_mut().shutdown().await.unwrap();
                }
            }
            keys
        });
        let run = h.admit().await;
        let worker = h.worker(&base);
        assert!(worker.tick().await.unwrap());
        let lost = h.store.status(run).await.unwrap();
        assert_eq!(lost.state, "attention");
        assert!(lost.uncertain);
        assert_eq!(lost.failure_code.as_deref(), Some("transport-uncertain"));

        h.store.retry_same(run, BINDING).await.unwrap();
        assert!(worker.tick().await.unwrap());
        let held = serde_json::to_value(h.store.inspect(run, BINDING).await.unwrap()).unwrap();
        assert_eq!(held["run"]["state"], "attention");
        assert_eq!(held["run"]["step"], "draft");
        assert_eq!(held["run"]["uncertain"], true);
        assert_eq!(held["run"]["failureCode"], expected_failure_code);
        assert!(held["run"]["outcome"].is_null());
        assert!(held["run"]["output"].is_null());
        assert_eq!(held["effects"][0]["state"], "unknown");
        assert_eq!(held["recovery"]["retryAllowed"], true);
        assert!(!worker.tick().await.unwrap(), "no next step was scheduled");

        let keys = tokio::time::timeout(std::time::Duration::from_secs(5), host)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys[0] == keys[1], "recovery uses the frozen key");
    }
}

#[tokio::test]
async fn function_worker_retries_unknown_outcomes_and_holds_for_same_command_recovery() {
    for (response, retry_code) in [
        (
            ResponseTemplate::new(422)
                .insert_header("registry-function-outcome", "unknown")
                .set_body_json(json!({"reason":"not-eligible"})),
            "external-uncertain",
        ),
        (
            ResponseTemplate::new(409)
                .insert_header("registry-function-outcome", "unknown")
                .set_body_json(json!({"reason":"not-eligible"})),
            "external-uncertain",
        ),
        (ResponseTemplate::new(503), "external-unavailable"),
    ] {
        let h = Harness::new().await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/draft-notice"))
            .and(body_json(json!({"reference":REFERENCE})))
            .respond_with(response.insert_header("retry-after", "30"))
            .up_to_n_times(2)
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/functions/draft-notice"))
            .and(body_json(json!({"reference":REFERENCE})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"draftId":"draft-001"})))
            .expect(1)
            .mount(&server)
            .await;
        let run = h.admit().await;
        let worker = h.worker(&server.uri());
        assert!(worker.tick().await.unwrap());
        let retrying = serde_json::to_value(h.store.inspect(run, BINDING).await.unwrap()).unwrap();
        assert_eq!(retrying["run"]["state"], "running");
        assert_eq!(retrying["run"]["step"], "draft");
        assert_eq!(retrying["run"]["uncertain"], true);
        assert_eq!(retrying["run"]["failureCode"], retry_code);
        assert_eq!(retrying["effects"][0]["state"], "unknown");
        assert!(!worker.tick().await.unwrap(), "the retry waits");

        h.due_on_final_attempt(run).await;
        assert!(worker.tick().await.unwrap());
        let held = serde_json::to_value(h.store.inspect(run, BINDING).await.unwrap()).unwrap();
        assert_eq!(held["run"]["state"], "attention");
        assert_eq!(held["run"]["step"], "draft");
        assert_eq!(held["run"]["uncertain"], true);
        assert_eq!(held["run"]["failureCode"], "external-uncertain");
        assert_eq!(held["effects"][0]["state"], "unknown");
        assert_eq!(held["recovery"]["retryAllowed"], true);
        assert!(!worker.tick().await.unwrap(), "the final attempt holds");

        h.store.retry_same(run, BINDING).await.unwrap();
        assert!(worker.tick().await.unwrap());
        assert!(worker.tick().await.unwrap());
        let settled = serde_json::to_value(h.store.inspect(run, BINDING).await.unwrap()).unwrap();
        assert_eq!(settled["run"]["state"], "finished");
        assert_eq!(settled["run"]["outcome"], "drafted");
        assert_eq!(settled["run"]["uncertain"], false);
        assert_eq!(settled["effects"][0]["state"], "accepted");
        assert_eq!(settled["run"]["output"], json!({"draftId":"draft-001"}));

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[1].headers["registry-run-attempt"], "10");
        let keys = h.keys.lock().unwrap();
        assert_eq!(keys.len(), 3);
        for (key, request) in keys.iter().zip(&requests) {
            assert_eq!(key, &keys[0], "each attempt uses the frozen request id");
            assert_eq!(request.headers["idempotency-key"], key.as_str());
        }
    }
}

/// The first request can still run after an answer without a result, so the
/// declared repeat waits longer than an ordinary attempt.
#[tokio::test]
async fn a_declared_function_command_goes_again_by_itself_after_a_pause() {
    let unknown = ResponseTemplate::new(409)
        .insert_header("registry-function-outcome", "unknown")
        .set_body_json(json!({"reason":"not-eligible"}));
    for unclear in [unknown, ResponseTemplate::new(504)] {
        let mut h = Harness::new().await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/draft-notice"))
            .respond_with(unclear)
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/functions/draft-notice"))
            .and(body_json(json!({"reference":REFERENCE})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"draftId":"draft-001"})))
            .expect(1)
            .mount(&server)
            .await;
        let connection: ConnectionConfig = serde_json::from_value(json!({
            "type":"service-function", "baseUrl":server.uri(), "function":"draft-notice",
            "responseSchema":{"type":"object"},
            "authorization":{
                "tokenEndpoint":"http://127.0.0.1:9999/token",
                "clientId":"coordinator-functions",
                "clientAssertionAudience":"http://127.0.0.1:9999",
                "signingKeyRef":"secret:file/function-client-key",
                "resource":"urn:example:notice-functions", "scopes":["functions:invoke"]
            },
            "repeatedCommand":{
                "acknowledgement":"service-acts-once-per-key-also-while-running",
                "keyRecognizedHours":24
            }
        }))
        .unwrap();
        let connections = [("notices".to_owned(), connection)].into();
        h.store = Arc::new((*h.store).clone().with_connections(&connections));

        let run = h.admit().await;
        let worker = h.worker(&server.uri());
        assert!(worker.tick().await.unwrap());
        let status = h.store.status(run).await.unwrap();
        assert_eq!(status.state, "running");
        assert!(status.uncertain);
        let pause = (status.next_due_at.unwrap() - chrono::Utc::now()).as_seconds_f64();
        assert!((28.0..=30.5).contains(&pause), "{pause}");

        // The last of the ten attempts goes by itself, too.
        h.due_on_final_attempt(run).await;
        assert!(worker.tick().await.unwrap());
        assert!(worker.tick().await.unwrap());
        assert_eq!(h.store.status(run).await.unwrap().state, "finished");
        let keys = h.keys.lock().unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0], keys[1]);
    }
}

#[tokio::test]
async fn an_encoded_function_answer_holds_immediately_for_same_command_recovery() {
    let h = Harness::new().await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/functions/draft-notice"))
        .respond_with(ResponseTemplate::new(200).insert_header("content-encoding", "gzip"))
        .expect(1)
        .mount(&server)
        .await;
    let inspection = h.run(&server.uri()).await;
    let run = &inspection["run"];
    assert_eq!(run["state"], "attention");
    assert_eq!(run["step"], "draft");
    assert_eq!(run["uncertain"], true);
    assert!(run["outcome"].is_null());
    assert!(run["output"].is_null());
    assert_eq!(inspection["effects"][0]["state"], "unknown");
    assert_eq!(inspection["recovery"]["retryAllowed"], true);
    assert_eq!(run["failureCode"], "function-answer-encoded");
}

#[tokio::test]
async fn an_authority_refusal_the_interpretation_does_not_recognise_holds_the_run() {
    let h = Harness::new().await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/functions/draft-notice"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let inspection = h.run(&server.uri()).await;
    assert_eq!(inspection["run"]["state"], "attention", "{inspection}");
    assert_eq!(inspection["run"]["uncertain"], true);
    assert_eq!(inspection["run"]["failureCode"], "external-uncertain");
    assert_eq!(inspection["effects"][0]["step"], "draft");
    assert_eq!(inspection["effects"][0]["state"], "unknown");
    assert_eq!(inspection["recovery"]["retryAllowed"], true);
}
