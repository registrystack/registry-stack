// SPDX-License-Identifier: Apache-2.0
//! The installed laboratory order starter, promoted by `coordinatorctl author`,
//! against the laboratory's facade over a built BReg that serves the
//! laboratory's own project unchanged. BReg creates the order and keeps its
//! receipt; the proxy between the facade and BReg only drops one reply.
#![cfg(feature = "postgres-test")]
#[path = "support/breg_service.rs"]
mod breg_service;
mod support;

use breg_service::{Breg, LostResponse, Project};
use registry_breg_client::{
    BRegIdempotencyKey, BRegListRequest, BRegRecordOptions, BaseRegistryClient, RegistryRecord,
};
use registry_coordinator::{
    adapters::HttpAdapters,
    breg_action,
    definition::Definition,
    protocol::{AdapterSet, CallOutcome, CallRequest, Operation},
    reason::{CoordinatorReason, CoordinatorReasonCode},
    runtime::{ConnectionConfig, RuntimeConfig},
    store::{Actor, RunListFilter, Store},
    worker::Worker,
};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use registry_platform_testing::{fixtures, TestActorKind, TestAuthorizationServer, TestClient};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

const AUDIENCE: &str = "urn:example:applications";
const ORDERING: &str = "order-client";
const BENCH: &str = "laboratory-bench";
const READER: &str = "report-reader";
const REPORTS_AUDIENCE: &str = "urn:example:laboratory";
const FUNCTION_KEY: &str = "synthetic-laboratory-function-key";

fn example() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/laboratory-order")
}

/// A maintained file as a plain value. Nothing here loads it as configuration.
#[allow(
    clippy::disallowed_methods,
    reason = "tests read back a maintained example to assert on it; they read no operator configuration"
)]
fn value_of(text: &str) -> Value {
    serde_norway::from_str(text).unwrap()
}

fn yaml(path: &str) -> Value {
    value_of(&std::fs::read_to_string(example().join(path)).unwrap())
}

async fn issuer() -> TestAuthorizationServer {
    let (_, public) = fixtures::ed25519_pair();
    let client = |id: &str| {
        TestClient::new(id)
            .with_public_jwk(public.clone())
            .with_resource(AUDIENCE)
            .with_actor_kind(TestActorKind::Service)
            .with_service_subject(format!("{id}-service"))
    };
    TestAuthorizationServer::builder()
        .with_signing_key(generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap())
        .client(client(ORDERING))
        .client(client(BENCH))
        .client(
            TestClient::new(READER)
                .with_public_jwk(public.clone())
                .with_resource(REPORTS_AUDIENCE)
                .with_actor_kind(TestActorKind::Service)
                .with_service_subject("report-reader-service"),
        )
        .start()
        .await
}

/// The laboratory's facade process, restartable on the same loopback port.
struct Facade {
    child: Child,
    port: u16,
}

impl Facade {
    fn start(root: &Path, issuer: &TestAuthorizationServer, register: &str, port: u16) -> Self {
        let node = std::env::var("COORDINATOR_NODE_BIN").unwrap_or_else(|_| "node".into());
        let mut child = Command::new(node)
            .arg(example().join("facade.mjs"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("LAB_REGISTER_URL", register)
            .env("LAB_REGISTER_TOKEN_FILE", root.join("register-token"))
            .env("LAB_FUNCTION_KEY_FILE", root.join("function-key"))
            .env("LAB_JWKS_FILE", root.join("jwks"))
            .env("LAB_ISSUER", issuer.issuer())
            .env("LAB_AUDIENCE", REPORTS_AUDIENCE)
            .env("LAB_REPORT_CLIENT", READER)
            .env("LAB_PORT", port.to_string())
            .stdout(Stdio::piped())
            .spawn()
            .expect("Node.js runs the facade");
        let mut origin = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut origin)
            .unwrap();
        let port = origin.trim().rsplit(':').next().unwrap().parse().unwrap();
        Self { child, port }
    }

    fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for Facade {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// How the relay treats the next report read. Later reads are forwarded.
#[derive(Clone, Copy, Default)]
enum Fault {
    #[default]
    Forward,
    /// The laboratory refuses the read.
    Refuse,
    /// The laboratory answers about another visit.
    OtherVisit,
}

/// Counts Coordinator's report reads on their way to the facade and can spoil
/// one answer. It never makes up an order or a report.
#[derive(Clone, Default)]
struct Relay {
    reads: Arc<AtomicUsize>,
    next: Arc<Mutex<Fault>>,
}

impl Relay {
    async fn start(&self, facade: String) -> String {
        let relay = self.clone();
        let router = axum::Router::new().fallback(move |request: axum::extract::Request| {
            let (relay, facade) = (relay.clone(), facade.clone());
            async move { relay.forward(&facade, request).await }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        origin
    }

    async fn forward(
        &self,
        facade: &str,
        request: axum::extract::Request,
    ) -> (axum::http::StatusCode, axum::Json<Value>) {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let fault = std::mem::take(&mut *self.next.lock().unwrap());
        if matches!(fault, Fault::Refuse) {
            return (
                axum::http::StatusCode::CONFLICT,
                axum::Json(json!({"code":"report-mismatched"})),
            );
        }
        let answer = registry_platform_httputil::reqwest_client()
            .get(format!("{facade}{}", request.uri()))
            .header(
                "authorization",
                request.headers()["authorization"].to_str().unwrap(),
            )
            .send()
            .await
            .unwrap();
        let status = axum::http::StatusCode::from_u16(answer.status().as_u16()).unwrap();
        let mut body: Value = answer.json().await.unwrap();
        if matches!(fault, Fault::OtherVisit) {
            body["visit"] = json!("visit-1");
        }
        (status, axum::Json(body))
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn spoil_next(&self, fault: Fault) {
        *self.next.lock().unwrap() = fault;
    }
}

/// The run is held where an operator looks for work, with no result of any kind.
async fn assert_held(store: &Store, run: uuid::Uuid, binding: &str, owner: &Actor, code: &str) {
    let held = store.inspect_owned(run, binding, owner).await.unwrap().run;
    assert_eq!(held.state, "attention");
    assert_eq!(held.failure_code.as_deref(), Some(code));
    assert_eq!(held.outcome, None);
    let listed = store
        .list_owned_page(
            100,
            None,
            RunListFilter {
                attention: Some(true),
                ..RunListFilter::default()
            },
            owner,
            std::slice::from_ref(&held.workflow),
        )
        .await
        .unwrap();
    assert!(listed.runs.iter().any(|listed| listed.run_id == run));
}

async fn read_again(store: &Store, run: uuid::Uuid, binding: &str, owner: &Actor) {
    let reason = CoordinatorReason {
        reason_code: CoordinatorReasonCode::ReceiverRecovered,
        operator_reference: None,
    };
    store
        .retry_same_owned(run, binding, owner, &reason)
        .await
        .unwrap();
}

fn coordinatorctl(arguments: &[&str], project: &Path) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json"])
        .args(arguments)
        .arg(project)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)));
    assert!(output.status.success(), "{arguments:?}: {report}");
    report
}

fn write_files(directory: &Path, report: &Value) {
    for (name, body) in report["files"].as_object().unwrap() {
        let target = directory.join(name);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, body.as_str().unwrap()).unwrap();
    }
}

fn copy_tree(source: &Path, target: &Path) {
    std::fs::create_dir_all(target).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let destination = target.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &destination);
        } else {
            std::fs::copy(entry.path(), destination).unwrap();
        }
    }
}

/// The project an adopter gets from the maintained starter.
fn promoted(root: &Path) -> PathBuf {
    let starter = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/laboratory-order");
    let draft = root.join("draft-installation");
    copy_tree(&starter, &draft);
    write_files(
        &draft.join("draft"),
        &coordinatorctl(&["author", "--plan"], &draft),
    );
    let files = coordinatorctl(&["author", "--promote", "--deny-warnings"], &draft);
    let project = root.join("project");
    copy_tree(&starter, &project);
    write_files(&project, &files);
    coordinatorctl(&["check", "--deny-warnings"], &project);
    project
}

fn response_schema(operation: &str) -> Value {
    let service = value_of(include_str!(
        "../../../products/coordinator/starters/laboratory-order/packs/laboratory/service.yaml"
    ));
    service["operations"][operation]["responseSchema"].clone()
}

fn runtime(
    root: &Path,
    issuer: &TestAuthorizationServer,
    facade: &str,
    report_origin: &str,
) -> RuntimeConfig {
    let mut runtime = support::config(root, issuer, "http://127.0.0.1:1", "http://127.0.0.1:1");
    let ConnectionConfig::Breg(unused) = runtime.connections.remove("applications").unwrap() else {
        panic!("BReg connection")
    };
    runtime.connections.clear();
    let mut reader = unused.authorization;
    reader.client_id = READER.into();
    reader.resource = REPORTS_AUDIENCE.into();
    reader.scopes = vec!["laboratory:reports".into()];
    let function = json!({"type":"service-function", "baseUrl":facade, "function":"accept-order",
        "hostKeyRef":"secret:file/function-key", "responseSchema":{
            "type":"object", "required":["status","body"], "additionalProperties":false,
            "properties":{"status":{"type":"integer","minimum":200,"maximum":499}, "body":{"type":"object"}}}});
    let mut reports = json!({"type":"external-http", "baseUrl":report_origin, "paths":["reports"],
        "queryParameters":["receiptId","application","revision","assignment","lot","visit"],
        "responseSchema":response_schema("read-report")});
    reports["authorization"] = serde_json::to_value(reader).unwrap();
    for (name, connection) in [
        ("laboratory-orders", function),
        ("laboratory-reports", reports),
    ] {
        runtime
            .connections
            .insert(name.into(), serde_json::from_value(connection).unwrap());
    }
    runtime
}

async fn reports(bench: &BaseRegistryClient) -> Vec<RegistryRecord> {
    bench
        .list_records(
            "laboratory-reports",
            &BRegListRequest::default()
                .options(BRegRecordOptions::default().access_profile(BENCH).unwrap()),
        )
        .await
        .unwrap()
        .value
        .value
        .items
}

async fn report_of(bench: &BaseRegistryClient, application: &str) -> String {
    let mut matching: Vec<_> = reports(bench)
        .await
        .into_iter()
        .filter(|record| record.domain_data["application"] == application)
        .collect();
    assert_eq!(matching.len(), 1, "one order for {application}");
    matching.remove(0).record_id
}

/// Bring one run's next report check forward.
async fn next_check_is_due(url: &str, namespace: &str, run: uuid::Uuid) {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
        .await
        .unwrap();
    let task = tokio::spawn(connection);
    for statement in [
        format!("UPDATE {namespace}.completion_waits SET not_before=clock_timestamp() WHERE run_id=$1"),
        format!("UPDATE {namespace}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND state='pending'"),
    ] {
        assert_eq!(client.execute(&statement, &[&run]).await.unwrap(), 1);
    }
    task.abort();
}

/// The laboratory's own system records what it tested.
async fn record_findings(bench: &BaseRegistryClient, report: &str, order: &Value, visit: &str) {
    let metadata = bench.registry_contract(Some(BENCH)).await.unwrap();
    let action = metadata
        .value
        .select_action("record-findings", BENCH)
        .unwrap();
    let request = CallRequest {
        connection: "laboratory".into(),
        operation: Operation::InvokeBregAction,
        input: json!({"input":{"reportId":report, "assignment":order["assignment"],
            "lot":order["lot"], "visit":visit, "cleaning":"passed", "germination":"passed"}}),
        idempotency_key: Some(
            BRegIdempotencyKey::parse(format!("bench-{report}"))
                .unwrap()
                .as_str()
                .to_owned(),
        ),
        operation_contract: Some(breg_action::ActionContract {
            action_id: action.action_identifier().into(),
            action_revision: action.definition_revision().into(),
            mode: action.mode(),
        }),
    };
    let prepared = breg_action::prepare(bench, BENCH, &request)
        .await
        .unwrap_or_else(|_| panic!("findings prepare"));
    assert!(matches!(
        breg_action::execute(bench, BENCH, &request, &prepared).await,
        CallOutcome::Success(_)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native BReg prerequisites; run products/coordinator/scripts/test-breg-action.py"]
async fn a_lost_order_reply_recovers_one_order_and_only_its_report_completes_it() {
    let issuer = issuer().await;
    let service = Breg::start_project(
        &issuer,
        Project {
            registry: yaml("laboratory/registry.yaml"),
            journeys: yaml("laboratory/tests/journeys.yaml"),
            clients: &[ORDERING, BENCH],
        },
    )
    .await;
    let expires = chrono::Utc::now().timestamp() + 1800;
    let token = |client: &str, scope: &str| {
        issuer.issue_access_token(
            client,
            &format!("{client}-service"),
            AUDIENCE,
            scope,
            expires,
        )
    };
    let bench = Breg::client_with(&service.base_url, token(BENCH, "laboratory:record"));
    let mut proxy =
        LostResponse::start_action_for_profile(&service.base_url, "accept-order", ORDERING);
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    support::private_file(
        &root.path().join("register-token"),
        token(ORDERING, "laboratory:order").as_bytes(),
    );
    support::private_file(&root.path().join("function-key"), FUNCTION_KEY.as_bytes());
    let jwks = registry_platform_httputil::reqwest_client()
        .get(issuer.jwks_uri())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    support::private_file(&root.path().join("jwks"), &jwks);
    let facade = Facade::start(root.path(), &issuer, &proxy.base_url, 0);
    let port = facade.port;
    let relay = Relay::default();
    let report_origin = relay.start(facade.origin()).await;
    let runtime = runtime(root.path(), &issuer, &facade.origin(), &report_origin);
    let definition = Definition::load(&promoted(root.path())).unwrap();
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").unwrap();
    let open = || async {
        let store = Arc::new(
            Store::connect(&url, &runtime.namespace)
                .await
                .unwrap()
                .with_connections(&runtime.connections),
        );
        let adapters = Arc::new(HttpAdapters::new(&runtime).unwrap());
        (store.clone(), Worker::new(store, adapters))
    };
    let binding = HttpAdapters::new(&runtime)
        .unwrap()
        .binding_digest_for(&definition.workflow);
    let owner = Actor {
        issuer: "https://institution.example.invalid".into(),
        subject: "producer".into(),
        client_id: "producer-client".into(),
        operator: false,
    };
    let order = |application: &str| {
        json!({"application":application, "revision":"3", "assignment":"assignment-7",
            "lot":"lot-9", "visit":"visit-2"})
    };

    let (store, worker) = open().await;
    store.migrate().await.unwrap();
    let input = order("application-42");
    let run = store
        .admit_owned(&definition, input.clone(), &owner, "order-42", &binding)
        .await
        .unwrap();
    assert!(worker.tick().await.unwrap(), "the order is sent");
    let lost = store.inspect_owned(run, &binding, &owner).await.unwrap();
    assert!(lost.run.uncertain, "the facade cannot confirm the order");
    assert_eq!(lost.run.outcome, None);
    let accepted = reports(&bench).await;
    assert_eq!(
        accepted.len(),
        1,
        "BReg accepted the order before the reply was lost"
    );
    let report = accepted[0].record_id.clone();
    drop((store, worker, facade));

    let facade = Facade::start(root.path(), &issuer, &proxy.base_url, port);
    let (store, worker) = open().await;
    let deadline = Instant::now() + Duration::from_secs(120);
    while proxy.observations()["commands"].as_array().unwrap().len() < 2 {
        assert!(Instant::now() < deadline, "the order is sent again");
        if !worker.tick().await.unwrap() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    let commands = proxy.observations()["commands"].as_array().unwrap().clone();
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0]["key"], commands[1]["key"]);
    assert_eq!(commands[0]["bodyHash"], commands[1]["bodyHash"]);
    assert_eq!(reports(&bench).await.len(), 1, "one order");
    record_findings(&bench, &report, &input, "visit-2").await;
    while worker.tick().await.unwrap() {}
    let finished = store.status_owned(run, &owner).await.unwrap();
    assert_eq!(finished.state, "finished");
    assert_eq!(finished.outcome.as_deref(), Some("end-1"));

    // The same work under a new run is finally refused by the register.
    let again = store
        .admit_owned(&definition, input, &owner, "order-42-again", &binding)
        .await
        .unwrap();
    while worker.tick().await.unwrap() {}
    let again = store.status_owned(again, &owner).await.unwrap();
    assert_eq!(again.outcome.as_deref(), Some("end-4"));
    assert_eq!(reports(&bench).await.len(), 1, "still one order");

    // A report for another visit holds the run. Retrying reads again only.
    let input = order("application-43");
    let held = store
        .admit_owned(&definition, input.clone(), &owner, "order-43", &binding)
        .await
        .unwrap();
    assert!(worker.tick().await.unwrap(), "the order is sent");
    let other = report_of(&bench, "application-43").await;
    record_findings(&bench, &other, &input, "visit-1").await;
    let sent = proxy.observations()["commands"].clone();
    let reads = relay.reads();
    while worker.tick().await.unwrap() {}
    assert_held(&store, held, &binding, &owner, "external-invalid-response").await;
    assert_eq!(relay.reads(), reads + 1);
    read_again(&store, held, &binding, &owner).await;
    while worker.tick().await.unwrap() {}
    assert_held(&store, held, &binding, &owner, "external-invalid-response").await;
    assert_eq!(relay.reads(), reads + 2);
    assert_eq!(proxy.observations()["commands"], sent);
    assert_eq!(report_of(&bench, "application-43").await, other);

    // A first read the source refuses, or answers about another visit, is held
    // too. Reading again resumes the same accepted order.
    for (application, fault, code) in [
        ("application-45", Fault::Refuse, "external-invalid-response"),
        (
            "application-46",
            Fault::OtherVisit,
            "completion-interpretation-failed",
        ),
    ] {
        let input = order(application);
        let run = store
            .admit_owned(&definition, input.clone(), &owner, application, &binding)
            .await
            .unwrap();
        assert!(worker.tick().await.unwrap(), "the order is sent");
        let report = report_of(&bench, application).await;
        let sent = proxy.observations()["commands"].clone();
        relay.spoil_next(fault);
        while worker.tick().await.unwrap() {}
        assert_held(&store, run, &binding, &owner, code).await;
        let reads = relay.reads();
        read_again(&store, run, &binding, &owner).await;
        while worker.tick().await.unwrap() {}
        // An answer that was already judged counts as a read, so the next one
        // waits for the poll's minimum spacing.
        if matches!(fault, Fault::OtherVisit) {
            assert_eq!(relay.reads(), reads, "{application}");
            next_check_is_due(&url, &runtime.namespace, run).await;
            while worker.tick().await.unwrap() {}
        }
        assert_eq!(relay.reads(), reads + 1, "{application}");
        let waiting = store.status_owned(run, &owner).await.unwrap();
        assert_ne!(waiting.state, "attention", "{application}");
        assert_eq!(waiting.outcome, None, "{application}");
        record_findings(&bench, &report, &input, "visit-2").await;
        next_check_is_due(&url, &runtime.namespace, run).await;
        while worker.tick().await.unwrap() {}
        let finished = store.status_owned(run, &owner).await.unwrap();
        assert_eq!(finished.outcome.as_deref(), Some("end-1"), "{application}");
        assert_eq!(proxy.observations()["commands"], sent, "{application}");
    }

    // A pending report waits. A later check the source refuses holds the run,
    // and reading again finds the report recorded.
    let input = order("application-44");
    let later = store
        .admit_owned(&definition, input.clone(), &owner, "order-44", &binding)
        .await
        .unwrap();
    while worker.tick().await.unwrap() {}
    let pending = store.inspect_owned(later, &binding, &owner).await.unwrap();
    assert_ne!(pending.run.state, "finished");
    assert_ne!(pending.run.state, "attention");
    assert_eq!(pending.run.outcome, None);
    let report = report_of(&bench, "application-44").await;
    let sent = proxy.observations()["commands"].clone();
    record_findings(&bench, &report, &input, "visit-2").await;
    relay.spoil_next(Fault::Refuse);
    next_check_is_due(&url, &runtime.namespace, later).await;
    while worker.tick().await.unwrap() {}
    assert_held(&store, later, &binding, &owner, "external-invalid-response").await;
    let reads = relay.reads();
    read_again(&store, later, &binding, &owner).await;
    while worker.tick().await.unwrap() {}
    assert_eq!(relay.reads(), reads, "the refused check counts as a read");
    next_check_is_due(&url, &runtime.namespace, later).await;
    while worker.tick().await.unwrap() {}
    assert_eq!(relay.reads(), reads + 1);
    let finished = store.status_owned(later, &owner).await.unwrap();
    assert_eq!(finished.state, "finished");
    assert_eq!(finished.outcome.as_deref(), Some("end-1"));
    assert_eq!(
        proxy.observations()["commands"],
        sent,
        "no order is sent again"
    );
    assert_eq!(report_of(&bench, "application-44").await, report);

    drop((store, worker, facade));
    let (admin, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .unwrap();
    let task = tokio::spawn(connection);
    admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", runtime.namespace))
        .await
        .unwrap();
    task.abort();
    drop(proxy);
    drop(bench);
    service.finish();
    issuer.stop().await;
}
