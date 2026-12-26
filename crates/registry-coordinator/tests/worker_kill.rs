// SPDX-License-Identifier: Apache-2.0
//! `SIGKILL` to a real worker process, then a new process and no command of a
//! person. The products are stand-ins that count what reaches them.
#![cfg(feature = "postgres-test")]
#[path = "support/facility_register.rs"]
mod facility_register;
mod support;
#[path = "support/worker_cli.rs"]
mod worker_cli;

use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{Request, Response},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use facility_register::{registry, ACTION};
use registry_casework_client::{submission_digest, ReviewCreateRequest};
use registry_coordinator::{
    adapters::{ConnectionConfig, HttpAdapters, RuntimeConfig},
    reason::{CoordinatorReason, CoordinatorReasonCode, OperatorReference},
    store::{Actor, Store},
};
use serde_json::{json, Value};
use support::TRACE;
use tokio::sync::Notify;
use worker_cli::{cli, serve, status_until, Process};

const ID: &str = "00000000-0000-4000-8000-0000000000a1";
const BILLS: &str = "/bills";

/// The files of a project, by name.
type Project = Vec<(&'static str, String)>;

/// A step that calls nothing, for the cases beside the one that is stopped.
fn plain_project() -> Project {
    let workflow = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/project/v1",
        "kind": "CoordinatorProject",
        "project": {"id": "plain-case", "version": "1"},
        "workflow": {"input": {"type": "object"}, "deadlineSeconds": 3600, "start": "done",
            "steps": {"done": {"type": "finish", "outcome": "done"}},
            "outcomes": {"done": {"type": "null"}}}
    });
    vec![("workflow.yaml", workflow.to_string())]
}

/// The maintained review example, with the time that its office has.
fn review_project(timeout: &str) -> Project {
    let procedure =
        include_str!("../../../products/coordinator/examples/standalone-review/procedure.bpmn");
    assert_eq!(procedure.matches("P14D").count(), 1);
    vec![
        (
            "workflow.yaml",
            include_str!("../../../products/coordinator/examples/standalone-review/workflow.yaml")
                .to_owned(),
        ),
        ("procedure.bpmn", procedure.replace("P14D", timeout)),
    ]
}

/// One Action of a register.
fn action_project() -> Project {
    let workflow = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/project/v1",
        "kind": "CoordinatorProject",
        "project": {"id": "killed-action", "version": "1"},
        "contracts": {"facilities": {"type": "breg", "source": "facilities.contract.json"}},
        "operations": {"register": {"uses": "breg.invoke-action/v1", "connection": "facilities",
            "action": {"contract": "facilities", "id": "register-facility"}}},
        "workflow": {
            "input": {"operationInput": "register"},
            "deadlineSeconds": 3600,
            "start": "register",
            "steps": {
                "register": {"type": "call", "operation": "register", "input": {"type": "input"},
                    "next": "done"},
                "done": {"type": "finish", "outcome": "registered"}
            },
            "outcomes": {"registered": {"type": "null"}}
        }
    })
    .to_string();
    vec![
        ("workflow.yaml", workflow),
        (
            "facilities.contract.json",
            include_str!("fixtures/breg-contracts/facilities.contract.json").to_owned(),
        ),
    ]
}

/// The maintained outside command.
fn command_project() -> Project {
    vec![
        (
            "workflow.yaml",
            include_str!("fixtures/external-command/workflow.yaml").to_owned(),
        ),
        (
            "functions.rhai",
            include_str!("fixtures/external-command/functions.rhai").to_owned(),
        ),
    ]
}

fn command_input() -> Value {
    json!({"applicationId": "application-7", "amount": 2500})
}

fn review_input() -> Value {
    json!({"policy": {"id": "notice-review", "version": "1",
            "digest": format!("sha256:{}", "b".repeat(64))},
        "subject": {"source": "notices", "type": "notice", "id": "notice-7", "version": "3",
            "digest": format!("sha256:{}", "a".repeat(64))},
        "requesterReference": "notice-request-7",
        "context": {"mode": "submitted", "snapshot": {"summary": "synthetic"}}})
}

fn accepted() -> Value {
    let input: ReviewCreateRequest = serde_json::from_value(review_input()).unwrap();
    json!({"requestId": ID, "subject": input.subject, "policy": input.policy,
        "submissionDigest": submission_digest("coordinator", "notices", &input).unwrap()})
}

fn approved(completed_at: &str) -> Value {
    let mut result = accepted();
    result["resultId"] = json!("00000000-0000-4000-8000-0000000000a2");
    result["status"] = json!("approved");
    result["outcome"] = json!("approved");
    result["completedAt"] = json!(completed_at);
    result["availableUntil"] = json!("2126-10-14T00:00:00Z");
    result
}

fn action_input() -> Value {
    json!({"input": {"facilityCode": "F-1", "name": "Example", "operatorId": ID,
        "addressLine": "1 Example Street", "city": "Example", "postalCode": "1000",
        "jurisdiction": "north"}})
}

/// The products and the sign-in on one address. A request to the path in `hang`
/// is received and never answered.
#[derive(Clone, Default)]
struct Products {
    named_caller: Arc<AtomicBool>,
    hang: Arc<Mutex<Option<&'static str>>>,
    /// How many requests to that path are answered first.
    answered_first: Arc<AtomicUsize>,
    hanging: Arc<Notify>,
    /// The register has another revision of its Action.
    changed: Arc<AtomicBool>,
    /// When the office approved.
    decided: Arc<Mutex<Option<String>>>,
    reviews: Arc<AtomicUsize>,
    reads: Arc<AtomicUsize>,
    registered: Arc<Mutex<Vec<String>>>,
    billed: Arc<Mutex<Vec<String>>>,
}

const TOKEN: &str = "/token";
const RESULT: &str = "/v1/review-requests/00000000-0000-4000-8000-0000000000a1/result";
const REGISTRY: &str = "/v1/registry";

async fn answer(State(products): State<Products>, request: Request<Body>) -> Response<Body> {
    let path = request.uri().path().to_owned();
    let commands = match path.as_str() {
        ACTION => Some(&products.registered),
        BILLS => Some(&products.billed),
        _ => None,
    };
    if let Some(commands) = commands {
        let key = request.headers()["idempotency-key"].to_str().unwrap();
        commands.lock().unwrap().push(key.to_owned());
    }
    to_bytes(request.into_body(), 65_536).await.unwrap();
    if products
        .hang
        .lock()
        .unwrap()
        .is_some_and(|hang| hang == path)
        && products
            .answered_first
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_err()
    {
        products.hanging.notify_one();
        std::future::pending::<()>().await;
    }
    let (status, body) = match path.as_str() {
        TOKEN => {
            let token = if products.named_caller.load(Ordering::SeqCst) {
                let claims = json!({"iss":"https://issuer.example.invalid","sub":"worker"});
                format!(
                    "fixture.{}.test",
                    URL_SAFE_NO_PAD.encode(claims.to_string())
                )
            } else {
                "fixture-token".to_owned()
            };
            (
                200,
                json!({"access_token": token, "token_type": "Bearer", "expires_in": 3600,
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"}),
            )
        }
        "/v1/review-requests" => {
            products.reviews.fetch_add(1, Ordering::SeqCst);
            (201, accepted())
        }
        RESULT => {
            products.reads.fetch_add(1, Ordering::SeqCst);
            match products.decided.lock().unwrap().as_deref() {
                Some(completed_at) => (200, approved(completed_at)),
                None => (202, Value::Null),
            }
        }
        REGISTRY => {
            let mut registry = registry();
            if products.changed.load(Ordering::SeqCst) {
                registry["actions"][0]["revision"] = json!(format!("sha256:{}", "e".repeat(64)));
            }
            (200, registry)
        }
        ACTION => (
            200,
            json!({"action": "register-facility", "applicationId": ID, "results": {
                "facility": {"recordType": "facility", "recordId": ID, "revision": 1},
                "assignment": {"recordType": "facility-assignment", "recordId": ID, "revision": 1}}}),
        ),
        BILLS => (201, json!({"billId": "bill-7"})),
        other => panic!("nothing calls {other}"),
    };
    let response = Response::builder()
        .status(status)
        .header("traceparent", TRACE)
        .header("cache-control", "no-store")
        .header("vary", "authorization, accept");
    if body.is_null() {
        response.body(Body::empty()).unwrap()
    } else {
        response
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }
}

struct Installation {
    root: tempfile::TempDir,
    runtime: PathBuf,
    namespace: String,
    products: Products,
    task: tokio::task::JoinHandle<()>,
    started: AtomicUsize,
}

impl Installation {
    /// With one connection to the products.
    async fn new(connection: &str) -> Self {
        Self::declared(connection, None).await
    }

    /// The same with what the operator declares about a repeated command.
    async fn declared(connection: &str, key_recognized_hours: Option<u32>) -> Self {
        let products = Products::default();
        let (url, task) = serve(Router::new().fallback(answer).with_state(products.clone())).await;
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let issuer = support::issuer().await;
        let mut config: RuntimeConfig = support::config(root.path(), &issuer, &url, &url);
        issuer.stop().await;
        let mut value = serde_json::to_value(&config.connections["applications"]).unwrap();
        value["authorization"]["tokenEndpoint"] = json!(format!("{url}{TOKEN}"));
        value["profile"] = json!("writer");
        match connection {
            "review" => {
                value["type"] = json!("casework-review-producer");
                value["producer"] = json!("coordinator");
            }
            "payments" => {
                value = json!({"type": "external-http", "baseUrl": url,
                    "paths": ["bills/status"], "commandPath": "bills",
                    "authorization": value["authorization"],
                    "responseSchema": {"type": "object", "required": ["status", "body"]}});
            }
            _ => {}
        }
        if let Some(hours) = key_recognized_hours {
            value["repeatedCommand"] = json!({
                "acknowledgement": "service-acts-once-per-key-also-while-running",
                "keyRecognizedHours": hours});
        }
        let settings: ConnectionConfig = serde_json::from_value(value).unwrap();
        config.connections = [(connection.to_owned(), settings)].into();
        let runtime = root.path().join("runtime.yaml");
        support::write_runtime(&runtime, &config);
        cli(&runtime, &["init-db"]);
        Self {
            root,
            runtime,
            namespace: config.namespace,
            products,
            task,
            started: AtomicUsize::new(0),
        }
    }

    fn start(&self, project: Project, input: &Value) -> String {
        let number = self.started.fetch_add(1, Ordering::SeqCst);
        let case = self.root.path().join(format!("case-{number}"));
        std::fs::create_dir(&case).unwrap();
        for (name, content) in project {
            std::fs::write(case.join(name), content).unwrap();
        }
        let (input_file, key) = (case.join("input.json"), case.join("key"));
        std::fs::write(&input_file, input.to_string()).unwrap();
        std::fs::write(&key, format!("case-{number}")).unwrap();
        let arguments = [
            "start",
            "--project",
            case.to_str().unwrap(),
            "--input",
            input_file.to_str().unwrap(),
            "--producer",
            "synthetic-producer",
            "--key-file",
            key.to_str().unwrap(),
        ];
        cli(&self.runtime, &arguments)["runId"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// Kill a new worker while the product at `path` holds its request.
    async fn kill_during(&self, path: &'static str) {
        self.kill_after(0, path).await;
    }

    /// The same, after the product answered some requests there.
    async fn kill_after(&self, answered: usize, path: &'static str) {
        self.products
            .answered_first
            .store(answered, Ordering::SeqCst);
        *self.products.hang.lock().unwrap() = Some(path);
        let mut worker = Process::worker(&self.runtime);
        tokio::time::timeout(Duration::from_secs(60), self.products.hanging.notified())
            .await
            .unwrap_or_else(|_| panic!("the worker calls {path}"));
        worker.terminate();
        *self.products.hang.lock().unwrap() = None;
    }

    async fn database(&self) -> tokio_postgres::Client {
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").unwrap();
        let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        client
    }

    async fn sql(&self, sql: &str) {
        self.database()
            .await
            .batch_execute(&sql.replace("{schema}", &self.namespace))
            .await
            .unwrap();
    }

    /// The kinds of history entries that a step has.
    async fn history(&self, step: &str) -> Vec<String> {
        let query = format!(
            "SELECT kind FROM {}.run_history WHERE step=$1 ORDER BY seq",
            self.namespace
        );
        let rows = self.database().await.query(&query, &[&step]).await.unwrap();
        rows.iter().map(|row| row.get(0)).collect()
    }

    /// Let the lease of the killed worker pass.
    async fn pass_the_lease(&self) {
        self.sql("UPDATE {schema}.jobs SET attempt_started_at=attempt_started_at-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'")
            .await;
    }

    /// Let the time pass until the next read of the wait is allowed.
    async fn pass_the_pause(&self) {
        self.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp()-interval '1 second';
                  UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE state='pending'")
            .await;
    }

    fn status(&self, run: &str) -> Value {
        cli(&self.runtime, &["status", "--run", run])
    }

    /// A retried run keeps `attention` until a worker takes it, so wait for the
    /// reason of the next stop.
    async fn failure_until(&self, run: &str, code: &str) -> Value {
        for _ in 0..500 {
            let status = self.status(run);
            if status["failureCode"] == code {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("run did not stop with {code}: {}", self.status(run));
    }

    fn stop(self) {
        self.task.abort();
    }
}

/// The promise itself, in real time: nobody touches the case, the database or a
/// command. In the second case the wait ends before the next read is allowed,
/// and the approval that was already given still counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_whose_worker_is_killed_in_a_read_ends_right_without_a_command() {
    let cases = ["P14D", "PT20S"].map(|timeout| async move {
        let installation = Installation::new("review").await;
        let run = installation.start(review_project(timeout), &review_input());
        installation.kill_during(RESULT).await;
        *installation.products.decided.lock().unwrap() =
            Some(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
        let mut restarted = Process::worker(&installation.runtime);
        let ended = status_until(&installation.runtime, &run, "finished").await;
        restarted.terminate();
        assert_eq!(
            ended["outcome"], "review-result",
            "a wait of {timeout}: {ended}"
        );
        assert_eq!(ended["output"]["status"], "approved");
        assert_eq!(installation.products.reviews.load(Ordering::SeqCst), 1);
        assert_eq!(installation.products.reads.load(Ordering::SeqCst), 1);
        installation.stop();
    });
    let [long, short] = cases;
    tokio::join!(long, short);
}

/// The limit of the case passes while no service runs. The office has its work
/// after the next start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_case_whose_limit_passes_while_the_service_is_down_goes_to_its_office() {
    let installation = Installation::new("review").await;
    let run = installation.start(review_project("P14D"), &review_input());
    installation.kill_during(RESULT).await;
    installation.pass_the_lease().await;
    installation
        .sql("UPDATE {schema}.runs SET admitted_at=admitted_at-interval '31 days',deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    let mut restarted = Process::worker(&installation.runtime);
    let ended = status_until(&installation.runtime, &run, "expired").await;
    restarted.terminate();
    assert_eq!(ended["failureCode"], "deadline-reached");
    assert_eq!(ended["office"], "review", "{ended}");
    assert_eq!(installation.products.reads.load(Ordering::SeqCst), 0);
    installation.stop();
}

/// Nothing was sent while a worker signs in or reads what an Action needs, so
/// the Action goes out once and nobody has to act.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_action_whose_worker_is_killed_before_it_is_sent_goes_out_once() {
    let installation = Installation::new("facilities").await;
    let run = installation.start(action_project(), &action_input());
    for path in [TOKEN, REGISTRY] {
        installation.kill_during(path).await;
        installation.pass_the_lease().await;
        let waiting = installation.status(&run);
        assert_eq!(waiting["uncertain"], false, "{path}");
    }
    assert!(installation.products.registered.lock().unwrap().is_empty());
    let mut restarted = Process::worker(&installation.runtime);
    let ended = status_until(&installation.runtime, &run, "finished").await;
    restarted.terminate();
    assert_eq!(ended["outcome"], "registered");
    assert_eq!(installation.products.registered.lock().unwrap().len(), 1);
    installation.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_killed_action_with_a_known_caller_goes_again_with_the_same_key() {
    let installation = Installation::new("facilities").await;
    installation
        .products
        .named_caller
        .store(true, Ordering::SeqCst);
    let run = installation.start(action_project(), &action_input());
    installation.kill_during(ACTION).await;
    installation.pass_the_lease().await;
    let mut restarted = Process::worker(&installation.runtime);
    let pending = installation.failure_until(&run, "lease-lapsed").await;
    assert_eq!(pending["state"], "running");
    assert_eq!(pending["uncertain"], true);
    assert_eq!(installation.products.registered.lock().unwrap().len(), 1);
    installation.pass_the_pause().await;
    let ended = status_until(&installation.runtime, &run, "finished").await;
    restarted.terminate();
    assert_eq!(ended["outcome"], "registered");
    let keys = installation.products.registered.lock().unwrap().clone();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0], keys[1]);
    installation.stop();
}

/// The register has the Action and its answer is lost. The first credential
/// named no caller, so a person decides and nothing is sent again until then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_action_whose_worker_is_killed_after_it_was_sent_waits_for_a_person() {
    let installation = Installation::new("facilities").await;
    let run = installation.start(action_project(), &action_input());
    installation.kill_during(ACTION).await;
    installation.pass_the_lease().await;
    let mut restarted = Process::worker(&installation.runtime);
    let held = status_until(&installation.runtime, &run, "attention").await;
    assert_eq!(held["uncertain"], true);
    assert_eq!(held["failureCode"], "lease-lapsed");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(installation.products.registered.lock().unwrap().len(), 1);

    cli(&installation.runtime, &["retry-same", "--run", &run]);
    let ended = status_until(&installation.runtime, &run, "finished").await;
    restarted.terminate();
    assert_eq!(ended["outcome"], "registered");
    let keys = installation.products.registered.lock().unwrap().clone();
    assert_eq!(keys.len(), 2);
    assert_eq!(
        keys[0], keys[1],
        "the register can tell that it is the same"
    );
    installation.stop();
}

/// The worker is killed while it writes, and the Action changes before the next
/// start. The result is unknown to Coordinator, so the text of the refused
/// lookup must not lead to a cancel. The same command settles it when the
/// Action is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_action_killed_after_its_mark_meets_a_changed_register_and_can_still_be_settled() {
    let installation = Installation::new("facilities").await;
    let run = installation.start(action_project(), &action_input());
    installation.kill_during(ACTION).await;
    installation.products.changed.store(true, Ordering::SeqCst);
    installation.pass_the_lease().await;
    let mut restarted = Process::worker(&installation.runtime);
    let held = status_until(&installation.runtime, &run, "attention").await;
    assert_eq!(held["failureCode"], "lease-lapsed");
    assert_eq!(held["uncertain"], true);

    cli(&installation.runtime, &["retry-same", "--run", &run]);
    let refused = installation
        .failure_until(&run, "action-contract-changed")
        .await;
    assert_eq!(refused["state"], "attention");
    assert_eq!(refused["uncertain"], true);
    assert_eq!(installation.products.registered.lock().unwrap().len(), 1);

    let runtime = RuntimeConfig::load(&installation.runtime).unwrap();
    let store = Store::connect(&runtime.database_url().unwrap(), &runtime.namespace)
        .await
        .unwrap();
    let lookup = store
        .reconcile_owned(
            run.parse().unwrap(),
            &runtime.binding_digest().unwrap(),
            &Actor {
                issuer: "https://issuer.example.invalid".into(),
                subject: "operator".into(),
                client_id: "operator".into(),
                operator: true,
            },
            &CoordinatorReason {
                reason_code: CoordinatorReasonCode::ResponseLost,
                operator_reference: Some(OperatorReference::parse("INC-1482").unwrap()),
            },
            &HttpAdapters::new(&runtime).unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(lookup.code, "reconciliation-unavailable");
    assert!(
        lookup.message.contains("only that can settle")
            && lookup.message.contains("a cancel takes it away"),
        "{}",
        lookup.message
    );

    installation.products.changed.store(false, Ordering::SeqCst);
    cli(&installation.runtime, &["retry-same", "--run", &run]);
    let ended = status_until(&installation.runtime, &run, "finished").await;
    restarted.terminate();
    assert_eq!(ended["outcome"], "registered");
    let keys = installation.products.registered.lock().unwrap().clone();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0], keys[1]);
    installation.stop();
}

/// Casework gets no request before the worker is signed in, so nothing is in
/// doubt and the office is asked once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_review_request_whose_worker_is_killed_while_it_signs_in_goes_out_once() {
    let installation = Installation::new("review").await;
    let run = installation.start(review_project("P14D"), &review_input());
    installation.kill_during(TOKEN).await;
    assert_eq!(installation.products.reviews.load(Ordering::SeqCst), 0);
    assert_eq!(installation.status(&run)["uncertain"], false);
    installation.pass_the_lease().await;
    *installation.products.decided.lock().unwrap() =
        Some(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    let mut restarted = Process::worker(&installation.runtime);
    let ended = status_until(&installation.runtime, &run, "finished").await;
    restarted.terminate();
    assert_eq!(ended["outcome"], "review-result");
    assert_eq!(installation.products.reviews.load(Ordering::SeqCst), 1);
    installation.stop();
}

/// The same for an outside service, whose commands wait for a person once they
/// are marked as sent, unless the operator declared that it recognises the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_outside_command_whose_worker_is_killed_while_it_signs_in_goes_out_once() {
    let installation = Installation::new("payments").await;
    let run = installation.start(command_project(), &command_input());
    installation.kill_during(TOKEN).await;
    assert!(installation.products.billed.lock().unwrap().is_empty());
    assert_eq!(installation.status(&run)["uncertain"], false);
    installation.pass_the_lease().await;
    let mut restarted = Process::worker(&installation.runtime);
    let ended = status_until(&installation.runtime, &run, "finished").await;
    restarted.terminate();
    assert_eq!(ended["outcome"], "billed");
    assert_eq!(installation.products.billed.lock().unwrap().len(), 1);
    installation.stop();
}

/// The service has the command and its answer is lost. When the operator
/// declared that the service recognises the key, the same command goes again
/// and the case goes on. Otherwise a person decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_declared_command_goes_again_after_a_kill_that_came_after_the_send() {
    for hours in [Some(24), None] {
        let installation = Installation::declared("payments", hours).await;
        let run = installation.start(command_project(), &command_input());
        installation.kill_during(BILLS).await;
        assert_eq!(installation.status(&run)["uncertain"], true);
        installation.pass_the_lease().await;
        let mut restarted = Process::worker(&installation.runtime);
        let sent = if hours.is_some() {
            installation.failure_until(&run, "lease-lapsed").await;
            assert_eq!(installation.status(&run)["state"], "running");
            installation.pass_the_pause().await;
            let ended = status_until(&installation.runtime, &run, "finished").await;
            assert_eq!(ended["outcome"], "billed");
            2
        } else {
            let held = status_until(&installation.runtime, &run, "attention").await;
            assert_eq!(held["uncertain"], true);
            assert_eq!(held["failureCode"], "lease-lapsed");
            1
        };
        restarted.terminate();
        let keys = installation.products.billed.lock().unwrap().clone();
        assert_eq!(keys.len(), sent);
        assert!(keys.iter().all(|key| *key == keys[0]), "one key");
        installation.stop();
    }
}

/// The first read of the register prepares the command, the second one checks
/// it. A kill in the check leaves nothing in doubt, and no request comes
/// between the check and the write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_action_whose_worker_is_killed_while_it_checks_the_register_goes_out_once() {
    let installation = Installation::new("facilities").await;
    let run = installation.start(action_project(), &action_input());
    installation.kill_after(1, REGISTRY).await;
    assert_eq!(installation.status(&run)["uncertain"], false);
    installation.pass_the_lease().await;
    let mut restarted = Process::worker(&installation.runtime);
    let ended = status_until(&installation.runtime, &run, "finished").await;
    restarted.terminate();
    assert_eq!(ended["outcome"], "registered");
    assert_eq!(installation.products.registered.lock().unwrap().len(), 1);
    installation.stop();
}

/// The register changes its Action while the service is down. The case waits
/// for a person with the reason, and it is certain that nothing was sent. When
/// the Action is back, the same command goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_action_killed_in_its_check_and_then_changed_waits_without_a_doubt() {
    let installation = Installation::new("facilities").await;
    let run = installation.start(action_project(), &action_input());
    installation.kill_after(1, REGISTRY).await;
    installation.pass_the_lease().await;
    installation.products.changed.store(true, Ordering::SeqCst);
    let mut restarted = Process::worker(&installation.runtime);
    let held = status_until(&installation.runtime, &run, "attention").await;
    assert_eq!(held["failureCode"], "action-contract-changed");
    assert_eq!(held["uncertain"], false);
    assert!(installation.products.registered.lock().unwrap().is_empty());

    installation.products.changed.store(false, Ordering::SeqCst);
    cli(&installation.runtime, &["retry-same", "--run", &run]);
    let ended = status_until(&installation.runtime, &run, "finished").await;
    restarted.terminate();
    assert_eq!(ended["outcome"], "registered");
    assert_eq!(installation.products.registered.lock().unwrap().len(), 1);
    installation.stop();
}

/// A sign-in that never answers is tried again. The history of the case does
/// not say that something was sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_that_hangs_leaves_no_trace_of_a_send() {
    let installation = Installation::new("payments").await;
    let run = installation.start(command_project(), &command_input());
    *installation.products.hang.lock().unwrap() = Some(TOKEN);
    let mut worker = Process::worker(&installation.runtime);
    // The second request for a token shows that the first attempt has ended.
    for _ in 0..2 {
        tokio::time::timeout(
            Duration::from_secs(30),
            installation.products.hanging.notified(),
        )
        .await
        .expect("the worker signs in");
    }
    let waiting = installation.status(&run);
    assert_eq!(waiting["state"], "running");
    assert_eq!(waiting["uncertain"], false);
    let history = installation.history("create").await;
    assert!(!history.contains(&"call-sent".to_owned()), "{history:?}");
    *installation.products.hang.lock().unwrap() = None;
    let ended = status_until(&installation.runtime, &run, "finished").await;
    worker.terminate();
    assert_eq!(ended["outcome"], "billed");
    assert_eq!(installation.products.billed.lock().unwrap().len(), 1);
    installation.stop();
}

/// One case ends its worker at every read. Its supervisor starts the service
/// again each time. The other cases go on, and after ten times a person decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_case_that_ends_its_worker_ten_times_needs_a_person_and_stops_no_other() {
    let installation = Installation::new("review").await;
    let run = installation.start(review_project("P14D"), &review_input());
    installation.kill_during(RESULT).await;
    installation.pass_the_lease().await;
    for lapse in 2..=10 {
        let other = installation.start(plain_project(), &json!({}));
        let mut between = Process::worker(&installation.runtime);
        status_until(&installation.runtime, &other, "finished").await;
        between.terminate();
        let waiting = installation.status(&run);
        assert_eq!(waiting["state"], "running", "before start {lapse}");
        assert_eq!(waiting["failureCode"], "lease-lapsed");
        installation.pass_the_pause().await;
        installation.kill_during(RESULT).await;
        installation.pass_the_lease().await;
    }
    let other = installation.start(plain_project(), &json!({}));
    let mut last = Process::worker(&installation.runtime);
    let held = status_until(&installation.runtime, &run, "attention").await;
    assert_eq!(held["failureCode"], "lease-lapsed");
    assert_eq!(held["uncertain"], false);
    status_until(&installation.runtime, &other, "finished").await;
    last.terminate();
    installation.stop();
}
