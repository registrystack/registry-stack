// SPDX-License-Identifier: Apache-2.0
//! `SIGKILL` to a real worker process, then a new process and no command of a
//! person. The products are stand-ins that count what reaches them.
#![cfg(feature = "postgres-test")]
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
const ACTION: &str = "/v1/actions/register-facility";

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

/// What the register says about its Action, as pinned in the project.
fn registry() -> Value {
    let contract: Value = serde_json::from_str(include_str!(
        "fixtures/breg-contracts/facilities.contract.json"
    ))
    .unwrap();
    let action = contract["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|action| action["id"] == "register-facility")
        .unwrap();
    let text = |id: &str, name: &str, length: u32| {
        json!({"id": id, "apiName": name, "required": true, "nullable": false,
            "classification": "internal",
            "schema": {"type": "string", "minLength": 1, "maxLength": length},
            "fieldType": {"type": "string", "minimumLength": 1, "maximumLength": length}})
    };
    json!({"id": "facility-registry", "version": "1", "revision": format!("sha256:{}", "c".repeat(64)),
    "metadataVersion": "2", "recordTypes": [], "operations": [], "actions": [{
        "id": "register-facility", "route": ACTION, "conditionRoute": null,
        "apiName": "registerFacility", "revision": action["revision"], "display": {},
        "execution": {"mode": "immediate"}, "inputMode": "fixed", "maximumInputStringBytes": null,
        "inputs": [
            text("facility-code", "facilityCode", 64), text("name", "name", 200),
            text("address-line", "addressLine", 240), text("city", "city", 120),
            text("postal-code", "postalCode", 24), text("jurisdiction", "jurisdiction", 40),
            {"id": "operator", "apiName": "operatorId", "required": true, "nullable": false,
                "classification": "internal", "schema": {"type": "string", "format": "uuid"},
                "fieldType": {"type": "reference", "target": "operator", "onDelete": "restrict"}}
        ],
        "referenceInputs": [{"input": "operator", "apiName": "operatorId",
            "targetRecordType": "operator"}],
        "requiredConditionKeys": [],
        "resultEffects": [
                {"effect": "facility", "recordType": "facility", "operation": "create"},
                {"effect": "assignment", "recordType": "facility-assignment", "operation": "create"}],
        "access": {"selectedProfile": "writer"},
        "routes": {"invoke": {"method": "POST", "path": ACTION,
            "operationId": "actions.register-facility.invoke", "requiresIdempotencyKey": true,
            "inputSchema": "action-register-facility-invoke-input",
            "responseSchema": "action-register-facility-invoke-response"}},
        "bounds": {"maximumTargets": 16, "maximumFieldMutations": 128,
            "maximumSnapshotBytes": 2_097_152}
    }]})
}

/// The products and the sign-in on one address. A request to the path in `hang`
/// is received and never answered.
#[derive(Clone, Default)]
struct Products {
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
}

const TOKEN: &str = "/token";
const RESULT: &str = "/v1/review-requests/00000000-0000-4000-8000-0000000000a1/result";
const REGISTRY: &str = "/v1/registry";

async fn answer(State(products): State<Products>, request: Request<Body>) -> Response<Body> {
    let path = request.uri().path().to_owned();
    if path == ACTION {
        let key = request.headers()["idempotency-key"].to_str().unwrap();
        products.registered.lock().unwrap().push(key.to_owned());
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
        TOKEN => (
            200,
            json!({"access_token": "fixture-token", "token_type": "Bearer", "expires_in": 3600,
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"}),
        ),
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
        let products = Products::default();
        let (url, task) = serve(Router::new().fallback(answer).with_state(products.clone())).await;
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let issuer = support::issuer().await;
        let mut config: RuntimeConfig = support::config(root.path(), &issuer, &url, &url);
        issuer.stop().await;
        let mut value = serde_json::to_value(&config.connections["applications"]).unwrap();
        value["authorization"]["tokenEndpoint"] = json!(format!("{url}{TOKEN}"));
        value["profile"] = json!("writer");
        if connection == "review" {
            value["type"] = json!("casework-review-producer");
            value["producer"] = json!("coordinator");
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

    async fn sql(&self, sql: &str) {
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").unwrap();
        let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        client
            .batch_execute(&sql.replace("{schema}", &self.namespace))
            .await
            .unwrap();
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

/// The register has the Action and its answer is lost. A person decides, and
/// nothing is sent again until then.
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

/// The worker reads the register a second time after it marked the command as
/// sent. It is killed there, and the Action changes before the next start. The
/// result is unknown to Coordinator, so the text of the refused lookup must not
/// lead to a cancel. The same command settles it when the Action is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_action_killed_after_its_mark_meets_a_changed_register_and_can_still_be_settled() {
    let installation = Installation::new("facilities").await;
    let run = installation.start(action_project(), &action_input());
    installation.kill_after(1, REGISTRY).await;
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
    assert!(installation.products.registered.lock().unwrap().is_empty());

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
    assert_eq!(installation.products.registered.lock().unwrap().len(), 1);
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
