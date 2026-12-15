// SPDX-License-Identifier: Apache-2.0
//! A wait-for step waits for a Casework review result. It reads the result
//! when the wait starts, again when an authentic completion event wakes it,
//! and on its own schedule otherwise; reads of one wait are at least thirty
//! seconds apart, and its correlation row ends with the wait. Isolated
//! synthetic PostgreSQL proof. Missing database configuration fails.
#![cfg(feature = "postgres-test")]
use async_trait::async_trait;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use chrono::Utc;
use registry_coordinator::{
    completion::receive_review_completion,
    definition::Definition,
    protocol::{
        AdapterSet, CallOutcome, CallRequest, CompletionObservation, Operation,
        ReconciliationOutcome,
    },
    reason::{CoordinatorReason, CoordinatorReasonCode, OperatorReference},
    store::{Actor, Store},
    worker::Worker,
};
use registry_platform_crypto::delivery_signature::{sign, DeliveryKey, DeliveryKeys};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

#[path = "support/database_clock.rs"]
mod database_clock;

const REQUEST: &str = "6f1d4c1e-2b7a-4c55-9a3e-1d2c3b4a5f60";
const RESULT: &str = "0b9e8d7c-6a5f-4e3d-8c2b-1a0f9e8d7c6b";
const MESSAGE: &str = "3c2b1a0f-9e8d-4c7b-a6f5-e4d3c2b1a0f9";
const APPLICATION: &str = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
const KEY: &[u8] = &[0xa7; 32];
const OLD_KEY: &[u8] = &[0x31; 32];
const RECIPIENT: &str = "coordinator-v1";

const FUNCTIONS: &str = include_str!("fixtures/review-wait/functions.rhai");

/// Variants of the same canonical fixture exercise cleanup and timeout races.
fn workflow_with_cancel(on_timeout: bool, on_cancel: bool, cleanup_wait: bool) -> String {
    let mut project = registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(include_str!("fixtures/review-wait/workflow.yaml").as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value();
    let workflow = &mut project["workflow"];
    let steps = workflow["steps"].as_object_mut().unwrap();
    steps.remove("confirm-withdrawal");
    steps.remove("decided-late");
    if on_timeout {
        steps.get_mut("withdraw").unwrap()["next"] = json!(if cleanup_wait {
            "cleanup-submit"
        } else {
            "withdrawn"
        });
        steps.insert("withdrawn".into(),json!({"type":"finish","outcome":"withdrawn","output":{"type":"fields","fields":{"cancellation":{"type":"step","step":"withdraw","path":"/outcome"}}}}));
        if cleanup_wait {
            // A cancellable wait must directly follow the call it observes, so
            // give cleanup-wait its own independent submission step.
            steps.insert(
                "cleanup-submit".into(),
                json!({
                    "type": "call",
                    "operation": "submit-review-request",
                    "input": {"type": "transform", "transform": "review-request", "inputs": {"input": {"type": "input"}}},
                    "next": "cleanup-wait",
                }),
            );
            steps.insert("cleanup-wait".into(),json!({"type":"wait-for","completion":{"step":"cleanup-submit","name":"result"},"timeoutSeconds":1209600,"next":"withdrawn","onCancel":"withdrawn"}));
        }
    } else {
        steps
            .get_mut("await-review")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("onTimeout");
        steps.remove("withdraw");
        steps.remove("withdrawn");
    }
    if on_cancel {
        steps.get_mut("await-review").unwrap()["onCancel"] = json!("withdraw");
    }
    let outcomes = workflow["outcomes"].as_object_mut().unwrap();
    outcomes.remove("decided-late");
    if on_timeout {
        outcomes.insert("withdrawn".into(),json!({"type":"object","additionalProperties":false,"required":["cancellation"],"properties":{"cancellation":{"type":"string"}}}));
    } else {
        outcomes.remove("withdrawn");
    }
    serde_norway::to_string(&project).unwrap()
}

fn subject() -> Value {
    json!({"source": "applications", "type": "application", "id": APPLICATION,
        "version": "1", "digest": format!("sha256:{}", "a".repeat(64))})
}

fn accepted() -> Value {
    json!({
        "requestId": REQUEST,
        "subject": subject(),
        "policy": {"id": "application-review", "version": "1",
            "digest": format!("sha256:{}", "b".repeat(64))},
        "submissionDigest": format!("sha256:{}", "c".repeat(64)),
    })
}

fn result(status: &str) -> Value {
    let accepted = accepted();
    let mut result = json!({
        "resultId": RESULT,
        "requestId": REQUEST,
        "subject": accepted["subject"],
        "policy": accepted["policy"],
        "submissionDigest": accepted["submissionDigest"],
        "status": status,
        "completedAt": "2026-10-11T10:00:00Z",
        "availableUntil": "2026-11-11T10:00:00Z",
    });
    if status == "rejected" {
        result["outcome"] = json!("not-eligible");
    }
    result
}

struct Fake {
    completion_keys: DeliveryKeys,
    reads: Mutex<VecDeque<CompletionObservation>>,
    submit_results: Mutex<VecDeque<CallOutcome>>,
    cancel_results: Mutex<VecDeque<CallOutcome>>,
    read_count: AtomicUsize,
    calls: Mutex<Vec<CallRequest>>,
    malformed_acceptance: bool,
    entered: Notify,
    release: Option<Semaphore>,
    call_entered: Notify,
    call_release: Option<Semaphore>,
}

impl Fake {
    fn new(reads: Vec<CompletionObservation>) -> Arc<Self> {
        Arc::new(Self::with(reads, vec![], false, None))
    }

    fn with_cancel(
        reads: Vec<CompletionObservation>,
        cancel_results: Vec<CallOutcome>,
    ) -> Arc<Self> {
        Arc::new(Self::with(reads, cancel_results, false, None))
    }

    fn with_submit(
        submit_results: Vec<CallOutcome>,
        cancel_results: Vec<CallOutcome>,
        call_release: Option<Semaphore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            submit_results: Mutex::new(submit_results.into()),
            call_release,
            ..Self::with(vec![], cancel_results, false, None)
        })
    }

    fn with(
        reads: Vec<CompletionObservation>,
        cancel_results: Vec<CallOutcome>,
        malformed_acceptance: bool,
        release: Option<Semaphore>,
    ) -> Self {
        Self {
            completion_keys: keys(KEY, None),
            reads: Mutex::new(reads.into()),
            submit_results: Mutex::new(VecDeque::new()),
            cancel_results: Mutex::new(cancel_results.into()),
            read_count: AtomicUsize::new(0),
            calls: Mutex::new(vec![]),
            malformed_acceptance,
            entered: Notify::new(),
            release,
            call_entered: Notify::new(),
            call_release: None,
        }
    }

    fn reads(&self) -> usize {
        self.read_count.load(Ordering::SeqCst)
    }

    fn operations(&self) -> Vec<Operation> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|call| call.operation)
            .collect()
    }

    fn requests(&self) -> Vec<CallRequest> {
        self.calls.lock().unwrap().clone()
    }
}

fn observation_failure(outcome: CallOutcome) -> CompletionObservation {
    match outcome {
        CallOutcome::Retryable { code, retry_after } => {
            CompletionObservation::Retryable { code, retry_after }
        }
        CallOutcome::Refused { code } | CallOutcome::Uncertain { code } => {
            CompletionObservation::Hold { code }
        }
        _ => CompletionObservation::Hold {
            code: "invalid-response".into(),
        },
    }
}

#[async_trait]
impl AdapterSet for Fake {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        self.calls.lock().unwrap().push(request.clone());
        match request.operation {
            Operation::SubmitReviewRequest => {
                if let Some(release) = &self.call_release {
                    self.call_entered.notify_one();
                    release.acquire().await.expect("release").forget();
                }
                if self.malformed_acceptance {
                    CallOutcome::Success(json!({"requestId": "not-an-identifier"}))
                } else {
                    self.submit_results
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or_else(|| CallOutcome::Success(accepted()))
                }
            }
            Operation::CancelReviewRequest => {
                assert_eq!(request.input["request"], accepted());
                self.cancel_results
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| {
                        CallOutcome::Success(
                            json!({"outcome": "cancelled", "result": result("cancelled")}),
                        )
                    })
            }
            Operation::SubmitMessage => CallOutcome::Success(
                json!({"id": MESSAGE,"status":"queued","links":{"self":format!("/v1/messages/{MESSAGE}"),"cancel":format!("/v1/messages/{MESSAGE}/cancel")}}),
            ),
            operation => panic!("unexpected operation {}", operation.as_str()),
        }
    }

    async fn observe_completion(
        &self,
        request: &CallRequest,
        accepted_request: &Value,
        _completion: &registry_coordinator::definition::CompletionDefinition,
    ) -> CompletionObservation {
        let connection = request.connection.as_str();
        assert_eq!(connection, "review");
        assert_eq!(accepted_request, &accepted());
        self.read_count.fetch_add(1, Ordering::SeqCst);
        if let Some(release) = &self.release {
            self.entered.notify_one();
            release.acquire().await.expect("release").forget();
        }
        self.reads
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(CompletionObservation::Pending { retry_after: None })
    }

    fn observation_interval(
        &self,
        connection: &str,
        _completion: &registry_coordinator::definition::CompletionDefinition,
    ) -> u32 {
        assert_eq!(connection, "review");
        900
    }

    fn review_completion(&self, recipient: &str) -> Option<(&str, &DeliveryKeys)> {
        (recipient == RECIPIENT).then_some(("review", &self.completion_keys))
    }
}

struct Harness {
    url: String,
    namespace: String,
    store: Arc<Store>,
    definition: Definition,
    _project: tempfile::TempDir,
}

async fn harness(on_timeout: bool) -> Harness {
    harness_with_cancel(on_timeout, false).await
}

async fn harness_with_cancel(on_timeout: bool, on_cancel: bool) -> Harness {
    harness_with_options(on_timeout, on_cancel, false).await
}

async fn harness_with_options(on_timeout: bool, on_cancel: bool, cleanup_wait: bool) -> Harness {
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").expect(
        "COORDINATOR_TEST_DATABASE_URL must name a disposable synthetic PostgreSQL 17+ database",
    );
    let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
    let store = Arc::new(
        Store::connect(&url, &namespace)
            .await
            .expect("local disposable connection"),
    );
    store.migrate().await.expect("isolated migration");
    let project = tempfile::tempdir().expect("project");
    std::fs::write(
        project.path().join("workflow.yaml"),
        workflow_with_cancel(on_timeout, on_cancel, cleanup_wait),
    )
    .expect("workflow");
    std::fs::write(project.path().join("functions.rhai"), FUNCTIONS).expect("transforms");
    let definition = Definition::load(project.path()).expect("valid synthetic definition");
    Harness {
        url,
        namespace,
        store,
        definition,
        _project: project,
    }
}

fn operator() -> Actor {
    Actor {
        issuer: "https://issuer.example.invalid".into(),
        subject: "synthetic-operator".into(),
        client_id: "synthetic-operator-client".into(),
        operator: true,
    }
}

fn reason(code: CoordinatorReasonCode, reference: &str) -> CoordinatorReason {
    CoordinatorReason {
        reason_code: code,
        operator_reference: Some(
            OperatorReference::parse(reference).expect("valid synthetic operator reference"),
        ),
    }
}

/// One wait row, as the database holds it.
struct WaitRow {
    woken: bool,
    read: bool,
    key_names_request: bool,
}

impl Harness {
    async fn admit(&self) -> Uuid {
        self.store
            .admit(
                &self.definition,
                json!({
                    "applicationId": APPLICATION,
                    "applicationVersion": "1",
                    "applicationDigest": format!("sha256:{}", "a".repeat(64)),
                    "email": "applicant@example.invalid",
                }),
                "synthetic-producer",
                &Uuid::new_v4().to_string(),
                "binding-a",
            )
            .await
            .expect("admit")
    }

    async fn client(&self) -> tokio_postgres::Client {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .expect("test connection");
        tokio::spawn(async move {
            connection.await.expect("test connection finishes");
        });
        client
    }

    async fn sql(&self, sql: &str) {
        self.client()
            .await
            .batch_execute(&sql.replace("{schema}", &self.namespace))
            .await
            .expect("synthetic test transition");
    }

    /// Seconds from the database clock until the waiting step is next due,
    /// while its job is pending.
    async fn due_in(&self, run: Uuid) -> Option<f64> {
        self.client()
            .await
            .query_opt(
                &format!("SELECT EXTRACT(EPOCH FROM next_attempt_at-clock_timestamp())::float8 FROM {}.jobs WHERE run_id=$1 AND step='await-review' AND state='pending'", self.namespace),
                &[&run],
            )
            .await
            .unwrap()
            .map(|row| row.get(0))
    }

    /// Make the waiting step due now, as the passing of its recheck time would.
    async fn make_due(&self, run: Uuid) {
        self.client().await.execute(&format!("UPDATE {}.completion_waits SET not_before=clock_timestamp()-interval '1 second' WHERE run_id=$1",self.namespace),&[&run]).await.unwrap();
        let changed = self
            .client()
            .await
            .execute(
                &format!("UPDATE {}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND step='await-review' AND state='pending'", self.namespace),
                &[&run],
            )
            .await
            .unwrap();
        assert_eq!(changed, 1, "the waiting step is pending");
    }

    async fn wait_row(&self, run: Uuid) -> Option<WaitRow> {
        self.client()
            .await
            .query_opt(
                &format!("SELECT woken_at IS NOT NULL, read_at IS NOT NULL, position($2 in wait_key)>0 FROM {}.completion_waits WHERE run_id=$1", self.namespace),
                &[&run, &REQUEST.replace('-', "")],
            )
            .await
            .unwrap()
            .map(|row| WaitRow {
                woken: row.get(0),
                read: row.get(1),
                key_names_request: row.get(2),
            })
    }

    async fn job_state(&self, run: Uuid) -> String {
        self.client()
            .await
            .query_one(
                &format!(
                    "SELECT state FROM {}.jobs WHERE run_id=$1 AND step='await-review'",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// Run the worker until it has nothing due.
    async fn drain(&self, worker: &Worker) {
        for _ in 0..16 {
            if !worker.tick().await.expect("worker progress") {
                return;
            }
        }
        panic!("the worker kept finding due work");
    }

    /// Replace the run's retained definition with one this version refuses to
    /// restore, sealed the way the store seals it.
    async fn incompatible_snapshot(&self, run: Uuid) {
        use base64::Engine as _;
        use registry_platform_crypto::sealed_value::{seal, Context};
        let mut snapshot: Value =
            serde_json::from_str(&self.definition.snapshot().unwrap()).unwrap();
        snapshot["interpreterAbi"] = json!("unsupported-interpreter-abi");
        let id = run.to_string();
        let envelope = seal(
            &[0x11; 32],
            &Context {
                domain: "registry-coordinator/state/v1",
                scope: &[&self.namespace, &id, "snapshot", ""],
                key_version: 1,
            },
            &serde_json::to_vec(&snapshot.to_string()).unwrap(),
        )
        .unwrap();
        let sealed = json!({"sealedCoordinatorV1":base64::engine::general_purpose::STANDARD.encode(envelope)});
        self.client()
            .await
            .execute(
                &format!(
                    "UPDATE {}.runs SET snapshot=$2 WHERE run_id=$1",
                    self.namespace
                ),
                &[&run, &sealed],
            )
            .await
            .unwrap();
    }
}

fn keys(current: &[u8], previous: Option<&[u8]>) -> DeliveryKeys {
    DeliveryKeys::new(
        DeliveryKey::new(current).unwrap(),
        previous.map(|key| DeliveryKey::new(key).unwrap()),
    )
    .unwrap()
}

fn completion_headers(keys: &DeliveryKeys, recipient: &str, event: Uuid, body: &[u8]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let id = event.to_string();
    let timestamp = Utc::now().timestamp().try_into().unwrap();
    let signature = sign(keys, &id, timestamp, body).unwrap();
    for (name, value) in [
        ("registry-recipient-binding", recipient),
        ("content-type", "application/json"),
        ("webhook-id", &id),
        ("webhook-timestamp", &timestamp.to_string()),
        ("webhook-signature", &signature),
    ] {
        headers.insert(name, HeaderValue::from_str(value).unwrap());
    }
    headers
}

fn completion_body(event: Uuid, request: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": "review.completed",
        "eventId": event,
        "requestId": request,
        "resultId": RESULT,
        "completedAt": Utc::now().to_rfc3339(),
    }))
    .unwrap()
}

/// Deliver one authentic completion event for `request`.
async fn complete(h: &Harness, adapters: &dyn AdapterSet, request: &str) -> StatusCode {
    let event = Uuid::new_v4();
    let body = completion_body(event, request);
    receive_review_completion(
        &h.store,
        adapters,
        &completion_headers(&keys(KEY, None), RECIPIENT, event, &body),
        Some(&body),
    )
    .await
    .status()
}

async fn status(h: &Harness, run: Uuid) -> (String, Option<String>, Option<String>) {
    let status = h.store.status(run).await.expect("status");
    (status.state, status.outcome, status.failure_code)
}

#[tokio::test]
async fn the_first_read_catches_a_result_completed_before_the_wait_started() {
    let h = harness(true).await;
    let fake = Fake::new(vec![CompletionObservation::Settled(result("approved"))]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    // The event arrives before any wait for its request exists: it is
    // accepted and changes nothing.
    assert_eq!(
        complete(&h, fake.as_ref(), REQUEST).await,
        StatusCode::NO_CONTENT
    );
    assert!(worker.tick().await.unwrap(), "submit the review request");
    let row = h.wait_row(run).await.expect("the wait starts with its row");
    assert!(!row.woken && !row.read);
    assert!(
        !row.key_names_request,
        "the correlation key is a keyed hash, never the request identifier"
    );
    assert!(h.due_in(run).await.unwrap() <= 0.5, "read at wait start");
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1);
    assert_eq!(
        status(&h, run).await,
        ("finished".into(), Some("notice-sent".into()), None)
    );
    assert_eq!(
        fake.operations(),
        [Operation::SubmitReviewRequest, Operation::SubmitMessage]
    );
    assert!(
        h.wait_row(run).await.is_none(),
        "a settled wait ends its row"
    );
}

#[tokio::test]
async fn a_scheduled_read_settles_a_result_without_any_event() {
    let h = harness(true).await;
    let fake = Fake::new(vec![
        CompletionObservation::Pending { retry_after: None },
        CompletionObservation::Settled(result("rejected")),
    ]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1);
    let due = h.due_in(run).await.expect("the wait is scheduled again");
    assert!(
        (895.0..=900.5).contains(&due),
        "the next read waits the configured check interval: {due}"
    );
    assert_eq!(status(&h, run).await.0, "running");
    assert!(h.wait_row(run).await.unwrap().read);
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2);
    assert_eq!(
        status(&h, run).await,
        ("finished".into(), Some("rejected".into()), None)
    );
    assert_eq!(fake.operations(), [Operation::SubmitReviewRequest]);
    assert!(h.wait_row(run).await.is_none());
}

#[tokio::test]
async fn a_burst_of_events_reads_at_most_once_in_thirty_seconds() {
    let h = harness(true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1, "the wait read its result when it started");
    for _ in 0..12 {
        assert_eq!(
            complete(&h, fake.as_ref(), REQUEST).await,
            StatusCode::NO_CONTENT
        );
    }
    let due = h.due_in(run).await.unwrap();
    assert!(
        (25.0..=30.5).contains(&due),
        "a wake brings the read forward to thirty seconds after the last: {due}"
    );
    assert!(h.wait_row(run).await.unwrap().woken);
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1, "duplicate events never read early");
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2);
    // A wake that came before this read started is spent: the next read
    // waits the configured interval again.
    let due = h.due_in(run).await.unwrap();
    assert!((895.0..=900.5).contains(&due), "{due}");
    assert_eq!(status(&h, run).await.0, "running");
}

#[tokio::test]
async fn an_event_during_a_read_schedules_one_more_read_thirty_seconds_later() {
    let h = harness(true).await;
    let fake = Arc::new(Fake::with(vec![], vec![], false, Some(Semaphore::new(0))));
    let worker = Arc::new(Worker::new(h.store.clone(), fake.clone()));
    let run = h.admit().await;
    assert!(worker.tick().await.unwrap(), "submit the review request");
    let reading = tokio::spawn({
        let worker = worker.clone();
        async move { worker.tick().await }
    });
    fake.entered.notified().await;
    assert_eq!(
        complete(&h, fake.as_ref(), REQUEST).await,
        StatusCode::NO_CONTENT
    );
    fake.release.as_ref().unwrap().add_permits(1);
    assert!(reading.await.unwrap().unwrap());
    let due = h.due_in(run).await.unwrap();
    assert!(
        (25.0..=30.5).contains(&due),
        "the read in flight may have missed the result, so another follows: {due}"
    );
}

#[tokio::test]
async fn an_event_for_an_unknown_request_is_accepted_and_changes_nothing() {
    let h = harness(true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    let before = h.due_in(run).await.unwrap();
    assert_eq!(
        complete(&h, fake.as_ref(), &Uuid::new_v4().to_string()).await,
        StatusCode::NO_CONTENT,
        "an authentic sender learns nothing about which requests exist"
    );
    assert!(!h.wait_row(run).await.unwrap().woken);
    assert!(h.due_in(run).await.unwrap() > before - 5.0);
}

#[tokio::test]
async fn a_repeated_completion_wakes_one_wait_once() {
    let h = harness(true).await;
    let fake = Fake::new(vec![
        CompletionObservation::Pending { retry_after: None },
        CompletionObservation::Settled(result("approved")),
    ]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    let event = Uuid::new_v4();
    let body = completion_body(event, REQUEST);
    let headers = completion_headers(&keys(KEY, None), RECIPIENT, event, &body);
    for _ in 0..2 {
        assert_eq!(
            receive_review_completion(&h.store, fake.as_ref(), &headers, Some(&body))
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
    }
    assert!(h.wait_row(run).await.unwrap().woken);
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2);
    assert!(h.wait_row(run).await.is_none());
    assert_eq!(
        receive_review_completion(&h.store, fake.as_ref(), &headers, Some(&body))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2);
}

#[tokio::test]
async fn a_completion_signed_during_rotation_wakes_the_wait() {
    let h = harness(true).await;
    let fake = Arc::new(Fake {
        completion_keys: keys(KEY, Some(OLD_KEY)),
        ..Fake::with(vec![], vec![], false, None)
    });
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    let event = Uuid::new_v4();
    let body = completion_body(event, REQUEST);
    let headers = completion_headers(&keys(OLD_KEY, None), RECIPIENT, event, &body);
    assert_eq!(
        receive_review_completion(&h.store, fake.as_ref(), &headers, Some(&body))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(h.wait_row(run).await.unwrap().woken);
}

#[tokio::test]
async fn an_inauthentic_or_malformed_event_is_refused_and_wakes_nothing() {
    let h = harness(true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    let event = Uuid::new_v4();
    let body = completion_body(event, REQUEST);
    let mut cases: Vec<(&str, HeaderMap, Option<Vec<u8>>, StatusCode)> = vec![
        (
            "a forged signature",
            completion_headers(&keys(&[0x90; 32], None), RECIPIENT, event, &body),
            Some(body.clone()),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "another recipient",
            completion_headers(&keys(KEY, None), "another-recipient", event, &body),
            Some(body.clone()),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "a replayed body under another event key",
            completion_headers(&keys(KEY, None), RECIPIENT, Uuid::new_v4(), &body),
            Some(body.clone()),
            StatusCode::BAD_REQUEST,
        ),
    ];
    let mut missing = completion_headers(&keys(KEY, None), RECIPIENT, event, &body);
    missing.remove("webhook-signature");
    cases.push((
        "no signature",
        missing,
        Some(body.clone()),
        StatusCode::UNAUTHORIZED,
    ));
    let mut text = completion_headers(&keys(KEY, None), RECIPIENT, event, &body);
    text.insert("content-type", HeaderValue::from_static("text/plain"));
    cases.push((
        "another media type",
        text,
        Some(body.clone()),
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
    ));
    for (case, headers, body, expected) in cases {
        let response =
            receive_review_completion(&h.store, fake.as_ref(), &headers, body.as_deref()).await;
        assert_eq!(response.status(), expected, "{case}");
        assert_eq!(response.headers()["cache-control"], "no-store", "{case}");
        if expected == StatusCode::UNAUTHORIZED {
            assert_eq!(
                response.headers()["www-authenticate"],
                "Registry-Signature scheme=\"standard-webhooks\", version=\"v1\"",
                "{case}"
            );
        }
        assert_eq!(
            response.headers()["content-type"],
            "application/problem+json",
            "{case}"
        );
        let problem: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        let code = match expected {
            StatusCode::UNAUTHORIZED => "authentication.refused",
            StatusCode::BAD_REQUEST => "request.invalid",
            _ => "request.unsupported-media-type",
        };
        assert_eq!(problem["code"], code, "{case}");
        assert_eq!(problem["status"], expected.as_u16(), "{case}");
        let response_body = problem.to_string();
        for name in ["webhook-signature", "webhook-id"] {
            if let Some(value) = headers.get(name) {
                assert!(
                    !response_body.contains(value.to_str().unwrap()),
                    "a refusal omits {name}: {case}"
                );
            }
        }
    }
    assert!(!h.wait_row(run).await.unwrap().woken);
    let due = h.due_in(run).await.unwrap();
    assert!(due > 800.0, "no refused event moved the read: {due}");
    assert_eq!(fake.reads(), 1);
}

#[tokio::test]
async fn a_timeout_continues_at_its_timeout_route_and_withdraws_the_request() {
    let h = harness(true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second', started_at=clock_timestamp()-interval '1209601 seconds'")
        .await;
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2, "a last read precedes the timeout");
    assert_eq!(
        status(&h, run).await,
        ("finished".into(), Some("withdrawn".into()), None)
    );
    assert_eq!(
        fake.operations(),
        [
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest
        ]
    );
    assert!(h.wait_row(run).await.is_none());
}

/// Each wake spends a read from the budget. A wait woken until its budget
/// is spent still reaches its timeout route when the timeout comes.
#[tokio::test]
async fn a_wait_woken_many_times_still_reaches_its_timeout_route() {
    let h = harness(true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    // Ninety seconds at the thirty-second floor allow four reads.
    h.sql("UPDATE {schema}.completion_waits SET started_at=timeout_at-interval '90 seconds'")
        .await;
    for _ in 0..3 {
        assert_eq!(
            complete(&h, fake.as_ref(), REQUEST).await,
            StatusCode::NO_CONTENT
        );
        h.make_due(run).await;
        h.drain(&worker).await;
    }
    assert_eq!(fake.reads(), 4);
    assert_eq!(
        complete(&h, fake.as_ref(), REQUEST).await,
        StatusCode::NO_CONTENT
    );
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second', started_at=clock_timestamp()-interval '91 seconds'")
        .await;
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 4, "no read past the budget");
    assert_eq!(
        status(&h, run).await,
        ("finished".into(), Some("withdrawn".into()), None)
    );
    assert!(h.wait_row(run).await.is_none());
}

#[tokio::test]
async fn a_result_found_by_the_last_read_wins_over_the_timeout() {
    let h = harness(true).await;
    let fake = Fake::new(vec![
        CompletionObservation::Pending { retry_after: None },
        CompletionObservation::Settled(result("approved")),
    ]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second', started_at=clock_timestamp()-interval '1209601 seconds'")
        .await;
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        ("finished".into(), Some("notice-sent".into()), None)
    );
}

#[tokio::test]
async fn the_service_deadline_reads_the_result_before_taking_its_route() {
    for (last, expected) in [
        (
            CompletionObservation::Settled(result("approved")),
            "notice-sent",
        ),
        (
            CompletionObservation::Pending { retry_after: None },
            "service-expired",
        ),
    ] {
        let mut h = harness(true).await;
        let mut authored = registry_platform_yaml::Reader::new("workflow.yaml")
            .scan(workflow_with_cancel(true, false, false).as_bytes())
            .unwrap()
            .unwrap()
            .to_json_value();
        let workflow = &mut authored["workflow"];
        workflow["serviceDeadlineSeconds"] = json!(60);
        workflow["onDeadline"] = json!("service-expired");
        workflow["steps"]["service-expired"] = json!({"type":"finish","outcome":"service-expired"});
        workflow["outcomes"]["service-expired"] = json!({"type":"null"});
        std::fs::write(
            h._project.path().join("workflow.yaml"),
            authored.to_string(),
        )
        .unwrap();
        h.definition = Definition::load(h._project.path()).unwrap();
        let fake = Fake::new(vec![
            CompletionObservation::Pending { retry_after: None },
            last,
        ]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        assert_eq!(fake.reads(), 1);
        let before = h.store.inspect(run, "binding-a").await.unwrap();
        assert_eq!(
            before.waits[0].timeout_at,
            before.run.admitted_at + chrono::Duration::seconds(60)
        );
        h.sql("WITH due AS (UPDATE {schema}.runs SET service_deadline_at=clock_timestamp()-interval '1 second' RETURNING run_id,service_deadline_at) UPDATE {schema}.completion_waits w SET timeout_at=due.service_deadline_at,started_at=due.service_deadline_at-interval '60 seconds' FROM due WHERE w.run_id=due.run_id").await;
        h.make_due(run).await;
        h.drain(&worker).await;
        assert_eq!(fake.reads(), 2);
        assert_eq!(
            status(&h, run).await,
            ("finished".into(), Some(expected.into()), None)
        );
        assert!(!fake.operations().contains(&Operation::CancelReviewRequest));
        assert!(h.wait_row(run).await.is_none());
    }
}

#[tokio::test]
async fn a_read_shortly_before_the_timeout_schedules_the_last_read_at_the_timeout() {
    let h = harness(true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    h.sql(
        "UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()+interval '10 seconds'",
    )
    .await;
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2);
    let due = h.due_in(run).await.expect("the wait is scheduled again");
    assert!(
        (0.0..=10.5).contains(&due),
        "the read spacing never carries the last read past the timeout: {due}"
    );
}

#[tokio::test]
async fn a_timeout_without_a_timeout_route_fails_the_run() {
    let h = harness(false).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second', started_at=clock_timestamp()-interval '1209601 seconds'")
        .await;
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        ("failed".into(), None, Some("wait-timed-out".into()))
    );
    assert!(h.wait_row(run).await.is_none());
    assert_eq!(fake.operations(), [Operation::SubmitReviewRequest]);
}

#[tokio::test]
async fn concealed_or_expired_results_hold_without_inventing_a_terminal_outcome() {
    for (read, code) in [
        (
            CompletionObservation::Hold {
                code: "review-request-unknown".into(),
            },
            "review-request-unknown",
        ),
        (
            CompletionObservation::Hold {
                code: "review-result-expired".into(),
            },
            "review-result-expired",
        ),
    ] {
        let h = harness(true).await;
        let fake = Fake::new(vec![read]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        assert_eq!(
            status(&h, run).await,
            ("attention".into(), None, Some(code.into()))
        );
        assert!(h.wait_row(run).await.is_some(), "{code}");
        let inspection = h.store.inspect(run, "binding-a").await.unwrap();
        assert!(
            inspection.recovery.retry_allowed,
            "{code}: exact read-only recovery remains available"
        );
        assert!(
            !inspection.run.uncertain,
            "missing observation is not dispatch ambiguity"
        );
        h.store.retry_same(run, "binding-a").await.unwrap();
        h.drain(&worker).await;
        assert_eq!(fake.reads(), 1, "{code}");
    }
}

#[tokio::test]
async fn a_failing_read_without_a_pause_waits_the_retry_ceiling_and_keeps_its_row() {
    let h = harness(true).await;
    let fake = Fake::new(vec![observation_failure(CallOutcome::Retryable {
        code: "transport-unavailable".into(),
        retry_after: None,
    })]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    let due = h.due_in(run).await.unwrap();
    assert!(
        (295.0..=300.5).contains(&due),
        "the retry ceiling, under the 900-second check interval: {due}"
    );
    assert_eq!(status(&h, run).await.0, "running");
    assert!(h.wait_row(run).await.unwrap().read);
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2);
    assert_eq!(status(&h, run).await.0, "running");
}

#[tokio::test]
async fn failing_reads_before_the_timeout_keep_waiting_and_an_event_still_wakes_the_wait() {
    let h = harness(true).await;
    let unavailable = |retry_after| {
        observation_failure(CallOutcome::Retryable {
            code: "transport-unavailable".into(),
            retry_after,
        })
    };
    let mut reads: Vec<CompletionObservation> = (0..10).map(|_| unavailable(None)).collect();
    reads.push(unavailable(Some(std::time::Duration::from_secs(600))));
    reads.push(CompletionObservation::Settled(result("approved")));
    let fake = Fake::new(reads);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    for failures in 1..11 {
        assert_eq!(
            status(&h, run).await.0,
            "running",
            "{failures} failing reads spend no attempt budget"
        );
        let due = h.due_in(run).await.unwrap();
        assert!((295.0..=300.5).contains(&due), "{failures}: {due}");
        h.make_due(run).await;
        h.drain(&worker).await;
    }
    assert_eq!(fake.reads(), 11);
    assert_eq!(status(&h, run).await.0, "running");
    assert!(h.wait_row(run).await.unwrap().read);
    let due = h.due_in(run).await.unwrap();
    assert!(
        (595.0..=600.5).contains(&due),
        "a pause the product asks for is honoured: {due}"
    );
    assert_eq!(
        complete(&h, fake.as_ref(), REQUEST).await,
        StatusCode::NO_CONTENT
    );
    let due = h.due_in(run).await.unwrap();
    assert!(
        (595.0..=600.5).contains(&due),
        "a completion event cannot bypass Retry-After: {due}"
    );
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 12);
    assert_eq!(
        status(&h, run).await,
        ("finished".into(), Some("notice-sent".into()), None)
    );
    assert!(h.wait_row(run).await.is_none());
}

#[tokio::test]
async fn a_refused_read_holds_the_wait_for_an_operator_and_keeps_its_row() {
    let h = harness(true).await;
    let fake = Fake::new(vec![
        observation_failure(CallOutcome::Refused {
            code: "product-forbidden".into(),
        }),
        CompletionObservation::Settled(result("approved")),
    ]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        ("attention".into(), None, Some("product-forbidden".into()))
    );
    assert!(h.wait_row(run).await.is_some());
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    assert!(inspection.recovery.retry_allowed);
    h.store.retry_same(run, "binding-a").await.unwrap();
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1, "operator retry preserves the read floor");
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        ("finished".into(), Some("notice-sent".into()), None)
    );
    assert!(h.wait_row(run).await.is_none());
}

#[tokio::test]
async fn cancelling_a_waiting_run_ends_its_row() {
    let h = harness(true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert!(h.wait_row(run).await.is_some());
    let cancelled = h
        .store
        .cancel_owned(
            run,
            &operator(),
            &reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "synthetic-withdrawal",
            ),
        )
        .await
        .unwrap();
    assert_eq!(cancelled.state, "cancelled");
    assert!(h.wait_row(run).await.is_none());
    assert_eq!(
        complete(&h, fake.as_ref(), REQUEST).await,
        StatusCode::NO_CONTENT
    );
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1);
}

#[tokio::test]
async fn authored_cancellation_advances_cleanup_once_and_repeated_cancel_does_not_stop_it() {
    let h = harness_with_cancel(true, true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert!(h.wait_row(run).await.is_some());

    let routed = h
        .store
        .cancel_owned(
            run,
            &operator(),
            &reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "synthetic-authored-withdrawal",
            ),
        )
        .await
        .unwrap();
    assert_eq!(routed.step, "withdraw");
    assert!(!routed.cancel_requested);
    assert!(routed.authored_cancel_requested);
    assert!(h.wait_row(run).await.is_none());

    let repeated = h
        .store
        .cancel_owned(
            run,
            &operator(),
            &reason(CoordinatorReasonCode::RequestWithdrawn, "synthetic-repeat"),
        )
        .await
        .unwrap();
    assert_eq!(repeated.step, "withdraw");
    assert!(!repeated.cancel_requested);
    assert!(repeated.authored_cancel_requested);

    h.drain(&worker).await;
    let finished = h.store.status(run).await.unwrap();
    assert_eq!(finished.state, "finished");
    assert_eq!(finished.outcome.as_deref(), Some("withdrawn"));
    assert!(!finished.cancel_requested);
    assert!(finished.authored_cancel_requested);
    assert_eq!(
        fake.operations(),
        [
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest
        ]
    );
}

#[tokio::test]
async fn historical_authored_cancellation_does_not_apply_to_a_later_wait() {
    let h = harness_with_options(true, true, true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;

    h.store
        .cancel_owned(
            run,
            &operator(),
            &reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "synthetic-authored-withdrawal",
            ),
        )
        .await
        .unwrap();
    h.drain(&worker).await;

    let waiting = h.store.status(run).await.unwrap();
    assert_eq!(waiting.step, "cleanup-wait");
    assert_eq!(waiting.state, "running");
    assert!(waiting.authored_cancel_requested);
    assert!(!waiting.cancel_requested);
    assert!(h.wait_row(run).await.is_some());
    assert_eq!(fake.reads(), 2, "both distinct waits performed one read");

    let repeated = h
        .store
        .cancel_owned(
            run,
            &operator(),
            &reason(CoordinatorReasonCode::RequestWithdrawn, "synthetic-repeat"),
        )
        .await
        .unwrap();
    assert_eq!(repeated.step, "cleanup-wait");
    assert_eq!(repeated.state, "running");
    assert!(!repeated.cancel_requested);
}

#[tokio::test]
async fn an_operator_cancel_wins_over_a_later_service_deadline() {
    // Cleanup reaches a wait-until, then a wait-for, or the wait-for alone.
    for cleanup_until in [false, true] {
        let mut h = harness_with_options(true, true, true).await;
        let mut authored = registry_platform_yaml::Reader::new("workflow.yaml")
            .scan(workflow_with_cancel(true, true, true).as_bytes())
            .unwrap()
            .unwrap()
            .to_json_value();
        let workflow = &mut authored["workflow"];
        workflow["serviceDeadlineSeconds"] = json!(60);
        workflow["onDeadline"] = json!("service-expired");
        workflow["steps"]["service-expired"] = json!({"type":"finish","outcome":"service-expired"});
        workflow["outcomes"]["service-expired"] = json!({"type":"null"});
        if cleanup_until {
            workflow["steps"]["withdraw"]["next"] = json!("cleanup-until");
            workflow["steps"]["cleanup-until"] = json!({"type":"wait-until","waitUntil":{"type":"literal","value":"2000-01-01T00:00:00Z"},"next":"cleanup-submit"});
        }
        std::fs::write(
            h._project.path().join("workflow.yaml"),
            authored.to_string(),
        )
        .unwrap();
        h.definition = Definition::load(h._project.path()).unwrap();
        let fake = Fake::new(vec![
            CompletionObservation::Pending { retry_after: None },
            CompletionObservation::Pending { retry_after: None },
            CompletionObservation::Settled(result("cancelled")),
        ]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        let routed = h
            .store
            .cancel_owned(
                run,
                &operator(),
                &reason(
                    CoordinatorReasonCode::RequestWithdrawn,
                    "synthetic-authored-withdrawal",
                ),
            )
            .await
            .unwrap();
        assert_eq!(routed.step, "withdraw");
        // The service deadline passes while cleanup runs.
        h.sql("UPDATE {schema}.runs SET service_deadline_at=clock_timestamp()-interval '1 second' WHERE service_deadline_at IS NOT NULL").await;
        h.drain(&worker).await;
        let waiting = h.store.status(run).await.unwrap();
        assert_eq!(
            (waiting.step.as_str(), waiting.state.as_str()),
            ("cleanup-wait", "running"),
            "cleanup-until {cleanup_until}: the cleanup wait is not diverted"
        );
        assert_eq!(fake.reads(), 2);
        let cleared: bool = h
            .client()
            .await
            .query_one(
                &format!(
                    "SELECT service_deadline_at IS NULL FROM {}.runs WHERE run_id=$1",
                    h.namespace
                ),
                &[&run],
            )
            .await
            .unwrap()
            .get(0);
        assert!(cleared, "the routed cancel ends the service deadline");
        h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp()-interval '1 second'; UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE step='cleanup-wait' AND state='pending'").await;
        h.drain(&worker).await;
        assert_eq!(fake.reads(), 3);
        assert_eq!(
            status(&h, run).await,
            ("finished".into(), Some("withdrawn".into()), None),
            "cleanup-until {cleanup_until}"
        );
        assert!(h.wait_row(run).await.is_none());
    }
}

#[tokio::test]
async fn authored_wait_cancellation_refuses_a_corrupted_snapshot_without_stopping_the_run() {
    let h = harness_with_cancel(true, true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake);
    let run = h.admit().await;
    h.drain(&worker).await;
    h.client()
        .await
        .execute(
            &format!(
                "UPDATE {}.runs SET snapshot='{{}}'::jsonb WHERE run_id=$1",
                h.namespace
            ),
            &[&run],
        )
        .await
        .unwrap();

    let failure = h
        .store
        .cancel_owned(
            run,
            &operator(),
            &reason(
                CoordinatorReasonCode::Incident,
                "synthetic-corrupt-snapshot",
            ),
        )
        .await
        .expect_err("snapshot corruption must not silently select ordinary cancellation");
    assert_eq!(failure.code, "store-unavailable");
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.step, "await-review");
    assert_eq!(
        status.step_label, None,
        "a snapshot that cannot be read has no label"
    );
    assert_eq!(status.state, "running");
    assert!(!status.cancel_requested);
    assert!(!status.authored_cancel_requested);
    assert!(h.wait_row(run).await.is_some());
}

#[tokio::test]
async fn cancelling_a_wait_whose_definition_does_not_restore_never_routes_its_cleanup() {
    let h = harness_with_cancel(true, true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    let (calls, reads) = (fake.requests().len(), fake.reads());
    h.incompatible_snapshot(run).await;

    let refusal = h
        .store
        .cancel_owned(
            run,
            &operator(),
            &reason(CoordinatorReasonCode::Incident, "synthetic-held-wait"),
        )
        .await
        .expect_err("a refused definition's cleanup must never run");
    assert_eq!(refusal.code, "definition-refused", "{refusal:?}");
    assert!(refusal.message.contains("definition.abi"), "{refusal:?}");
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.step, "await-review");
    assert!(!status.cancel_requested);
    assert!(!status.authored_cancel_requested);
    assert!(h.wait_row(run).await.is_some());
    h.drain(&worker).await;
    assert_eq!((fake.requests().len(), fake.reads()), (calls, reads));
}

#[tokio::test]
async fn authored_cancellation_fences_an_inflight_result_read() {
    let h = harness_with_cancel(true, true).await;
    let fake = Arc::new(Fake::with(
        vec![CompletionObservation::Settled(result("approved"))],
        vec![],
        false,
        Some(Semaphore::new(0)),
    ));
    let worker = Arc::new(Worker::new(h.store.clone(), fake.clone()));
    let run = h.admit().await;
    assert!(worker.tick().await.unwrap(), "submit the review request");
    let reading = tokio::spawn({
        let worker = worker.clone();
        async move { worker.tick().await }
    });
    fake.entered.notified().await;
    let routed = h
        .store
        .cancel_owned(
            run,
            &operator(),
            &reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "synthetic-read-race",
            ),
        )
        .await
        .unwrap();
    assert!(routed.authored_cancel_requested);
    assert!(!routed.cancel_requested);
    fake.release.as_ref().unwrap().add_permits(1);
    assert!(reading.await.unwrap().unwrap());
    h.drain(worker.as_ref()).await;
    let finished = h.store.status(run).await.unwrap();
    assert_eq!(finished.outcome.as_deref(), Some("withdrawn"));
    assert_eq!(
        fake.operations(),
        [
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest
        ],
        "the settled result cannot advance notify after cancellation won the fence"
    );
}

#[tokio::test]
async fn a_result_that_advances_first_keeps_the_truthful_non_wait_cancellation_semantics() {
    let h = harness_with_cancel(true, true).await;
    let fake = Fake::new(vec![CompletionObservation::Settled(result("approved"))]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    assert!(worker.tick().await.unwrap(), "submit the review request");
    assert!(worker.tick().await.unwrap(), "settle the review wait");
    assert_eq!(h.store.status(run).await.unwrap().step, "decide");

    let cancelled = h
        .store
        .cancel_owned(
            run,
            &operator(),
            &reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "synthetic-result-won",
            ),
        )
        .await
        .unwrap();
    assert!(cancelled.cancel_requested);
    assert!(!cancelled.authored_cancel_requested);
    assert_eq!(cancelled.state, "cancelled");
    assert_eq!(fake.operations(), [Operation::SubmitReviewRequest]);
}

#[tokio::test]
async fn authored_cleanup_survives_restart_lost_reply_retry_and_repeated_cancel() {
    let h = harness_with_cancel(true, true).await;
    let fake = Fake::with_cancel(
        vec![],
        vec![CallOutcome::Uncertain {
            code: "synthetic-lost-reply".into(),
        }],
    );
    let first_worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&first_worker).await;
    h.store
        .cancel_owned(
            run,
            &operator(),
            &reason(CoordinatorReasonCode::RequestWithdrawn, "synthetic-restart"),
        )
        .await
        .unwrap();
    drop(first_worker);

    let restarted_worker = Worker::new(h.store.clone(), fake.clone());
    h.drain(&restarted_worker).await;
    let held = h.store.status(run).await.unwrap();
    assert_eq!(held.state, "attention");
    assert!(held.authored_cancel_requested);
    assert!(!held.cancel_requested);
    h.store
        .cancel_owned(
            run,
            &operator(),
            &reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "synthetic-repeat-while-held",
            ),
        )
        .await
        .unwrap();
    assert!(!h.store.status(run).await.unwrap().cancel_requested);

    h.store.retry_same(run, "binding-a").await.unwrap();
    h.drain(&restarted_worker).await;
    let finished = h.store.status(run).await.unwrap();
    assert_eq!(finished.outcome.as_deref(), Some("withdrawn"));
    let cancellations = fake
        .requests()
        .into_iter()
        .filter(|request| request.operation == Operation::CancelReviewRequest)
        .collect::<Vec<_>>();
    assert_eq!(cancellations.len(), 2);
    assert_eq!(cancellations[0].input, cancellations[1].input);
    assert_eq!(
        cancellations[0].idempotency_key, cancellations[1].idempotency_key,
        "same-command recovery preserves the authored cleanup identity"
    );
}

#[tokio::test]
async fn cancelling_a_held_wait_ends_its_row() {
    let h = harness(true).await;
    let fake = Fake::new(vec![observation_failure(CallOutcome::Refused {
        code: "product-forbidden".into(),
    })]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "attention");
    assert!(h.wait_row(run).await.is_some());
    let cancelled = h
        .store
        .cancel_owned(
            run,
            &operator(),
            &reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "synthetic-withdrawal",
            ),
        )
        .await
        .unwrap();
    assert_eq!(cancelled.state, "cancelled");
    assert!(h.wait_row(run).await.is_none());
}

#[tokio::test]
async fn cancelling_during_a_read_ends_the_row_and_schedules_nothing() {
    let h = harness(true).await;
    let fake = Arc::new(Fake::with(vec![], vec![], false, Some(Semaphore::new(0))));
    let worker = Arc::new(Worker::new(h.store.clone(), fake.clone()));
    let run = h.admit().await;
    assert!(worker.tick().await.unwrap());
    let reading = tokio::spawn({
        let worker = worker.clone();
        async move { worker.tick().await }
    });
    fake.entered.notified().await;
    h.store
        .cancel_owned(
            run,
            &operator(),
            &reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "synthetic-withdrawal",
            ),
        )
        .await
        .unwrap();
    fake.release.as_ref().unwrap().add_permits(1);
    assert!(reading.await.unwrap().unwrap());
    assert_eq!(status(&h, run).await.0, "cancelled");
    assert!(h.wait_row(run).await.is_none());
    assert_eq!(h.job_state(run).await, "delivered", "no read is scheduled");
}

#[tokio::test]
async fn a_wait_that_reaches_the_run_deadline_expires_and_ends_its_row() {
    let h = harness(true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        ("expired".into(), None, Some("deadline-reached".into()))
    );
    assert!(h.wait_row(run).await.is_none());
    assert_eq!(fake.reads(), 1);
}

#[tokio::test]
async fn retention_erases_a_row_that_outlived_its_run() {
    let h = harness(true).await;
    let fake = Fake::new(vec![CompletionObservation::Settled(result("rejected"))]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "finished");
    assert!(h.wait_row(run).await.is_none());
    // No current transition leaves a row behind a terminal run; retention
    // still erases one with the run's payload.
    h.sql("INSERT INTO {schema}.completion_waits(run_id,step,wait_key,timeout_at) SELECT run_id,'await-review','outlived',clock_timestamp() FROM {schema}.runs")
        .await;
    assert!(h.wait_row(run).await.is_some());
    let cutoff = database_clock::retention_cutoff(&h.client().await).await;
    assert_eq!(
        h.store
            .retain_terminal(cutoff, 100, &operator())
            .await
            .unwrap(),
        1
    );
    assert!(h.wait_row(run).await.is_none());
}

#[tokio::test]
async fn attested_recovery_holds_a_waiting_run_and_ends_its_row_once_the_deadline_passed() {
    for past_deadline in [false, true] {
        let h = harness(true).await;
        let fake = Fake::new(vec![]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        assert!(h.wait_row(run).await.is_some());
        if past_deadline {
            h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
                .await;
        }
        h.store
            .set_restore_hold(
                &operator(),
                &reason(CoordinatorReasonCode::DatabaseRestore, "synthetic-restore"),
            )
            .await
            .unwrap();
        h.store
            .complete_execution_recovery(
                &operator(),
                &reason(CoordinatorReasonCode::DatabaseRestore, "synthetic-recovery"),
                true,
                true,
            )
            .await
            .unwrap();
        assert_eq!(
            status(&h, run).await,
            (
                "failed".into(),
                None,
                Some("restore-pre-command-held".into())
            ),
            "{past_deadline}"
        );
        assert_eq!(
            h.wait_row(run).await.is_some(),
            !past_deadline,
            "a held wait keeps its row only while its run can still resume"
        );
        if !past_deadline {
            h.store
                .release_restore_hold(
                    &operator(),
                    &reason(CoordinatorReasonCode::DatabaseRestore, "synthetic-recovery"),
                )
                .await
                .unwrap();
            h.store.retry_same(run, "binding-a").await.unwrap();
            h.drain(&worker).await;
            assert_eq!(fake.reads(), 1, "recovery cannot bypass the read floor");
            h.make_due(run).await;
            h.drain(&worker).await;
            assert_eq!(fake.reads(), 2, "the retried wait reads again when due");
            assert_eq!(status(&h, run).await.0, "running");
            assert!(h.wait_row(run).await.is_some());
        }
    }
}

#[tokio::test]
async fn a_malformed_mutation_acceptance_holds_an_unknown_command_before_any_wait() {
    let h = harness(true).await;
    let fake = Arc::new(Fake::with(vec![], vec![], true, None));
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        ("attention".into(), None, Some("invalid-response".into()))
    );
    assert!(h.wait_row(run).await.is_none());
    assert_eq!(fake.reads(), 0);
}

fn stranger() -> Actor {
    Actor {
        operator: false,
        subject: "synthetic-stranger".into(),
        ..operator()
    }
}

#[tokio::test]
async fn check_now_reads_a_result_early_and_the_wait_still_reaches_its_timeout_route() {
    let h = harness(true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1, "the wait read its result when it started");
    let due = h.due_in(run).await.unwrap();
    assert!((895.0..=900.5).contains(&due), "{due}");

    let answer = h
        .store
        .check_now_owned(run, "await-review", &operator())
        .await
        .expect("an open wait takes Check now");
    assert_eq!(answer.step, "await-review");
    assert_eq!(answer.observations, 1);
    assert!(answer.observation_limit > answer.observations);
    let due = h.due_in(run).await.unwrap();
    assert!(
        (25.0..=30.5).contains(&due),
        "Check now brings the read forward to the read floor after the last read: {due}"
    );
    let next = answer.next_observation_at.expect("the wait is pending");
    assert!(
        next > Utc::now() + chrono::Duration::seconds(20)
            && next < Utc::now() + chrono::Duration::seconds(31),
        "{next}"
    );
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1, "Check now never reads inside the floor");

    // The floor passes: the early read happens and the wait keeps waiting.
    h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp()-interval '1 second'")
        .await;
    h.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE step='await-review'")
        .await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2, "the early read reached the product");
    assert_eq!(status(&h, run).await.0, "running");
    let due = h.due_in(run).await.unwrap();
    assert!(
        (895.0..=900.5).contains(&due),
        "the next scheduled read waits the configured interval again: {due}"
    );
    let again = h
        .store
        .check_now_owned(run, "await-review", &operator())
        .await
        .unwrap();
    assert_eq!(again.observations, 2);
    assert_eq!(
        again.observation_limit, answer.observation_limit,
        "the budget is the same whenever it is asked"
    );
    assert!(again.observations <= again.observation_limit);

    // Nothing settles: the timeout route is still reached and withdraws.
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second', started_at=clock_timestamp()-interval '1209601 seconds'")
        .await;
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        ("finished".into(), Some("withdrawn".into()), None)
    );
    assert_eq!(
        fake.operations(),
        [
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest
        ]
    );
    assert!(h.wait_row(run).await.is_none());
}

#[tokio::test]
async fn a_check_now_read_that_finds_the_result_settles_the_wait() {
    let h = harness(true).await;
    let fake = Fake::new(vec![
        CompletionObservation::Pending { retry_after: None },
        CompletionObservation::Settled(result("rejected")),
    ]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    h.store
        .check_now_owned(run, "await-review", &operator())
        .await
        .unwrap();
    h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp()-interval '1 second'")
        .await;
    h.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE step='await-review'")
        .await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        ("finished".into(), Some("rejected".into()), None)
    );
}

#[tokio::test]
async fn check_now_refuses_a_step_that_is_not_waiting_and_a_run_the_caller_cannot_see() {
    let h = harness(true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    for step in ["submit-review", "withdraw", "no-such-step"] {
        let error = h
            .store
            .check_now_owned(run, step, &operator())
            .await
            .unwrap_err();
        assert_eq!(error.code, "check-not-waiting", "{step}");
    }
    for (run, actor) in [(Uuid::new_v4(), operator()), (run, stranger())] {
        let error = h
            .store
            .check_now_owned(run, "await-review", &actor)
            .await
            .unwrap_err();
        assert_eq!(error.code, "run-absent");
    }
    assert!(
        h.due_in(run).await.unwrap() > 800.0,
        "a refused Check now moved nothing"
    );

    // A run whose wait has ended no longer takes it.
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second', started_at=clock_timestamp()-interval '1209601 seconds'")
        .await;
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "finished");
    let error = h
        .store
        .check_now_owned(run, "await-review", &operator())
        .await
        .unwrap_err();
    assert_eq!(error.code, "check-not-waiting");
}

#[tokio::test]
async fn check_now_on_one_run_leaves_another_run_on_the_same_request_alone() {
    let h = harness(true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let first = h.admit().await;
    let second = h.admit().await;
    h.drain(&worker).await;
    let shared: i64 = h
        .client()
        .await
        .query_one(
            &format!(
                "SELECT count(DISTINCT wait_key) FROM {}.completion_waits",
                h.namespace
            ),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(shared, 1, "both waits share one key");
    h.store
        .check_now_owned(first, "await-review", &operator())
        .await
        .expect("an open wait takes Check now");
    assert!(h.due_in(first).await.unwrap() < 31.0);
    let due = h.due_in(second).await.unwrap();
    assert!(
        due > 800.0,
        "the other run's wait was not brought forward: {due}"
    );
    assert!(!h.wait_row(second).await.unwrap().woken);
}

#[tokio::test]
async fn check_now_refuses_a_held_wait_and_wakes_nothing() {
    let h = harness(true).await;
    let fake = Fake::new(vec![observation_failure(CallOutcome::Refused {
        code: "product-forbidden".into(),
    })]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "attention");
    assert!(
        h.wait_row(run).await.is_some(),
        "the held wait keeps its row"
    );
    let error = h
        .store
        .check_now_owned(run, "await-review", &operator())
        .await
        .unwrap_err();
    assert_eq!(error.code, "check-not-waiting");
    assert!(!h.wait_row(run).await.unwrap().woken);
}

#[tokio::test]
async fn doctor_does_not_count_a_casework_wait_as_a_proposal_wait() {
    let h = harness(true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert!(h.wait_row(run).await.is_some());
    let doctor = serde_json::to_value(h.store.doctor().await.unwrap()).unwrap();
    assert_eq!(
        doctor["proposalWaitsByTurn"],
        json!({"party": 0, "official": 0, "nobody": 0, "unobserved": 0})
    );
}

async fn cancel_request(
    h: &Harness,
    run: Uuid,
    reference: &str,
) -> registry_coordinator::store::RunStatus {
    h.store
        .cancel_owned(
            run,
            &operator(),
            &reason(CoordinatorReasonCode::RequestWithdrawn, reference),
        )
        .await
        .unwrap()
}

struct GatedSubmit {
    fake: Arc<Fake>,
    worker: Arc<Worker>,
    run: Uuid,
    tick: tokio::task::JoinHandle<registry_coordinator::Result<bool>>,
}

impl GatedSubmit {
    async fn start(
        h: &Harness,
        submit_results: Vec<CallOutcome>,
        cancel_results: Vec<CallOutcome>,
    ) -> Self {
        let fake = Fake::with_submit(submit_results, cancel_results, Some(Semaphore::new(0)));
        let worker = Arc::new(Worker::new(h.store.clone(), fake.clone()));
        let run = h.admit().await;
        let tick = tokio::spawn({
            let worker = worker.clone();
            async move { worker.tick().await }
        });
        fake.call_entered.notified().await;
        Self {
            fake,
            worker,
            run,
            tick,
        }
    }

    async fn release_tick(self, permits: usize) -> (Arc<Fake>, Arc<Worker>, Uuid) {
        self.fake
            .call_release
            .as_ref()
            .unwrap()
            .add_permits(permits);
        assert!(self.tick.await.unwrap().unwrap());
        (self.fake, self.worker, self.run)
    }

    async fn finish(self, h: &Harness) -> (Arc<Fake>, Uuid) {
        let (fake, worker, run) = self.release_tick(1).await;
        h.drain(worker.as_ref()).await;
        (fake, run)
    }
}

async fn assert_withdrawn_without_read(
    h: &Harness,
    run: Uuid,
    fake: &Fake,
    expected_ops: &[Operation],
) {
    let finished = h.store.status(run).await.unwrap();
    assert_eq!(finished.state, "finished");
    assert_eq!(finished.outcome.as_deref(), Some("withdrawn"));
    assert!(finished.authored_cancel_requested);
    assert!(!finished.cancel_requested);
    assert_eq!(fake.operations(), expected_ops);
    assert_eq!(fake.reads(), 0);
    assert!(h.wait_row(run).await.is_none());
}

async fn assert_ordinary_cancelled(
    h: &Harness,
    run: Uuid,
    fake: &Fake,
    expected_state: &str,
    expected_ops: &[Operation],
    label: &str,
) -> registry_coordinator::store::RunStatus {
    let settled = h.store.status(run).await.unwrap();
    assert_eq!(settled.state, expected_state, "{label}");
    assert!(settled.cancel_requested, "{label}");
    assert!(!settled.authored_cancel_requested, "{label}");
    assert_eq!(fake.operations(), expected_ops, "{label}");
    assert_eq!(fake.reads(), 0, "{label}");
    assert!(h.wait_row(run).await.is_none(), "{label}");
    settled
}

#[tokio::test]
async fn cancel_before_the_submit_is_dispatched_sends_nothing() {
    // Row 1: job pending, never dispatched.
    let h = harness_with_cancel(true, true).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let pending_run = h.admit().await;
    let cancelled = cancel_request(&h, pending_run, "synthetic-cancel-before-dispatch").await;
    assert_eq!(cancelled.state, "cancelled");
    assert!(cancelled.cancel_requested);
    assert!(!cancelled.authored_cancel_requested);
    h.drain(&worker).await;
    assert_ordinary_cancelled(&h, pending_run, &fake, "cancelled", &[], "pending").await;

    // Row 2: job leased before the dispatch fence (uncertain = false).
    let leased_run = h.admit().await;
    h.client()
        .await
        .execute(
            &format!(
                "UPDATE {}.jobs SET state='leased',attempt=1,next_attempt_at=NULL,attempt_started_at=clock_timestamp(),lease_expires_at=clock_timestamp()+interval '30 seconds',lease_token=gen_random_uuid(),uncertain=false WHERE run_id=$1 AND step='submit-review'",
                h.namespace
            ),
            &[&leased_run],
        )
        .await
        .unwrap();
    let fenced = cancel_request(&h, leased_run, "synthetic-cancel-before-fence").await;
    assert_eq!(fenced.state, "attention");
    assert!(fenced.cancel_requested);
    assert!(!fenced.authored_cancel_requested);
    h.client()
        .await
        .execute(
            &format!(
                "UPDATE {}.jobs SET attempt_started_at=clock_timestamp()-interval '31 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE run_id=$1 AND step='submit-review'",
                h.namespace
            ),
            &[&leased_run],
        )
        .await
        .unwrap();
    h.drain(&worker).await;
    assert_ordinary_cancelled(&h, leased_run, &fake, "cancelled", &[], "before-fence").await;
}

#[tokio::test]
async fn cancel_while_the_submit_is_in_flight_withdraws_the_accepted_request() {
    let h = harness_with_cancel(true, true).await;
    let gated = GatedSubmit::start(&h, vec![], vec![]).await;

    let cancelled = cancel_request(&h, gated.run, "synthetic-cancel-in-flight-submit").await;
    assert_eq!(cancelled.step, "submit-review");
    assert_eq!(cancelled.state, "running");
    assert!(cancelled.authored_cancel_requested);
    assert!(!cancelled.cancel_requested);

    let (fake, worker, run) = gated.release_tick(1).await;
    let handed_off = h.store.status(run).await.unwrap();
    assert_eq!(handed_off.step, "withdraw");
    assert_eq!(handed_off.state, "running");
    assert!(handed_off.authored_cancel_requested);
    assert!(!handed_off.cancel_requested);
    assert_eq!(h.job_state(run).await, "cancelled");
    assert!(h.wait_row(run).await.is_none());
    h.drain(worker.as_ref()).await;

    assert_withdrawn_without_read(
        &h,
        run,
        &fake,
        &[
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest,
        ],
    )
    .await;

    // Without onCancel on the adjacent wait, an in-flight cancel keeps ordinary
    // cancelled-after-effect semantics.
    let ordinary_h = harness_with_cancel(true, false).await;
    let ordinary = GatedSubmit::start(&ordinary_h, vec![], vec![]).await;
    let ordinary_cancelled = cancel_request(
        &ordinary_h,
        ordinary.run,
        "synthetic-cancel-without-on-cancel",
    )
    .await;
    assert!(ordinary_cancelled.cancel_requested);
    assert!(!ordinary_cancelled.authored_cancel_requested);
    let (ordinary_fake, ordinary_run) = ordinary.finish(&ordinary_h).await;
    assert_ordinary_cancelled(
        &ordinary_h,
        ordinary_run,
        &ordinary_fake,
        "cancelled-after-effect",
        &[Operation::SubmitReviewRequest],
        "without-on-cancel",
    )
    .await;
}

#[tokio::test]
async fn cancel_while_the_submit_outcome_is_unknown_keeps_the_cleanup_and_allows_same_command_retry(
) {
    let h = harness_with_cancel(true, true).await;
    let fake = Fake::with_submit(
        vec![
            CallOutcome::Uncertain {
                code: "transport-uncertain".into(),
            },
            CallOutcome::Success(accepted()),
        ],
        vec![],
        None,
    );
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "attention");

    let cancelled = cancel_request(&h, run, "synthetic-cancel-unknown-submit").await;
    assert_eq!(cancelled.step, "submit-review");
    assert_eq!(cancelled.state, "attention");
    assert!(cancelled.authored_cancel_requested);
    assert!(!cancelled.cancel_requested);
    assert!(
        h.store
            .inspect(run, "binding-a")
            .await
            .unwrap()
            .recovery
            .retry_allowed
    );

    h.store.retry_same(run, "binding-a").await.unwrap();
    h.drain(&worker).await;

    assert_withdrawn_without_read(
        &h,
        run,
        &fake,
        &[
            Operation::SubmitReviewRequest,
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest,
        ],
    )
    .await;
    let requests = fake.requests();
    assert_eq!(requests[0].input, requests[1].input);
    assert_eq!(
        requests[0].idempotency_key, requests[1].idempotency_key,
        "same-command retry keeps the original submit idempotency key"
    );

    // An automatic uncertain-busy retry continues unchanged under deferred cancel.
    let gated = GatedSubmit::start(
        &h,
        vec![
            CallOutcome::UncertainRetryable {
                code: "transport-uncertain".into(),
                retry_after: Some(std::time::Duration::from_secs(0)),
            },
            CallOutcome::Success(accepted()),
        ],
        vec![],
    )
    .await;
    let deferred = cancel_request(&h, gated.run, "synthetic-cancel-uncertain-retryable").await;
    assert!(deferred.authored_cancel_requested);
    assert!(!deferred.cancel_requested);
    let (retry_fake, retry_worker, retry_run) = gated.release_tick(2).await;
    let retrying = h.store.status(retry_run).await.unwrap();
    assert_eq!(retrying.step, "submit-review");
    assert_eq!(retrying.state, "running");
    assert!(retrying.authored_cancel_requested);
    assert!(!retrying.cancel_requested);
    h.client()
        .await
        .execute(
            &format!(
                "UPDATE {}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND step='submit-review' AND state='pending'",
                h.namespace
            ),
            &[&retry_run],
        )
        .await
        .unwrap();
    h.drain(retry_worker.as_ref()).await;
    assert_withdrawn_without_read(
        &h,
        retry_run,
        &retry_fake,
        &[
            Operation::SubmitReviewRequest,
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest,
        ],
    )
    .await;
    let retry_requests = retry_fake.requests();
    assert_eq!(
        retry_requests[0].idempotency_key, retry_requests[1].idempotency_key,
        "automatic uncertain-busy retry preserves the original submit idempotency key"
    );
}

#[tokio::test]
async fn a_refused_retry_after_an_unknown_submit_preserves_uncertainty_and_cleanup_intent() {
    // Unlike a definite first refusal, a refusal on retry-same after an earlier
    // uncertain attempt does not prove the original effect was absent:
    // worker.rs preserves uncertainty, keeps the run held, and keeps the
    // deferred authored cleanup intent intact.
    let h = harness_with_cancel(true, true).await;
    let fake = Fake::with_submit(
        vec![
            CallOutcome::Uncertain {
                code: "transport-uncertain".into(),
            },
            CallOutcome::Refused {
                code: "product-refused".into(),
            },
            CallOutcome::Success(accepted()),
        ],
        vec![],
        None,
    );
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "attention");

    let cancelled = cancel_request(&h, run, "synthetic-cancel-unknown-then-refused").await;
    assert_eq!(cancelled.step, "submit-review");
    assert_eq!(cancelled.state, "attention");
    assert!(cancelled.uncertain);
    assert!(cancelled.authored_cancel_requested);
    assert!(!cancelled.cancel_requested);

    h.store.retry_same(run, "binding-a").await.unwrap();
    h.drain(&worker).await;

    let still_held = h.store.status(run).await.unwrap();
    assert_eq!(still_held.step, "submit-review");
    assert_eq!(still_held.state, "attention");
    assert!(still_held.uncertain);
    assert_eq!(still_held.failure_code.as_deref(), Some("product-refused"));
    assert!(still_held.authored_cancel_requested);
    assert!(!still_held.cancel_requested);
    assert!(
        h.store
            .inspect(run, "binding-a")
            .await
            .unwrap()
            .recovery
            .retry_allowed
    );
    assert_eq!(
        fake.operations(),
        [
            Operation::SubmitReviewRequest,
            Operation::SubmitReviewRequest
        ]
    );
    assert_eq!(fake.reads(), 0);
    assert!(h.wait_row(run).await.is_none());

    // A later retry that receives the stored acceptance still runs cleanup once.
    h.store.retry_same(run, "binding-a").await.unwrap();
    h.drain(&worker).await;

    assert_withdrawn_without_read(
        &h,
        run,
        &fake,
        &[
            Operation::SubmitReviewRequest,
            Operation::SubmitReviewRequest,
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest,
        ],
    )
    .await;
    let requests = fake.requests();
    assert_eq!(requests[0].input, requests[1].input);
    assert_eq!(requests[0].input, requests[2].input);
    assert_eq!(requests[0].idempotency_key, requests[1].idempotency_key);
    assert_eq!(requests[0].idempotency_key, requests[2].idempotency_key);
}

#[tokio::test]
async fn cancel_during_a_submit_whose_worker_died_withdraws_after_recovery() {
    let h = harness_with_cancel(true, true).await;
    let gated = GatedSubmit::start(&h, vec![], vec![]).await;
    let run = gated.run;

    let cancelled = cancel_request(&h, run, "synthetic-cancel-worker-crash").await;
    assert_eq!(cancelled.step, "submit-review");
    assert!(cancelled.authored_cancel_requested);
    assert!(!cancelled.cancel_requested);

    // Expire the lease and drop the stalled worker to simulate a crash mid-call.
    h.client()
        .await
        .execute(
            &format!(
                "UPDATE {}.jobs SET attempt_started_at=clock_timestamp()-interval '31 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE run_id=$1 AND step='submit-review'",
                h.namespace
            ),
            &[&run],
        )
        .await
        .unwrap();
    let stalled_fake = gated.fake;
    gated.tick.abort();
    let _ = gated.tick.await;
    drop(gated.worker);

    let recovered_fake = Fake::with_submit(vec![], vec![], None);
    let recovered_worker = Worker::new(h.store.clone(), recovered_fake.clone());
    h.drain(&recovered_worker).await;
    let held = h.store.status(run).await.unwrap();
    assert_eq!(held.step, "submit-review");
    assert_eq!(held.state, "attention");
    assert_eq!(held.failure_code.as_deref(), Some("lease-lapsed"));
    assert!(held.authored_cancel_requested);
    assert!(!held.cancel_requested);

    h.store.retry_same(run, "binding-a").await.unwrap();
    h.drain(&recovered_worker).await;

    assert_withdrawn_without_read(
        &h,
        run,
        &recovered_fake,
        &[
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest,
        ],
    )
    .await;
    assert_eq!(
        stalled_fake.requests()[0].idempotency_key,
        recovered_fake.requests()[0].idempotency_key,
        "recovery retry keeps the crashed worker's submit idempotency key"
    );
    assert_eq!(stalled_fake.reads(), 0);
}

#[tokio::test]
async fn a_submit_refused_after_the_cancel_ends_cancelled_without_cleanup() {
    for (label, outcome) in [
        (
            "definite refusal",
            CallOutcome::Refused {
                code: "product-refused".into(),
            },
        ),
        (
            "definite retryable failure",
            CallOutcome::Retryable {
                code: "transport-unavailable".into(),
                retry_after: None,
            },
        ),
    ] {
        let h = harness_with_cancel(true, true).await;
        let gated = GatedSubmit::start(&h, vec![outcome], vec![]).await;

        let pending = cancel_request(&h, gated.run, "synthetic-cancel-no-effect").await;
        assert!(pending.authored_cancel_requested, "{label}");
        assert!(!pending.cancel_requested, "{label}");

        let (fake, run) = gated.finish(&h).await;
        assert_ordinary_cancelled(
            &h,
            run,
            &fake,
            "cancelled",
            &[Operation::SubmitReviewRequest],
            label,
        )
        .await;
        let job_state: String = h
            .client()
            .await
            .query_one(
                &format!(
                    "SELECT state FROM {}.jobs WHERE run_id=$1 AND step='submit-review'",
                    h.namespace
                ),
                &[&run],
            )
            .await
            .unwrap()
            .get(0);
        assert_ne!(
            job_state, "pending",
            "{label}: no retry remains pending after cancel"
        );
        let retry_err = h
            .store
            .retry_same(run, "binding-a")
            .await
            .expect_err("no-effect cancelled submit cannot be replayed");
        assert_eq!(retry_err.code, "retry-refused", "{label}");
    }
}

#[tokio::test]
async fn an_accepted_submit_that_cannot_correlate_its_wait_settles_cancelled_after_effect() {
    let h = harness_with_cancel(true, true).await;
    let mut uncorrelatable = accepted();
    uncorrelatable["requestId"] = json!("00000000-0000-0000-0000-000000000000");
    let gated = GatedSubmit::start(&h, vec![CallOutcome::Success(uncorrelatable)], vec![]).await;

    let pending = cancel_request(&h, gated.run, "synthetic-cancel-uncorrelatable").await;
    assert!(pending.authored_cancel_requested);
    assert!(!pending.cancel_requested);

    let (fake, run) = gated.finish(&h).await;
    let settled = assert_ordinary_cancelled(
        &h,
        run,
        &fake,
        "cancelled-after-effect",
        &[Operation::SubmitReviewRequest],
        "uncorrelatable",
    )
    .await;
    assert_eq!(
        settled.failure_code.as_deref(),
        Some("protected-state-invalid")
    );
    let retry_err = h
        .store
        .retry_same(run, "binding-a")
        .await
        .expect_err("accepted uncorrelatable submit cannot be replayed");
    assert_eq!(retry_err.code, "retry-refused");
}

#[tokio::test]
async fn a_repeated_cancel_during_an_in_flight_submit_keeps_the_cleanup() {
    let h = harness_with_cancel(true, true).await;
    let gated = GatedSubmit::start(&h, vec![], vec![]).await;

    let first = cancel_request(&h, gated.run, "synthetic-cancel-first").await;
    let second = cancel_request(&h, gated.run, "synthetic-cancel-second").await;
    assert_eq!(first.step, "submit-review");
    assert_eq!(first.state, "running");
    assert!(first.authored_cancel_requested);
    assert!(!first.cancel_requested);
    assert_eq!(second.step, first.step);
    assert_eq!(second.state, first.state);
    assert_eq!(
        second.authored_cancel_requested,
        first.authored_cancel_requested
    );
    assert_eq!(second.cancel_requested, first.cancel_requested);

    let (fake, run) = gated.finish(&h).await;
    assert_withdrawn_without_read(
        &h,
        run,
        &fake,
        &[
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest,
        ],
    )
    .await;
}

#[tokio::test]
async fn a_decision_that_wins_the_race_takes_the_authored_late_route() {
    let mut h = harness_with_cancel(true, true).await;
    let mut project = registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(include_str!("fixtures/review-wait/workflow.yaml").as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value();
    project["workflow"]["steps"]["await-review"]["onCancel"] = json!("withdraw");
    std::fs::write(
        h._project.path().join("workflow.yaml"),
        serde_norway::to_string(&project).unwrap(),
    )
    .unwrap();
    h.definition = Definition::load(h._project.path()).unwrap();

    let gated = GatedSubmit::start(
        &h,
        vec![],
        vec![CallOutcome::Success(json!({
            "outcome": "already-terminal",
            "result": result("approved"),
        }))],
    )
    .await;

    let cancelled = cancel_request(&h, gated.run, "synthetic-cancel-decision-race").await;
    assert!(cancelled.authored_cancel_requested);
    assert!(!cancelled.cancel_requested);

    let (fake, run) = gated.finish(&h).await;
    let finished = h.store.status(run).await.unwrap();
    assert_eq!(finished.state, "finished");
    assert_eq!(finished.outcome.as_deref(), Some("decided-late"));
    assert_eq!(
        finished.output,
        Some(json!({"status": "approved", "resultId": RESULT}))
    );
    assert_eq!(
        fake.operations(),
        [
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest
        ]
    );
    assert_eq!(fake.reads(), 0);
    assert!(h.wait_row(run).await.is_none());
}

struct PaymentReconcileFake {
    receipt: Value,
    read_count: AtomicUsize,
}

#[async_trait]
impl AdapterSet for PaymentReconcileFake {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        assert_eq!(request.operation, Operation::RequestCollection);
        CallOutcome::Uncertain {
            code: "transport-uncertain".into(),
        }
    }

    async fn reconcile(
        &self,
        request: &CallRequest,
        _output: Option<&Value>,
    ) -> ReconciliationOutcome {
        assert_eq!(request.operation, Operation::RequestCollection);
        ReconciliationOutcome::Confirmed(self.receipt.clone())
    }

    async fn observe_completion(
        &self,
        _request: &CallRequest,
        _accepted_request: &Value,
        _completion: &registry_coordinator::definition::CompletionDefinition,
    ) -> CompletionObservation {
        self.read_count.fetch_add(1, Ordering::SeqCst);
        CompletionObservation::Pending { retry_after: None }
    }
}

#[tokio::test]
async fn reconcile_on_a_cancelled_uncertain_call_routes_directly_to_authored_cleanup() {
    let mut h = harness_with_cancel(true, true).await;
    let mut project = registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(
            include_str!(
                "../../../products/coordinator/examples/payment-collections/workflow.yaml"
            )
            .as_bytes(),
        )
        .unwrap()
        .unwrap()
        .to_json_value();
    project["workflow"]["steps"]["await-collection"]["onCancel"] = json!("collection-unresolved");
    std::fs::write(
        h._project.path().join("workflow.yaml"),
        serde_norway::to_string(&project).unwrap(),
    )
    .unwrap();
    h.definition = Definition::load(h._project.path()).unwrap();

    let receipt = json!({
        "collectionId": "00000000-0000-4000-8000-000000000201",
        "billId": "00000000-0000-4000-8000-000000000101",
        "billVersion": 1,
        "bindingRevision": format!("sha256:{}", "a".repeat(64)),
        "simulation": true,
    });
    let adapters = Arc::new(PaymentReconcileFake {
        receipt,
        read_count: AtomicUsize::new(0),
    });
    let worker = Worker::new(h.store.clone(), adapters.clone());
    let run = h
        .store
        .admit(
            &h.definition,
            json!({
                "billId": "00000000-0000-4000-8000-000000000101",
                "billVersion": 1,
            }),
            "synthetic-producer",
            &Uuid::new_v4().to_string(),
            "binding-a",
        )
        .await
        .expect("admit");
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "attention");

    let cancelled = cancel_request(&h, run, "synthetic-cancel-before-reconcile").await;
    assert_eq!(cancelled.step, "request-collection");
    assert_eq!(cancelled.state, "attention");
    assert!(cancelled.authored_cancel_requested);
    assert!(!cancelled.cancel_requested);

    let reconciled = h
        .store
        .reconcile_owned(
            run,
            "binding-a",
            &operator(),
            &reason(
                CoordinatorReasonCode::ResponseLost,
                "synthetic-reconcile-confirmed",
            ),
            adapters.as_ref(),
        )
        .await
        .unwrap();
    assert_eq!(reconciled.run.step, "collection-unresolved");
    assert_eq!(reconciled.run.state, "running");
    assert!(reconciled.run.authored_cancel_requested);
    assert!(!reconciled.run.cancel_requested);
    assert!(reconciled.waits.is_empty());
    assert_eq!(adapters.read_count.load(Ordering::SeqCst), 0);
    assert!(h.wait_row(run).await.is_none());

    h.drain(&worker).await;
    let finished = h.store.status(run).await.unwrap();
    assert_eq!(finished.state, "finished");
    assert_eq!(finished.outcome.as_deref(), Some("collection-unresolved"));
    assert_eq!(adapters.read_count.load(Ordering::SeqCst), 0);
    assert!(h.wait_row(run).await.is_none());
}
