// SPDX-License-Identifier: Apache-2.0
//! After a lapsed lease a step goes on by itself while no command of it is in
//! doubt. A step whose command may have reached a product holds.
#![cfg(feature = "postgres-test")]

use async_trait::async_trait;
use registry_coordinator::{
    definition::Definition,
    operations::descriptors,
    protected_state::StateKeys,
    protocol::{AdapterSet, CallOutcome, CallRequest, Operation},
    reason::{CoordinatorReason, CoordinatorReasonCode, OperatorReference},
    store::{Actor, Job, Store, StoreSecurity, JOB_COLUMNS},
    worker::Worker,
};
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_dispatch::postgres::{
    DispatchStore, Disposition, JobKey, Transition, TransitionAudit,
};
use registry_platform_testing::CapturedDiagnosticLogs;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::Write,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::{Notify, Semaphore};
use tokio_postgres::{Client, NoTls};
use uuid::Uuid;

#[path = "support/database_clock.rs"]
mod database_clock;
#[path = "support/story.rs"]
mod story;

const READ_WORKFLOW: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: read-lease-recovery, version: v1}
operations:
  read:
    uses: breg.read-record/v1
    connection: source
workflow:
  input: {type: object, additionalProperties: false}
  deadlineSeconds: 3600
  start: read
  steps:
    read:
      type: call
      operation: read
      input:
        type: fields
        fields:
          collection: {type: literal, value: people}
          recordId: {type: literal, value: 00000000-0000-4000-8000-000000000001}
      next: done
    done:
      type: finish
      outcome: observed
      output: {type: step, step: read}
  outcomes:
    observed: {operationOutput: read}
"#;

const MUTATION_WORKFLOW: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: mutation-lease-recovery, version: v1}
operations:
  send:
    uses: messaging.submit-message/v1
    connection: notices
workflow:
  input: {type: object, additionalProperties: false}
  deadlineSeconds: 3600
  start: send
  steps:
    send:
      type: call
      operation: send
      input:
        type: literal
        value:
          senderProfile: reminders
          to: {email: synthetic@example.invalid}
          content: {text: Synthetic recovery proof}
      next: done
    done: {type: finish, outcome: sent}
  outcomes:
    sent: {type: 'null'}
"#;

/// The steps that call nothing, one after the other.
const PLAIN_WORKFLOW: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: plain-lease-recovery, version: v1}
workflow:
  input:
    type: object
    additionalProperties: false
    required: [at, route]
    properties:
      at: {type: string, format: date-time}
      route: {type: string, enum: [go]}
  deadlineSeconds: 3600
  start: wait
  steps:
    wait: {type: wait-until, waitUntil: {type: input, path: /at}, next: route}
    route: {type: choose, choose: {type: input, path: /route}, cases: {go: done}}
    done: {type: finish, outcome: done}
  outcomes:
    done: {type: 'null'}
"#;

/// A project, its input and the step under test. No command of the step is in
/// doubt when its worker stops.
fn undoubted_steps() -> [(&'static str, Value, &'static str); 5] {
    let plain = json!({"at": "2026-01-01T00:00:00Z", "route": "go"});
    [
        (PLAIN_WORKFLOW, plain.clone(), "wait"),
        (PLAIN_WORKFLOW, plain.clone(), "route"),
        (PLAIN_WORKFLOW, plain, "done"),
        (READ_WORKFLOW, json!({}), "read"),
        (MUTATION_WORKFLOW, json!({}), "send"),
    ]
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("capture lock")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn clear(&self) {
        self.0.lock().expect("capture lock").clear();
    }

    fn entries(&self) -> Vec<Value> {
        let bytes = self.0.lock().expect("capture lock");
        std::str::from_utf8(&bytes)
            .expect("UTF-8 audit")
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON audit entry"))
            .collect()
    }
}

struct Harness {
    url: String,
    namespace: String,
    store: Arc<Store>,
    definition: Definition,
    capture: Capture,
}

impl Harness {
    async fn new(workflow: &str) -> Self {
        let project = tempfile::tempdir().expect("project");
        std::fs::write(project.path().join("workflow.yaml"), workflow).expect("workflow");
        Self::load(project.path()).await
    }

    async fn load(project: &Path) -> Self {
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").expect(
            "COORDINATOR_TEST_DATABASE_URL must name a disposable synthetic PostgreSQL 17+ database",
        );
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let bootstrap = Store::connect(&url, &namespace)
            .await
            .expect("local disposable connection");
        bootstrap.migrate().await.expect("isolated migration");
        let capture = Capture::default();
        let store = Arc::new(
            Store::open(
                &url,
                &namespace,
                StoreSecurity {
                    database_id: namespace.clone(),
                    keys: StateKeys::new(1, BTreeMap::from([(1, [0x11; 32])]), [0x22; 32])
                        .expect("test keys"),
                    audit: AuditWriter::from_line_sink(
                        Box::new(capture.clone()),
                        registry_platform_config::Posture::Production,
                    ),
                    audit_profile: AuditProfile::production_from_secret_bytes(
                        zeroize::Zeroizing::new(vec![0x33; 32]),
                    )
                    .expect("audit profile"),
                },
                None,
            )
            .await
            .expect("open migrated store"),
        );
        let definition = Definition::load(project).expect("valid recovery workflow");
        Self {
            url,
            namespace,
            store,
            definition,
            capture,
        }
    }

    async fn admit(&self) -> Uuid {
        self.admit_with(json!({})).await
    }

    async fn admit_with(&self, input: Value) -> Uuid {
        let run = self
            .store
            .admit(
                &self.definition,
                input,
                "synthetic-producer",
                &Uuid::new_v4().to_string(),
                "binding-a",
            )
            .await
            .expect("admit");
        self.capture.clear();
        run
    }

    async fn client(&self) -> Client {
        let (client, connection) = tokio_postgres::connect(&self.url, NoTls)
            .await
            .expect("test connection");
        tokio::spawn(async move {
            connection.await.expect("test connection finishes");
        });
        client
    }

    /// Admit a run and work on it until it stands at `step`.
    async fn admit_at(&self, input: Value, step: &str) -> Uuid {
        let run = self.admit_with(input).await;
        let worker = Worker::new(self.store.clone(), ImmediateAdapter::new("unused"));
        while self.store.status(run).await.expect("status").step != step {
            assert!(worker.tick().await.expect("tick"), "the run reaches {step}");
        }
        self.capture.clear();
        run
    }

    /// The row that a worker leaves behind when it is killed after its claim
    /// and before it marks a command as sent.
    async fn stop_after_the_claim(&self, run: Uuid) {
        let claimed = self
            .client()
            .await
            .execute(
                &format!(
                    "UPDATE {}.jobs SET state='leased',attempt=attempt+1,next_attempt_at=NULL,lease_token=gen_random_uuid(),attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE run_id=$1 AND state='pending'",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .expect("claim and stop");
        assert_eq!(claimed, 1, "the step was due");
    }

    /// What a lapse of this run reads while it decides.
    async fn lapsed_record(&self, run: Uuid) -> Job {
        let row = self
            .client()
            .await
            .query_one(
                &format!(
                    "SELECT {JOB_COLUMNS}
                     FROM {0}.jobs state JOIN {0}.runs run USING (run_id) JOIN {0}.control control ON control.id
                     WHERE run.run_id=$1 AND state.state='leased'",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .expect("a leased step");
        self.store.decode_expired(&row, 0).expect("a job record")
    }

    async fn mark_as_sent(&self, run: Uuid) {
        self.client()
            .await
            .execute(
                &format!(
                    "UPDATE {}.jobs SET uncertain=true WHERE run_id=$1 AND state='leased'",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .expect("mark as sent");
    }

    async fn drain(&self, worker: &Worker) {
        for _ in 0..16 {
            if !worker.tick().await.expect("tick") {
                return;
            }
        }
        panic!("the worker kept finding due work");
    }

    async fn lapse(&self, run: Uuid) {
        self.client()
            .await
            .execute(
                &format!(
                    "UPDATE {}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE run_id=$1 AND state='leased'",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .expect("lapse lease");
    }

    async fn make_retry_due(&self, run: Uuid) {
        self.client()
            .await
            .execute(
                &format!(
                    "UPDATE {}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE run_id=$1 AND state='pending'",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .expect("make retry due");
    }

    async fn spend_attempts(&self, run: Uuid) {
        self.client()
            .await
            .execute(
                &format!(
                    "UPDATE {}.jobs SET attempt=10 WHERE run_id=$1 AND state='leased'",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .expect("spend attempt budget");
    }

    async fn expire_run(&self, run: Uuid) {
        self.client()
            .await
            .execute(
                &format!(
                    "UPDATE {}.runs SET deadline_at=clock_timestamp()-interval '1 second' WHERE run_id=$1",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .expect("expire run");
    }

    async fn job(&self, run: Uuid, step: &str) -> (String, i16, i64) {
        let row = self
            .client()
            .await
            .query_one(
                &format!(
                    "SELECT state,attempt,generation FROM {}.jobs WHERE run_id=$1 AND step=$2",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await
            .expect("job row");
        (row.get(0), row.get(1), row.get(2))
    }

    fn assert_lapse_audit(&self) {
        let entries: Vec<_> = self
            .capture
            .entries()
            .into_iter()
            .filter(|entry| entry["record"]["action"] == "lease-lapsed")
            .collect();
        assert_eq!(entries.len(), 2, "one request/response lapse audit pair");
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[0]["record"]["outcome"], "intent");
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[1]["record"]["outcome"], "committed");
        assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    }
}

struct BlockingAdapter {
    calls: AtomicUsize,
    entered: Notify,
    release: Semaphore,
    marker: &'static str,
}

impl BlockingAdapter {
    fn new(marker: &'static str) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            entered: Notify::new(),
            release: Semaphore::new(0),
            marker,
        })
    }
}

struct ImmediateAdapter {
    calls: AtomicUsize,
    marker: &'static str,
}

impl ImmediateAdapter {
    fn new(marker: &'static str) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            marker,
        })
    }
}

fn response(operation: Operation, marker: &str) -> CallOutcome {
    CallOutcome::Success(match operation {
        Operation::ReadRecord => json!({
            "meta": {
                "registryId": "fixture",
                "datasetId": "people",
                "recordTypeId": "person"
            },
            "data": {
                "recordId": "00000000-0000-4000-8000-000000000001",
                "revisionId": marker,
                "domainData": {}
            }
        }),
        Operation::StartProposal => json!({
            "proposalId": ID,
            "actionId": "correct-address",
            "actionRevision": digest("d"),
            "submissionVersion": 1,
            "state": "draft"
        }),
        Operation::SubmitReviewRequest => json!({
            "requestId": ID,
            "subject": review_subject(),
            "policy": {"id": "application-review", "version": "1", "digest": digest("b")},
            "submissionDigest": digest("c")
        }),
        _ => json!({
            "id": "00000000-0000-4000-8000-000000000002",
            "status": "queued",
            "links": {
                "self": "/v1/messages/00000000-0000-4000-8000-000000000002",
                "cancel": "/v1/messages/00000000-0000-4000-8000-000000000002/cancel"
            }
        }),
    })
}

#[async_trait]
impl AdapterSet for BlockingAdapter {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn prepare(&self, _: &CallRequest) -> Result<Option<Vec<u8>>, CallOutcome> {
        Ok(Some(b"synthetic".to_vec()))
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.entered.notify_one();
        let permit = self.release.acquire().await.expect("release stalled call");
        permit.forget();
        response(request.operation, self.marker)
    }
}

#[async_trait]
impl AdapterSet for ImmediateAdapter {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn prepare(&self, _: &CallRequest) -> Result<Option<Vec<u8>>, CallOutcome> {
        Ok(Some(b"synthetic".to_vec()))
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        response(request.operation, self.marker)
    }
}

async fn stall_attempt(
    harness: &Harness,
    adapter: Arc<BlockingAdapter>,
) -> tokio::task::JoinHandle<registry_coordinator::Result<bool>> {
    let worker = Worker::new(harness.store.clone(), adapter.clone());
    let stalled = tokio::spawn(async move { worker.tick().await });
    tokio::time::timeout(Duration::from_secs(10), adapter.entered.notified())
        .await
        .expect("worker reaches adapter");
    stalled
}

#[tokio::test]
async fn lapsed_read_retries_and_fences_the_old_attempt() {
    let harness = Harness::new(READ_WORKFLOW).await;
    let run = harness.admit().await;
    let stale = BlockingAdapter::new("stale");
    let stalled = stall_attempt(&harness, stale.clone()).await;
    harness.lapse(run).await;

    let replacement = ImmediateAdapter::new("replacement");
    let worker = Worker::new(harness.store.clone(), replacement.clone());
    worker.tick().await.expect("recover lapsed read");
    assert_eq!(harness.job(run, "read").await.0, "pending");
    let retrying = harness.store.status(run).await.expect("retrying status");
    assert_eq!(retrying.state, "running");
    assert!(retrying.next_due_at.is_some());
    harness.assert_lapse_audit();

    harness.make_retry_due(run).await;
    assert!(worker.tick().await.expect("replacement read"));
    assert_eq!(replacement.calls.load(Ordering::SeqCst), 1);
    let after_replacement = harness.job(run, "read").await;
    assert_eq!(after_replacement.0, "delivered");
    assert_eq!(after_replacement.1, 2);

    stale.release.add_permits(1);
    assert!(stalled.await.expect("stalled worker task").is_err());
    assert_eq!(harness.job(run, "read").await, after_replacement);

    assert!(worker.tick().await.expect("finish replacement read"));
    let status = harness.store.status(run).await.expect("finished status");
    assert_eq!(status.state, "finished");
    assert_eq!(status.output.unwrap()["data"]["revisionId"], "replacement");
    assert_eq!(stale.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn lapsed_mutation_holds_unknown_for_operator_review() {
    let harness = Harness::new(MUTATION_WORKFLOW).await;
    let run = harness.admit().await;
    let stale = BlockingAdapter::new("stale");
    let stalled = stall_attempt(&harness, stale.clone()).await;
    harness.lapse(run).await;

    let worker = Worker::new(harness.store.clone(), ImmediateAdapter::new("replacement"));
    worker.tick().await.expect("recover lapsed mutation");
    assert_eq!(harness.job(run, "send").await.0, "unknown");
    let status = harness.store.status(run).await.expect("held status");
    assert_eq!(status.state, "attention");
    assert_eq!(status.failure_code.as_deref(), Some("lease-lapsed"));
    harness.assert_lapse_audit();

    stale.release.add_permits(1);
    assert!(stalled.await.expect("stalled worker task").is_err());
    assert_eq!(harness.job(run, "send").await.0, "unknown");
}

#[tokio::test]
async fn lapsed_read_holds_when_attempts_are_spent() {
    let harness = Harness::new(READ_WORKFLOW).await;
    let run = harness.admit().await;
    let stale = BlockingAdapter::new("stale");
    let stalled = stall_attempt(&harness, stale.clone()).await;
    harness.spend_attempts(run).await;
    harness.lapse(run).await;

    let worker = Worker::new(harness.store.clone(), ImmediateAdapter::new("replacement"));
    worker.tick().await.expect("recover exhausted read");
    assert_eq!(harness.job(run, "read").await.0, "unknown");
    assert_eq!(harness.store.status(run).await.unwrap().state, "attention");

    stale.release.add_permits(1);
    assert!(stalled.await.expect("stalled worker task").is_err());
}

fn operator() -> Actor {
    Actor {
        issuer: "https://issuer.example.invalid".into(),
        subject: "synthetic-operator".into(),
        client_id: "synthetic-operator-client".into(),
        operator: true,
    }
}

fn reason(code: CoordinatorReasonCode) -> CoordinatorReason {
    CoordinatorReason {
        reason_code: code,
        operator_reference: Some(OperatorReference::parse("synthetic-lapse").expect("reference")),
    }
}

/// The lines of the service log that ask for a person.
fn needs_a_person(logs: &CapturedDiagnosticLogs) -> Vec<Value> {
    logs.text()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON log line"))
        .filter(|line| line["fields"]["message"] == "a run needs a person")
        .map(|line| line["fields"].clone())
        .collect()
}

#[tokio::test]
async fn a_step_without_a_command_in_doubt_goes_on_after_a_lapse() {
    for (workflow, input, step) in undoubted_steps() {
        let harness = Harness::new(workflow).await;
        let run = harness.admit_at(input, step).await;
        let logs = CapturedDiagnosticLogs::default();
        let captured = tracing::dispatcher::set_default(&logs.subscriber());
        harness.stop_after_the_claim(run).await;

        let adapter = ImmediateAdapter::new("only");
        let worker = Worker::new(harness.store.clone(), adapter.clone());
        assert!(!worker.tick().await.expect("settle the lapse"), "{step}");
        let (state, attempt, _) = harness.job(run, step).await;
        assert_eq!((state.as_str(), attempt), ("pending", 1), "{step}");
        let waiting = harness.store.status(run).await.expect("status");
        assert_eq!(waiting.state, "running", "{step}");
        assert_eq!(waiting.failure_code.as_deref(), Some("lease-lapsed"));
        assert!(!waiting.uncertain, "{step}");
        assert!(waiting.next_due_at.is_some(), "{step}");
        harness.assert_lapse_audit();

        harness.make_retry_due(run).await;
        harness.drain(&worker).await;
        let status = harness.store.status(run).await.expect("status");
        assert_eq!(status.state, "finished", "{step}");
        let calls = usize::from(matches!(step, "read" | "send"));
        assert_eq!(adapter.calls.load(Ordering::SeqCst), calls, "{step}");
        drop(captured);
        assert!(needs_a_person(&logs).is_empty(), "{step}: {}", logs.text());
    }
}

#[tokio::test]
async fn the_tenth_lapse_of_a_step_needs_a_person() {
    for (workflow, input, step) in undoubted_steps() {
        let harness = Harness::new(workflow).await;
        let run = harness.admit_at(input, step).await;
        let logs = CapturedDiagnosticLogs::default();
        let captured = tracing::dispatcher::set_default(&logs.subscriber());
        let adapter = ImmediateAdapter::new("unused");
        let worker = Worker::new(harness.store.clone(), adapter.clone());
        for lapse in 1..=10_i16 {
            harness.stop_after_the_claim(run).await;
            assert!(!worker.tick().await.expect("settle the lapse"));
            let (state, attempt, _) = harness.job(run, step).await;
            let expected = if lapse == 10 { "unknown" } else { "pending" };
            assert_eq!((state.as_str(), attempt), (expected, lapse), "{step}");
        }
        drop(captured);
        let held = harness.store.status(run).await.expect("status");
        assert_eq!(held.state, "attention", "{step}");
        assert_eq!(held.failure_code.as_deref(), Some("lease-lapsed"));
        let lines = needs_a_person(&logs);
        assert_eq!(lines.len(), 1, "{step}: {lines:?}");
        assert_eq!(lines[0]["code"], "lease-lapsed");
        assert_eq!(adapter.calls.load(Ordering::SeqCst), 0, "{step}");

        harness
            .store
            .retry_same(run, "binding-a")
            .await
            .expect("a person can let it go on");
        harness.drain(&worker).await;
        let status = harness.store.status(run).await.expect("status");
        assert_eq!(status.state, "finished", "{step}");
    }
}

#[tokio::test]
async fn a_lapse_after_the_run_limit_ends_the_run_as_expired() {
    for (workflow, input, step) in undoubted_steps() {
        // The limit of a run stops calls and waits. A choice and an ending
        // call nothing and have no limit of their own.
        if matches!(step, "route" | "done") {
            continue;
        }
        let harness = Harness::new(workflow).await;
        let run = harness.admit_at(input, step).await;
        harness.stop_after_the_claim(run).await;
        harness.expire_run(run).await;

        let adapter = ImmediateAdapter::new("unused");
        let worker = Worker::new(harness.store.clone(), adapter.clone());
        harness.drain(&worker).await;
        let ended = harness.store.status(run).await.expect("status");
        assert_eq!(ended.state, "expired", "{step}");
        assert_eq!(ended.failure_code.as_deref(), Some("deadline-reached"));
        assert_eq!(harness.job(run, step).await.0, "expired", "{step}");
        assert_eq!(adapter.calls.load(Ordering::SeqCst), 0, "{step}");
        story::assert_tells_the_state(&harness.store, run).await;
    }
}

#[tokio::test]
async fn a_lapse_under_a_restore_hold_waits_for_a_person() {
    for (workflow, input, step) in undoubted_steps() {
        let harness = Harness::new(workflow).await;
        let run = harness.admit_at(input, step).await;
        harness.stop_after_the_claim(run).await;
        let restore = reason(CoordinatorReasonCode::DatabaseRestore);
        harness
            .store
            .set_restore_hold(&operator(), &restore)
            .await
            .expect("hold");
        let worker = Worker::new(harness.store.clone(), ImmediateAdapter::new("unused"));
        assert!(!worker.tick().await.expect("settle the lapse"));
        // The hold keeps a read from being claimed, so it can stay due.
        let expected = if step == "read" { "pending" } else { "unknown" };
        assert_eq!(harness.job(run, step).await.0, expected, "{step}");
    }
}

/// The lapse locks the job and reads the run without a lock, so a cancel can
/// commit between its read and its write.
#[tokio::test]
async fn a_lapse_that_did_not_see_a_cancel_is_decided_again() {
    for (workflow, input, step) in undoubted_steps() {
        let harness = Harness::new(workflow).await;
        let run = harness.admit_at(input, step).await;
        harness.stop_after_the_claim(run).await;
        let record = harness.lapsed_record(run).await;
        assert!(!record.cancel_requested);
        let audit = TransitionAudit {
            key: JobKey::new(run, step).expect("key"),
            generation: harness.job(run, step).await.2,
            attempt: 1,
            record,
            transition: Transition::LeaseLapsed(Disposition::RetryPending),
        };
        let mut client = harness.client().await;
        let transaction = client.transaction().await.expect("transaction");
        harness
            .store
            .write_transition(&transaction, &audit)
            .await
            .expect("without a cancel the decision holds");
        transaction.rollback().await.expect("rollback");

        let withdrawn = reason(CoordinatorReasonCode::RequestWithdrawn);
        harness
            .store
            .cancel_owned(run, &operator(), &withdrawn)
            .await
            .expect("cancel");

        let transaction = client.transaction().await.expect("transaction");
        assert!(
            harness
                .store
                .write_transition(&transaction, &audit)
                .await
                .is_err(),
            "{step}: the decision is older than the cancel"
        );
        transaction.rollback().await.expect("rollback");

        let adapter = ImmediateAdapter::new("unused");
        harness
            .drain(&Worker::new(harness.store.clone(), adapter.clone()))
            .await;
        let ended = harness.store.status(run).await.expect("status");
        assert_eq!(ended.state, "cancelled", "{step}");
        assert_eq!(harness.job(run, step).await.0, "dead-lettered", "{step}");
        assert_eq!(adapter.calls.load(Ordering::SeqCst), 0, "{step}");
        let told = story::assert_tells_the_state(&harness.store, run).await;
        let ends = told
            .iter()
            .filter(|line| line.starts_with("ended "))
            .count();
        assert_eq!(ends, 1, "{step}: {told:?}");
        let cutoff = database_clock::retention_cutoff(&harness.client().await).await;
        let erased = harness.store.retain_terminal(cutoff, 1, &operator()).await;
        assert_eq!(erased.expect("erase"), 1, "{step}");
    }
}

/// The refusal costs one pass and nothing else: no other lapse is lost, and
/// what was not saved is neither logged nor counted.
#[tokio::test]
async fn a_cancel_during_a_pass_over_two_lapses_leaves_both_right_after_the_next() {
    let harness = Harness::new(PLAIN_WORKFLOW).await;
    let mut runs = Vec::new();
    for _ in 0..2 {
        let run = harness
            .admit_at(json!({"at": "2026-01-01T00:00:00Z", "route": "go"}), "wait")
            .await;
        harness.stop_after_the_claim(run).await;
        runs.push(run);
    }
    let [cancelled, other] = runs[..] else {
        unreachable!()
    };
    let adapter = ImmediateAdapter::new("unused");
    let worker = Worker::new(harness.store.clone(), adapter);
    let logs = CapturedDiagnosticLogs::default();
    let _captured = tracing::dispatcher::set_default(&logs.subscriber());

    // The cancel holds the row of the run while the pass reads it, and commits
    // while the pass waits to write.
    let mut client = harness.client().await;
    let pid: i32 = client
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("pid")
        .get(0);
    let cancel = client.transaction().await.expect("transaction");
    cancel
        .execute(
            &format!(
                "UPDATE {}.runs SET cancel_requested=true WHERE run_id=$1",
                harness.namespace
            ),
            &[&cancelled],
        )
        .await
        .expect("cancel");
    let observer = harness.client().await;
    let (pass, ()) = tokio::join!(worker.tick(), async {
        let stop = tokio::time::Instant::now() + Duration::from_secs(10);
        while observer
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))",
                &[&pid],
            )
            .await
            .expect("locks")
            .get::<_, i64>(0)
            == 0
        {
            assert!(
                tokio::time::Instant::now() < stop,
                "the pass reaches the run"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        cancel.commit().await.expect("commit");
    });
    assert_eq!(
        pass.expect_err("one refused pass").code,
        "worker-unavailable"
    );
    for run in [cancelled, other] {
        assert_eq!(harness.job(run, "wait").await.0, "leased", "nothing kept");
    }
    assert!(needs_a_person(&logs).is_empty(), "{}", logs.text());
    let ended = "coordinator_runs_finished_total{state=\"cancelled\"}";
    let counted = |store: &Store| store.metrics().render(None, None);
    assert!(counted(&harness.store).contains(&format!("{ended} 0")));

    assert!(!worker.tick().await.expect("the next pass"), "only settles");
    let states = [
        harness.store.status(cancelled).await.expect("status").state,
        harness.store.status(other).await.expect("status").state,
    ];
    assert_eq!(states, ["cancelled", "running"]);
    assert_eq!(harness.job(other, "wait").await.0, "pending");
    assert!(needs_a_person(&logs).is_empty(), "{}", logs.text());
    assert!(counted(&harness.store).contains(&format!("{ended} 1")));
}

const ID: &str = "00000000-0000-4000-8000-000000000003";

fn digest(digit: &str) -> String {
    format!("sha256:{}", digit.repeat(64))
}

fn review_subject() -> Value {
    json!({"source": "applications", "type": "application", "id": ID,
        "version": "1", "digest": digest("a")})
}

/// One project for each operation whose call can change something, with an
/// input that its first step accepts. A run cancels only what it opened, so a
/// cancel follows an `open` step.
fn project_that_sends(operation: &str) -> (tempfile::TempDir, Value) {
    let grant = json!({"id": ID, "expiresAt": 1_900_000_000});
    let admission = json!({"offering": "counter", "start": "2030-01-01T09:00:00Z",
        "policyRevision": 1, "capabilities": [], "prerequisites": []});
    let review = json!({"subject": review_subject(),
        "policy": {"id": "application-review"}, "requesterReference": ID,
        "context": {"mode": "submitted", "snapshot": {}}});
    let address = json!({"input": {"facilityId": ID, "addressLine": "1 Example Street",
        "city": "Example", "postalCode": "1000"}});
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let root = tempfile::tempdir().expect("project");
    let copy = |directory: &str, name: &str| {
        std::fs::copy(fixtures.join(directory).join(name), root.path().join(name))
            .expect("fixture");
    };
    let call = json!({"uses": operation, "connection": "product"});
    let mut action = None;
    let mut cancels = None;
    let input = match operation {
        "external.command/v1" => {
            copy("external-command", "workflow.yaml");
            copy("external-command", "functions.rhai");
            return (root, json!({"applicationId": ID, "amount": 2500}));
        }
        "service.invoke-function/v1" => {
            copy("service-function", "workflow.yaml");
            copy("service-function", "functions.rhai");
            return (root, json!({"reference": "synthetic"}));
        }
        "messaging.submit-message/v1" => json!({"senderProfile": "reminders",
            "to": {"email": "synthetic@example.invalid"},
            "content": {"text": "Synthetic recovery proof"}}),
        "scheduling.create-hold/v1" => json!({"admission": admission, "grant": grant}),
        "scheduling.release-hold/v1" => json!({"holdId": ID, "grant": grant}),
        "scheduling.confirm-hold/v1" => json!({"appointment": {"hold": ID}, "grant": grant}),
        "scheduling.create-appointment/v1" => {
            json!({"appointment": {"admission": admission}, "grant": grant})
        }
        "scheduling.reschedule-appointment/v1" => json!({"appointmentId": ID, "grant": grant,
            "reschedule": {"admission": admission, "observedRevision": 1}}),
        "scheduling.cancel-appointment/v1" => json!({"appointmentId": ID, "grant": grant,
            "cancellation": {"observedRevision": 1}}),
        "casework.submit-review-request/v1" => review,
        "casework.cancel-review-request/v1" => {
            cancels = Some((
                "casework.submit-review-request/v1",
                json!({"request": {"type": "step", "step": "open"},
                    "reason": {"type": "literal", "value": "Synthetic withdrawal"}}),
            ));
            review
        }
        "payments.request-collection/v1" => json!({"billId": ID, "billVersion": 1}),
        "payments.record-receipt/v1" => json!({"collectionId": ID}),
        "payments.request-disbursement/v1" => {
            json!({"instructionRecordId": ID, "instructionVersion": 1})
        }
        "payments.record-provider-confirmation/v1" => json!({"disbursementId": ID}),
        "evaluation.evaluate/v1" => json!({"state": {}, "questions": {
            "ready": {"type": "predicate", "instructions": "Is it ready?"}}}),
        "breg.invoke-action/v1" => {
            action = Some("register-facility");
            json!({"input": {"facilityCode": "F-1", "name": "Example", "operatorId": ID,
                "addressLine": "1 Example Street", "city": "Example", "postalCode": "1000",
                "jurisdiction": "north"}})
        }
        "breg.start-proposal/v1" | "breg.submit-proposal/v1" => {
            action = Some("correct-address");
            address
        }
        "breg.cancel-proposal/v1" => {
            action = Some("correct-address");
            cancels = Some((
                "breg.start-proposal/v1",
                json!({"proposalId": {"type": "step", "step": "open", "path": "/proposalId"}}),
            ));
            address
        }
        "evidence.request-and-verify/v1" => {
            let example = "../../../../products/coordinator/examples/household-membership";
            copy(example, "workflow.yaml");
            copy(example, "procedure.bpmn");
            return (root, json!({"application": "A-1", "revision": "1"}));
        }
        other => panic!("add an input for {other}, whose call can change something"),
    };
    let mut project = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/project/v1",
        "kind": "CoordinatorProject",
        "project": {"id": "sent-command", "version": "1"},
        "operations": {"send": call},
        "workflow": {"input": {"operationInput": "send"}, "deadlineSeconds": 3600,
            "start": "send",
            "steps": {
                "send": {"type": "call", "operation": "send", "input": {"type": "input"},
                    "next": "done"},
                "done": {"type": "finish", "outcome": "done"}},
            "outcomes": {"done": {"type": "null"}}}
    });
    if let Some((opens, fields)) = cancels {
        project["operations"]["open"] = json!({"uses": opens, "connection": "product"});
        project["workflow"]["input"] = json!({"operationInput": "open"});
        project["workflow"]["start"] = json!("open");
        project["workflow"]["steps"]["open"] = json!({"type": "call", "operation": "open",
            "input": {"type": "input"}, "next": "send"});
        project["workflow"]["steps"]["send"]["input"] = json!({"type": "fields", "fields": fields});
    }
    if let Some(action) = action {
        copy("breg-contracts", "facilities.contract.json");
        project["contracts"] =
            json!({"facilities": {"type": "breg", "source": "facilities.contract.json"}});
        for operation in project["operations"]
            .as_object_mut()
            .expect("operations")
            .values_mut()
        {
            operation["action"] = json!({"contract": "facilities", "id": action});
        }
    }
    std::fs::write(root.path().join("workflow.yaml"), project.to_string()).expect("workflow");
    (root, input)
}

/// The mark that a command goes out is what keeps a lapse from repeating it,
/// whatever the operation is. The one exception is the withdrawal of a review
/// request: it has no receipt to look up, and repeating it opens nothing.
#[tokio::test]
async fn a_lapse_after_any_command_was_marked_as_sent_holds_and_calls_nothing() {
    let mut sent = 0;
    for descriptor in descriptors() {
        let name = descriptor.id;
        let operation = Operation::from_catalog_id(name).expect("a catalogue operation");
        if !operation.has_dispatch_risk() {
            continue;
        }
        let (project, input) = project_that_sends(name);
        let harness = Harness::load(project.path()).await;
        let run = harness.admit_with(input).await;
        let mut step = harness.store.status(run).await.expect("status").step;
        if step == "open" {
            let opening = Worker::new(harness.store.clone(), ImmediateAdapter::new("unused"));
            assert!(opening.tick().await.expect("opening step"), "{name}");
            let opened = harness.store.status(run).await.expect("status");
            assert_eq!(opened.step, "send", "{name}: {:?}", opened.failure_code);
            step = opened.step;
        }
        let stalled = if descriptor.product == "evidence" {
            // Only the native Evidence client can send this one, so the row is
            // left as `before_io` leaves it.
            harness.stop_after_the_claim(run).await;
            harness.mark_as_sent(run).await;
            None
        } else {
            let adapter = BlockingAdapter::new("stale");
            let stalled = stall_attempt(&harness, adapter.clone()).await;
            harness.lapse(run).await;
            Some((adapter, stalled))
        };

        let replacement = ImmediateAdapter::new("replacement");
        let worker = Worker::new(harness.store.clone(), replacement.clone());
        harness.drain(&worker).await;
        let (job, state) = if operation == Operation::CancelReviewRequest {
            ("pending", "running")
        } else {
            ("unknown", "attention")
        };
        assert_eq!(harness.job(run, &step).await.0, job, "{name}");
        let held = harness.store.status(run).await.expect("status");
        assert_eq!(held.state, state, "{name}");
        assert_eq!(held.failure_code.as_deref(), Some("lease-lapsed"), "{name}");
        assert!(held.uncertain, "{name}");
        assert_eq!(replacement.calls.load(Ordering::SeqCst), 0, "{name}");
        if let Some((adapter, stalled)) = stalled {
            assert_eq!(adapter.calls.load(Ordering::SeqCst), 1, "{name}");
            stalled.abort();
            assert!(stalled.await.expect_err("stopped").is_cancelled());
        }
        sent += 1;
    }
    assert!(sent >= 20, "the catalogue has {sent} such operations");
}

/// Gives its answers in order, for a command that is already saved.
struct AnswersInOrder(Mutex<Vec<CallOutcome>>);

#[async_trait]
impl AdapterSet for AnswersInOrder {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn prepare(&self, _: &CallRequest) -> Result<Option<Vec<u8>>, CallOutcome> {
        Ok(Some(b"synthetic".to_vec()))
    }

    async fn call(&self, _: &CallRequest) -> CallOutcome {
        self.0.lock().expect("answers").remove(0)
    }
}

/// A command is saved and not marked as sent when its worker stops, and the
/// register changes before the step goes on. The run waits with the reason of
/// the register, and its result is certain.
#[tokio::test]
async fn a_saved_command_that_lapses_before_a_register_change_holds_and_stays_certain() {
    let (project, input) = project_that_sends("breg.invoke-action/v1");
    let harness = Harness::load(project.path()).await;
    let run = harness.admit_with(input).await;
    let adapter = Arc::new(AnswersInOrder(Mutex::new(vec![
        CallOutcome::Retryable {
            code: "transport-unavailable".into(),
            retry_after: None,
        },
        CallOutcome::Refused {
            code: "prepared-command-mismatch".into(),
        },
    ])));
    let worker = Worker::new(harness.store.clone(), adapter.clone());
    assert!(worker.tick().await.expect("the register is down"));
    assert_eq!(harness.job(run, "send").await.0, "pending");

    harness.make_retry_due(run).await;
    harness.stop_after_the_claim(run).await;
    assert!(!worker.tick().await.expect("settle the lapse"));
    let waiting = harness.store.status(run).await.expect("status");
    assert_eq!(waiting.failure_code.as_deref(), Some("lease-lapsed"));
    assert!(!waiting.uncertain);

    harness.make_retry_due(run).await;
    assert!(worker.tick().await.expect("the register refuses"));
    let held = harness
        .store
        .inspect(run, "binding-a")
        .await
        .expect("inspect");
    assert_eq!(held.run.state, "attention");
    assert_eq!(
        held.run.failure_code.as_deref(),
        Some("prepared-command-mismatch")
    );
    assert!(!held.run.uncertain && held.recovery.retry_allowed);
    assert!(held.steps.iter().any(|step| step.command_prepared));
    assert!(adapter.0.lock().expect("answers").is_empty());
}
