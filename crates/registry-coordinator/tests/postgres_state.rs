// SPDX-License-Identifier: Apache-2.0
//! Isolated synthetic PostgreSQL proof. Missing database configuration fails.
#![cfg(feature = "postgres-test")]
use async_trait::async_trait;
use chrono::{Duration, Utc};
use registry_coordinator::{
    definition::Definition,
    metrics::scrape,
    protocol::{
        AdapterSet, AttemptCaller, CallOutcome, CallRequest, DeclaredRefusal, Operation, ReadyCall,
        RegisterChange,
    },
    reason::{CoordinatorReason, CoordinatorReasonCode, OperatorReference},
    store::{RetryBlockReason, Store},
    worker::Worker,
};
use registry_platform_metrics::ScrapeDeadline;
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};
use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

const MESSAGE: &str = r#"fn message(args) { let record = args.record;  #{ senderProfile: "reminders", to: #{ email: record.data.domainData.contact }, content: #{ text: "Synthetic appointment reminder" } } }"#;
static POOL_SATURATION_TEST: Semaphore = Semaphore::const_new(1);
/// A fixed input each mutating operation's contract accepts.
fn command(kind: &str) -> &'static str {
    match kind {
        "appointment" => {
            r#"#{ appointment: #{ admission: #{ offering: "synthetic-offering", start: "2026-10-11T09:00:00Z", party: #{ recipients: 1, attendees: 1 }, policyRevision: 1, capabilities: [], prerequisites: [] } }, grant: #{ id: "00000000-0000-4000-8000-000000000000", expiresAt: 1 } }"#
        }
        "payment" => {
            r#"#{ instructionRecordId: "00000000-0000-4000-8000-000000000001", instructionVersion: 7 }"#
        }
        "action" => {
            r#"#{ input: #{ applicationId: "00000000-0000-4000-8000-000000000001", reason: "Synthetic recovery proof" } }"#
        }
        _ => {
            r#"#{ senderProfile: "reminders", to: #{ email: "synthetic@example.invalid" }, content: #{ text: "Synthetic appointment reminder" } }"#
        }
    }
}
const FUNCTIONS: &str = r#"
fn timer(args) { let input = args.input;  input.at }
fn record(args) { let input = args.input;  #{ collection: "people", recordId: input.id } }
fn permission(args) { let record = args.record;  if record.data.domainData.allowed { "yes" } else { "no" } }
fn message(args) { let record = args.record;  #{ senderProfile: "reminders", to: #{ email: record.data.domainData.contact }, content: #{ text: "Synthetic appointment reminder" } } }
fn receipt(args) { let message = args.message;  #{ messageId: message.id } }
"#;

const DECLARED_REFUSAL_WORKFLOW: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: synthetic-declared-refusal, version: v1}
contracts:
  applications: {type: breg, source: applications.json}
transforms:
  action:
    runtime: rhai
    source: functions.rhai
    entrypoint: action
    inputs: {input: {type: object}}
    output: {operationInput: invoke-breg-action}
  keep:
    runtime: rhai
    source: functions.rhai
    entrypoint: keep
    inputs: {value: {operationRefusal: invoke-breg-action}}
    output: {operationRefusal: invoke-breg-action}
operations:
  invoke-breg-action:
    uses: breg.invoke-action/v1
    connection: source
    action: {contract: applications, id: request-information}
workflow:
  input: {type: object}
  deadlineSeconds: 3600
  start: action
  steps:
    action:
      type: call
      operation: invoke-breg-action
      input: {type: transform, transform: action, inputs: {input: {type: input}}}
      next: applied
      onDeclaredRefusal: refused
    applied: {type: finish, outcome: applied}
    refused:
      type: finish
      outcome: refused
      output: {type: transform, transform: keep, inputs: {value: {type: step, step: action}}}
  outcomes:
    applied: {type: 'null'}
    refused: {operationRefusal: invoke-breg-action}
"#;

const DECLARED_REFUSAL_FUNCTIONS: &str = r#"
fn action(args) { #{input: #{applicationId: "00000000-0000-4000-8000-000000000001", reason: "Invalid synthetic reason"}} }
fn keep(args) { let value = args.value;  value }
"#;

const DECLARED_REFUSAL_THEN_CALL_WORKFLOW: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: synthetic-declared-refusal-deadline, version: v1}
contracts:
  applications: {type: breg, source: applications.json}
transforms:
  action:
    runtime: rhai
    source: functions.rhai
    entrypoint: action
    inputs: {input: {type: object}}
    output: {operationInput: invoke-breg-action}
  keep:
    runtime: rhai
    source: functions.rhai
    entrypoint: keep
    inputs: {value: {operationRefusal: invoke-breg-action}}
    output: {operationRefusal: invoke-breg-action}
operations:
  invoke-breg-action:
    uses: breg.invoke-action/v1
    connection: source
    action: {contract: applications, id: request-information}
workflow:
  input: {type: object}
  deadlineSeconds: 3600
  start: action
  steps:
    action:
      type: call
      operation: invoke-breg-action
      input: {type: transform, transform: action, inputs: {input: {type: input}}}
      next: applied
      onDeclaredRefusal: later
    later:
      type: call
      operation: invoke-breg-action
      input: {type: transform, transform: action, inputs: {input: {type: input}}}
      next: applied
    applied: {type: finish, outcome: applied}
  outcomes:
    applied: {type: 'null'}
"#;
const WORKFLOW: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project:
  id: synthetic-reminder
  version: v1
transforms:
  timer:
    runtime: rhai
    source: functions.rhai
    entrypoint: timer
    inputs:
      input:
        type: object
    output:
      type: string
      format: date-time
  record:
    runtime: rhai
    source: functions.rhai
    entrypoint: record
    inputs:
      input:
        type: object
    output:
      operationInput: read-record
  permission:
    runtime: rhai
    source: functions.rhai
    entrypoint: permission
    inputs:
      record:
        operationOutput: read-record
    output:
      type: string
      enum:
      - 'yes'
      - 'no'
  message:
    runtime: rhai
    source: functions.rhai
    entrypoint: message
    inputs:
      record:
        operationOutput: read-record
    output:
      operationInput: submit-message
  receipt:
    runtime: rhai
    source: functions.rhai
    entrypoint: receipt
    inputs:
      message:
        operationOutput: submit-message
    output:
      type: object
      properties:
        messageId:
          type: string
      required:
      - messageId
      additionalProperties: false
operations:
  read-record:
    uses: breg.read-record/v1
    connection: source
  submit-message:
    uses: messaging.submit-message/v1
    connection: messages
workflow:
  input: {type: object}
  deadlineSeconds: 3600
  start: wait
  steps:
    wait:
      type: wait-until
      waitUntil:
        type: transform
        transform: timer
        inputs:
          input:
            type: input
      next: read
    read:
      type: call
      operation: read-record
      input:
        type: transform
        transform: record
        inputs:
          input:
            type: input
      next: choose
    choose:
      type: choose
      choose:
        type: transform
        transform: permission
        inputs:
          record:
            type: step
            step: read
      cases:
        'yes': message
        'no': withdrawn
    message:
      type: call
      operation: submit-message
      input:
        type: transform
        transform: message
        inputs:
          record:
            type: step
            step: read
      next: done
    done:
      type: finish
      outcome: sent
      output:
        type: transform
        transform: receipt
        inputs:
          message:
            type: step
            step: message
    withdrawn:
      type: finish
      outcome: withdrawn
  outcomes:
    sent:
      type: object
      properties:
        messageId: {type: string}
      required: [messageId]
      additionalProperties: false
    withdrawn:
      type: 'null'
"#;

fn record(allowed: bool, contact: &str) -> Value {
    json!({"meta":{"registryId":"fixture","datasetId":"people","recordTypeId":"person"},
        "data":{"recordId":"synthetic-contact-canary","revisionId":"1","domainData":{"allowed":allowed,"contact":contact}}})
}
fn receipt() -> Value {
    json!({"id":"00000000-0000-4000-8000-000000000101","status":"queued","links":{"self":"/v1/messages/00000000-0000-4000-8000-000000000101","cancel":"/v1/messages/00000000-0000-4000-8000-000000000101/cancel"}})
}

struct Harness {
    url: String,
    namespace: String,
    store: Arc<Store>,
    definition: Definition,
    project: tempfile::TempDir,
}
async fn harness() -> Harness {
    harness_in(std::env::var("COORDINATOR_TEST_DATABASE_URL").expect(
        "COORDINATOR_TEST_DATABASE_URL must name a disposable synthetic PostgreSQL 17+ database",
    ))
    .await
}
async fn harness_in(url: String) -> Harness {
    let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
    let store = Arc::new(
        Store::connect(&url, &namespace)
            .await
            .expect("local disposable connection"),
    );
    store.migrate().await.expect("isolated migration");
    let project = tempfile::tempdir().expect("project");
    std::fs::write(
        project.path().join("facilities.json"),
        include_str!("fixtures/breg-contracts/facilities.contract.json"),
    )
    .unwrap();
    std::fs::write(project.path().join("applications.json"), include_str!("../../../products/coordinator/examples/governed-action-follow-up/generated/applications.contract.json")).unwrap();
    std::fs::write(project.path().join("workflow.yaml"), WORKFLOW).expect("workflow");
    std::fs::write(project.path().join("functions.rhai"), FUNCTIONS).expect("transforms");
    let definition = Definition::load(project.path()).expect("valid synthetic definition");
    Harness {
        url,
        namespace,
        store,
        definition,
        project,
    }
}

async fn declared_refusal_harness() -> Harness {
    declared_refusal_harness_with(DECLARED_REFUSAL_WORKFLOW).await
}

async fn declared_refusal_harness_with(workflow: &str) -> Harness {
    let mut h = harness().await;
    std::fs::write(h.project.path().join("workflow.yaml"), workflow).unwrap();
    std::fs::write(
        h.project.path().join("functions.rhai"),
        DECLARED_REFUSAL_FUNCTIONS,
    )
    .unwrap();
    h.definition = Definition::load(h.project.path()).expect("valid declared-refusal workflow");
    h
}

async fn read_failure_harness() -> Harness {
    let mut h = harness().await;
    let workflow = WORKFLOW
        .replace("      next: choose\n    choose:", "      next: choose\n      onFailure: unavailable\n    unavailable:\n      type: finish\n      outcome: unavailable\n    choose:")
        .replace("    withdrawn:\n      type: 'null'", "    withdrawn:\n      type: 'null'\n    unavailable:\n      type: 'null'");
    std::fs::write(h.project.path().join("workflow.yaml"), workflow).unwrap();
    h.definition = Definition::load(h.project.path()).expect("valid read failure workflow");
    h
}
fn input(at: chrono::DateTime<Utc>) -> Value {
    json!({"at":at.to_rfc3339(), "id":"synthetic-contact-canary"})
}
impl Harness {
    async fn admit(&self) -> Uuid {
        self.store
            .admit(
                &self.definition,
                input(Utc::now() - Duration::seconds(1)),
                "synthetic-producer",
                "start",
                "binding-a",
            )
            .await
            .expect("admit")
    }
    async fn sql(&self, sql: &str) {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .expect("test connection");
        tokio::spawn(async move {
            connection.await.expect("test connection finishes");
        });
        client
            .batch_execute(&sql.replace("{schema}", &self.namespace))
            .await
            .expect("synthetic test transition");
    }
    /// Restore the `jobs_shape` a table created before the leased arm required
    /// a lease expiry still carries, so Coordinator's own refusal to treat an
    /// unknown expiry as expired stays proven.
    async fn admit_leases_without_expiry(&self) {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .expect("test connection");
        tokio::spawn(async move {
            connection.await.expect("test connection finishes");
        });
        let definition: String = client
            .query_one(
                "SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k
                   JOIN pg_class t ON t.oid=k.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace
                  WHERE n.nspname=$1 AND t.relname='jobs' AND k.conname='jobs_shape'",
                &[&self.namespace],
            )
            .await
            .expect("jobs shape")
            .get(0);
        let conjunct = "(lease_expires_at IS NOT NULL) AND ";
        assert_eq!(
            definition.matches(conjunct).count(),
            1,
            "the leased arm requires a lease expiry exactly once: {definition}"
        );
        client
            .batch_execute(&format!(
                "ALTER TABLE {0}.jobs DROP CONSTRAINT jobs_shape, ADD CONSTRAINT jobs_shape {1}",
                self.namespace,
                definition.replacen(conjunct, "", 1)
            ))
            .await
            .expect("earlier jobs shape");
    }
    /// A retention cutoff after every completion the database has recorded.
    async fn retention_cutoff(&self) -> chrono::DateTime<Utc> {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .expect("test connection");
        tokio::spawn(async move {
            connection.await.expect("test connection finishes");
        });
        database_clock::retention_cutoff(&client).await
    }

    async fn durable_rows(&self, run: Uuid) -> String {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        let row = client
            .query_one(
                &format!(
                    "SELECT row_to_json(r)::text,row_to_json(j)::text FROM {}.runs r JOIN {}.jobs j ON j.run_id=r.run_id WHERE r.run_id=$1 AND j.step=r.step",
                    self.namespace, self.namespace
                ),
                &[&run],
            )
            .await
            .unwrap();
        format!("{}{}", row.get::<_, String>(0), row.get::<_, String>(1))
    }
}
impl Harness {
    async fn replace_protected<T: serde::Serialize>(&self, run: Uuid, purpose: &str, value: &T) {
        use base64::Engine as _;
        use registry_platform_crypto::sealed_value::{seal, Context};
        assert!(matches!(purpose, "snapshot" | "outputs"));
        let id = run.to_string();
        let envelope = seal(
            &[0x11; 32],
            &Context {
                domain: "registry-coordinator/state/v1",
                scope: &[&self.namespace, &id, purpose, ""],
                key_version: 1,
            },
            &serde_json::to_vec(value).unwrap(),
        )
        .unwrap();
        let value = json!({"sealedCoordinatorV1":base64::engine::general_purpose::STANDARD.encode(envelope)});
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        client
            .execute(
                &format!(
                    "UPDATE {}.runs SET {purpose}=$2 WHERE run_id=$1",
                    self.namespace
                ),
                &[&run, &value],
            )
            .await
            .unwrap();
    }
    async fn incompatible_snapshot(&self, run: Uuid) {
        let mut snapshot: Value =
            serde_json::from_str(&self.definition.snapshot().unwrap()).unwrap();
        snapshot["interpreterAbi"] = json!("unsupported-interpreter-abi");
        self.replace_protected(run, "snapshot", &snapshot.to_string())
            .await;
    }
}

struct Fake {
    outcomes: Mutex<VecDeque<CallOutcome>>,
    requests: Mutex<Vec<CallRequest>>,
    allowed: bool,
    entered: Notify,
    release: Option<Semaphore>,
}

struct ReadFailureFake {
    outcome: Mutex<Option<CallOutcome>>,
    calls: Mutex<Vec<CallRequest>>,
}

#[async_trait]
impl AdapterSet for ReadFailureFake {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        self.calls.lock().unwrap().push(request.clone());
        self.outcome
            .lock()
            .unwrap()
            .take()
            .expect("one synthetic read outcome")
    }
}
impl Fake {
    fn new(outcomes: Vec<CallOutcome>) -> Arc<Self> {
        Arc::new(Self {
            outcomes: Mutex::new(outcomes.into()),
            requests: Mutex::new(vec![]),
            allowed: true,
            entered: Notify::new(),
            release: None,
        })
    }
}
#[async_trait]
impl AdapterSet for Fake {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }
    async fn call(&self, request: &CallRequest) -> CallOutcome {
        self.requests
            .lock()
            .expect("requests")
            .push(request.clone());
        if request.operation == Operation::ReadRecord {
            return CallOutcome::Success(record(
                self.allowed,
                "synthetic-destination-canary@example.invalid",
            ));
        }
        if let Some(release) = &self.release {
            self.entered.notify_one();
            let permit = release.acquire().await.expect("release");
            permit.forget();
        }
        self.outcomes
            .lock()
            .expect("outcomes")
            .pop_front()
            .unwrap_or_else(|| CallOutcome::Success(receipt()))
    }
}
async fn reach_message(worker: &Worker) {
    for _ in 0..3 {
        assert!(worker.tick().await.expect("graph progress"));
    }
}
fn uncertain() -> CallOutcome {
    CallOutcome::Uncertain {
        code: "safe-code".into(),
    }
}

fn declared_refusal() -> CallOutcome {
    CallOutcome::DeclaredRefusal(
        DeclaredRefusal::new("invalid-reason").expect("bounded synthetic refusal"),
    )
}

fn register_change() -> RegisterChange {
    let revision = |digit: &str| format!("sha256:{}", digit.repeat(64));
    RegisterChange {
        reviewed_action_revision: revision("a"),
        current_action_revision: revision("b"),
        prepared_registry_revision: revision("1"),
        current_registry_revision: revision("2"),
    }
}

struct PreparedFake {
    preparations: std::sync::atomic::AtomicUsize,
    calls: Mutex<Vec<(CallRequest, Vec<u8>)>>,
    refuse_preparation: bool,
}

#[async_trait]
impl AdapterSet for PreparedFake {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn prepare(&self, request: &CallRequest) -> Result<Option<Vec<u8>>, CallOutcome> {
        if request.operation.is_read() {
            return Ok(None);
        }
        if self.refuse_preparation {
            return Err(CallOutcome::Refused {
                code: "product-forbidden".into(),
            });
        }
        let count = self
            .preparations
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Some(
            format!("original-target-condition-canary-{count}").into_bytes(),
        ))
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        assert!(
            request.operation.is_read(),
            "mutations require persisted preparation"
        );
        CallOutcome::Success(record(true, "synthetic@example.invalid"))
    }

    async fn call_prepared(&self, request: &CallRequest, bytes: Option<&[u8]>) -> CallOutcome {
        if request.operation.is_read() {
            return self.call(request).await;
        }
        let mut calls = self.calls.lock().unwrap();
        calls.push((request.clone(), bytes.expect("frozen bytes").to_vec()));
        if calls.len() == 1 {
            uncertain()
        } else {
            CallOutcome::Success(
                json!({"action":"request-information","applicationId":"00000000-0000-4000-8000-000000000101","results":{"application":{"recordType":"application","recordId":"00000000-0000-4000-8000-000000000001","revision":2}}}),
            )
        }
    }

    async fn ready_call<'a>(
        &'a self,
        request: &'a CallRequest,
        prepared: Option<&'a [u8]>,
        _final_attempt: bool,
        _caller: AttemptCaller<'a>,
    ) -> Result<ReadyCall<'a>, CallOutcome> {
        let change = (!request.operation.is_read()).then(register_change);
        Ok(ReadyCall::new(
            request.operation,
            std::time::Duration::ZERO,
            self.call_prepared(request, prepared),
        )
        .over(change))
    }
}

struct DeclaredRefusalFake {
    outcomes: Mutex<VecDeque<CallOutcome>>,
    calls: Mutex<Vec<CallRequest>>,
    entered: Notify,
    release: Option<Semaphore>,
}

impl DeclaredRefusalFake {
    fn new(outcomes: Vec<CallOutcome>) -> Arc<Self> {
        Arc::new(Self {
            outcomes: Mutex::new(outcomes.into()),
            calls: Mutex::new(Vec::new()),
            entered: Notify::new(),
            release: None,
        })
    }

    fn blocked(outcome: CallOutcome) -> Arc<Self> {
        Arc::new(Self {
            outcomes: Mutex::new(VecDeque::from([outcome])),
            calls: Mutex::new(Vec::new()),
            entered: Notify::new(),
            release: Some(Semaphore::new(0)),
        })
    }
}

#[async_trait]
impl AdapterSet for DeclaredRefusalFake {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn prepare(&self, _: &CallRequest) -> Result<Option<Vec<u8>>, CallOutcome> {
        Ok(Some(b"synthetic-prepared-action".to_vec()))
    }

    async fn call(&self, _: &CallRequest) -> CallOutcome {
        panic!("the BReg action must execute with its frozen preparation")
    }

    async fn call_prepared(&self, request: &CallRequest, _: Option<&[u8]>) -> CallOutcome {
        self.calls.lock().unwrap().push(request.clone());
        if let Some(release) = &self.release {
            self.entered.notify_one();
            let permit = release.acquire().await.unwrap();
            permit.forget();
        }
        self.outcomes.lock().unwrap().pop_front().unwrap()
    }
}

#[tokio::test]
async fn declared_refusal_is_checkpointed_and_prior_uncertainty_cannot_take_its_branch() {
    let h = declared_refusal_harness().await;
    let run = h.admit().await;
    let fake = DeclaredRefusalFake::new(vec![declared_refusal()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(
        worker.tick().await.unwrap(),
        "the action refusal is handled"
    );
    let routed = h.store.status(run).await.unwrap();
    assert_eq!(routed.state, "running");
    assert_eq!(routed.step, "refused");
    assert!(!routed.uncertain);
    assert_eq!(
        h.output_values(run).await["action"],
        json!({"refusalCode":"invalid-reason"})
    );
    assert!(
        !h.durable_rows(run).await.contains("invalid-reason"),
        "the branch code is sealed at rest"
    );
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    drop(worker);
    let reopened = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
    let restarted = Worker::new(reopened.clone(), fake.clone());
    assert!(
        restarted.tick().await.unwrap(),
        "the refusal outcome finishes after reconstruction"
    );
    let finished = reopened.status(run).await.unwrap();
    assert_eq!(finished.state, "finished");
    assert_eq!(finished.outcome.as_deref(), Some("refused"));
    assert_eq!(
        finished.output,
        Some(json!({"refusalCode":"invalid-reason"}))
    );
    assert_eq!(fake.calls.lock().unwrap().len(), 1);

    let held = declared_refusal_harness().await;
    let held_run = held.admit().await;
    let held_fake = DeclaredRefusalFake::new(vec![uncertain(), declared_refusal()]);
    let held_worker = Worker::new(held.store.clone(), held_fake.clone());
    assert!(
        held_worker.tick().await.unwrap(),
        "the first response is unknown"
    );
    assert_eq!(
        held.store.status(held_run).await.unwrap().state,
        "attention"
    );
    held.store.retry_same(held_run, "binding-a").await.unwrap();
    assert!(
        held_worker.tick().await.unwrap(),
        "a later business refusal settles no prior uncertainty"
    );
    let status = held.store.status(held_run).await.unwrap();
    assert_eq!(status.state, "attention");
    assert!(status.uncertain);
    assert_eq!(status.step, "action");
    assert_eq!(status.failure_code.as_deref(), Some("refused-after-doubt"));
    assert!(held.output_values(held_run).await.is_empty());
    assert_eq!(held_fake.calls.lock().unwrap().len(), 2);
}

/// The register no longer takes the saved Action. The run waits for a person,
/// and once the register takes it again the same command goes on.
#[tokio::test]
async fn a_changed_register_action_holds_the_run_and_its_command_goes_on_later() {
    for code in [
        "action-contract-changed",
        "action-unavailable",
        "prepared-command-mismatch",
    ] {
        for unclear_before in [false, true] {
            let h = declared_refusal_harness().await;
            let run = h.admit().await;
            let mut outcomes = vec![
                CallOutcome::Refused { code: code.into() },
                CallOutcome::Success(json!({
                    "action":"request-information",
                    "applicationId":"00000000-0000-4000-8000-000000000101",
                    "results":{"application":{"recordType":"application",
                        "recordId":"00000000-0000-4000-8000-000000000001","revision":2}}
                })),
            ];
            if unclear_before {
                outcomes.insert(0, uncertain());
            }
            let fake = DeclaredRefusalFake::new(outcomes);
            let worker = Worker::new(h.store.clone(), fake.clone());
            if unclear_before {
                assert!(worker.tick().await.unwrap(), "the first reply is unclear");
                h.store.retry_same(run, "binding-a").await.unwrap();
            }
            assert!(worker.tick().await.unwrap(), "the register refuses");
            let held = h.store.status(run).await.unwrap();
            assert_eq!(held.state, "attention", "{code}");
            assert_eq!(held.failure_code.as_deref(), Some(code));
            assert_eq!(held.uncertain, unclear_before, "{code}");
            assert_eq!(held.step, "action");
            assert!(h.output_values(run).await.is_empty(), "no route is taken");

            h.store.retry_same(run, "binding-a").await.unwrap();
            assert!(worker.tick().await.unwrap(), "the same command goes on");
            assert!(worker.tick().await.unwrap(), "the run ends");
            let finished = h.store.status(run).await.unwrap();
            assert_eq!(finished.state, "finished", "{code}");
            assert_eq!(finished.outcome.as_deref(), Some("applied"));
            assert!(!finished.uncertain);
            let calls = fake.calls.lock().unwrap();
            assert_eq!(calls.len(), if unclear_before { 3 } else { 2 });
            assert!(calls[0].idempotency_key.is_some());
            for call in calls.iter() {
                assert_eq!(
                    serde_json::to_value(call).unwrap(),
                    serde_json::to_value(&calls[0]).unwrap(),
                    "every attempt sends the same command"
                );
            }
        }
    }
}

/// A person can end a run that the register holds, when nothing was sent.
#[tokio::test]
async fn a_run_held_for_a_changed_register_action_can_be_cancelled() {
    let h = declared_refusal_harness().await;
    let run = h.admit().await;
    let fake = DeclaredRefusalFake::new(vec![CallOutcome::Refused {
        code: "action-contract-changed".into(),
    }]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    assert_eq!(h.store.status(run).await.unwrap().state, "attention");
    let cancelled = h
        .store
        .cancel_owned(
            run,
            &actor("operator", true),
            &attested_reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "cancel-after-register-change",
            ),
        )
        .await
        .unwrap();
    assert_eq!(cancelled.state, "cancelled");
    assert!(!worker.tick().await.unwrap(), "nothing is sent any more");
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
}

/// Only the same command can settle an unknown result of a BReg Action. A
/// cancel and the limit of the case both take that away.
#[tokio::test]
async fn an_unknown_action_result_is_not_settled_after_a_cancel_or_the_limit() {
    for (cancelled, reason) in [
        (true, RetryBlockReason::Cancelled),
        (false, RetryBlockReason::DeadlineReached),
    ] {
        let h = declared_refusal_harness().await;
        let run = h.admit().await;
        let fake = DeclaredRefusalFake::new(vec![
            uncertain(),
            CallOutcome::Refused {
                code: "prepared-command-mismatch".into(),
            },
        ]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        assert!(worker.tick().await.unwrap(), "the first reply is unclear");
        h.store.retry_same(run, "binding-a").await.unwrap();
        assert!(worker.tick().await.unwrap(), "the register refuses");
        let held = h.store.inspect(run, "binding-a").await.unwrap();
        assert_eq!(held.run.state, "attention");
        assert!(held.run.uncertain && held.recovery.retry_allowed);

        let operator = actor("operator", true);
        let lookup = attested_reason(CoordinatorReasonCode::ResponseLost, "look-for-a-receipt");
        let refusal = h
            .store
            .reconcile_owned(run, "binding-a", &operator, &lookup, fake.as_ref())
            .await
            .unwrap_err();
        assert_eq!(refusal.code, "reconciliation-unavailable");
        assert!(refusal.message.contains("only that can settle"));

        if cancelled {
            let status = h
                .store
                .cancel_owned(
                    run,
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::RequestWithdrawn,
                        "cancel-an-unknown-result",
                    ),
                )
                .await
                .unwrap();
            assert!(status.cancel_requested);
        } else {
            h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
                .await;
        }
        assert_eq!(
            h.store.retry_same(run, "binding-a").await.unwrap_err().code,
            "retry-refused"
        );
        assert_eq!(
            h.store
                .reconcile_owned(run, "binding-a", &operator, &lookup, fake.as_ref())
                .await
                .unwrap_err()
                .code,
            "reconciliation-unavailable"
        );
        assert!(!worker.tick().await.unwrap(), "nothing goes on by itself");
        let left = h.store.inspect(run, "binding-a").await.unwrap();
        assert_eq!(left.run.state, "attention", "the run does not end");
        assert!(left.run.uncertain && !left.recovery.retry_allowed);
        assert_eq!(left.recovery.reason, Some(reason));
        assert_eq!(fake.calls.lock().unwrap().len(), 2);
    }
}

/// BReg names a refusal that the saved contract does not know. It proves that
/// this attempt wrote nothing, and says nothing about another one.
#[tokio::test]
async fn an_unknown_action_refusal_is_certain_only_for_its_own_attempt() {
    let unknown =
        || CallOutcome::DeclaredRefusal(DeclaredRefusal::new("added-later").expect("bounded code"));
    for (outcomes, state, code, is_uncertain) in [
        (vec![unknown()], "failed", "product-refused", false),
        (
            vec![uncertain(), unknown()],
            "attention",
            "refused-after-doubt",
            true,
        ),
        (
            vec![unknown(), uncertain()],
            "attention",
            "remote-uncertain",
            true,
        ),
    ] {
        let h = declared_refusal_harness().await;
        let run = h.admit().await;
        let attempts = outcomes.len();
        let fake = DeclaredRefusalFake::new(outcomes);
        let worker = Worker::new(h.store.clone(), fake.clone());
        for attempt in 0..attempts {
            if attempt > 0 {
                h.store.retry_same(run, "binding-a").await.unwrap();
            }
            assert!(worker.tick().await.unwrap());
        }
        let status = h.store.status(run).await.unwrap();
        assert_eq!(status.state, state);
        assert_eq!(status.failure_code.as_deref(), Some(code));
        assert_eq!(status.uncertain, is_uncertain);
        assert_eq!(status.step, "action", "an unknown code takes no route");
        assert!(h.output_values(run).await.is_empty());
        assert!(
            !h.durable_rows(run).await.contains("added-later"),
            "the code of the register is not kept"
        );
        assert_eq!(fake.calls.lock().unwrap().len(), attempts);
    }
}

#[tokio::test]
async fn declared_refusal_checkpoint_cannot_start_a_later_call_after_deadline() {
    let h = declared_refusal_harness_with(DECLARED_REFUSAL_THEN_CALL_WORKFLOW).await;
    let run = h.admit().await;
    let fake = DeclaredRefusalFake::new(vec![declared_refusal()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap(), "the refusal is checkpointed");
    assert_eq!(h.store.status(run).await.unwrap().step, "later");
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    worker.tick().await.expect("the due call expires");
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "expired");
    assert_eq!(status.failure_code.as_deref(), Some("deadline-reached"));
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn cancellation_racing_a_declared_refusal_records_no_external_effect() {
    let h = declared_refusal_harness().await;
    let run = h.admit().await;
    let fake = DeclaredRefusalFake::blocked(declared_refusal());
    let worker = Worker::new(h.store.clone(), fake.clone());
    let completion = tokio::spawn(async move { worker.tick().await });
    tokio::time::timeout(std::time::Duration::from_secs(3), fake.entered.notified())
        .await
        .expect("the action attempt reaches its adapter");
    h.store
        .cancel_owned(
            run,
            &actor("operator", true),
            &attested_reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "withdraw-during-declared-refusal",
            ),
        )
        .await
        .unwrap();
    fake.release.as_ref().unwrap().add_permits(1);
    assert!(completion.await.unwrap().unwrap());
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "cancelled");
    assert!(!status.uncertain);
    assert_eq!(status.step, "action");
    assert_eq!(
        h.output_values(run).await["action"],
        json!({"refusalCode":"invalid-reason"})
    );
    assert!(
        !Worker::new(h.store.clone(), fake.clone())
            .tick()
            .await
            .unwrap(),
        "cancellation queues no refusal successor"
    );
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
}

impl Harness {
    /// Seconds from the database clock until the message step is next due.
    async fn message_due_in(&self, run: Uuid) -> f64 {
        self.due_in(run, "message").await
    }
    /// Seconds from the database clock until `step` is next due.
    async fn due_in(&self, run: Uuid, step: &str) -> f64 {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        client
            .query_one(
                &format!("SELECT EXTRACT(EPOCH FROM next_attempt_at-clock_timestamp())::float8 FROM {}.jobs WHERE run_id=$1 AND step=$2 AND state='pending'", self.namespace),
                &[&run, &step],
            )
            .await
            .unwrap()
            .get(0)
    }
}

#[tokio::test]
async fn retryable_calls_back_off_from_the_pause_hint_and_never_past_the_run_deadline() {
    let rate_limited = |seconds: Option<u64>| CallOutcome::Retryable {
        code: "rate-limited".into(),
        retry_after: seconds.map(std::time::Duration::from_secs),
    };
    // (pause hint, seconds left before the run deadline, expected state)
    for (hint, deadline, expected) in [
        (Some(60), 3600, "running"),
        (None, 30, "running"),
        (Some(60), 30, "expired"),
    ] {
        let h = harness().await;
        let run = h.admit().await;
        let fake = Fake::new(vec![rate_limited(hint)]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        reach_message(&worker).await;
        h.sql(&format!(
            "UPDATE {{schema}}.runs SET deadline_at=clock_timestamp()+interval '{deadline} seconds'"
        ))
        .await;
        assert!(worker.tick().await.unwrap(), "the message attempt runs");
        let status = h.store.status(run).await.unwrap();
        assert_eq!(
            status.state, expected,
            "hint {hint:?}, deadline {deadline}s"
        );
        assert_eq!(status.failure_code.as_deref(), Some("rate-limited"));
        match expected {
            "running" => {
                let due = h.message_due_in(run).await;
                let (low, high) = hint.map_or((0.0, 1.0), |hint| (hint as f64 - 2.0, hint as f64));
                assert!(
                    (low..=high).contains(&due),
                    "hint {hint:?}: the retry is due in {due}s"
                );
            }
            _ => {
                // The run ends the way its deadline ends it: no retry is
                // scheduled, and no later tick reaches the product again.
                assert_eq!(status.next_due_at, None);
                assert!(!worker.tick().await.unwrap());
            }
        }
        let messages = fake
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.operation == Operation::SubmitMessage)
            .count();
        assert_eq!(messages, 1, "no attempt is repeated before it is due");
    }
}

#[tokio::test]
async fn an_exhausted_read_routes_after_restart_with_a_bounded_category_and_no_output() {
    let h = read_failure_harness().await;
    let run = h.admit().await;
    let setup = Worker::new(h.store.clone(), Fake::new(vec![]));
    assert!(
        setup.tick().await.unwrap(),
        "the timer advances to the read"
    );
    h.sql("UPDATE {schema}.jobs SET attempt=9 WHERE step='read'")
        .await;
    drop(setup);

    let reopened = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
    let fake = Arc::new(ReadFailureFake {
        outcome: Mutex::new(Some(CallOutcome::Retryable {
            code: "transport-unavailable".into(),
            retry_after: None,
        })),
        calls: Mutex::new(vec![]),
    });
    let restarted = Worker::new(reopened.clone(), fake.clone());
    assert!(
        restarted.tick().await.unwrap(),
        "the final read attempt runs"
    );
    let routed = reopened.status(run).await.unwrap();
    assert_eq!(routed.state, "running");
    assert_eq!(routed.step, "unavailable");
    assert_eq!(
        routed.failure_code.as_deref(),
        Some("transport-unavailable")
    );
    assert_eq!(h.output_values(run).await.get("read"), None);
    assert_eq!(fake.calls.lock().unwrap().len(), 1);

    assert!(
        restarted.tick().await.unwrap(),
        "the failure route finishes"
    );
    let finished = reopened.status(run).await.unwrap();
    assert_eq!(finished.state, "finished");
    assert_eq!(finished.outcome.as_deref(), Some("unavailable"));
    assert_eq!(finished.output, Some(Value::Null));
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
    let inspection = reopened.inspect(run, "binding-a").await.unwrap();
    let read = inspection
        .steps
        .iter()
        .find(|step| step.step == "read")
        .unwrap();
    assert_eq!(read.failure_code.as_deref(), Some("transport-unavailable"));
}

#[tokio::test]
async fn a_read_whose_retry_cannot_fit_before_the_run_deadline_takes_its_failure_route() {
    // (pause hint, seconds left before the run deadline). The first expires
    // the retry outright; the second leaves too little time for the next
    // attempt's timeout and finalization.
    for (hint, deadline) in [(Some(60), 30), (None, 12)] {
        let h = read_failure_harness().await;
        let run = h.admit().await;
        let setup = Worker::new(h.store.clone(), Fake::new(vec![]));
        assert!(
            setup.tick().await.unwrap(),
            "the timer advances to the read"
        );
        h.sql(&format!(
            "UPDATE {{schema}}.runs SET deadline_at=clock_timestamp()+interval '{deadline} seconds'"
        ))
        .await;
        let fake = Arc::new(ReadFailureFake {
            outcome: Mutex::new(Some(CallOutcome::Retryable {
                code: "transport-unavailable".into(),
                retry_after: hint.map(std::time::Duration::from_secs),
            })),
            calls: Mutex::new(vec![]),
        });
        let worker = Worker::new(h.store.clone(), fake.clone());
        assert!(worker.tick().await.unwrap(), "the first read attempt runs");
        let routed = h.store.status(run).await.unwrap();
        assert_eq!(
            (routed.state.as_str(), routed.step.as_str()),
            ("running", "unavailable"),
            "hint {hint:?}, deadline {deadline}s"
        );
        assert_eq!(
            routed.failure_code.as_deref(),
            Some("transport-unavailable")
        );
        assert!(worker.tick().await.unwrap(), "the failure route finishes");
        let finished = h.store.status(run).await.unwrap();
        assert_eq!(finished.outcome.as_deref(), Some("unavailable"));
        assert_eq!(fake.calls.lock().unwrap().len(), 1, "no retry was sent");
    }
}

#[tokio::test]
async fn an_authorization_refusal_never_takes_a_read_failure_route() {
    let h = read_failure_harness().await;
    let run = h.admit().await;
    let setup = Worker::new(h.store.clone(), Fake::new(vec![]));
    assert!(
        setup.tick().await.unwrap(),
        "the timer advances to the read"
    );
    h.sql("UPDATE {schema}.jobs SET attempt=9 WHERE step='read'")
        .await;

    let fake = Arc::new(ReadFailureFake {
        outcome: Mutex::new(Some(CallOutcome::Refused {
            code: "product-forbidden".into(),
        })),
        calls: Mutex::new(vec![]),
    });
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap(), "the refused read is recorded");
    let stopped = h.store.status(run).await.unwrap();
    assert_eq!(stopped.state, "failed");
    assert_eq!(stopped.step, "read");
    assert_eq!(stopped.failure_code.as_deref(), Some("product-forbidden"));
    assert_eq!(h.output_values(run).await.get("read"), None);
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
    assert!(
        !worker.tick().await.unwrap(),
        "the refusal queues no fallback"
    );
}

#[tokio::test]
async fn a_call_step_makes_ten_attempts_with_doubling_backoff_before_its_run_fails() {
    let unavailable = || CallOutcome::Retryable {
        code: "transport-unavailable".into(),
        retry_after: None,
    };
    let h = harness().await;
    let run = h.admit().await;
    let fake = Fake::new((0..10).map(|_| unavailable()).collect());
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    for attempt in 1..=9_u32 {
        assert!(worker.tick().await.unwrap(), "attempt {attempt} runs");
        let status = h.store.status(run).await.unwrap();
        assert_eq!(status.state, "running", "after failed attempt {attempt}");
        assert_eq!(
            status.failure_code.as_deref(),
            Some("transport-unavailable")
        );
        // Equal jitter keeps each wait between half and all of a base delay
        // that starts at one second and doubles after every failed attempt.
        let base = f64::from(1_u32 << (attempt - 1));
        let due = h.message_due_in(run).await;
        assert!(
            (base / 2.0 - 2.0..=base).contains(&due),
            "after failed attempt {attempt} the retry is due in {due}s"
        );
        h.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE step='message' AND state='pending'")
            .await;
    }
    assert!(worker.tick().await.unwrap(), "the tenth attempt runs");
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "failed");
    assert_eq!(
        status.failure_code.as_deref(),
        Some("transport-unavailable")
    );
    assert_eq!(status.next_due_at, None);
    assert!(!worker.tick().await.unwrap(), "no eleventh attempt runs");
    let messages = fake
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request.operation == Operation::SubmitMessage)
        .count();
    assert_eq!(messages, 10);
}

/// The maintained external-directory project, whose deadline fits every
/// attempt, run by the real adapters against a local directory.
struct ExternalDirectory {
    h: Harness,
    server: wiremock::MockServer,
    worker: Worker,
    run: Uuid,
}
async fn external_directory() -> ExternalDirectory {
    external_directory_with_failure_edge(false).await
}
async fn external_directory_with_failure_edge(on_failure: bool) -> ExternalDirectory {
    let mut h = harness().await;
    let workflow =
        include_str!("../../../products/coordinator/examples/external-directory/workflow.yaml");
    let procedure =
        include_str!("../../../products/coordinator/examples/external-directory/procedure.bpmn");
    let procedure = if on_failure {
        format!(
            "{}</bpmn:definitions>\n",
            procedure
                .split("  <bpmndi:BPMNDiagram")
                .next()
                .expect("external-directory procedure.bpmn has a BPMNDiagram section")
        )
        .replacen(
            "  <bpmn:process id=\"external-directory\"",
            "  <bpmn:error id=\"Failure\" errorCode=\"failure\"/>\n  <bpmn:process id=\"external-directory\"",
            1,
        )
        .replacen(
            "    <bpmn:exclusiveGateway id=\"result\"",
            "    <bpmn:boundaryEvent id=\"Failed\" attachedToRef=\"lookup\" cancelActivity=\"true\">\n      <bpmn:outgoing>Flow_failure</bpmn:outgoing>\n      <bpmn:errorEventDefinition errorRef=\"Failure\"/>\n    </bpmn:boundaryEvent>\n    <bpmn:exclusiveGateway id=\"result\"",
            1,
        )
        .replacen(
            "    <bpmn:endEvent id=\"unavailable\" name=\"Directory unavailable\">\n      <bpmn:incoming>Flow_5</bpmn:incoming>",
            "    <bpmn:endEvent id=\"unavailable\" name=\"Directory unavailable\">\n      <bpmn:incoming>Flow_5</bpmn:incoming>\n      <bpmn:incoming>Flow_failure</bpmn:incoming>",
            1,
        )
        .replacen(
            "  </bpmn:process>",
            "    <bpmn:sequenceFlow id=\"Flow_failure\" sourceRef=\"Failed\" targetRef=\"unavailable\"/>\n  </bpmn:process>",
            1,
        )
    } else {
        procedure.to_owned()
    };
    std::fs::write(h.project.path().join("workflow.yaml"), workflow).unwrap();
    std::fs::write(h.project.path().join("procedure.bpmn"), procedure).unwrap();
    std::fs::write(
        h.project.path().join("functions.rhai"),
        include_str!("../../../products/coordinator/examples/external-directory/functions.rhai"),
    )
    .unwrap();
    h.definition = Definition::load(h.project.path()).unwrap();
    let server = wiremock::MockServer::start().await;
    let runtime = json!({
        "apiVersion":registry_coordinator::runtime::API_VERSION,
        "kind":registry_coordinator::runtime::KIND,
        "secretProviders":{"environment":{}},
        "database":{
            "runtimeUrlRef":"secret:env/COORDINATOR_EXTERNAL_TEST_UNRESOLVED_DATABASE",
            "migrationUrlRef":"secret:env/COORDINATOR_EXTERNAL_TEST_UNRESOLVED_DATABASE"
        },
        "namespace":h.namespace,
        "connections":{"directory":{
            "type":"external-http",
            "baseUrl":server.uri(),
            "paths":["offices"],
            "queryParameters":["district"],
            "responseSchema":{
                "type":"object","required":["status","body"],"additionalProperties":false,
                "properties":{
                    "status":{"type":"integer","minimum":100,"maximum":599},
                    "body":{"anyOf":[{"type":"null"},{
                        "type":"object","required":["items"],"additionalProperties":false,
                        "properties":{"items":{"type":"array","maxItems":10,"items":{
                            "type":"object","required":["id"],"additionalProperties":false,
                            "properties":{"id":{"type":"string","maxLength":64}}
                        }}}
                    }]}
                }
            }
        }}
    });
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("runtime.yaml");
    std::fs::write(&path, serde_json::to_vec(&runtime).unwrap()).unwrap();
    let config = registry_coordinator::runtime::RuntimeConfig::load(&path).unwrap();
    let adapters = Arc::new(registry_coordinator::adapters::HttpAdapters::new(&config).unwrap());
    let binding = adapters.binding_digest_for(&h.definition.workflow);
    let run = h
        .store
        .admit(
            &h.definition,
            json!({"district":"north"}),
            "synthetic-producer",
            "start",
            &binding,
        )
        .await
        .unwrap();
    let worker = Worker::new(h.store.clone(), adapters);
    ExternalDirectory {
        h,
        server,
        worker,
        run,
    }
}
impl ExternalDirectory {
    /// Make the pending lookup due now instead of after its backoff.
    async fn lookup_due_now(&self) {
        self.h
            .sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE step='lookup' AND state='pending'")
            .await;
    }
    /// Run every due step until none is left.
    async fn settle(&self) {
        while self.worker.tick().await.unwrap() {}
    }
    async fn lookups(&self) -> usize {
        self.server.received_requests().await.unwrap().len()
    }
}
fn directory_reply(status: u16) -> wiremock::ResponseTemplate {
    wiremock::ResponseTemplate::new(status).set_body_string("<html>gateway busy</html>")
}
/// An empty reply, which the directory's response schema accepts as null.
fn mount_directory(status: u16, times: u64) -> wiremock::Mock {
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/offices"))
        .respond_with(wiremock::ResponseTemplate::new(status))
        .up_to_n_times(times)
}

#[tokio::test]
async fn an_external_read_retries_a_busy_gateway_and_completes_on_the_next_answer() {
    let e = external_directory().await;
    mount_directory(503, 1).mount(&e.server).await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/offices"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_json(json!({"items":[{"id":"north-office"}]})),
        )
        .mount(&e.server)
        .await;
    assert!(e.worker.tick().await.unwrap(), "the first lookup runs");
    let status = e.h.store.status(e.run).await.unwrap();
    assert_eq!(status.state, "running");
    assert_eq!(status.step, "lookup");
    assert_eq!(status.failure_code.as_deref(), Some("external-unavailable"));
    assert!((0.0..=1.0).contains(&e.h.due_in(e.run, "lookup").await));
    e.lookup_due_now().await;
    e.settle().await;
    let status = e.h.store.status(e.run).await.unwrap();
    assert_eq!(status.state, "finished");
    assert_eq!(status.outcome.as_deref(), Some("office-found"));
    assert_eq!(status.output, Some(json!({"officeId":"north-office"})));
    assert_eq!(e.lookups().await, 2);
}

#[tokio::test]
async fn a_busy_gateway_retry_after_is_the_floor_for_the_next_lookup() {
    for (status, code) in [
        (429, "external-rate-limited"),
        (503, "external-unavailable"),
    ] {
        let e = external_directory().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(directory_reply(status).insert_header("retry-after", "120"))
            .mount(&e.server)
            .await;
        assert!(e.worker.tick().await.unwrap(), "the first lookup runs");
        let run = e.h.store.status(e.run).await.unwrap();
        assert_eq!(run.state, "running", "status {status}");
        assert_eq!(run.failure_code.as_deref(), Some(code), "status {status}");
        let due = e.h.due_in(e.run, "lookup").await;
        assert!(
            (118.0..=120.0).contains(&due),
            "status {status}: the retry is due in {due}s"
        );
        assert!(
            !e.worker.tick().await.unwrap(),
            "no lookup runs before it is due"
        );
        assert_eq!(e.lookups().await, 1);
    }
}

#[tokio::test]
async fn a_gateway_busy_on_every_attempt_reaches_the_workflow_on_the_last_one() {
    let e = external_directory().await;
    mount_directory(503, 10).mount(&e.server).await;
    for attempt in 1..=9 {
        assert!(e.worker.tick().await.unwrap(), "attempt {attempt} runs");
        let status = e.h.store.status(e.run).await.unwrap();
        assert_eq!(status.state, "running", "after attempt {attempt}");
        assert_eq!(status.step, "lookup");
        assert_eq!(status.failure_code.as_deref(), Some("external-unavailable"));
        e.lookup_due_now().await;
    }
    e.settle().await;
    let status = e.h.store.status(e.run).await.unwrap();
    assert_eq!(status.state, "finished");
    assert_eq!(status.outcome.as_deref(), Some("directory-unavailable"));
    assert_eq!(status.failure_code, None);
    assert_eq!(e.lookups().await, 10);
}

#[tokio::test]
async fn an_authored_failure_edge_keeps_an_exhausted_external_get_retryable() {
    let routed = external_directory_with_failure_edge(true).await;
    mount_directory(503, 10).mount(&routed.server).await;
    for attempt in 1..=9 {
        assert!(
            routed.worker.tick().await.unwrap(),
            "attempt {attempt} runs"
        );
        routed.lookup_due_now().await;
    }

    assert!(
        routed.worker.tick().await.unwrap(),
        "the final lookup attempt runs"
    );
    let status = routed.h.store.status(routed.run).await.unwrap();
    assert_eq!(status.state, "running");
    assert_eq!(status.step, "unavailable");
    assert_eq!(status.failure_code.as_deref(), Some("external-unavailable"));
    assert_eq!(routed.h.output_values(routed.run).await.get("lookup"), None);
    assert_eq!(routed.lookups().await, 10);

    assert!(
        routed.worker.tick().await.unwrap(),
        "the failure route finishes"
    );
    let finished = routed.h.store.status(routed.run).await.unwrap();
    assert_eq!(finished.state, "finished");
    assert_eq!(finished.outcome.as_deref(), Some("directory-unavailable"));
}

#[tokio::test]
async fn other_directory_statuses_reach_the_workflow_on_the_first_attempt() {
    for (status, outcome) in [(404, "no-directory-entry"), (500, "directory-unavailable")] {
        let e = external_directory().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(status))
            .mount(&e.server)
            .await;
        e.settle().await;
        let run = e.h.store.status(e.run).await.unwrap();
        assert_eq!(run.state, "finished", "status {status}");
        assert_eq!(run.outcome.as_deref(), Some(outcome), "status {status}");
        assert_eq!(e.lookups().await, 1, "status {status}");
    }
}

#[tokio::test]
async fn prepared_command_survives_restart_without_refreshing_conditions_or_key() {
    let mut h = harness().await;
    std::fs::write(
        h.project.path().join("workflow.yaml"),
        prepared_action_workflow(),
    )
    .unwrap();
    std::fs::write(
        h.project.path().join("functions.rhai"),
        FUNCTIONS
            .replace(
                MESSAGE,
                &format!(
                    "fn message(args) {{ let record = args.record; {} }}",
                    command("action")
                ),
            )
            .replace("message.id", "message.applicationId"),
    )
    .unwrap();
    h.definition = Definition::load(h.project.path()).unwrap();
    let run = h.admit().await;
    let fake = Arc::new(PreparedFake {
        preparations: std::sync::atomic::AtomicUsize::new(0),
        calls: Mutex::new(Vec::new()),
        refuse_preparation: false,
    });
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    worker.tick().await.unwrap();
    assert_eq!(h.store.status(run).await.unwrap().state, "attention");
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(
        inspection.recovery.operation,
        Some(Operation::InvokeBregAction.identity())
    );
    assert!(!serde_json::to_string(&inspection)
        .unwrap()
        .contains("original-target-condition"));
    drop(worker);
    let reopened = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
    reopened.retry_same(run, "binding-a").await.unwrap();
    let worker = Worker::new(reopened.clone(), fake.clone());
    worker.tick().await.unwrap();
    worker.tick().await.unwrap();
    assert_eq!(reopened.status(run).await.unwrap().state, "finished");
    assert_eq!(
        fake.preparations.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    let calls = fake.calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        serde_json::to_value(&calls[0].0).unwrap(),
        serde_json::to_value(&calls[1].0).unwrap()
    );
    assert_eq!(calls[0].1, calls[1].1);
}

/// A run of the prepared Action workflow, with this audit journal.
async fn prepared_action_run(sink: impl std::io::Write + Send + 'static) -> (Harness, uuid::Uuid) {
    let mut h = harness().await;
    std::fs::write(
        h.project.path().join("workflow.yaml"),
        prepared_action_workflow(),
    )
    .unwrap();
    std::fs::write(
        h.project.path().join("functions.rhai"),
        FUNCTIONS
            .replace(
                MESSAGE,
                &format!(
                    "fn message(args) {{ let record = args.record; {} }}",
                    command("action")
                ),
            )
            .replace("message.id", "message.applicationId"),
    )
    .unwrap();
    h.definition = Definition::load(h.project.path()).unwrap();
    h.store = Arc::new(open_audited_store(&h, sink).await);
    let run = h.admit().await;
    (h, run)
}

fn prepared_fake() -> Arc<PreparedFake> {
    Arc::new(PreparedFake {
        preparations: std::sync::atomic::AtomicUsize::new(0),
        calls: Mutex::new(Vec::new()),
        refuse_preparation: false,
    })
}

#[tokio::test]
async fn the_journal_names_the_register_change_that_each_sent_call_goes_on_over() {
    let capture = RetentionAuditCapture::default();
    let (h, run) = prepared_action_run(capture.clone()).await;
    let worker = Worker::new(h.store.clone(), prepared_fake());
    let journaled = || -> Vec<_> {
        capture
            .entries()
            .into_iter()
            .filter(|entry| entry.record["action"] == "register-change")
            .collect()
    };
    reach_message(&worker).await;
    assert!(journaled().is_empty(), "reads go on over nothing");
    // The first answer is lost, and the same command is sent again.
    for sent in 1..=2 {
        worker.tick().await.unwrap();
        let entries = journaled();
        assert_eq!(entries.len(), sent);
        assert_eq!(
            entries[sent - 1].phase,
            registry_platform_audit::AuditPhase::Request,
            "the entry announces the call"
        );
        let entry = &entries[sent - 1].record;
        assert!(entry["attempt"].is_i64());
        assert_eq!(
            entry["change"],
            serde_json::to_value(register_change()).unwrap()
        );
        assert!(entry["runRef"].is_string() && entry["stepRef"].is_string());
        if sent == 1 {
            assert_eq!(h.store.status(run).await.unwrap().state, "attention");
            h.store.retry_same(run, "binding-a").await.unwrap();
        }
    }
}

/// The journal takes everything but the change of the register. The command is
/// neither marked nor sent, and it goes once the journal is back.
#[tokio::test]
async fn a_call_over_a_register_change_is_not_sent_without_its_journal_entry() {
    struct RefusesTheChange;
    impl std::io::Write for RefusesTheChange {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if String::from_utf8_lossy(bytes).contains("register-change") {
                return Err(std::io::Error::other("synthetic audit outage"));
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (mut h, run) = prepared_action_run(RefusesTheChange).await;
    let fake = prepared_fake();
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    let ticked = worker.tick().await;
    assert!(fake.calls.lock().unwrap().is_empty(), "{ticked:?}");
    drop(worker);

    let capture = RetentionAuditCapture::default();
    h.store = Arc::new(open_audited_store(&h, capture.clone()).await);
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "running");
    assert_eq!(status.failure_code.as_deref(), Some("audit-unavailable"));
    assert!(!status.uncertain, "no send was marked");
    h.sql(LAPSED).await;
    h.sql(DUE_AGAIN).await;
    let worker = Worker::new(h.store.clone(), fake.clone());
    for _ in 0..3 {
        if !fake.calls.lock().unwrap().is_empty() {
            break;
        }
        worker.tick().await.unwrap();
    }
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
    assert_eq!(
        capture
            .entries()
            .iter()
            .filter(|entry| entry.record["action"] == "register-change")
            .count(),
        1
    );
}

#[tokio::test]
async fn refused_preparation_never_dispatches_or_claims_an_uncertain_mutation() {
    let mut h = harness().await;
    std::fs::write(
        h.project.path().join("workflow.yaml"),
        prepared_action_workflow(),
    )
    .unwrap();
    std::fs::write(
        h.project.path().join("functions.rhai"),
        FUNCTIONS
            .replace(
                MESSAGE,
                &format!(
                    "fn message(args) {{ let record = args.record; {} }}",
                    command("action")
                ),
            )
            .replace("message.id", "message.applicationId"),
    )
    .unwrap();
    h.definition = Definition::load(h.project.path()).unwrap();
    let run = h.admit().await;
    let fake = Arc::new(PreparedFake {
        preparations: std::sync::atomic::AtomicUsize::new(0),
        calls: Mutex::new(Vec::new()),
        refuse_preparation: true,
    });
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    worker.tick().await.unwrap();
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(inspection.run.state, "failed");
    assert_eq!(
        inspection.run.failure_code.as_deref(),
        Some("product-forbidden")
    );
    assert!(!inspection.run.uncertain);
    let step = inspection
        .steps
        .iter()
        .find(|step| step.step == "message")
        .unwrap();
    assert!(!step.command_prepared);
    assert!(fake.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn admission_is_atomic_deduplicates_equal_input_and_rejects_changed_input() {
    let h = harness().await;
    let value = input(Utc::now());
    let (a, b) = tokio::join!(
        h.store
            .admit(&h.definition, value.clone(), "producer", "key", "binding-a"),
        h.store
            .admit(&h.definition, value.clone(), "producer", "key", "binding-a")
    );
    let a = a.expect("first admission");
    assert_eq!(a, b.expect("concurrent duplicate"));
    let mut changed = value;
    changed["id"] = json!("another synthetic record");
    assert_eq!(
        h.store
            .admit(&h.definition, changed, "producer", "key", "binding-a")
            .await
            .expect_err("conflict")
            .code,
        "start-conflict"
    );
}

#[tokio::test]
async fn timer_survives_store_restart_and_permission_is_read_after_wait() {
    let h = harness().await;
    let due = Utc::now() + Duration::minutes(1);
    let run = h
        .store
        .admit(&h.definition, input(due), "p", "k", "binding-a")
        .await
        .expect("timer admission");
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(!worker.tick().await.expect("timer not due"));
    assert!(fake.requests.lock().expect("requests").is_empty());
    let reopened = Store::connect(&h.url, &h.namespace).await.expect("restart");
    assert_eq!(
        reopened.status(run).await.expect("status").next_due_at,
        h.store.status(run).await.expect("status").next_due_at
    );
    h.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second'")
        .await;
    assert!(worker.tick().await.expect("wait finishes"));
    assert!(fake.requests.lock().expect("requests").is_empty());
    assert!(worker.tick().await.expect("source read"));
    assert_eq!(fake.requests.lock().expect("requests").len(), 1);
}

#[tokio::test]
async fn withdrawn_permission_produces_no_message() {
    let h = harness().await;
    let run = h.admit().await;
    let fake = Arc::new(Fake {
        allowed: false,
        outcomes: Mutex::new(VecDeque::new()),
        requests: Mutex::new(vec![]),
        entered: Notify::new(),
        release: None,
    });
    let worker = Worker::new(h.store.clone(), fake.clone());
    while worker.tick().await.expect("tick") {}
    assert_eq!(
        h.store
            .status(run)
            .await
            .expect("status")
            .outcome
            .as_deref(),
        Some("withdrawn")
    );
    assert!(fake
        .requests
        .lock()
        .expect("requests")
        .iter()
        .all(|r| r.operation == Operation::ReadRecord));
}

#[tokio::test]
async fn same_key_retry_uses_original_command_and_safe_status() {
    let h = harness().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![uncertain(), CallOutcome::Success(receipt())]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    assert!(worker.tick().await.expect("ambiguous mutation"));
    let status = h.store.status(run).await.expect("status");
    assert_eq!(status.state, "attention");
    assert!(status.uncertain);
    let safe = serde_json::to_string(&status).expect("status JSON");
    for canary in [
        "synthetic-contact-canary",
        "synthetic-destination-canary",
        "Synthetic appointment reminder",
    ] {
        assert!(!safe.contains(canary));
    }
    // A source edit after the first submit must never rebuild the command.
    h.replace_protected(
        run,
        "outputs",
        &json!({"read":{"allowed":false,"contact":"changed-destination"}}),
    )
    .await;
    h.store
        .retry_same(run, "binding-a")
        .await
        .expect("same command replay");
    assert!(worker.tick().await.expect("original receipt recovered"));
    assert!(worker.tick().await.expect("finish"));
    assert_eq!(h.store.status(run).await.expect("status").state, "finished");
    assert_eq!(
        h.store.status(run).await.expect("status").output,
        Some(json!({"messageId":"00000000-0000-4000-8000-000000000101"}))
    );
    let requests = fake.requests.lock().expect("requests");
    let messages = requests
        .iter()
        .filter(|r| r.operation == Operation::SubmitMessage)
        .collect::<Vec<_>>();
    assert_eq!(messages.len(), 2);
    assert_eq!(
        serde_json::to_value(messages[0]).unwrap(),
        serde_json::to_value(messages[1]).unwrap()
    );
    assert!(messages[0].idempotency_key.is_some());
}

#[tokio::test]
async fn later_refusal_and_receipt_expiry_keep_uncertainty_and_never_create_fresh_keys() {
    let h = harness().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![
        uncertain(),
        CallOutcome::Refused {
            code: "403-canary-secret".into(),
        },
        CallOutcome::ReceiptExpired,
    ]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    worker.tick().await.expect("uncertain");
    h.store.retry_same(run, "binding-a").await.expect("retry");
    worker.tick().await.expect("later refusal");
    let status = h.store.status(run).await.expect("status");
    assert_eq!(status.state, "attention");
    assert!(status.uncertain);
    assert!(!serde_json::to_string(&status)
        .unwrap()
        .contains("403-canary-secret"));
    h.store.retry_same(run, "binding-a").await.expect("retry");
    worker.tick().await.expect("expired receipt");
    assert_eq!(
        h.store
            .retry_same(run, "binding-a")
            .await
            .expect_err("expired receipts cannot replay")
            .code,
        "receipt-expired"
    );
    let keys = fake
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.operation == Operation::SubmitMessage)
        .map(|r| r.idempotency_key.clone())
        .collect::<Vec<_>>();
    assert_eq!(keys.len(), 3);
    assert!(keys.iter().all(|k| k == &keys[0]));
    assert!(h.store.status(run).await.unwrap().uncertain);
}

#[tokio::test]
async fn deadline_stops_first_effect_and_same_key_mutation_retry() {
    let h = harness().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    worker.tick().await.expect("expiry processing");
    assert!(fake.requests.lock().unwrap().is_empty());
    let expired = h.store.status(run).await.unwrap();
    assert_eq!(expired.state, "expired");
    assert_eq!(expired.failure_code.as_deref(), Some("deadline-reached"));
    let other = harness().await;
    let run = other.admit().await;
    let fake = Fake::new(vec![uncertain()]);
    let worker = Worker::new(other.store.clone(), fake.clone());
    reach_message(&worker).await;
    worker.tick().await.unwrap();
    other
        .sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    assert!(other.store.retry_same(run, "binding-a").await.is_err());
    assert!(other.store.status(run).await.unwrap().uncertain);
    assert_eq!(fake.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn immutable_revisions_and_per_run_retry_bindings_are_preserved() {
    let h = harness().await;
    let run = h.admit().await;
    h.store
        .admit(
            &h.definition,
            input(Utc::now()),
            "other-producer",
            "other",
            "binding-b",
        )
        .await
        .unwrap();
    std::fs::write(
        h.project.path().join("functions.rhai"),
        format!("{FUNCTIONS}\n// changed exact source\n"),
    )
    .unwrap();
    let changed = Definition::load(h.project.path()).unwrap();
    assert_ne!(changed.digest, h.definition.digest);
    let next = h
        .store
        .admit(&changed, input(Utc::now()), "p", "another", "binding-a")
        .await
        .unwrap();
    assert_eq!(
        h.store.status(next).await.unwrap().workflow_revision,
        changed.digest
    );
    assert_eq!(
        h.store.status(run).await.unwrap().workflow_revision,
        h.definition.digest
    );
    assert_eq!(
        h.store
            .retry_same(run, "binding-b")
            .await
            .expect_err("original binding required")
            .code,
        "binding-conflict"
    );
}

#[tokio::test]
async fn unrelated_admission_does_not_prevent_original_bound_replay() {
    let h = harness().await;
    let run = h.admit().await;
    let worker = Worker::new(
        h.store.clone(),
        Fake::new(vec![CallOutcome::Refused {
            code: "product-forbidden".into(),
        }]),
    );
    reach_message(&worker).await;
    worker.tick().await.unwrap();
    h.store
        .admit(
            &h.definition,
            input(Utc::now()),
            "other-producer",
            "independent",
            "binding-b",
        )
        .await
        .unwrap();
    assert!(
        h.store
            .inspect(run, "binding-a")
            .await
            .unwrap()
            .recovery
            .retry_allowed
    );
    h.store.retry_same(run, "binding-a").await.unwrap();
    assert_eq!(
        h.store.retry_same(run, "binding-b").await.unwrap_err().code,
        "binding-conflict"
    );
}

#[tokio::test]
async fn replay_does_not_deadlock_activation_or_lose_its_guard_on_caller_cancellation() {
    let h = harness().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![CallOutcome::Refused {
        code: "product-forbidden".into(),
    }]);
    let worker = Worker::new(h.store.clone(), fake);
    reach_message(&worker).await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(h.store.status(run).await.unwrap().state, "failed");

    let (mut client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    let holder: i32 = client
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let tx = client.transaction().await.unwrap();
    tx.query_one(
        &format!(
            "SELECT id FROM {}.admission_lock WHERE id FOR UPDATE",
            h.namespace
        ),
        &[],
    )
    .await
    .unwrap();
    let retry = {
        let store = h.store.clone();
        tokio::spawn(async move { store.retry_same(run, "binding-a").await })
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let blocked: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted AND $1=ANY(pg_blocking_pids(pid)))", &[&holder]).await.unwrap().get(0);
            if blocked { break; }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }).await.expect("replay waits at the shared admission guard");
    // Apply takes the admission guard before updating control. Replay must
    // release its preliminary control read before waiting for this guard.
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        tx.execute(
            &format!(
                "UPDATE {}.control SET admissions_hold=admissions_hold WHERE id",
                h.namespace
            ),
            &[],
        ),
    )
    .await
    .expect("activation is not blocked by replay's preliminary read")
    .unwrap();
    assert_eq!(h.store.status(run).await.unwrap().state, "failed");
    retry.abort();
    assert!(retry.await.unwrap_err().is_cancelled());
    tx.commit().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while h.store.status(run).await.unwrap().state != "running" {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("Dispatch's owned replay commits despite caller cancellation");
    assert_eq!(
        h.store.retry_same(run, "binding-b").await.unwrap_err().code,
        "binding-conflict"
    );
}

/// Run a cancel that takes the job lock first, with a retry waiting behind it.
/// The caller supplies a held run. Returns the retry result, after the cancel
/// has committed.
async fn retry_behind_a_winning_cancel(
    h: &Harness,
    run: Uuid,
) -> registry_coordinator::error::Result<()> {
    let (mut client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    let holder: i32 = client
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let tx = client.transaction().await.unwrap();
    // Cancel locks the job, then the run: it stops here owning the job.
    tx.query_one(
        &format!(
            "SELECT run_id FROM {}.runs WHERE run_id=$1 FOR UPDATE",
            h.namespace
        ),
        &[&run],
    )
    .await
    .unwrap();
    let cancel = {
        let store = h.store.clone();
        tokio::spawn(async move {
            store
                .cancel_owned(
                    run,
                    &actor("operator", true),
                    &attested_reason(CoordinatorReasonCode::RequestWithdrawn, "cancel-wins"),
                )
                .await
        })
    };
    let cancelling = blocked_session(&tx, holder).await;
    let retry = {
        let store = h.store.clone();
        tokio::spawn(async move { store.retry_same(run, "binding-a").await })
    };
    blocked_session(&tx, cancelling).await;
    tx.commit().await.unwrap();
    cancel.await.unwrap().expect("the cancel commits");
    retry.await.unwrap()
}

/// Wait for a session blocked by `holder` and return its backend.
async fn blocked_session(tx: &tokio_postgres::Transaction<'_>, holder: i32) -> i32 {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let blocked = tx
                .query_opt(
                    "SELECT pid FROM pg_locks WHERE NOT granted AND $1=ANY(pg_blocking_pids(pid)) LIMIT 1",
                    &[&holder],
                )
                .await
                .unwrap();
            if let Some(row) = blocked {
                return row.get(0);
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("a session waits for the lock")
}

/// The run and job columns that a refused retry must leave alone.
async fn ended_run(h: &Harness, run: Uuid) -> Value {
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    client
        .query_one(
            &format!(
                "SELECT jsonb_build_object('run',r.state,'completed',r.completed_at,\
                 'failure',r.failure_code,'cancel',r.cancel_requested,'step',j.step,\
                 'job',j.state,'generation',j.generation,'attempt',j.attempt) \
                 FROM {0}.runs r JOIN {0}.jobs j ON j.run_id=r.run_id AND j.step=r.step \
                 WHERE r.run_id=$1",
                h.namespace
            ),
            &[&run],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn retry_waiting_behind_a_winning_cancel_leaves_an_unknown_outcome_held() {
    let h = harness().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![uncertain()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    worker.tick().await.unwrap();
    let held = ended_run(&h, run).await;
    assert_eq!(held["job"], "unknown");
    let sent = fake.requests.lock().unwrap().len();

    let retry = retry_behind_a_winning_cancel(&h, run).await;

    let after = ended_run(&h, run).await;
    assert_eq!(after["cancel"], true);
    assert_eq!(after["job"], "unknown");
    assert_eq!(after["generation"], held["generation"]);
    assert_eq!(retry.unwrap_err().code, "retry-refused");
    worker.tick().await.unwrap();
    assert_eq!(ended_run(&h, run).await, after);
    assert_eq!(fake.requests.lock().unwrap().len(), sent);
}

#[tokio::test]
async fn retry_waiting_behind_a_winning_cancel_cannot_expire_an_unsent_cancelled_run() {
    let h = harness().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![CallOutcome::Refused {
        code: "product-forbidden".into(),
    }]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    worker.tick().await.unwrap();
    let held = ended_run(&h, run).await;
    assert_eq!(held["job"], "dead-lettered");
    assert!(!h.store.status(run).await.unwrap().uncertain);
    let sent = fake.requests.lock().unwrap().len();

    let retry = retry_behind_a_winning_cancel(&h, run).await;

    let cancelled = ended_run(&h, run).await;
    assert_eq!(cancelled["run"], "cancelled");
    assert!(cancelled["completed"].is_string());
    // The deadline passes later: an ended run keeps its completion time and
    // never records that its deadline ended it.
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    worker.tick().await.unwrap();
    assert_eq!(ended_run(&h, run).await, cancelled);
    assert_eq!(cancelled["job"], "dead-lettered");
    assert_eq!(cancelled["generation"], held["generation"]);
    assert_eq!(retry.unwrap_err().code, "retry-refused");
    assert_eq!(fake.requests.lock().unwrap().len(), sent);
}

#[tokio::test]
async fn concurrent_workers_claim_once_and_stale_completion_cannot_advance() {
    let h = harness().await;
    let run = h.admit().await;
    let fake = Arc::new(Fake {
        allowed: true,
        outcomes: Mutex::new(VecDeque::new()),
        requests: Mutex::new(vec![]),
        entered: Notify::new(),
        release: Some(Semaphore::new(0)),
    });
    let worker = Arc::new(Worker::new(h.store.clone(), fake.clone()));
    reach_message(&worker).await;
    let sending = {
        let worker = worker.clone();
        tokio::spawn(async move { worker.tick().await })
    };
    fake.entered.notified().await;
    assert!(!worker
        .tick()
        .await
        .expect("second worker sees active lease"));
    h.sql("UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'").await;
    worker.tick().await.expect("recover expired lease");
    assert_eq!(h.store.status(run).await.unwrap().state, "attention");
    fake.release.as_ref().unwrap().add_permits(1);
    assert!(sending.await.unwrap().is_err());
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "attention");
    assert_eq!(status.step, "message");
    assert!(status.uncertain);
    assert_eq!(
        fake.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.operation == Operation::SubmitMessage)
            .count(),
        1
    );
}

#[tokio::test]
async fn occupied_namespace_is_refused_without_touching_existing_tables() {
    let h = harness().await;
    h.sql("COMMENT ON SCHEMA {schema} IS 'unrelated synthetic owner'")
        .await;
    assert_eq!(
        h.store.migrate().await.expect_err("foreign namespace").code,
        "namespace-occupied"
    );
    assert!(Store::connect(&h.url, "public").await.is_err());
}

#[tokio::test]
async fn over_budget_mapping_stops_before_the_next_mutation() {
    let h = harness().await;
    let source = FUNCTIONS.replace(
        MESSAGE,
        "fn message(args) { let record = args.record;  loop { } }",
    );
    std::fs::write(h.project.path().join("functions.rhai"), source).unwrap();
    let definition = Definition::load(h.project.path())
        .expect("bounded interpreter accepts valid function syntax");
    let run = h
        .store
        .admit(
            &definition,
            input(Utc::now() - Duration::seconds(1)),
            "p",
            "k",
            "binding-a",
        )
        .await
        .unwrap();
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    worker.tick().await.expect("mapping refuses safely");
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.failure_code.as_deref(), Some("mapping-invalid"));
    assert!(!status.uncertain);
    assert!(fake
        .requests
        .lock()
        .unwrap()
        .iter()
        .all(|r| r.operation == Operation::ReadRecord));
}

#[tokio::test]
async fn a_call_input_outside_the_operation_input_is_refused_before_dispatch_with_its_path() {
    for (message, path) in [
        (
            "fn message(args) { let record = args.record;  #{ senderProfile: 7, to: #{ email: record.data.domainData.contact }, content: #{ text: \"Synthetic appointment reminder\" } } }",
            "/senderProfile",
        ),
        // An unexpected member is recorded at the object that holds it, so a
        // member name computed from source data is never stored.
        (
            "fn message(args) { let record = args.record;  #{ senderProfile: \"reminders\", to: #{ email: record.data.domainData.contact }, synthetic_member_canary: record.data.domainData.contact } }",
            "",
        ),
    ] {
        let h = harness().await;
        std::fs::write(
            h.project.path().join("functions.rhai"),
            FUNCTIONS.replace(MESSAGE, message),
        )
        .unwrap();
        // A permissive Function result still cannot bypass the host's exact
        // Operation contract or freeze an invalid command.
        let mut workflow = authored_workflow_value(WORKFLOW);
        workflow["transforms"]["message"]["output"] = json!({"type":"object"});
        std::fs::write(h.project.path().join("workflow.yaml"), workflow.to_string()).unwrap();
        let definition = Definition::load(h.project.path()).unwrap();
        let run = h
            .store
            .admit(
                &definition,
                input(Utc::now() - Duration::seconds(1)),
                "p",
                "k",
                "binding-a",
            )
            .await
            .unwrap();
        let fake = Fake::new(vec![]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        reach_message(&worker).await;
        worker.tick().await.expect("contract refuses safely");
        let status = h.store.status(run).await.unwrap();
        assert_eq!(status.state, "failed");
        assert_eq!(status.step, "message");
        assert_eq!(status.failure_code.as_deref(), Some("invalid-command"));
        assert_eq!(status.failure_path.as_deref(), Some(path));
        assert!(!status.uncertain);
        let inspection = h.store.inspect(run, "binding-a").await.unwrap();
        let step = inspection
            .steps
            .iter()
            .find(|s| s.step == "message")
            .unwrap();
        assert!(!step.command_prepared);
        assert_eq!(step.failure_code.as_deref(), Some("invalid-command"));
        assert_eq!(step.failure_path.as_deref(), Some(path));
        assert!(fake
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.operation == Operation::ReadRecord));
        let safe = serde_json::to_string(&inspection).unwrap();
        for canary in [
            "synthetic-contact-canary",
            "synthetic-destination-canary",
            "synthetic_member_canary",
            "Synthetic appointment reminder",
        ] {
            assert!(!safe.contains(canary));
        }
    }
}

#[tokio::test]
async fn invalid_dictionary_values_never_disclose_member_names_or_dispatch() {
    let h = harness().await;
    std::fs::write(
        h.project.path().join("workflow.yaml"),
        r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: synthetic-dictionary-privacy, version: '1'}
transforms:
  request:
    runtime: rhai
    source: functions.rhai
    entrypoint: request
    inputs: {request: {type: object}}
    output: {type: object}
operations:
  read-job:
    uses: external.get/v1
    connection: jobs
    responseSchema: {type: object}
workflow:
  input:
    type: object
    additionalProperties: false
    required: [key]
    properties: {key: {type: string}}
  deadlineSeconds: 60
  start: read
  steps:
    read:
      type: call
      operation: read-job
      input: {type: transform, transform: request, inputs: {request: {type: input}}}
      next: done
    done: {type: finish, outcome: done}
  outcomes: {done: {type: 'null'}}
"#,
    )
    .unwrap();
    std::fs::write(
        h.project.path().join("functions.rhai"),
        r#"
fn request(args) {
    let query = #{};
    query[args.request.key] = 7;
    #{path: "jobs/status", query: query}
}
"#,
    )
    .unwrap();
    let definition = Definition::load(h.project.path()).unwrap();
    let run = h
        .store
        .admit(
            &definition,
            json!({"key":"private-person-id-canary"}),
            "p",
            "dictionary-privacy",
            "binding-a",
        )
        .await
        .unwrap();
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.expect("host refuses malformed query"));
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "failed");
    assert_eq!(status.failure_code.as_deref(), Some("invalid-command"));
    assert_eq!(status.failure_path.as_deref(), Some("/query"));
    assert!(!status.uncertain);
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    let step = inspection
        .steps
        .iter()
        .find(|step| step.step == "read")
        .unwrap();
    assert!(!step.command_prepared);
    assert_eq!(step.failure_code.as_deref(), Some("invalid-command"));
    assert_eq!(step.failure_path.as_deref(), Some("/query"));
    assert!(
        fake.requests.lock().unwrap().is_empty(),
        "no adapter dispatch"
    );
    for visible in [
        serde_json::to_string(&status).unwrap(),
        serde_json::to_string(&inspection).unwrap(),
    ] {
        assert!(
            !visible.contains("private-person-id-canary"),
            "private dictionary member is not released"
        );
    }
}

#[tokio::test]
async fn pure_steps_finalize_a_predeadline_receipt_but_never_start_a_late_mutation() {
    let h = harness().await;
    let run = h.admit().await;
    let fake = Arc::new(Fake {
        allowed: true,
        outcomes: Mutex::new(VecDeque::new()),
        requests: Mutex::new(vec![]),
        entered: Notify::new(),
        release: Some(Semaphore::new(0)),
    });
    let worker = Arc::new(Worker::new(h.store.clone(), fake.clone()));
    reach_message(&worker).await;
    let sending = {
        let worker = worker.clone();
        tokio::spawn(async move { worker.tick().await })
    };
    fake.entered.notified().await;
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    fake.release.as_ref().unwrap().add_permits(1);
    assert!(sending.await.unwrap().expect("authorized attempt settles"));
    assert!(worker.tick().await.expect("pure finish after deadline"));
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "finished");
    assert_eq!(
        status.output,
        Some(json!({"messageId":"00000000-0000-4000-8000-000000000101"}))
    );
    assert_eq!(
        fake.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.operation == Operation::SubmitMessage)
            .count(),
        1
    );

    let other = harness().await;
    let run = other.admit().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(other.store.clone(), fake.clone());
    worker.tick().await.unwrap(); // persisted timer
    worker.tick().await.unwrap(); // predeadline source read
    other
        .sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    assert!(worker.tick().await.expect("pure choice after deadline"));
    worker.tick().await.expect("late mutation expires");
    assert_eq!(other.store.status(run).await.unwrap().state, "expired");
    assert!(fake
        .requests
        .lock()
        .unwrap()
        .iter()
        .all(|r| r.operation == Operation::ReadRecord));
}

#[tokio::test]
async fn immutable_versions_coexist_and_waiting_v1_uses_its_pinned_source() {
    let h = harness().await;
    // Keep v1 unclaimable while v2 completes, regardless of CI runner speed.
    // This test controls the persisted timer below; it does not test wall time.
    let v1_input = input(Utc::now() + Duration::minutes(30));
    let v1 = h
        .store
        .admit(&h.definition, v1_input, "p", "v1", "binding-a")
        .await
        .unwrap();
    let v1_due = h.store.status(v1).await.unwrap().next_due_at;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(!worker.tick().await.unwrap());
    std::fs::write(
        h.project.path().join("workflow.yaml"),
        WORKFLOW.replace("version: v1", "version: v2"),
    )
    .unwrap();
    std::fs::write(
        h.project.path().join("functions.rhai"),
        FUNCTIONS.replace("Synthetic appointment reminder", "V2 synthetic notice"),
    )
    .unwrap();
    let definition_v2 = Definition::load(h.project.path()).unwrap();
    let v2 = h
        .store
        .admit(
            &definition_v2,
            input(Utc::now() - Duration::seconds(1)),
            "p",
            "v2",
            "binding-a",
        )
        .await
        .unwrap();
    for _ in 0..5 {
        assert!(worker.tick().await.unwrap());
    }
    assert_eq!(h.store.status(v2).await.unwrap().state, "finished");
    assert_eq!(
        h.store.status(v2).await.unwrap().workflow_revision,
        definition_v2.digest
    );
    let listed = h.store.list_runs(100).await.unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].run_id, v2);
    assert_eq!(listed[1].run_id, v1);
    let waiting = h.store.status(v1).await.unwrap();
    assert_eq!(waiting.next_due_at, v1_due);
    assert_eq!(waiting.workflow_revision, h.definition.digest);
    assert_eq!(waiting.state, "running");
    h.sql(&format!(
        "UPDATE {{schema}}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE run_id='{v1}' AND state='pending'"
    ))
    .await;
    for _ in 0..5 {
        assert!(worker.tick().await.unwrap());
    }
    assert_eq!(h.store.status(v1).await.unwrap().state, "finished");
    let requests = fake.requests.lock().unwrap();
    let texts = requests
        .iter()
        .filter(|r| r.operation == Operation::SubmitMessage)
        .map(|r| r.input["content"]["text"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        texts,
        vec!["V2 synthetic notice", "Synthetic appointment reminder"]
    );
}

#[tokio::test]
async fn an_idempotency_key_recovers_its_original_revision_before_active_schema_validation() {
    let h = harness().await;
    let owner = actor("owner", false);
    let original = input(Utc::now() + Duration::minutes(1));
    let first = h
        .store
        .admit_owned(
            &h.definition,
            original.clone(),
            &owner,
            "stable",
            "binding-a",
        )
        .await
        .unwrap();
    std::fs::write(
        h.project.path().join("workflow.yaml"),
        WORKFLOW.replace("version: v1", "version: v2").replace(
            "input: {type: object}",
            "input: {type: object, required: [v2Field]}",
        ),
    )
    .unwrap();
    let v2 = Definition::load(h.project.path()).unwrap();
    assert!(v2.validate_input(&original).is_err());
    let runtime_path = h
        .project
        .path()
        .canonicalize()
        .unwrap()
        .join("runtime.yaml");
    std::fs::write(
        &runtime_path,
        include_str!("../../../products/coordinator/examples/delayed-follow-up/runtime.yaml"),
    )
    .unwrap();
    let runtime = registry_coordinator::runtime::RuntimeConfig::load(&runtime_path).unwrap();
    let repeated = h
        .store
        .admit_runtime_owned(
            &v2,
            original.clone(),
            &owner,
            "stable",
            "binding-a",
            &runtime,
            &h.definition.digest,
        )
        .await
        .unwrap();
    assert_eq!(first, repeated);
    assert_eq!(
        h.store.status(repeated).await.unwrap().workflow_revision,
        h.definition.digest
    );
    assert_eq!(
        h.store
            .admit_owned(&v2, original.clone(), &owner, "new", "binding-a")
            .await
            .unwrap_err()
            .code,
        "definition.input"
    );
    assert_eq!(
        h.store
            .admit_runtime_owned(
                &v2,
                original.clone(),
                &owner,
                "new",
                "binding-a",
                &runtime,
                &h.definition.digest
            )
            .await
            .unwrap_err()
            .code,
        "workflow-revision-mismatch"
    );
    assert_eq!(
        h.store
            .admit_runtime_owned(
                &v2,
                original.clone(),
                &owner,
                "stable",
                "binding-a",
                &runtime,
                &v2.digest
            )
            .await
            .unwrap_err()
            .code,
        "start-conflict"
    );
    let mut changed = original.clone();
    changed["id"] = json!("changed");
    assert_eq!(
        h.store
            .admit_runtime_owned(
                &v2,
                changed,
                &owner,
                "stable",
                "binding-a",
                &runtime,
                &h.definition.digest
            )
            .await
            .unwrap_err()
            .code,
        "start-conflict"
    );
    assert_eq!(
        h.store
            .admit_runtime_owned(
                &v2,
                original,
                &owner,
                "stable",
                "binding-b",
                &runtime,
                &h.definition.digest
            )
            .await
            .unwrap(),
        first
    );
}

#[tokio::test]
async fn changed_revision_cannot_reuse_an_old_key_but_can_start_under_the_same_label() {
    let h = harness().await;
    let original = input(Utc::now() - Duration::seconds(1));
    let run = h
        .store
        .admit(&h.definition, original.clone(), "p", "stable", "binding-a")
        .await
        .unwrap();
    let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
    for _ in 0..5 {
        worker.tick().await.unwrap();
    }
    assert_eq!(h.store.status(run).await.unwrap().state, "finished");
    std::fs::write(
        h.project.path().join("functions.rhai"),
        format!("{FUNCTIONS}\n// different exact artifact\n"),
    )
    .unwrap();
    let changed = Definition::load(h.project.path()).unwrap();
    assert_ne!(changed.digest, h.definition.digest);
    assert_eq!(
        h.store
            .admit(&changed, original.clone(), "p", "stable", "binding-a")
            .await
            .unwrap_err()
            .code,
        "start-conflict"
    );
    let next = h
        .store
        .admit(&changed, original, "p", "new", "binding-a")
        .await
        .unwrap();
    assert_eq!(
        h.store.status(next).await.unwrap().workflow_revision,
        changed.digest
    );
    assert_eq!(
        h.store.status(run).await.unwrap().workflow_revision,
        h.definition.digest
    );
}

#[tokio::test]
async fn bounded_listing_and_inspection_use_durable_dispatch_metadata() {
    let h = harness().await;
    let run = h.admit().await;
    assert_eq!(h.store.list_runs(1).await.unwrap().len(), 1);
    assert!(h.store.list_runs(0).await.is_err());
    assert!(h.store.list_runs(101).await.is_err());
    let prepared = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(prepared.steps.len(), 1);
    assert_eq!(prepared.steps[0].attempt, 0);
    assert!(!prepared.steps[0].command_prepared);
    assert_eq!(
        prepared.recovery.reason,
        Some(RetryBlockReason::NotRecoverable)
    );
    assert!(prepared.recovery.operation.is_none());
    let fake = Fake::new(vec![uncertain()]);
    let worker = Worker::new(h.store.clone(), fake);
    reach_message(&worker).await;
    worker.tick().await.unwrap();
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    assert!(inspection.recovery.retry_allowed);
    assert_eq!(
        inspection.recovery.operation,
        Some(Operation::SubmitMessage.identity())
    );
    let schema =
        registry_coordinator::http::openapi()["components"]["schemas"]["OperationIdentity"].clone();
    assert!(jsonschema::JSONSchema::compile(&schema)
        .unwrap()
        .is_valid(&serde_json::to_value(&inspection.recovery.operation).unwrap()));
    let message = inspection
        .steps
        .iter()
        .find(|s| s.step == "message")
        .unwrap();
    assert_eq!(message.state, "unknown");
    assert_eq!(message.generation, 1);
    assert_eq!(message.attempt, 1);
    assert!(message.command_prepared && message.uncertain);
    assert_eq!(message.failure_code.as_deref(), Some("remote-uncertain"));
    let safe = serde_json::to_string(&inspection).unwrap();
    for canary in [
        "synthetic-contact-canary",
        "synthetic-destination-canary",
        "Synthetic appointment reminder",
    ] {
        assert!(!safe.contains(canary));
    }
    assert_eq!(
        h.store
            .inspect(run, "binding-b")
            .await
            .unwrap()
            .recovery
            .reason,
        Some(RetryBlockReason::BindingChanged)
    );
    h.store.retry_same(run, "binding-a").await.unwrap();
    worker.tick().await.unwrap();
    worker.tick().await.unwrap();
    let completed = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(completed.run.state, "finished");
    assert!(completed.recovery.operation.is_none());
    let message = completed
        .steps
        .iter()
        .find(|s| s.step == "message")
        .unwrap();
    assert_eq!(message.generation, 2);
    assert_eq!(message.failure_code.as_deref(), Some("remote-uncertain"));
    assert_eq!(
        completed.recovery.reason,
        Some(RetryBlockReason::NotRecoverable)
    );
}

#[tokio::test]
async fn inspection_reports_read_capability_from_the_pinned_snapshot() {
    let mut h = harness().await;
    let snapshot = h.definition.snapshot().unwrap();
    h.definition = Definition::from_snapshot(&snapshot).unwrap();
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
    assert!(worker.tick().await.unwrap());
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(inspection.run.step, "read");
    assert_eq!(
        inspection.recovery.operation,
        Some(Operation::ReadRecord.identity())
    );
    assert!(!inspection.recovery.retry_allowed);
    assert_eq!(
        inspection.recovery.reason,
        Some(RetryBlockReason::NotRecoverable)
    );
    assert_eq!(h.definition.snapshot().unwrap(), snapshot);
}

#[tokio::test]
async fn inspection_refuses_recovery_after_deadline_receipt_expiry_and_unsupported_abi() {
    let h = harness().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![uncertain()]);
    let worker = Worker::new(h.store.clone(), fake);
    reach_message(&worker).await;
    worker.tick().await.unwrap();
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(inspection.run.state, "attention");
    assert!(inspection.run.uncertain);
    assert_eq!(
        inspection.recovery.reason,
        Some(RetryBlockReason::DeadlineReached)
    );
    assert!(!inspection.recovery.retry_allowed);
    assert_eq!(
        inspection.recovery.operation,
        Some(Operation::SubmitMessage.identity())
    );

    let other = harness().await;
    let run = other.admit().await;
    let worker = Worker::new(
        other.store.clone(),
        Fake::new(vec![CallOutcome::ReceiptExpired]),
    );
    reach_message(&worker).await;
    worker.tick().await.unwrap();
    assert_eq!(
        other
            .store
            .inspect(run, "binding-a")
            .await
            .unwrap()
            .recovery
            .reason,
        Some(RetryBlockReason::ReceiptExpired)
    );

    let old = harness().await;
    let run = old.admit().await;
    let worker = Worker::new(old.store.clone(), Fake::new(vec![uncertain()]));
    reach_message(&worker).await;
    worker.tick().await.unwrap();
    old.incompatible_snapshot(run).await;
    assert!(old
        .store
        .inspect(run, "binding-a")
        .await
        .unwrap()
        .recovery
        .operation
        .is_none());
    assert_eq!(
        old.store
            .inspect(run, "binding-a")
            .await
            .unwrap()
            .recovery
            .reason,
        Some(RetryBlockReason::SnapshotIncompatible)
    );
    // A restore refusal names the run, its workflow and the original finding,
    // with operator advice in place of the authoring suggestion.
    let refusal = old.store.retry_same(run, "binding-a").await.unwrap_err();
    assert_eq!(refusal.code, "definition-refused");
    for part in [
        run.to_string().as_str(),
        "synthetic-reminder",
        "definition.abi",
    ] {
        assert!(refusal.message.contains(part), "{refusal:?}");
    }
    let advice = refusal.suggested_action.as_deref().unwrap();
    assert!(
        advice.contains("https://docs.registrystack.org/operate/coordinator/#held-runs"),
        "{advice}"
    );
    assert!(
        advice.contains("original definition and bindings"),
        "{advice}"
    );
    assert_eq!(old.store.status(run).await.unwrap().state, "attention");
    assert!(old.store.status(run).await.unwrap().uncertain);
    // A cancel ends the run without the refused definition: its cleanup never
    // runs, and the uncertain step is kept.
    let status = old
        .store
        .cancel_owned(
            run,
            &actor("operator", true),
            &attested_reason(CoordinatorReasonCode::RequestWithdrawn, "withdraw-held-run"),
        )
        .await
        .unwrap();
    assert_eq!(status.state, "cancelled-after-effect");
    assert_eq!(status.failure_code.as_deref(), Some("cancelled"));
    assert!(status.uncertain);
    assert!(status.cancel_requested);

    // A worker that claims a run whose definition does not restore holds it
    // with the reason, keeps its uncertainty, and makes no call.
    let pending = harness().await;
    let run = pending.admit().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(pending.store.clone(), fake.clone());
    pending.incompatible_snapshot(run).await;
    worker
        .tick()
        .await
        .expect("unsupported ABI refuses before source effects");
    let status = pending.store.status(run).await.unwrap();
    assert_eq!(
        (status.state.as_str(), status.failure_code.as_deref()),
        ("attention", Some("definition-refused"))
    );
    assert!(fake.requests.lock().unwrap().is_empty());
    let refusal = pending
        .store
        .retry_same(run, "binding-a")
        .await
        .unwrap_err();
    assert_eq!(refusal.code, "definition-refused", "{refusal:?}");
    let status = pending.store.status(run).await.unwrap();
    assert_eq!(
        (status.state.as_str(), status.failure_code.as_deref()),
        ("attention", Some("definition-refused"))
    );
    assert!(
        !worker.tick().await.unwrap(),
        "a held run is not claimed again"
    );
    let status = pending
        .store
        .cancel_owned(
            run,
            &actor("operator", true),
            &attested_reason(CoordinatorReasonCode::RequestWithdrawn, "withdraw-held-run"),
        )
        .await
        .unwrap();
    assert_eq!(status.state, "cancelled", "nothing was ever sent");
    assert!(!worker.tick().await.unwrap());
    assert!(fake.requests.lock().unwrap().is_empty());
}

fn actor(subject: &str, operator: bool) -> registry_coordinator::store::Actor {
    registry_coordinator::store::Actor {
        issuer: "https://issuer.example.invalid".into(),
        subject: subject.into(),
        client_id: "institution-producer".into(),
        operator,
    }
}

fn attested_reason(code: CoordinatorReasonCode, reference: &str) -> CoordinatorReason {
    CoordinatorReason {
        reason_code: code,
        operator_reference: Some(
            OperatorReference::parse(reference).expect("valid synthetic operator reference"),
        ),
    }
}

#[tokio::test]
async fn protected_rows_enforce_owner_and_authenticate_cross_run_swaps() {
    let h = harness().await;
    let owner = actor("institution-a", false);
    let other = actor("institution-b", false);
    let run = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now()),
            &owner,
            "private-idempotency-key",
            "binding-a",
        )
        .await
        .unwrap();
    assert_eq!(
        h.store.status_owned(run, &other).await.unwrap_err().code,
        "run-absent"
    );
    assert!(h
        .store
        .list_owned(10, &other, std::slice::from_ref(&h.definition.workflow.id))
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        h.store
            .cancel_owned(
                run,
                &other,
                &attested_reason(CoordinatorReasonCode::RequestWithdrawn, "outside-owner")
            )
            .await
            .unwrap_err()
            .code,
        "run-absent"
    );
    let second = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now()),
            &other,
            "second",
            "binding-a",
        )
        .await
        .unwrap();
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    let rows = client
        .query(
            &format!("SELECT row_to_json(r)::text FROM {}.runs r", h.namespace),
            &[],
        )
        .await
        .unwrap();
    for row in rows {
        let raw: String = row.get(0);
        for private in [
            "synthetic-contact-canary",
            "private-idempotency-key",
            "institution-a",
            "issuer.example.invalid",
        ] {
            assert!(
                !raw.contains(private),
                "stored payload and identifiers must be protected"
            );
        }
    }
    client.execute(&format!("UPDATE {}.runs SET input=(SELECT input FROM {}.runs WHERE run_id=$2) WHERE run_id=$1",h.namespace,h.namespace),&[&run,&second]).await.unwrap();
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    for _ in 0..2 {
        worker.tick().await.unwrap();
    }
    assert_eq!(
        h.store
            .status_owned(run, &owner)
            .await
            .unwrap()
            .failure_code
            .as_deref(),
        Some("protected-state-invalid")
    );
    assert!(fake.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn terminal_retention_keeps_spent_idempotency_keys_across_payload_rotation() {
    use registry_coordinator::{protected_state::StateKeys, store::StoreSecurity};
    use registry_platform_audit::{AuditProfile, AuditWriter};
    use std::collections::BTreeMap;
    let h = harness().await;
    let owner = actor("owner", false);
    let operator = actor("operator", true);
    let original = input(Utc::now());
    let run = h
        .store
        .admit_owned(
            &h.definition,
            original.clone(),
            &owner,
            "stable-key",
            "binding-a",
        )
        .await
        .unwrap();
    let rotated = Arc::new(
        Store::open(
            &h.url,
            &h.namespace,
            StoreSecurity {
                database_id: h.namespace.clone(),
                keys: StateKeys::new(
                    2,
                    BTreeMap::from([(1, [0x11; 32]), (2, [0x44; 32])]),
                    [0x22; 32],
                )
                .unwrap(),
                audit: AuditWriter::from_line_sink(
                    Box::new(std::io::sink()),
                    registry_platform_config::Posture::Production,
                ),
                audit_profile: AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
                    vec![0x33; 32],
                ))
                .unwrap(),
            },
            None,
        )
        .await
        .unwrap(),
    );
    rotated.migrate().await.unwrap(); // explicit apply registers the new immutable payload key version
    let worker = Worker::new(rotated.clone(), Fake::new(vec![]));
    for _ in 0..5 {
        worker.tick().await.unwrap();
    }
    assert_eq!(
        rotated.status_owned(run, &owner).await.unwrap().state,
        "finished"
    );
    let before_retention = rotated.doctor().await.unwrap();
    assert_eq!(before_retention.terminal_payloads, 1);
    assert!(before_retention.oldest_terminal_payload_at.is_some());
    assert_eq!(
        rotated
            .retain_terminal(h.retention_cutoff().await, 100, &operator)
            .await
            .unwrap(),
        1
    );
    let after_retention = rotated.doctor().await.unwrap();
    assert_eq!(after_retention.terminal_payloads, 0);
    assert!(after_retention.oldest_terminal_payload_at.is_none());
    assert!(rotated
        .status_owned(run, &owner)
        .await
        .unwrap()
        .output
        .is_none());
    assert_eq!(
        rotated
            .admit_owned(
                &h.definition,
                original.clone(),
                &owner,
                "stable-key",
                "binding-a"
            )
            .await
            .unwrap(),
        run
    );
    let mut changed = original;
    changed["id"] = json!("different-person");
    assert_eq!(
        rotated
            .admit_owned(&h.definition, changed, &owner, "stable-key", "binding-a")
            .await
            .unwrap_err()
            .code,
        "start-conflict"
    );
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    let row=client.query_one(&format!("SELECT snapshot IS NULL AND input IS NULL AND outputs IS NULL AND terminal_output IS NULL FROM {}.runs WHERE run_id=$1",h.namespace),&[&run]).await.unwrap();
    assert!(row.get::<_, bool>(0));
    let count: i64 = client
        .query_one(
            &format!(
                "SELECT count(*) FROM {}.jobs WHERE run_id=$1 AND command IS NOT NULL",
                h.namespace
            ),
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0);
}

#[tokio::test]
async fn cancellation_and_restore_holds_do_not_extend_effect_authority() {
    let h = harness().await;
    let owner = actor("owner", false);
    let operator = actor("operator", true);
    let run = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now() + Duration::hours(1)),
            &owner,
            "pending",
            "binding-a",
        )
        .await
        .unwrap();
    let status = h
        .store
        .cancel_owned(
            run,
            &owner,
            &attested_reason(CoordinatorReasonCode::RequestWithdrawn, "source-withdrawn"),
        )
        .await
        .unwrap();
    assert_eq!(status.state, "cancelled");
    assert!(!status.uncertain);
    assert!(h
        .store
        .retry_same_owned(
            run,
            "binding-a",
            &owner,
            &attested_reason(CoordinatorReasonCode::ReceiverRecovered, "do-not-restart")
        )
        .await
        .is_err());
    h.store
        .set_restore_hold(
            &operator,
            &attested_reason(CoordinatorReasonCode::DatabaseRestore, "restored-backup"),
        )
        .await
        .unwrap();
    assert!(!Worker::new(h.store.clone(), Fake::new(vec![]))
        .tick()
        .await
        .unwrap());
    assert_eq!(
        h.store
            .admit_owned(
                &h.definition,
                input(Utc::now()),
                &owner,
                "missing-history",
                "binding-a"
            )
            .await
            .unwrap_err()
            .code,
        "restore-admissions-held"
    );
    h.store
        .release_restore_hold(
            &operator,
            &attested_reason(CoordinatorReasonCode::DatabaseRestore, "fence-record"),
        )
        .await
        .unwrap();
    assert!(h.store.doctor().await.unwrap().admissions_hold);
    assert!(h
        .store
        .release_admission_hold(
            &operator,
            &attested_reason(CoordinatorReasonCode::DatabaseRestore, "incomplete-history"),
            false,
            true
        )
        .await
        .is_err());
    assert!(h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now()),
            &owner,
            "missing-history",
            "binding-a"
        )
        .await
        .is_err());
    h.store
        .release_admission_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "complete-PITR-reviewed",
            ),
            true,
            true,
        )
        .await
        .unwrap();
    assert!(!h.store.doctor().await.unwrap().admissions_hold);
}

#[tokio::test]
async fn audit_failure_prevents_admission_and_payload_release() {
    use registry_coordinator::{protected_state::StateKeys, store::StoreSecurity};
    use registry_platform_audit::{AuditProfile, AuditWriter};
    use std::collections::BTreeMap;
    struct Fails;
    impl std::io::Write for Fails {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("injected audit outage"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let h = harness().await;
    let owner = actor("owner", false);
    let run = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now()),
            &owner,
            "read",
            "binding-a",
        )
        .await
        .unwrap();
    let failing = Store::open(
        &h.url,
        &h.namespace,
        StoreSecurity {
            database_id: h.namespace.clone(),
            keys: StateKeys::new(1, BTreeMap::from([(1, [0x11; 32])]), [0x22; 32]).unwrap(),
            audit: AuditWriter::from_line_sink(
                Box::new(Fails),
                registry_platform_config::Posture::Production,
            ),
            audit_profile: AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
                vec![0x33; 32],
            ))
            .unwrap(),
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        failing.status_owned(run, &owner).await.unwrap_err().code,
        "audit-unavailable"
    );
    assert_eq!(
        failing
            .admit_owned(
                &h.definition,
                input(Utc::now()),
                &owner,
                "never-admitted",
                "binding-a"
            )
            .await
            .unwrap_err()
            .code,
        "audit-unavailable"
    );
    assert_eq!(
        h.store
            .list_owned(100, &owner, std::slice::from_ref(&h.definition.workflow.id))
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn changing_admission_key_cannot_reopen_a_spent_identity() {
    use registry_coordinator::{protected_state::StateKeys, store::StoreSecurity};
    use registry_platform_audit::{AuditProfile, AuditWriter};
    use std::collections::BTreeMap;
    let h = harness().await;
    let owner = actor("owner", false);
    let original = input(Utc::now());
    let run = h
        .store
        .admit_owned(
            &h.definition,
            original.clone(),
            &owner,
            "spent-key",
            "binding-a",
        )
        .await
        .unwrap();
    let wrong = Store::open(
        &h.url,
        &h.namespace,
        StoreSecurity {
            database_id: h.namespace.clone(),
            keys: StateKeys::new(1, BTreeMap::from([(1, [0x11; 32])]), [0x99; 32]).unwrap(),
            audit: AuditWriter::from_line_sink(
                Box::new(std::io::sink()),
                registry_platform_config::Posture::Production,
            ),
            audit_profile: AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
                vec![0x33; 32],
            ))
            .unwrap(),
        },
        None,
    )
    .await
    .unwrap();
    let wrong_payload = Store::open(
        &h.url,
        &h.namespace,
        StoreSecurity {
            database_id: h.namespace.clone(),
            keys: StateKeys::new(1, BTreeMap::from([(1, [0x55; 32])]), [0x22; 32]).unwrap(),
            audit: AuditWriter::from_line_sink(
                Box::new(std::io::sink()),
                registry_platform_config::Posture::Production,
            ),
            audit_profile: AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
                vec![0x33; 32],
            ))
            .unwrap(),
        },
        None,
    )
    .await
    .unwrap();
    assert!(wrong_payload.doctor().await.is_err());
    assert!(wrong_payload
        .admit_owned(
            &h.definition,
            original.clone(),
            &owner,
            "spent-key",
            "binding-a"
        )
        .await
        .is_err());
    assert!(wrong.doctor().await.is_err());
    assert!(wrong
        .admit_owned(&h.definition, original, &owner, "spent-key", "binding-a")
        .await
        .is_err());
    assert_eq!(
        h.store
            .list_owned(100, &owner, std::slice::from_ref(&h.definition.workflow.id))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        h.store.status_owned(run, &owner).await.unwrap().state,
        "running"
    );
}

#[tokio::test]
async fn restore_before_command_freeze_cannot_be_cleared_by_cancellation_or_plain_release() {
    let h = harness().await;
    let owner = actor("owner", false);
    let operator = actor("operator", true);
    let run = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now() + Duration::minutes(2)),
            &owner,
            "older-backup",
            "binding-a",
        )
        .await
        .unwrap();
    h.store
        .set_restore_hold(
            &operator,
            &attested_reason(CoordinatorReasonCode::DatabaseRestore, "old-backup"),
        )
        .await
        .unwrap();
    let status = h
        .store
        .cancel_owned(
            run,
            &owner,
            &attested_reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "withdraw-local-work",
            ),
        )
        .await
        .unwrap();
    assert_eq!(status.state, "attention");
    assert!(status.restore_review_required);
    assert_eq!(
        h.store
            .release_restore_hold(
                &operator,
                &attested_reason(CoordinatorReasonCode::DatabaseRestore, "fenced-only")
            )
            .await
            .unwrap_err()
            .code,
        "restore-unresolved"
    );
    assert!(h
        .store
        .complete_execution_recovery(
            &operator,
            &attested_reason(CoordinatorReasonCode::DatabaseRestore, "unproven-history"),
            false,
            true
        )
        .await
        .is_err());
    h.store
        .complete_execution_recovery(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "verified-complete-PITR",
            ),
            true,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        h.store
            .cancel_owned(
                run,
                &owner,
                &attested_reason(
                    CoordinatorReasonCode::RequestWithdrawn,
                    "withdraw-after-complete-history"
                )
            )
            .await
            .unwrap()
            .state,
        "cancelled"
    );
    h.store
        .release_restore_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "fenced-and-history-reviewed",
            ),
        )
        .await
        .unwrap();
    assert!(h.store.doctor().await.unwrap().admissions_hold);
}

struct ReceiptObservation;
#[async_trait]
impl AdapterSet for ReceiptObservation {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }
    async fn call(&self, _: &CallRequest) -> CallOutcome {
        panic!("observation must not send a new command")
    }
    async fn reconcile(
        &self,
        request: &CallRequest,
        _: Option<&Value>,
    ) -> registry_coordinator::protocol::ReconciliationOutcome {
        assert_eq!(request.operation, Operation::SubmitMessage);
        assert!(request.idempotency_key.is_some());
        registry_coordinator::protocol::ReconciliationOutcome::Confirmed(receipt())
    }
}

/// Recreate the leased mutation row from a backup made after command freezing.
/// The original worker has stopped, so recovery cannot depend on lease reaping.
async fn restored_leased_mutation() -> (Harness, Uuid, Arc<Fake>) {
    let h = harness().await;
    let run = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now() - Duration::seconds(1)),
            &actor("owner", false),
            "restored-leased-command",
            "binding-a",
        )
        .await
        .unwrap();
    let fake = Fake::new(vec![uncertain()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    worker.tick().await.unwrap();
    h.sql("UPDATE {schema}.jobs SET state='leased',lease_token=gen_random_uuid(),attempt_started_at=clock_timestamp(),lease_expires_at=clock_timestamp()+interval '30 minutes' WHERE step='message'").await;
    (h, run, fake)
}

struct OriginalReceiptObservation {
    original: CallRequest,
    value: Value,
    calls: Mutex<usize>,
    entered: Notify,
    release: Option<Semaphore>,
}
impl OriginalReceiptObservation {
    fn new(fake: &Fake, blocked: bool) -> Arc<Self> {
        Self::with_value(fake, blocked, receipt())
    }

    fn with_value(fake: &Fake, blocked: bool, value: Value) -> Arc<Self> {
        Arc::new(Self {
            original: fake
                .requests
                .lock()
                .unwrap()
                .iter()
                .find(|request| request.operation.is_mutating())
                .unwrap()
                .clone(),
            value,
            calls: Mutex::new(0),
            entered: Notify::new(),
            release: blocked.then(|| Semaphore::new(0)),
        })
    }
}
#[async_trait]
impl AdapterSet for OriginalReceiptObservation {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }
    async fn call(&self, _: &CallRequest) -> CallOutcome {
        panic!("receipt observation must not send a new command")
    }
    async fn reconcile(
        &self,
        request: &CallRequest,
        _: Option<&Value>,
    ) -> registry_coordinator::protocol::ReconciliationOutcome {
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            serde_json::to_value(&self.original).unwrap(),
            "observe the exact original frozen command and idempotency identity"
        );
        *self.calls.lock().unwrap() += 1;
        if let Some(release) = &self.release {
            self.entered.notify_one();
            release.acquire().await.unwrap().forget();
        }
        registry_coordinator::protocol::ReconciliationOutcome::Confirmed(self.value.clone())
    }
}

#[tokio::test]
async fn invalid_original_receipt_preserves_unknown_command_until_valid_evidence_arrives() {
    let h = harness().await;
    let owner = actor("owner", false);
    let run = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now() - Duration::seconds(1)),
            &owner,
            "invalid-receipt",
            "binding-a",
        )
        .await
        .unwrap();
    let fake = Fake::new(vec![uncertain()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    assert!(worker.tick().await.unwrap());
    let before = h.durable_rows(run).await;
    let mut wrong_type = receipt();
    wrong_type["id"] = json!({"private-receipt-canary": true});
    for value in [Value::Null, wrong_type] {
        let observation = OriginalReceiptObservation::with_value(&fake, false, value);
        let error = h
            .store
            .reconcile_owned(
                run,
                "binding-a",
                &owner,
                &attested_reason(
                    CoordinatorReasonCode::ResponseLost,
                    "check-original-receipt",
                ),
                observation.as_ref(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, "reconcile-refused");
        assert!(!format!("{error:?}").contains("private-receipt-canary"));
        assert_eq!(h.durable_rows(run).await, before);
        let inspection = h.store.inspect(run, "binding-a").await.unwrap();
        assert_eq!(inspection.run.state, "attention");
        assert_eq!(inspection.run.step, "message");
        assert!(inspection.run.uncertain);
        assert!(!h.output_values(run).await.contains_key("message"));
        assert!(!worker.tick().await.unwrap());
        assert_eq!(*observation.calls.lock().unwrap(), 1);
    }
    let observation = OriginalReceiptObservation::new(&fake, false);
    let inspection = h
        .store
        .reconcile_owned(
            run,
            "binding-a",
            &owner,
            &attested_reason(
                CoordinatorReasonCode::ResponseLost,
                "valid-original-receipt",
            ),
            observation.as_ref(),
        )
        .await
        .unwrap();
    assert!(!inspection.run.uncertain);
    assert_eq!(h.output_values(run).await["message"], receipt());
    assert!(worker.tick().await.unwrap());
    assert_eq!(h.store.status(run).await.unwrap().state, "finished");
    assert_eq!(
        fake.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.operation.is_mutating())
            .count(),
        1,
        "receipt recovery never sends another mutation"
    );
}

/// A receipt lookup that finds no receipt, or never answers.
struct NoReceipt(Option<&'static str>);
#[async_trait]
impl AdapterSet for NoReceipt {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }
    async fn call(&self, _: &CallRequest) -> CallOutcome {
        panic!("receipt observation must not send a new command")
    }
    async fn reconcile(
        &self,
        _: &CallRequest,
        _: Option<&Value>,
    ) -> registry_coordinator::protocol::ReconciliationOutcome {
        match self.0 {
            Some(code) => registry_coordinator::protocol::ReconciliationOutcome::Unresolved {
                code: code.into(),
            },
            None => std::future::pending().await,
        }
    }
}

#[tokio::test]
async fn a_receipt_check_says_what_it_found_and_only_a_match_settles_the_step() {
    use registry_coordinator::protocol::{
        ReceiptCheck,
        ReceiptCheckResult::{self, Confirmed, NotConfirmed, StillUnknown, Unavailable},
    };
    let h = harness().await;
    let mut frozen: Value = serde_json::from_str(&h.definition.snapshot().unwrap()).unwrap();
    frozen["workflow"]["caseReference"] = json!({"path": "/id", "label": "Contact"});
    let definition = Definition::from_snapshot(&frozen.to_string()).unwrap();
    let owner = actor("owner", false);
    let run = h
        .store
        .admit_owned(
            &definition,
            input(Utc::now() - Duration::seconds(1)),
            &owner,
            "receipt-check",
            "binding-a",
        )
        .await
        .unwrap();
    let fake = Fake::new(vec![uncertain()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    assert!(worker.tick().await.unwrap());
    let before = h.durable_rows(run).await;
    let why = attested_reason(CoordinatorReasonCode::ResponseLost, "check-the-receipt");
    let check = |result: ReceiptCheckResult, lasting: bool| Some(ReceiptCheck { result, lasting });
    for (answer, expected) in [
        (Some("receipt-unresolved"), check(NotConfirmed, false)),
        (Some("outcome-unknown"), check(StillUnknown, false)),
        (Some("observation-unavailable"), check(Unavailable, false)),
        (Some("observation-refused"), check(Unavailable, true)),
        (Some("operation-unbound"), check(Unavailable, true)),
        // The time limit of ten seconds ends a lookup without an answer.
        (None, check(Unavailable, false)),
    ] {
        let inspection = h
            .store
            .reconcile_owned(run, "binding-a", &owner, &why, &NoReceipt(answer))
            .await
            .unwrap();
        assert_eq!(inspection.receipt_check, expected, "{answer:?}");
        assert_eq!(inspection.run.state, "attention", "{answer:?}");
        assert!(inspection.run.uncertain, "{answer:?}");
        assert!(inspection.run.case_reference.is_none(), "{answer:?}");
        assert_eq!(h.durable_rows(run).await, before, "{answer:?}");
    }
    let held = h.store.inspect(run, "binding-a").await.unwrap();
    assert!(held.run.case_reference.is_some(), "only operators see it");
    assert_eq!(held.receipt_check, None, "only the check itself answers");
    assert_eq!(held.recovery.connection.as_deref(), Some("messages"));
    assert_eq!(held.effects[0].connection, "messages");
    for (step, connection) in [("wait", None), ("message", Some("messages"))] {
        let step = held.steps.iter().find(|entry| entry.step == step).unwrap();
        assert_eq!(step.connection.as_deref(), connection);
    }

    let found = OriginalReceiptObservation::new(&fake, false);
    let inspection = h
        .store
        .reconcile_owned(run, "binding-a", &owner, &why, found.as_ref())
        .await
        .unwrap();
    assert_eq!(inspection.receipt_check, check(Confirmed, false));
    assert!(!inspection.run.uncertain);
    assert!(inspection.run.case_reference.is_none());
}

#[tokio::test]
async fn expired_leased_original_receipt_settles_under_restore_hold_without_worker_polling() {
    for cancelled in [false, true] {
        let (h, run, fake) = restored_leased_mutation().await;
        h.sql("UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE step='message'").await;
        let operator = actor("operator", true);
        h.store
            .set_restore_hold(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "restored-expired-lease",
                ),
            )
            .await
            .unwrap();
        if cancelled {
            h.store
                .cancel_owned(
                    run,
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::RequestWithdrawn,
                        "withdraw-restored-command",
                    ),
                )
                .await
                .unwrap();
        }
        let receipt = OriginalReceiptObservation::new(&fake, false);
        let observed = h
            .store
            .reconcile_owned(
                run,
                "binding-a",
                &operator,
                &attested_reason(CoordinatorReasonCode::ResponseLost, "original-receipt"),
                receipt.as_ref(),
            )
            .await
            .unwrap();
        assert_eq!(*receipt.calls.lock().unwrap(), 1);
        assert!(!observed.run.uncertain);
        assert!(!observed.run.restore_review_required);
        assert_eq!(
            observed.run.state,
            if cancelled {
                "cancelled-after-effect"
            } else {
                "running"
            }
        );
        assert_eq!(
            observed.run.step,
            if cancelled { "message" } else { "done" }
        );
        let settled = observed
            .steps
            .iter()
            .find(|step| step.step == "message")
            .unwrap();
        assert_eq!(settled.state, "delivered");
        assert!(settled.lease_expires_at.is_none());
        assert_eq!(
            fake.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.operation.is_mutating())
                .count(),
            1
        );
        let doctor = h.store.doctor().await.unwrap();
        assert!(doctor.restore_hold && doctor.admissions_hold);
    }
}

#[tokio::test]
async fn unexpired_leased_receipt_reconciliation_is_refused_before_observation() {
    let (h, run, fake) = restored_leased_mutation().await;
    let operator = actor("operator", true);
    h.store
        .set_restore_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "restored-live-lease",
            ),
        )
        .await
        .unwrap();
    let receipt = OriginalReceiptObservation::new(&fake, false);
    let error = h
        .store
        .reconcile_owned(
            run,
            "binding-a",
            &operator,
            &attested_reason(CoordinatorReasonCode::ResponseLost, "original-receipt"),
            receipt.as_ref(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "reconcile-refused");
    assert_eq!(*receipt.calls.lock().unwrap(), 0);
    // A freshly created schema refuses a leased row with unknown expiry.
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    let error = client
        .batch_execute(&format!(
            "UPDATE {}.jobs SET lease_expires_at=NULL WHERE step='message'",
            h.namespace
        ))
        .await
        .expect_err("refuse a lease without an expiry");
    assert_eq!(
        error.code(),
        Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION)
    );
    assert_eq!(
        error.as_db_error().and_then(|error| error.constraint()),
        Some("jobs_shape")
    );
    // A malformed leased row with unknown expiry is not proven expired.
    h.admit_leases_without_expiry().await;
    h.sql("UPDATE {schema}.jobs SET lease_expires_at=NULL WHERE step='message'")
        .await;
    let error = h
        .store
        .reconcile_owned(
            run,
            "binding-a",
            &operator,
            &attested_reason(CoordinatorReasonCode::ResponseLost, "original-receipt"),
            receipt.as_ref(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "reconcile-refused");
    assert_eq!(*receipt.calls.lock().unwrap(), 0);
    let status = h.store.status_owned(run, &operator).await.unwrap();
    assert_eq!(status.step, "message");
    assert!(status.uncertain && status.restore_review_required);
}

#[tokio::test]
async fn lease_renewal_during_original_receipt_observation_refuses_settlement() {
    for lease_expiry in ["clock_timestamp()+interval '30 minutes'", "NULL"] {
        let (h, run, fake) = restored_leased_mutation().await;
        if lease_expiry == "NULL" {
            h.admit_leases_without_expiry().await;
        }
        h.sql("UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE step='message'").await;
        let operator = actor("operator", true);
        h.store
            .set_restore_hold(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "restore-receipt-race",
                ),
            )
            .await
            .unwrap();
        let receipt = OriginalReceiptObservation::new(&fake, true);
        let observing = {
            let store = h.store.clone();
            let receipt = receipt.clone();
            let operator = operator.clone();
            tokio::spawn(async move {
                store
                    .reconcile_owned(
                        run,
                        "binding-a",
                        &operator,
                        &attested_reason(CoordinatorReasonCode::ResponseLost, "original-receipt"),
                        receipt.as_ref(),
                    )
                    .await
            })
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            receipt.entered.notified(),
        )
        .await
        .unwrap();
        h.sql(&format!(
            "UPDATE {{schema}}.jobs SET lease_expires_at={lease_expiry} WHERE step='message'"
        ))
        .await;
        receipt.release.as_ref().unwrap().add_permits(1);
        let error = observing.await.unwrap().unwrap_err();
        assert_eq!(error.code, "reconcile-raced");
        assert_eq!(*receipt.calls.lock().unwrap(), 1);
        let status = h.store.status_owned(run, &operator).await.unwrap();
        assert_eq!(status.step, "message");
        assert!(status.uncertain && status.restore_review_required);
    }
}

#[tokio::test]
async fn terminal_retention_and_cancellation_share_the_job_then_run_lock_order() {
    let h = harness().await;
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
    for _ in 0..5 {
        worker.tick().await.unwrap();
    }
    assert_eq!(h.store.status(run).await.unwrap().state, "finished");
    let (mut client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    let holder: i32 = client
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let tx = client.transaction().await.unwrap();
    tx.query(
        &format!(
            "SELECT step FROM {}.jobs WHERE run_id=$1 ORDER BY step FOR UPDATE",
            h.namespace
        ),
        &[&run],
    )
    .await
    .unwrap();
    let cutoff = h.retention_cutoff().await;
    let retention = {
        let store = h.store.clone();
        tokio::spawn(async move {
            store
                .retain_terminal(cutoff, 100, &actor("operator", true))
                .await
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let blocked: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted AND $1=ANY(pg_blocking_pids(pid)))", &[&holder]).await.unwrap().get(0);
            if blocked { break; }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }).await.expect("retention waits for the job rows held by cancellation");
    // Cancellation and Dispatch take job locks before changing the run. A
    // concurrent retention must not already hold the run while awaiting jobs.
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        tx.execute(
            &format!(
                "UPDATE {}.runs SET state=state WHERE run_id=$1",
                h.namespace
            ),
            &[&run],
        ),
    )
    .await
    .expect("run remains available to the job-lock owner")
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(retention.await.unwrap().unwrap(), 1);
    assert!(h.store.status(run).await.unwrap().output.is_none());
}
#[tokio::test]
async fn final_original_receipt_settles_restored_work_without_a_new_effect() {
    let h = harness().await;
    let owner = actor("owner", false);
    let operator = actor("operator", true);
    let run = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now() - Duration::seconds(1)),
            &owner,
            "known-command-backup",
            "binding-a",
        )
        .await
        .unwrap();
    let fake = Fake::new(vec![uncertain()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    worker.tick().await.unwrap();
    h.store
        .set_restore_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "restore-known-command",
            ),
        )
        .await
        .unwrap();
    assert!(h
        .store
        .release_restore_hold(
            &operator,
            &attested_reason(CoordinatorReasonCode::DatabaseRestore, "external-fence")
        )
        .await
        .is_err());
    let observed = h
        .store
        .reconcile_owned(
            run,
            "binding-a",
            &operator,
            &attested_reason(
                CoordinatorReasonCode::ResponseLost,
                "original-receipt-observed",
            ),
            &ReceiptObservation,
        )
        .await
        .unwrap();
    assert!(!observed.run.restore_review_required);
    assert!(!observed.run.uncertain);
    h.store
        .release_restore_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "external-fence-and-final-receipt",
            ),
        )
        .await
        .unwrap();
    worker.tick().await.unwrap();
    assert_eq!(
        h.store.status_owned(run, &owner).await.unwrap().state,
        "finished"
    );
    assert_eq!(
        fake.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.operation.is_mutating())
            .count(),
        1
    );
    assert!(h.store.doctor().await.unwrap().admissions_hold);
}

#[tokio::test]
async fn expired_settled_payloads_are_erased_but_live_uncertain_and_restored_work_stays() {
    for guard in [None, Some("uncertain"), Some("pending"), Some("restore")] {
        let h = harness().await;
        let owner = actor("owner", false);
        let original = input(Utc::now() - Duration::seconds(1));
        let run = h
            .store
            .admit_owned(
                &h.definition,
                original.clone(),
                &owner,
                "expired-key",
                "binding-a",
            )
            .await
            .unwrap();
        h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
            .await;
        let fake = Fake::new(vec![]);
        Worker::new(h.store.clone(), fake.clone())
            .tick()
            .await
            .unwrap();
        assert_eq!(
            h.store.status_owned(run, &owner).await.unwrap().state,
            "expired"
        );
        assert!(fake.requests.lock().unwrap().is_empty());
        match guard {
            Some("uncertain") => h.sql("UPDATE {schema}.jobs SET uncertain=true").await,
            Some("pending") => h.sql("UPDATE {schema}.jobs SET state='pending',next_attempt_at=clock_timestamp(),expired_at=NULL").await,
            Some("restore") => {
                h.sql("UPDATE {schema}.runs SET restore_review_required=true")
                    .await
            }
            None => {}
            _ => unreachable!(),
        }
        h.sql("UPDATE {schema}.jobs SET sent='{}'").await;
        let expected = i64::from(guard.is_none());
        assert_eq!(h.store.doctor().await.unwrap().terminal_payloads, expected);
        assert_eq!(
            h.store
                .retain_terminal(h.retention_cutoff().await, 100, &actor("operator", true))
                .await
                .unwrap(),
            expected as u64
        );
        let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        let row = client.query_one(&format!("SELECT snapshot IS NULL AND input IS NULL AND outputs IS NULL AND terminal_output IS NULL,payload_erased_at IS NOT NULL FROM {}.runs WHERE run_id=$1",h.namespace), &[&run]).await.unwrap();
        assert_eq!(row.get::<_, bool>(0), guard.is_none());
        assert_eq!(row.get::<_, bool>(1), guard.is_none());
        let sent = restored_current_job(&h, run).await["sent"].clone();
        assert_eq!(sent.is_null(), guard.is_none());
        if guard.is_none() {
            let inspection = h
                .store
                .inspect_owned(run, "binding-a", &owner)
                .await
                .unwrap();
            assert!(serde_json::to_value(&inspection).unwrap()["recovery"]
                .get("operation")
                .is_none());
            assert_eq!(
                h.store
                    .admit_owned(&h.definition, original, &owner, "expired-key", "binding-a")
                    .await
                    .unwrap(),
                run,
                "erasure keeps the original spent start identity"
            );
            assert_eq!(
                h.store
                    .inspect_owned(run, "binding-a", &owner)
                    .await
                    .unwrap()
                    .recovery
                    .reason,
                Some(RetryBlockReason::PayloadErased)
            );
        }
    }
}

#[tokio::test]
async fn owned_and_operator_flow_policy_is_applied_before_the_list_limit() {
    let h = harness().await;
    let owner = actor("owner", false);
    let original = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now()),
            &owner,
            "allowed",
            "binding-a",
        )
        .await
        .unwrap();
    h.sql("UPDATE {schema}.runs SET admitted_at=clock_timestamp()-interval '1 hour'")
        .await;
    let foreign = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now()),
            &actor("other", false),
            "foreign",
            "binding-a",
        )
        .await
        .unwrap();
    std::fs::write(
        h.project.path().join("workflow.yaml"),
        WORKFLOW.replace("id: synthetic-reminder", "id: another-workflow"),
    )
    .unwrap();
    let another = Definition::load(h.project.path()).unwrap();
    h.store
        .admit_owned(
            &another,
            input(Utc::now()),
            &owner,
            "disallowed",
            "binding-a",
        )
        .await
        .unwrap();
    let flows = vec![h.definition.workflow.id.clone()];
    let owned = h.store.list_owned(1, &owner, &flows).await.unwrap();
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].run_id, original);
    let operator = actor("operator", true);
    let all_owners = h.store.list_owned(1, &operator, &flows).await.unwrap();
    assert_eq!(all_owners.len(), 1);
    assert_eq!(all_owners[0].run_id, foreign);
    assert!(h.store.list_owned(1, &owner, &[]).await.unwrap().is_empty());
    assert!(h
        .store
        .list_owned(1, &operator, &[])
        .await
        .unwrap()
        .is_empty());
    assert!(h
        .store
        .list_owned(1, &operator, &vec!["allowed".into(); 65])
        .await
        .is_err());
}

#[tokio::test]
async fn the_run_list_returns_the_most_recently_admitted_runs_newest_first_up_to_its_limit() {
    let h = harness().await;
    let owner = actor("owner", false);
    let flows = vec![h.definition.workflow.id.clone()];
    // Admission order differs from admission time, so the order proves the key.
    let mut admitted = Vec::new();
    for (key, hours) in [("first", 1), ("second", 3), ("third", 2)] {
        let run = h
            .store
            .admit_owned(&h.definition, input(Utc::now()), &owner, key, "binding-a")
            .await
            .unwrap();
        h.sql(&format!(
            "UPDATE {{schema}}.runs SET admitted_at=clock_timestamp()-interval '{hours} hours' WHERE run_id='{run}'"
        ))
        .await;
        admitted.push(run);
    }
    let listed = |runs: Vec<registry_coordinator::store::RunStatus>| {
        runs.into_iter().map(|run| run.run_id).collect::<Vec<_>>()
    };
    assert_eq!(
        listed(h.store.list_owned(2, &owner, &flows).await.unwrap()),
        [admitted[0], admitted[2]]
    );
    assert_eq!(
        listed(h.store.list_owned(100, &owner, &flows).await.unwrap()),
        [admitted[0], admitted[2], admitted[1]]
    );
    for limit in [0, 101] {
        assert_eq!(
            h.store
                .list_owned(limit, &owner, &flows)
                .await
                .unwrap_err()
                .code,
            "list-limit-invalid"
        );
    }
}

#[tokio::test]
async fn paged_run_listing_finds_old_attention_and_binds_authorization_and_filters() {
    use registry_coordinator::store::{RunListFilter, RunListState};

    let h = harness().await;
    let owner = actor("owner", false);
    let mut flows = vec![h.definition.workflow.id.clone()];
    for index in 0..63 {
        let prefix = format!("authorized-flow-{index:02}-");
        flows.push(format!("{prefix}{}", "x".repeat(64 - prefix.len())));
    }
    assert_eq!(flows.len(), 64);
    assert!(flows.iter().all(|flow| flow.len() <= 64));
    let held = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now()),
            &owner,
            "held-before-new-runs",
            "binding-a",
        )
        .await
        .unwrap();
    h.sql(&format!(
        "UPDATE {{schema}}.runs SET admitted_at=clock_timestamp()-interval '10 days',restore_review_required=true WHERE run_id='{held}'"
    ))
    .await;

    let mut failed = None;
    for index in 0..101 {
        let run = h
            .store
            .admit_owned(
                &h.definition,
                input(Utc::now()),
                &owner,
                &format!("new-{index}"),
                "binding-a",
            )
            .await
            .unwrap();
        if index == 0 {
            failed = Some(run);
        }
    }
    let failed = failed.unwrap();
    h.sql(&format!(
        "UPDATE {{schema}}.jobs SET state='dead-lettered',attempt=1,next_attempt_at=NULL,\
         attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL,delivered_at=NULL,\
         dead_lettered_at=transaction_timestamp(),expired_at=NULL WHERE run_id='{failed}'"
    ))
    .await;

    let first = h
        .store
        .list_owned_page(100, None, RunListFilter::default(), &owner, &flows)
        .await
        .unwrap();
    assert_eq!(first.runs.len(), 100);
    assert!(first.runs.iter().all(|run| run.run_id != held));
    let cursor = first.next_cursor.expect("the older runs continue");
    assert!(cursor.len() <= 4096);

    let admitted_between_pages = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now()),
            &owner,
            "admitted-between-pages",
            "binding-a",
        )
        .await
        .unwrap();
    let second = h
        .store
        .list_owned_page(100, Some(&cursor), RunListFilter::default(), &owner, &flows)
        .await
        .unwrap();
    assert!(second.next_cursor.is_none());
    assert!(second.runs.iter().any(|run| run.run_id == held));
    assert!(second
        .runs
        .iter()
        .all(|run| run.run_id != admitted_between_pages));

    let attention = h
        .store
        .list_owned_page(
            10,
            None,
            RunListFilter {
                attention: Some(true),
                ..RunListFilter::default()
            },
            &owner,
            &flows,
        )
        .await
        .unwrap();
    assert_eq!(
        attention
            .runs
            .iter()
            .map(|run| run.run_id)
            .collect::<std::collections::BTreeSet<_>>(),
        [held, failed].into_iter().collect()
    );
    let held_only = h
        .store
        .list_owned_page(
            10,
            None,
            RunListFilter {
                state: Some(RunListState::Attention),
                ..RunListFilter::default()
            },
            &owner,
            &flows,
        )
        .await
        .unwrap();
    assert_eq!(held_only.runs.len(), 1);
    assert_eq!(held_only.runs[0].run_id, held);

    let mut changed_flows = flows.clone();
    changed_flows[63] = "changed-authorized-flow".to_owned();
    for refused in [
        h.store
            .list_owned_page(
                100,
                Some(&cursor),
                RunListFilter::default(),
                &actor("other", false),
                &flows,
            )
            .await,
        h.store
            .list_owned_page(
                100,
                Some(&cursor),
                RunListFilter::default(),
                &owner,
                &changed_flows,
            )
            .await,
        h.store
            .list_owned_page(
                100,
                Some(&cursor),
                RunListFilter {
                    state: Some(RunListState::Running),
                    ..RunListFilter::default()
                },
                &owner,
                &flows,
            )
            .await,
        h.store
            .list_owned_page(
                100,
                Some(&cursor),
                RunListFilter {
                    attention: Some(true),
                    ..RunListFilter::default()
                },
                &owner,
                &flows,
            )
            .await,
    ] {
        assert_eq!(refused.unwrap_err().code, "request.invalid");
    }
}

fn authored_workflow_value(source: &str) -> Value {
    registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(source.as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value()
}

fn prepared_action_workflow() -> String {
    let mut workflow = authored_workflow_value(WORKFLOW);
    workflow["contracts"] = json!({"applications":{"type":"breg","source":"applications.json"}});
    workflow["operations"]["submit-message"] = json!({"uses":"breg.invoke-action/v1","connection":"messages","action":{"contract":"applications","id":"request-information"}});
    workflow.to_string()
}

async fn invalid_following_wait(prior: &str, body: &str) -> Harness {
    invalid_following_wait_in(harness().await, prior, body)
}

fn invalid_following_wait_in(mut h: Harness, prior: &str, body: &str) -> Harness {
    let mut workflow = authored_workflow_value(WORKFLOW);
    let mut steps = serde_json::Map::new();
    let input_mapping =
        json!({"type":"transform","transform":"record","inputs":{"input":{"type":"input"}}});
    let start = match prior {
        "read" => {
            steps.insert("read".into(),json!({"type":"call","operation":"read-record","input":input_mapping,"next":"later"}));
            "read"
        }
        "choose" => {
            steps.insert("choose".into(),json!({"type":"choose","choose":{"type":"transform","transform":"choose-input","inputs":{"input":{"type":"input"}}},"cases":{"yes":"later"}}));
            "choose"
        }
        "wait" => {
            steps.insert("wait".into(),json!({"type":"wait-until","waitUntil":{"type":"transform","transform":"timer","inputs":{"input":{"type":"input"}}},"next":"later"}));
            "wait"
        }
        "message" => {
            steps.insert("read".into(),json!({"type":"call","operation":"read-record","input":input_mapping,"next":"message"}));
            steps.insert("message".into(),json!({"type":"call","operation":"submit-message","input":{"type":"transform","transform":"message","inputs":{"record":{"type":"step","step":"read"}}},"next":"later"}));
            "read"
        }
        _ => panic!("unknown test prior step"),
    };
    steps.insert("later".into(),json!({"type":"wait-until","waitUntil":{"type":"transform","transform":"broken-wait","inputs":{"input":{"type":"input"}}},"next":"future-read"}));
    steps.insert(
        "future-read".into(),
        json!({"type":"call","operation":"read-record","input":input_mapping,"next":"done"}),
    );
    steps.insert("done".into(), json!({"type":"finish","outcome":"done"}));
    workflow["workflow"] = json!({"input":{"type":"object"},"deadlineSeconds":3600,"start":start,"steps":steps,"outcomes":{"done":{"type":"null"}}});
    workflow["transforms"]["choose-input"] = json!({"runtime":"rhai","source":"functions.rhai","entrypoint":"choose_input","inputs":{"input":{"type":"object"}},"output":{"type":"string","enum":["yes"]}});
    workflow["transforms"]["broken-wait"] = json!({"runtime":"rhai","source":"functions.rhai","entrypoint":"broken_wait","inputs":{"input":{"type":"object"}},"output":{}});
    std::fs::write(h.project.path().join("workflow.yaml"), workflow.to_string()).unwrap();
    std::fs::write(h.project.path().join("functions.rhai"),format!("{FUNCTIONS}\nfn choose_input(args) {{ \"yes\" }}\nfn broken_wait(args) {{let input=args.input; {body}}}")).unwrap();
    h.definition = Definition::load(h.project.path()).unwrap();
    h
}

impl Harness {
    async fn output_values(&self, run: Uuid) -> std::collections::BTreeMap<String, Value> {
        use base64::Engine as _;
        use registry_platform_crypto::sealed_value::{open, Context};
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        let row = client
            .query_one(
                &format!(
                    "SELECT outputs FROM {}.runs WHERE run_id=$1",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .unwrap();
        let sealed: Value = row.get(0);
        let envelope = base64::engine::general_purpose::STANDARD
            .decode(sealed["sealedCoordinatorV1"].as_str().unwrap())
            .unwrap();
        let id = run.to_string();
        let bytes = open(
            &[0x11; 32],
            &Context {
                domain: "registry-coordinator/state/v1",
                scope: &[&self.namespace, &id, "outputs", ""],
                key_version: 1,
            },
            &envelope,
        )
        .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
}

async fn assert_settled_mapping_failure(h: &Harness, run: Uuid, step: &str) {
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(inspection.run.state, "failed");
    assert_eq!(inspection.run.step, step);
    assert_eq!(
        inspection.run.failure_code.as_deref(),
        Some("mapping-invalid")
    );
    assert!(!inspection.run.uncertain);
    assert!(!inspection.recovery.retry_allowed);
    assert!(matches!(
        inspection.recovery.reason,
        Some(
            RetryBlockReason::NotRecoverable
                | RetryBlockReason::DeadlineReached
                | RetryBlockReason::RestoreHold
        )
    ));
    assert_eq!(
        inspection
            .steps
            .iter()
            .find(|row| row.step == step)
            .unwrap()
            .state,
        "delivered"
    );
    assert!(!inspection
        .steps
        .iter()
        .any(|row| row.step == "later" || row.step == "future-read"));
    assert!(h.store.retry_same(run, "binding-a").await.is_err());
    assert_eq!(h.store.doctor().await.unwrap().terminal_payloads, 1);
}

#[tokio::test]
async fn known_step_success_commits_when_following_wait_mapping_is_invalid() {
    for prior in ["read", "choose", "wait", "message"] {
        for body in [
            "throw \"synthetic mapping failure\"",
            "let n = 0; loop { n += 1; }",
            "42",
            "\"not-a-timestamp\"",
        ] {
            let h = invalid_following_wait(prior, body).await;
            let run = h.admit().await;
            let fake = Fake::new(vec![]);
            let worker = Worker::new(h.store.clone(), fake.clone());
            assert!(worker.tick().await.unwrap());
            if prior == "message" {
                assert!(worker.tick().await.unwrap());
            }
            assert_settled_mapping_failure(&h, run, prior).await;
            assert!(
                !worker.tick().await.unwrap(),
                "terminal mapping failure has no next job"
            );
            if prior == "read" || prior == "message" {
                let output = h.output_values(run).await;
                assert!(output.contains_key("read"));
                if prior == "message" {
                    assert_eq!(
                        output["message"]["id"],
                        "00000000-0000-4000-8000-000000000101"
                    );
                }
            }
            assert_eq!(
                fake.requests
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|r| r.operation.is_mutating())
                    .count(),
                usize::from(prior == "message")
            );
            let operator = actor("operator", true);
            let cancelled = h
                .store
                .cancel_owned(
                    run,
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::RequestWithdrawn,
                        "already-terminal-workflow",
                    ),
                )
                .await
                .unwrap();
            assert_eq!(cancelled.state, "failed");
            assert_eq!(cancelled.failure_code.as_deref(), Some("mapping-invalid"));
            h.store
                .set_restore_hold(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "review-known-effect-failure",
                    ),
                )
                .await
                .unwrap();
            assert!(h
                .store
                .release_restore_hold(
                    &operator,
                    &attested_reason(CoordinatorReasonCode::DatabaseRestore, "not-yet-attested")
                )
                .await
                .is_err());
            h.store
                .complete_execution_recovery(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "complete-history-fenced",
                    ),
                    true,
                    true,
                )
                .await
                .unwrap();
            h.store
                .release_restore_hold(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "complete-history-fenced",
                    ),
                )
                .await
                .unwrap();
            assert_eq!(
                h.store
                    .retain_terminal(h.retention_cutoff().await, 100, &operator)
                    .await
                    .unwrap(),
                1
            );
            assert_eq!(h.store.doctor().await.unwrap().terminal_payloads, 0);
            assert_eq!(
                h.store
                    .inspect(run, "binding-a")
                    .await
                    .unwrap()
                    .recovery
                    .reason,
                Some(RetryBlockReason::PayloadErased)
            );
        }
    }
}

#[tokio::test]
async fn original_receipt_commits_known_effect_despite_invalid_following_wait() {
    let h = invalid_following_wait("message", "\"not-a-timestamp\"").await;
    let run = h.admit().await;
    let fake = Fake::new(vec![uncertain()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    assert!(worker.tick().await.unwrap());
    assert!(
        h.store
            .inspect(run, "binding-a")
            .await
            .unwrap()
            .run
            .uncertain
    );
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    let operator = actor("operator", true);
    h.store
        .set_restore_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "restore-original-effect",
            ),
        )
        .await
        .unwrap();
    let receipt = OriginalReceiptObservation::new(&fake, false);
    h.store
        .reconcile_owned(
            run,
            "binding-a",
            &operator,
            &attested_reason(CoordinatorReasonCode::ResponseLost, "original-receipt"),
            receipt.as_ref(),
        )
        .await
        .unwrap();
    assert_settled_mapping_failure(&h, run, "message").await;
    assert_eq!(*receipt.calls.lock().unwrap(), 1);
    assert_eq!(
        fake.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.operation.is_mutating())
            .count(),
        1
    );
    assert_eq!(
        h.output_values(run).await["message"]["id"],
        "00000000-0000-4000-8000-000000000101"
    );
    assert!(
        !h.store
            .inspect(run, "binding-a")
            .await
            .unwrap()
            .run
            .restore_review_required
    );
    assert!(!worker.tick().await.unwrap());
    h.store
        .release_restore_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "original-receipt-verified",
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        h.store
            .retain_terminal(h.retention_cutoff().await, 100, &operator)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn failed_dead_letter_remains_recoverable_and_ineligible_for_retention() {
    let h = invalid_following_wait("message", "42").await;
    let run = h.admit().await;
    let fake = Fake::new(vec![CallOutcome::Refused {
        code: "synthetic-refusal".into(),
    }]);
    let worker = Worker::new(h.store.clone(), fake);
    worker.tick().await.unwrap();
    worker.tick().await.unwrap();
    let operator = actor("operator", true);
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(inspection.run.state, "failed");
    assert_eq!(
        inspection
            .steps
            .iter()
            .find(|row| row.step == "message")
            .unwrap()
            .state,
        "dead-lettered"
    );
    assert!(inspection.recovery.retry_allowed);
    assert_eq!(h.store.doctor().await.unwrap().terminal_payloads, 0);
    assert_eq!(
        h.store
            .retain_terminal(h.retention_cutoff().await, 100, &operator)
            .await
            .unwrap(),
        0
    );
    h.store
        .set_restore_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "recover-refused-command",
            ),
        )
        .await
        .unwrap();
    h.store
        .complete_execution_recovery(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "complete-history-fenced",
            ),
            true,
            true,
        )
        .await
        .unwrap();
    h.store
        .release_restore_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "complete-history-fenced",
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        h.store
            .retain_terminal(h.retention_cutoff().await, 100, &operator)
            .await
            .unwrap(),
        0
    );
    h.store.retry_same(run, "binding-a").await.unwrap();
}

#[tokio::test]
async fn cancelled_original_receipt_does_not_evaluate_invalid_following_wait() {
    let h = invalid_following_wait("message", "throw \"synthetic failure\"").await;
    let run = h.admit().await;
    let fake = Fake::new(vec![uncertain()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    worker.tick().await.unwrap();
    worker.tick().await.unwrap();
    let operator = actor("operator", true);
    h.store
        .cancel_owned(
            run,
            &operator,
            &attested_reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "withdraw-future-progression",
            ),
        )
        .await
        .unwrap();
    let receipt = OriginalReceiptObservation::new(&fake, false);
    let inspection = h
        .store
        .reconcile_owned(
            run,
            "binding-a",
            &operator,
            &attested_reason(CoordinatorReasonCode::ResponseLost, "original-receipt"),
            receipt.as_ref(),
        )
        .await
        .unwrap();
    assert_eq!(inspection.run.state, "cancelled-after-effect");
    assert_eq!(sample(&h.store, &finished("cancelled-after-effect")), 1);
    assert_eq!(
        sample(&h.store, &finished("cancelled")),
        0,
        "a cancellation held for review has not finished"
    );
    assert_eq!(inspection.run.step, "message");
    assert!(inspection.run.failure_code.is_none());
    assert!(!inspection.run.uncertain);
    assert_eq!(
        inspection
            .steps
            .iter()
            .find(|s| s.step == "message")
            .unwrap()
            .state,
        "delivered"
    );
    assert_eq!(
        h.output_values(run).await["message"]["id"],
        "00000000-0000-4000-8000-000000000101"
    );
    assert!(!worker.tick().await.unwrap());
    assert_eq!(
        fake.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.operation.is_mutating())
            .count(),
        1
    );
}

// Model a restored worker interrupted after claiming, before its pure mapping
// or read command is frozen. No product effect or receipt is fabricated.
async fn safe_restored_lease(kind: &str) -> (Harness, Uuid) {
    let mut h =
        invalid_following_wait(if kind == "finish" { "choose" } else { kind }, "input.at").await;
    if kind == "finish" {
        let path = h.project.path().join("workflow.yaml");
        let mut document: Value = registry_coordinator::authoring::parse_project(
            &path,
            std::fs::read_to_string(&path).unwrap(),
        )
        .unwrap()
        .1
        .to_json_value();
        document["workflow"]["start"] = json!("done");
        document["workflow"]["steps"] = json!({"done":{"type":"finish","outcome":"done"}});
        std::fs::write(&path, serde_norway::to_string(&document).unwrap()).unwrap();
        h.definition = Definition::load(h.project.path()).unwrap();
    }
    let run = h.admit().await;
    h.sql("UPDATE {schema}.jobs SET state='leased',attempt=1,next_attempt_at=NULL,attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second',lease_token=gen_random_uuid() WHERE state='pending'").await;
    (h, run)
}

#[tokio::test]
async fn attested_expired_safe_leases_settle_without_dispatch_and_keep_original_identity() {
    for kind in ["read", "wait", "choose", "finish"] {
        let (h, run) = safe_restored_lease(kind).await;
        let operator = actor("operator", true);
        h.store
            .set_restore_hold(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "restored-safe-lease",
                ),
            )
            .await
            .unwrap();
        for (history, fenced) in [(false, true), (true, false)] {
            assert_eq!(
                h.store
                    .complete_execution_recovery(
                        &operator,
                        &attested_reason(
                            CoordinatorReasonCode::DatabaseRestore,
                            "incomplete-review"
                        ),
                        history,
                        fenced
                    )
                    .await
                    .unwrap_err()
                    .code,
                "restore-review-required"
            );
            assert_eq!(
                h.store
                    .inspect(run, "binding-a")
                    .await
                    .unwrap()
                    .steps
                    .last()
                    .unwrap()
                    .state,
                "leased"
            );
        }
        assert_eq!(sample(&h.store, &finished("failed")), 0);
        let before = restored_lease_identity(&h, run).await;
        h.store
            .complete_execution_recovery(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "complete-history-fenced",
                ),
                true,
                true,
            )
            .await
            .unwrap();
        assert_eq!(sample(&h.store, &finished("failed")), 1, "{kind}");
        h.store
            .release_restore_hold(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "complete-history-fenced",
                ),
            )
            .await
            .unwrap();
        let inspection = h.store.inspect(run, "binding-a").await.unwrap();
        assert_eq!(
            inspection.steps.last().unwrap().state,
            "dead-lettered",
            "{kind}"
        );
        assert_eq!(
            inspection.run.failure_code.as_deref(),
            Some("restore-safe-lease-expired")
        );
        assert_eq!(restored_lease_identity(&h, run).await, before);
        assert!(inspection.recovery.retry_allowed);
        h.store.retry_same(run, "binding-a").await.unwrap();
        assert_eq!(
            h.store
                .inspect(run, "binding-a")
                .await
                .unwrap()
                .steps
                .last()
                .unwrap()
                .state,
            "pending"
        );
    }
}

async fn restored_lease_identity(h: &Harness, run: Uuid) -> Value {
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    let row = client.query_one(&format!("SELECT jsonb_build_object('generation',j.generation,'attempt',j.attempt,'command',j.command,'startIdentity',r.start_identity,'deadline',r.deadline_at,'inputDigest',r.input_digest,'snapshot',r.snapshot,'input',r.input,'outputs',r.outputs) FROM {0}.jobs j JOIN {0}.runs r ON r.run_id=j.run_id AND r.step=j.step WHERE r.run_id=$1", h.namespace), &[&run]).await.unwrap();
    row.get(0)
}

async fn restored_current_job(h: &Harness, run: Uuid) -> Value {
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    client.query_one(&format!("SELECT to_jsonb(j) FROM {0}.jobs j JOIN {0}.runs r ON r.run_id=j.run_id AND r.step=j.step WHERE r.run_id=$1", h.namespace), &[&run]).await.unwrap().get(0)
}

#[tokio::test]
async fn control_lock_timeout_reschedules_the_prepared_read_without_losing_its_command() {
    let h = invalid_following_wait("read", "input.at").await;
    let run = h.admit().await;
    // Only the worker connection has this bound. The ordinary control SELECT
    // passes, while before_io's FOR SHARE waits for this fixture's row lock.
    let mut worker_url = url::Url::parse(&h.url).unwrap();
    worker_url
        .query_pairs_mut()
        .append_pair("options", "-clock_timeout=250ms");
    let store = Arc::new(
        Store::connect(worker_url.as_str(), &h.namespace)
            .await
            .unwrap(),
    );
    let fake = Fake::new(vec![]);
    let worker = Worker::new(store, fake.clone());
    let (mut blocker, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    let tx = blocker.transaction().await.unwrap();
    tx.query_one(
        &format!("SELECT id FROM {}.control WHERE id FOR UPDATE", h.namespace),
        &[],
    )
    .await
    .unwrap();
    let result = worker.tick().await;
    tx.rollback().await.unwrap();
    let job = restored_current_job(&h, run).await;
    assert!(
        result.is_err(),
        "a live control-check timeout must be unavailable, not permanent: state={}, failure={}",
        job["state"],
        job["failure_code"]
    );
    assert_eq!(result.unwrap_err().code, "worker-unavailable");
    assert_eq!(job["state"], "leased");
    assert_eq!(job["uncertain"], false);
    assert!(!job["command"].is_null());
    assert!(fake.requests.lock().unwrap().is_empty());
    assert!(h.store.status(run).await.unwrap().deadline_at > Utc::now());
    let identity = restored_lease_identity(&h, run).await;

    // Dispatch retains the lease on transport error. The pinned read-again
    // operation reaps the lapse to the ordinary retry schedule without
    // claiming or sending in the recovery tick.
    h.sql("UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'").await;
    assert!(!worker.tick().await.unwrap());
    assert_eq!(restored_current_job(&h, run).await["state"], "pending");
    assert_eq!(restored_lease_identity(&h, run).await, identity);
    assert!(fake.requests.lock().unwrap().is_empty());
    let operator = actor("operator", true);
    h.store
        .set_restore_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "control-check-outage",
            ),
        )
        .await
        .unwrap();
    h.store
        .complete_execution_recovery(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "complete-history-fenced",
            ),
            true,
            true,
        )
        .await
        .unwrap();
    h.store
        .release_restore_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "complete-history-fenced",
            ),
        )
        .await
        .unwrap();
    let retry = restored_current_job(&h, run).await;
    assert_eq!(retry["state"], "pending");
    assert_eq!(retry["command"], job["command"]);
    assert_eq!(restored_lease_identity(&h, run).await, identity);
    assert!(fake.requests.lock().unwrap().is_empty());
    h.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE state='pending'").await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(fake.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn pre_io_control_refusals_and_deadlines_still_prevent_mutation_intent() {
    for guard in ["restore-hold", "activation-changed", "deadline"] {
        let h = invalid_following_wait("message", "input.at").await;
        let run = h.admit().await;
        let fake = Fake::new(vec![]);
        assert!(Worker::new(h.store.clone(), fake.clone())
            .tick()
            .await
            .unwrap());
        fake.requests.lock().unwrap().clear();
        let change = match guard {
            "restore-hold" => "UPDATE {schema}.control SET restore_hold=true WHERE id;",
            "activation-changed" => {
                h.sql("UPDATE {schema}.control SET active_flows_digest='original-flows' WHERE id")
                    .await;
                "UPDATE {schema}.control SET active_flows_digest='changed-flows' WHERE id;"
            }
            "deadline" => "UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second' WHERE run_id=NEW.run_id;",
            _ => unreachable!(),
        };
        // Change the actual control/deadline after command freezing and before
        // before_io. Claim and preparation remain real Worker transactions.
        h.sql(&format!("CREATE FUNCTION {{schema}}.change_after_prepare() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN {change} RETURN NEW; END $$; CREATE TRIGGER change_after_prepare AFTER UPDATE OF command ON {{schema}}.jobs FOR EACH ROW WHEN (OLD.command IS NULL AND NEW.command IS NOT NULL) EXECUTE FUNCTION {{schema}}.change_after_prepare();")).await;
        let store = if guard == "activation-changed" {
            Arc::new(
                (*h.store)
                    .clone()
                    .with_workflows_digest("original-flows".into()),
            )
        } else {
            h.store.clone()
        };
        let result = Worker::new(store, fake.clone()).tick().await;
        if guard == "deadline" {
            assert!(result.unwrap());
        } else {
            // Neither says anything about the step, so nothing is recorded.
            assert_eq!(result.unwrap_err().code, "worker-unavailable");
        }
        let job = restored_current_job(&h, run).await;
        assert_eq!(job["uncertain"], false, "{guard}");
        assert!(!job["command"].is_null(), "{guard}");
        assert!(fake.requests.lock().unwrap().is_empty(), "{guard}");
        if guard != "deadline" {
            assert!(h.store.status(run).await.unwrap().deadline_at > Utc::now());
        }
    }
}

/// Makes a command ready before its mark, as the product clients do, and counts
/// what is sent after it.
struct ReadyFirst {
    url: String,
    /// What changes in the database while the command is made ready.
    change: String,
    /// How long a call may take.
    time: std::time::Duration,
    /// Who signs in for the command.
    caller: Mutex<Option<[u8; 32]>>,
    /// Why the next command cannot be made ready.
    not_ready: Mutex<Option<CallOutcome>>,
    /// The change of the register that the call goes on over.
    over: Option<RegisterChange>,
    made_ready: std::sync::atomic::AtomicUsize,
    sent: std::sync::atomic::AtomicUsize,
    outcomes: Mutex<VecDeque<CallOutcome>>,
}

impl ReadyFirst {
    fn new(h: &Harness, outcomes: Vec<CallOutcome>) -> Self {
        Self {
            url: h.url.clone(),
            change: String::new(),
            time: std::time::Duration::from_secs(2),
            caller: Mutex::new(None),
            not_ready: Mutex::new(None),
            over: None,
            made_ready: 0.into(),
            sent: 0.into(),
            outcomes: Mutex::new(outcomes.into()),
        }
    }

    fn sent(&self) -> usize {
        self.sent.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait]
impl AdapterSet for ReadyFirst {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn ready_call<'a>(
        &'a self,
        request: &'a CallRequest,
        _: Option<&'a [u8]>,
        _: bool,
        _: AttemptCaller<'a>,
    ) -> Result<ReadyCall<'a>, CallOutcome> {
        self.made_ready
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        client.batch_execute(&self.change).await.unwrap();
        if let Some(outcome) = self.not_ready.lock().unwrap().take() {
            return Err(outcome);
        }
        Ok(
            ReadyCall::new(request.operation, self.time, self.call(request))
                .signed_in_as(*self.caller.lock().unwrap())
                .over(self.over.clone()),
        )
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        assert_eq!(request.operation, Operation::SubmitMessage);
        self.sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let answer = self.outcomes.lock().unwrap().pop_front();
        answer.expect("one outcome for each send")
    }
}

/// A run whose next step sends a message.
async fn before_a_message() -> (Harness, Uuid) {
    before_a_message_in(harness().await).await
}

async fn before_a_message_in(h: Harness) -> (Harness, Uuid) {
    let h = invalid_following_wait_in(h, "message", "input.at");
    let run = h.admit().await;
    let reader = Worker::new(h.store.clone(), Fake::new(vec![]));
    assert!(reader.tick().await.unwrap());
    (h, run)
}

/// What the history tells about the calls of the message, oldest first.
async fn calls_of_the_message(h: &Harness, run: Uuid) -> Vec<String> {
    let mut told = story::story(&h.store, run).await;
    told.retain(|line| {
        line.starts_with("call-") && line.split_whitespace().nth(1) == Some("message")
    });
    told
}

const DUE_AGAIN: &str = "UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE state='pending'";
const LAPSED: &str = "UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'";
/// The commit of the mark takes longer than a ready call stays good.
const SLOW_MARK: &str = "CREATE FUNCTION {schema}.slow_mark() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(1.2); RETURN NEW; END $$; CREATE TRIGGER slow_mark BEFORE UPDATE OF uncertain ON {schema}.jobs FOR EACH ROW WHEN (NEW.uncertain AND NEW.state='leased') EXECUTE FUNCTION {schema}.slow_mark();";

/// The longer the sign-in, the more can change in it. The mark still sees it,
/// and then nothing goes out.
#[tokio::test]
async fn a_change_between_the_sign_in_and_the_mark_stops_the_send() {
    for (name, change) in [
        ("cancel", "UPDATE {schema}.runs SET cancel_requested=true"),
        (
            "restore hold",
            "UPDATE {schema}.control SET restore_hold=true WHERE id",
        ),
        (
            "restore review",
            "UPDATE {schema}.runs SET restore_review_required=true",
        ),
        (
            "limit of the case",
            "UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'",
        ),
        ("lost lease", LAPSED),
    ] {
        let (h, run) = before_a_message().await;
        let adapters = Arc::new(ReadyFirst {
            change: change.replace("{schema}", &h.namespace),
            ..ReadyFirst::new(&h, vec![])
        });
        // The result of the pass differs, since a lost lease saves nothing.
        // What counts is the row and what went out.
        let _ = Worker::new(h.store.clone(), adapters.clone()).tick().await;
        let made_ready = adapters
            .made_ready
            .load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(made_ready, 1, "{name}");
        assert_eq!(adapters.sent(), 0, "{name}");
        let job = restored_current_job(&h, run).await;
        assert_eq!(job["uncertain"], false, "{name}");
    }
}

/// The entry of the register change stands in the journal, and then the mark is
/// refused. Nothing goes out, and an earlier doubt stays as it was.
#[tokio::test]
async fn a_mark_refused_after_the_journal_entry_sends_nothing_and_keeps_the_doubt() {
    for (name, change) in [
        ("cancel", "UPDATE {schema}.runs SET cancel_requested=true"),
        ("lost lease", LAPSED),
    ] {
        let mut h = harness().await;
        let capture = RetentionAuditCapture::default();
        h.store = Arc::new(open_audited_store(&h, capture.clone()).await);
        let (h, run) = before_a_message_in(h).await;
        let first = Arc::new(ReadyFirst::new(
            &h,
            vec![CallOutcome::UncertainRetryable {
                code: "transport-uncertain".into(),
                retry_after: None,
            }],
        ));
        assert!(Worker::new(h.store.clone(), first.clone())
            .tick()
            .await
            .unwrap());
        assert_eq!(first.sent(), 1, "{name}");
        let doubted = restored_current_job(&h, run).await;
        assert_eq!(doubted["uncertain"], true, "{name}");

        h.sql(DUE_AGAIN).await;
        let refused = Arc::new(ReadyFirst {
            change: change.replace("{schema}", &h.namespace),
            over: Some(register_change()),
            ..ReadyFirst::new(&h, vec![])
        });
        // A lost lease saves nothing, so the result of the pass differs.
        let _ = Worker::new(h.store.clone(), refused.clone()).tick().await;
        let entries = capture
            .entries()
            .into_iter()
            .filter(|entry| entry.record["action"] == "register-change")
            .count();
        assert_eq!(entries, 1, "{name}");
        assert_eq!(refused.sent(), 0, "{name}");
        let job = restored_current_job(&h, run).await;
        assert_eq!(job["uncertain"], true, "{name}");
        assert_eq!(job["sent"], doubted["sent"], "{name}");
    }
}

/// What was checked before a slow mark is old. The call is not sent, the doubt
/// of this attempt is taken back, and the next attempt sends.
#[tokio::test]
async fn a_slow_mark_sends_nothing_and_leaves_no_doubt() {
    let (h, run) = before_a_message().await;
    h.sql(SLOW_MARK).await;
    let adapters = Arc::new(ReadyFirst::new(&h, vec![uncertain()]));
    let worker = Worker::new(h.store.clone(), adapters.clone());
    assert!(worker.tick().await.unwrap());
    let job = restored_current_job(&h, run).await;
    assert_eq!(job["state"], "pending");
    assert_eq!(job["uncertain"], false);
    assert_eq!(job["failure_code"], "attempt-timeout");
    assert_eq!(job["sent"], Value::Null, "the day begins with a send");
    assert_eq!(adapters.sent(), 0);
    let not_sent = [
        "call-sent message",
        "call-not-sent message (attempt-timeout)",
    ];
    assert_eq!(calls_of_the_message(&h, run).await, not_sent);

    h.sql("DROP TRIGGER slow_mark ON {schema}.jobs").await;
    h.sql(DUE_AGAIN).await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 1);
    let told = calls_of_the_message(&h, run).await;
    assert_eq!(told[..2], not_sent);
    assert_eq!(told[2], "call-sent message");
    assert!(told[3].starts_with("call-uncertain message"), "{told:?}");
    assert_eq!(told.len(), 4);
}

/// An earlier attempt may have arrived. Neither a slow mark nor a service that
/// cannot be reached says anything about that attempt.
#[tokio::test]
async fn an_attempt_that_sends_nothing_keeps_the_doubt_of_an_earlier_one() {
    for slow in [true, false] {
        let (h, run) = before_a_message().await;
        let adapters = Arc::new(ReadyFirst::new(
            &h,
            vec![
                CallOutcome::UncertainRetryable {
                    code: "transport-uncertain".into(),
                    retry_after: None,
                },
                CallOutcome::Retryable {
                    code: "external-unavailable".into(),
                    retry_after: None,
                },
            ],
        ));
        let worker = Worker::new(h.store.clone(), adapters.clone());
        assert!(worker.tick().await.unwrap());
        let job = restored_current_job(&h, run).await;
        assert_eq!(
            (&job["state"], &job["uncertain"]),
            (&json!("pending"), &json!(true))
        );
        if slow {
            h.sql(SLOW_MARK).await;
        }
        h.sql(DUE_AGAIN).await;
        assert!(worker.tick().await.unwrap());
        assert_eq!(adapters.sent(), if slow { 1 } else { 2 });
        assert_eq!(restored_current_job(&h, run).await["uncertain"], true);
        // The first attempt did send, so nothing says that the call was not.
        let told = calls_of_the_message(&h, run).await;
        assert_eq!(told[0], "call-sent message");
        assert!(told[1].starts_with("call-uncertain message"), "{told:?}");
        assert_eq!(told.len(), 2);
        let status = h.store.status(run).await.unwrap();
        assert_eq!(status.state, "attention");
        assert!(status.uncertain);
    }

    // After `retry-same` the attempts count from one again. The first call may
    // still have arrived.
    let (h, run) = before_a_message().await;
    let adapters = Arc::new(ReadyFirst::new(&h, vec![uncertain()]));
    let worker = Worker::new(h.store.clone(), adapters.clone());
    assert!(worker.tick().await.unwrap());
    h.store.retry_same(run, "binding-a").await.unwrap();
    h.sql(SLOW_MARK).await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 1);
    let told = calls_of_the_message(&h, run).await;
    assert!(
        !told.iter().any(|line| line.starts_with("call-not-sent")),
        "{told:?}"
    );
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "attention");
    assert!(status.uncertain);
}

/// The doubt is taken back with the end of the attempt or not at all.
#[tokio::test]
async fn a_slow_mark_stays_in_doubt_when_its_end_cannot_be_saved() {
    let (h, run) = before_a_message().await;
    h.sql(SLOW_MARK).await;
    h.sql("CREATE FUNCTION {schema}.no_end() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic'; END $$; CREATE TRIGGER no_end BEFORE UPDATE OF uncertain ON {schema}.jobs FOR EACH ROW WHEN (OLD.uncertain AND NOT NEW.uncertain) EXECUTE FUNCTION {schema}.no_end();").await;
    let adapters = Arc::new(ReadyFirst::new(&h, vec![]));
    let worker = Worker::new(h.store.clone(), adapters.clone());
    assert!(worker.tick().await.is_err());
    let job = restored_current_job(&h, run).await;
    assert_eq!(
        (&job["state"], &job["uncertain"]),
        (&json!("leased"), &json!(true))
    );
    h.sql(LAPSED).await;
    assert!(!worker.tick().await.unwrap());
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "attention");
    assert!(status.uncertain);
    assert_eq!(adapters.sent(), 0);
}

/// A call goes out only while its whole time fits into the attempt.
#[tokio::test]
async fn an_attempt_without_time_for_its_call_is_due_again_and_not_marked() {
    let (h, run) = before_a_message().await;
    let adapters = Arc::new(ReadyFirst {
        time: std::time::Duration::from_millis(9_500),
        ..ReadyFirst::new(&h, vec![])
    });
    h.sql("CREATE FUNCTION {schema}.no_mark() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic'; END $$; CREATE TRIGGER no_mark BEFORE UPDATE OF uncertain ON {schema}.jobs FOR EACH ROW WHEN (NEW.uncertain) EXECUTE FUNCTION {schema}.no_mark();").await;
    let worker = Worker::new(h.store.clone(), adapters.clone());
    assert!(worker.tick().await.unwrap());
    let job = restored_current_job(&h, run).await;
    assert_eq!(job["state"], "pending");
    assert_eq!(job["uncertain"], false);
    assert_eq!(job["failure_code"], "attempt-timeout");
    assert_eq!(adapters.sent(), 0);
}

struct PausedRecoveryRead {
    entered: Notify,
    release: Semaphore,
    requests: Mutex<Vec<CallRequest>>,
}
#[async_trait]
impl AdapterSet for PausedRecoveryRead {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }
    async fn call(&self, request: &CallRequest) -> CallOutcome {
        assert!(request.operation.is_read());
        self.requests.lock().unwrap().push(request.clone());
        self.entered.notify_one();
        self.release.acquire().await.unwrap().forget();
        CallOutcome::Success(record(false, "synthetic-read-only@example.invalid"))
    }
}

#[tokio::test]
async fn restore_hold_blocks_rescheduled_read_until_release_and_fences_paused_completion() {
    for already_reaped in [false, true] {
        let h = invalid_following_wait("read", "input.at").await;
        let run = h.admit().await;
        let fake = Arc::new(PausedRecoveryRead {
            entered: Notify::new(),
            release: Semaphore::new(0),
            requests: Mutex::new(vec![]),
        });
        let worker = Arc::new(Worker::new(h.store.clone(), fake.clone()));
        let sending = tokio::spawn({
            let worker = worker.clone();
            async move { worker.tick().await }
        });
        fake.entered.notified().await;
        h.sql("UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'").await;
        let identity = restored_lease_identity(&h, run).await;
        if already_reaped {
            assert!(
                !worker.tick().await.unwrap(),
                "actual Dispatch lapse reaps without a new claim"
            );
            assert_eq!(
                h.store
                    .inspect(run, "binding-a")
                    .await
                    .unwrap()
                    .steps
                    .last()
                    .unwrap()
                    .state,
                "pending"
            );
            assert!(!h.store.status(run).await.unwrap().uncertain);
        }
        let operator = actor("operator", true);
        h.store
            .set_restore_hold(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "paused-prior-worker",
                ),
            )
            .await
            .unwrap();
        for _ in 0..2 {
            assert!(
                !worker.tick().await.unwrap(),
                "restore hold may reap a lapsed read but must not dispatch its retry"
            );
            assert_eq!(restored_current_job(&h, run).await["state"], "pending");
            assert_eq!(restored_lease_identity(&h, run).await, identity);
            assert_eq!(fake.requests.lock().unwrap().len(), 1);
        }
        h.store
            .complete_execution_recovery(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "complete-history-fenced",
                ),
                true,
                true,
            )
            .await
            .unwrap();
        assert_eq!(restored_current_job(&h, run).await["state"], "pending");
        assert!(
            !worker.tick().await.unwrap(),
            "complete recovery preserves the prepared retry without bypassing restore hold"
        );
        fake.release.add_permits(1);
        assert!(
            sending.await.unwrap().is_err(),
            "the old generation/token cannot complete"
        );
        assert_eq!(restored_lease_identity(&h, run).await, identity);
        assert_eq!(h.store.status(run).await.unwrap().step, "read");
        assert_eq!(fake.requests.lock().unwrap().len(), 1);
        assert!(h.output_values(run).await.is_empty());
        h.store
            .release_restore_hold(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "complete-history-fenced",
                ),
            )
            .await
            .unwrap();
        h.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE state='pending'").await;
        fake.release.add_permits(1);
        assert!(worker.tick().await.unwrap());
        assert_eq!(fake.requests.lock().unwrap().len(), 2);
    }
}

// Fault the real Worker at one durable boundary, never the adapter. A
// command-freeze fault proves pre-I/O; an intent fault leaves a prepared command
// which must remain protected even though uncertainty was not committed.
async fn interrupted_mutation(kind: &str, prepared: bool) -> (Harness, Uuid, Arc<Fake>) {
    let mut h = invalid_following_wait("message", "input.at").await;
    let path = h.project.path().join("workflow.yaml");
    let mut document: Value = registry_coordinator::authoring::parse_project(
        &path,
        std::fs::read_to_string(&path).unwrap(),
    )
    .unwrap()
    .1
    .to_json_value();
    document["workflow"]["start"] = json!("message");
    document["workflow"]["steps"]
        .as_object_mut()
        .unwrap()
        .remove("read");
    document["workflow"]["steps"]["message"]["input"] = json!({"type":"transform","transform":"pre-io-command","inputs":{"input":{"type":"input"}}});
    document["transforms"]["pre-io-command"] = json!({"runtime":"rhai","source":"functions.rhai","entrypoint":"pre_io_command","inputs":{"input":{"type":"object"}},"output":{"operationInput":"submit-message"}});
    if kind == "appointment" {
        document["operations"]["submit-message"]["uses"] =
            json!("scheduling.create-appointment/v1");
    }
    std::fs::write(&path, serde_norway::to_string(&document).unwrap()).unwrap();
    let functions = h.project.path().join("functions.rhai");
    let body = std::fs::read_to_string(&functions).unwrap();
    std::fs::write(
        functions,
        format!(
            "{body}\nfn pre_io_command(args) {{ let input = args.input; {} }}",
            command(kind)
        ),
    )
    .unwrap();
    h.definition = Definition::load(h.project.path()).unwrap();
    let run = h.admit().await;
    let column = if prepared { "uncertain" } else { "command" };
    h.sql(&format!("CREATE FUNCTION {{schema}}.interrupt_pre_io() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic pre-I/O interruption'; END $$; CREATE TRIGGER interrupt_pre_io BEFORE UPDATE OF {column} ON {{schema}}.jobs FOR EACH ROW EXECUTE FUNCTION {{schema}}.interrupt_pre_io()" )).await;
    let fake = Fake::new(vec![]);
    assert!(Worker::new(h.store.clone(), fake.clone())
        .tick()
        .await
        .is_err());
    assert!(fake.requests.lock().unwrap().is_empty());
    h.sql(
        "DROP TRIGGER interrupt_pre_io ON {schema}.jobs; DROP FUNCTION {schema}.interrupt_pre_io()",
    )
    .await;
    let job = restored_current_job(&h, run).await;
    assert_eq!(job["state"], "leased");
    assert_eq!(job["uncertain"], false);
    assert_eq!(!job["command"].is_null(), prepared);
    h.sql("UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'").await;
    (h, run, fake)
}

#[tokio::test]
async fn attested_unprepared_mutations_remain_held_until_explicit_retry_or_cancel() {
    for kind in ["message", "appointment"] {
        for before in ["leased", "pending", "unknown"] {
            for deadline_passed in [false, true] {
                let (h, run, fake) = interrupted_mutation(kind, false).await;
                let worker = Worker::new(h.store.clone(), fake.clone());
                if before == "pending" {
                    assert!(
                        !worker.tick().await.unwrap(),
                        "Dispatch lapse must not claim new work"
                    );
                    assert_eq!(restored_current_job(&h, run).await["state"], "pending");
                }
                if deadline_passed {
                    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'").await;
                }
                let operator = actor("operator", true);
                h.store
                    .set_restore_hold(
                        &operator,
                        &attested_reason(
                            CoordinatorReasonCode::DatabaseRestore,
                            "unprepared-pre-io-restored",
                        ),
                    )
                    .await
                    .unwrap();
                if before == "unknown" {
                    assert!(!worker.tick().await.unwrap(), "a lapse under the hold");
                }
                let identity = restored_lease_identity(&h, run).await;
                for (history, fenced) in [(false, true), (true, false)] {
                    assert_eq!(
                        h.store
                            .complete_execution_recovery(
                                &operator,
                                &attested_reason(
                                    CoordinatorReasonCode::DatabaseRestore,
                                    "missing-history-or-fence"
                                ),
                                history,
                                fenced
                            )
                            .await
                            .unwrap_err()
                            .code,
                        "restore-review-required"
                    );
                    assert_eq!(restored_lease_identity(&h, run).await, identity);
                    assert_eq!(restored_current_job(&h, run).await["state"], before);
                }
                h.store
                    .complete_execution_recovery(
                        &operator,
                        &attested_reason(
                            CoordinatorReasonCode::DatabaseRestore,
                            "complete-pre-io-history-fenced",
                        ),
                        true,
                        true,
                    )
                    .await
                    .unwrap();
                h.store
                    .release_restore_hold(
                        &operator,
                        &attested_reason(
                            CoordinatorReasonCode::DatabaseRestore,
                            "complete-pre-io-history-fenced",
                        ),
                    )
                    .await
                    .unwrap();
                assert_eq!(restored_lease_identity(&h, run).await, identity);
                assert_eq!(
                    restored_current_job(&h, run).await["state"],
                    "dead-lettered"
                );
                assert!(
                    !worker.tick().await.unwrap(),
                    "attestation never enqueues work"
                );
                assert!(fake.requests.lock().unwrap().is_empty());
                if deadline_passed {
                    assert!(h.store.retry_same(run, "binding-a").await.is_err());
                    h.store
                        .cancel_owned(
                            run,
                            &operator,
                            &attested_reason(
                                CoordinatorReasonCode::RequestWithdrawn,
                                "past-original-deadline",
                            ),
                        )
                        .await
                        .unwrap();
                    assert_eq!(
                        h.store
                            .retain_terminal(h.retention_cutoff().await, 100, &operator)
                            .await
                            .unwrap(),
                        1
                    );
                } else {
                    h.store.retry_same(run, "binding-a").await.unwrap();
                    assert_eq!(restored_current_job(&h, run).await["state"], "pending");
                    assert!(
                        fake.requests.lock().unwrap().is_empty(),
                        "retry requires a separate worker attempt"
                    );
                }
            }
        }
    }
}

async fn prepared_pending_mutation(kind: &str) -> (Harness, Uuid, Arc<Fake>, CallRequest) {
    let mut h = invalid_following_wait("message", "input.at").await;
    if kind == "appointment" {
        let path = h.project.path().join("workflow.yaml");
        let mut document: Value = registry_coordinator::authoring::parse_project(
            &path,
            std::fs::read_to_string(&path).unwrap(),
        )
        .unwrap()
        .1
        .to_json_value();
        document["operations"]["submit-message"]["uses"] =
            json!("scheduling.create-appointment/v1");

        std::fs::write(&path, serde_norway::to_string(&document).unwrap()).unwrap();
        let functions = h.project.path().join("functions.rhai");
        let source = std::fs::read_to_string(&functions).unwrap().replace(
            MESSAGE,
            &format!(
                "fn message(args) {{ let record = args.record; {} }}",
                command("appointment")
            ),
        );
        std::fs::write(functions, source).unwrap();
        h.definition = Definition::load(h.project.path()).unwrap();
    }
    let run = h.admit().await;
    let fake = Fake::new(vec![CallOutcome::Retryable {
        code: "rate-limited".into(),
        retry_after: None,
    }]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap(), "read the original input");
    assert!(
        worker.tick().await.unwrap(),
        "record a definite retryable response"
    );
    let original = fake.requests.lock().unwrap().last().unwrap().clone();
    assert!(original.operation.is_mutating());
    let job = restored_current_job(&h, run).await;
    assert_eq!(job["state"], "pending");
    assert_eq!(job["uncertain"], false);
    assert!(!job["command"].is_null());
    // Make the existing retry due without waiting on the scheduler's clock.
    h.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE state='pending'").await;
    fake.requests.lock().unwrap().clear();
    (h, run, fake, original)
}

#[tokio::test]
async fn restored_prepared_pending_mutations_require_explicit_retry_or_cancel() {
    for kind in ["message", "appointment"] {
        for cancel in [false, true] {
            let (h, run, fake, original) = prepared_pending_mutation(kind).await;
            let worker = Worker::new(h.store.clone(), fake.clone());
            let operator = actor("operator", true);
            h.store
                .set_restore_hold(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "prepared-retry-restored",
                    ),
                )
                .await
                .unwrap();
            let identity = restored_lease_identity(&h, run).await;
            for (history, fenced) in [(false, true), (true, false)] {
                assert_eq!(
                    h.store
                        .complete_execution_recovery(
                            &operator,
                            &attested_reason(
                                CoordinatorReasonCode::DatabaseRestore,
                                "incomplete-recovery"
                            ),
                            history,
                            fenced
                        )
                        .await
                        .unwrap_err()
                        .code,
                    "restore-review-required"
                );
                assert_eq!(restored_lease_identity(&h, run).await, identity);
            }
            h.store
                .complete_execution_recovery(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "complete-history-fenced",
                    ),
                    true,
                    true,
                )
                .await
                .unwrap();
            h.store
                .release_restore_hold(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "complete-history-fenced",
                    ),
                )
                .await
                .unwrap();
            assert!(!worker.tick().await.unwrap(), "restored prepared {kind} must not dispatch automatically after attestation and hold release");
            assert!(fake.requests.lock().unwrap().is_empty());
            assert_eq!(
                restored_current_job(&h, run).await["state"],
                "dead-lettered"
            );
            assert_eq!(restored_lease_identity(&h, run).await, identity);
            if cancel {
                assert_eq!(
                    h.store
                        .cancel_owned(
                            run,
                            &operator,
                            &attested_reason(
                                CoordinatorReasonCode::RequestWithdrawn,
                                "withdraw-original-command"
                            )
                        )
                        .await
                        .unwrap()
                        .state,
                    "cancelled"
                );
                assert!(!worker.tick().await.unwrap());
                assert!(fake.requests.lock().unwrap().is_empty());
                assert_eq!(
                    h.store
                        .retain_terminal(h.retention_cutoff().await, 100, &operator)
                        .await
                        .unwrap(),
                    1
                );
            } else {
                h.store.retry_same(run, "binding-a").await.unwrap();
                assert!(
                    fake.requests.lock().unwrap().is_empty(),
                    "explicit retry only schedules the original command"
                );
                assert!(worker.tick().await.unwrap());
                let requests = fake.requests.lock().unwrap();
                assert_eq!(requests.len(), 1);
                assert_eq!(
                    serde_json::to_value(&requests[0]).unwrap(),
                    serde_json::to_value(&original).unwrap(),
                    "explicit retry must retain the exact original command and key"
                );
            }
        }
    }
}

// A real read can retain a prepared command after a retryable transport result.
struct RetryableRead(Arc<Fake>);
#[async_trait]
impl AdapterSet for RetryableRead {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }
    async fn call(&self, request: &CallRequest) -> CallOutcome {
        let retry = self.0.outcomes.lock().unwrap().pop_front();
        if let Some(outcome) = retry {
            self.0.requests.lock().unwrap().push(request.clone());
            outcome
        } else {
            self.0.call(request).await
        }
    }
}

#[path = "support/restore_pending.rs"]
mod restore_pending;

#[path = "support/database_clock.rs"]
mod database_clock;

#[tokio::test]
async fn restored_prepared_pending_keeps_deadline_and_cancelled_retention() {
    for kind in ["message", "appointment"] {
        for cancelled_before in [false, true] {
            let (h, run, fake, _) = prepared_pending_mutation(kind).await;
            let operator = actor("operator", true);
            if !cancelled_before {
                h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
                    .await;
            }
            h.store
                .set_restore_hold(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "prepared-pending-restored",
                    ),
                )
                .await
                .unwrap();
            if cancelled_before {
                h.store
                    .cancel_owned(
                        run,
                        &operator,
                        &attested_reason(
                            CoordinatorReasonCode::RequestWithdrawn,
                            "withdraw-before-review",
                        ),
                    )
                    .await
                    .unwrap();
            }
            let identity = restored_lease_identity(&h, run).await;
            h.store
                .complete_execution_recovery(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "complete-history-fenced",
                    ),
                    true,
                    true,
                )
                .await
                .unwrap();
            h.store
                .release_restore_hold(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "complete-history-fenced",
                    ),
                )
                .await
                .unwrap();
            assert_eq!(restored_lease_identity(&h, run).await, identity);
            assert_eq!(
                restored_current_job(&h, run).await["state"],
                "dead-lettered"
            );
            assert!(h.store.retry_same(run, "binding-a").await.is_err());
            assert!(!Worker::new(h.store.clone(), fake.clone())
                .tick()
                .await
                .unwrap());
            assert!(fake.requests.lock().unwrap().is_empty());
            h.store
                .cancel_owned(
                    run,
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::RequestWithdrawn,
                        "withdraw-held-command",
                    ),
                )
                .await
                .unwrap();
            assert_eq!(
                h.store
                    .retain_terminal(h.retention_cutoff().await, 100, &operator)
                    .await
                    .unwrap(),
                1
            );
        }
    }
}

#[tokio::test]
async fn active_retryable_mutation_requires_repeated_recovery_before_hold_release() {
    let h = invalid_following_wait("message", "input.at").await;
    let run = h.admit().await;
    let fake = Arc::new(Fake {
        outcomes: Mutex::new(
            vec![CallOutcome::Retryable {
                code: "rate-limited".into(),
                retry_after: None,
            }]
            .into(),
        ),
        requests: Mutex::new(vec![]),
        allowed: true,
        entered: Notify::new(),
        release: Some(Semaphore::new(0)),
    });
    let worker = Arc::new(Worker::new(h.store.clone(), fake.clone()));
    assert!(worker.tick().await.unwrap());
    let sending = tokio::spawn({
        let worker = worker.clone();
        async move { worker.tick().await }
    });
    fake.entered.notified().await;
    let original = fake.requests.lock().unwrap().last().unwrap().clone();
    let operator = actor("operator", true);
    h.store
        .set_restore_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "active-retry-restored",
            ),
        )
        .await
        .unwrap();
    let identity = restored_lease_identity(&h, run).await;
    // Pause the final review-clear statement after the job scan. The live
    // worker must be unable to change its lease to Pending inside this gap.
    let gate = i64::from(Uuid::new_v4().as_fields().0 & 0x7fff_ffff);
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    client
        .query_one("SELECT pg_advisory_lock($1)", &[&gate])
        .await
        .unwrap();
    h.sql(&format!("CREATE FUNCTION {{schema}}.pause_review_clear() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock({gate}); RETURN NULL; END $$; CREATE TRIGGER pause_review_clear BEFORE UPDATE OF restore_review_required ON {{schema}}.runs FOR EACH STATEMENT EXECUTE FUNCTION {{schema}}.pause_review_clear()")).await;
    let recovering = tokio::spawn({
        let store = h.store.clone();
        let operator = operator.clone();
        async move {
            store
                .complete_execution_recovery(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "complete-history-fenced",
                    ),
                    true,
                    true,
                )
                .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let blocked: bool = client.query_one("SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted AND objid::bigint=$1)", &[&gate]).await.unwrap().get(0);
            if blocked { break; }
            tokio::task::yield_now().await;
        }
    }).await.expect("recovery reached review-clear barrier");
    fake.release.as_ref().unwrap().add_permits(1);
    let mut sending = sending;
    let blocked_completion =
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut sending).await;
    client
        .query_one("SELECT pg_advisory_unlock($1)", &[&gate])
        .await
        .unwrap();
    recovering.await.unwrap().unwrap();
    h.sql("DROP TRIGGER pause_review_clear ON {schema}.runs; DROP FUNCTION {schema}.pause_review_clear()").await;
    assert!(
        blocked_completion.is_err(),
        "live completion must wait for attested recovery's job lock"
    );

    assert!(
        h.store
            .inspect(run, "binding-a")
            .await
            .unwrap()
            .run
            .restore_review_required
    );
    assert_eq!(
        h.store
            .release_restore_hold(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "complete-history-fenced"
                )
            )
            .await
            .unwrap_err()
            .code,
        "restore-unresolved"
    );
    assert!(sending.await.unwrap().unwrap());
    let pending = restored_current_job(&h, run).await;
    assert_eq!(pending["state"], "pending");
    assert_eq!(pending["uncertain"], false);
    assert_eq!(restored_lease_identity(&h, run).await, identity);
    assert!(
        h.store
            .inspect(run, "binding-a")
            .await
            .unwrap()
            .run
            .restore_review_required
    );
    assert_eq!(
        h.store
            .release_restore_hold(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "complete-history-fenced"
                )
            )
            .await
            .unwrap_err()
            .code,
        "restore-unresolved"
    );
    h.store
        .complete_execution_recovery(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "retry-result-reviewed",
            ),
            true,
            true,
        )
        .await
        .unwrap();
    h.store
        .release_restore_hold(
            &operator,
            &attested_reason(
                CoordinatorReasonCode::DatabaseRestore,
                "retry-result-reviewed",
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        restored_current_job(&h, run).await["state"],
        "dead-lettered"
    );
    assert_eq!(restored_lease_identity(&h, run).await, identity);
    fake.requests.lock().unwrap().clear();
    assert!(!worker.tick().await.unwrap());
    assert!(fake.requests.lock().unwrap().is_empty());
    h.store.retry_same(run, "binding-a").await.unwrap();
    fake.release.as_ref().unwrap().add_permits(1);
    assert!(worker.tick().await.unwrap());
    let requests = fake.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        serde_json::to_value(&requests[0]).unwrap(),
        serde_json::to_value(original).unwrap()
    );
}

#[tokio::test]
async fn attested_recovery_preserves_active_mutating_unknown_and_uncertain_leases() {
    for kind in [
        "active-read",
        "unknown-expiry-read",
        "uncertain-read",
        "unknown-uncertain-read",
        "unknown-message",
        "receipt-expired-read",
        "unknown-receipt-expired-read",
        "message",
        "appointment",
    ] {
        let (h, run) = if matches!(kind, "message" | "appointment" | "unknown-message") {
            let (h, run, fake) = interrupted_mutation(
                if kind == "appointment" {
                    "appointment"
                } else {
                    "message"
                },
                true,
            )
            .await;
            assert!(fake.requests.lock().unwrap().is_empty());
            (h, run)
        } else {
            safe_restored_lease("read").await
        };
        match kind {
            "active-read"=>h.sql("UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp(),lease_expires_at=clock_timestamp()+interval '60 seconds' WHERE state='leased'").await,
            "unknown-expiry-read"=>{
                h.admit_leases_without_expiry().await;
                h.sql("UPDATE {schema}.jobs SET lease_expires_at=NULL WHERE state='leased'").await
            }
            "uncertain-read"=>h.sql("UPDATE {schema}.jobs SET uncertain=true WHERE state='leased'").await,
            "unknown-uncertain-read"=>h.sql("UPDATE {schema}.jobs SET state='unknown',uncertain=true,attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL WHERE state='leased'").await,
            "unknown-receipt-expired-read"=>h.sql("UPDATE {schema}.jobs SET state='unknown',receipt_expired=true,attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL WHERE state='leased'").await,
            "unknown-message"=>h.sql("UPDATE {schema}.jobs SET state='unknown',attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL WHERE state='leased'").await,
            "receipt-expired-read"=>h.sql("UPDATE {schema}.jobs SET receipt_expired=true WHERE state='leased'").await,
            _=>{},
        }
        let operator = actor("operator", true);
        h.store
            .set_restore_hold(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "protected-restored-lease",
                ),
            )
            .await
            .unwrap();
        let before = h.store.inspect(run, "binding-a").await.unwrap();
        let identity = restored_lease_identity(&h, run).await;
        let job_before = restored_current_job(&h, run).await;
        h.store
            .complete_execution_recovery(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "complete-history-fenced",
                ),
                true,
                true,
            )
            .await
            .unwrap();
        assert_eq!(
            h.store
                .release_restore_hold(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "complete-history-fenced"
                    )
                )
                .await
                .unwrap_err()
                .code,
            "restore-unresolved",
            "{kind}"
        );
        let after = h.store.inspect(run, "binding-a").await.unwrap();
        assert_eq!(
            after
                .steps
                .iter()
                .find(|step| step.step == after.run.step)
                .unwrap()
                .state,
            before
                .steps
                .iter()
                .find(|step| step.step == before.run.step)
                .unwrap()
                .state,
            "{kind}"
        );
        assert_eq!(after.run.uncertain, before.run.uncertain);
        let job_after = restored_current_job(&h, run).await;
        assert_eq!(job_after, job_before, "{kind}: no job fields may change");
        assert_eq!(restored_lease_identity(&h, run).await, identity);
        if kind == "active-read" {
            h.sql("UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'").await;
            h.store
                .complete_execution_recovery(
                    &operator,
                    &attested_reason(CoordinatorReasonCode::DatabaseRestore, "later-expired-read"),
                    true,
                    true,
                )
                .await
                .unwrap();
            h.store
                .release_restore_hold(
                    &operator,
                    &attested_reason(CoordinatorReasonCode::DatabaseRestore, "later-expired-read"),
                )
                .await
                .unwrap();
            assert_eq!(
                restored_current_job(&h, run).await["state"],
                "dead-lettered"
            );
            assert_eq!(restored_lease_identity(&h, run).await, identity);
        }
    }
}

#[tokio::test]
async fn expired_read_after_deadline_is_cancellable_and_retirable_without_replay() {
    for kind in ["read", "wait"] {
        for already_cancelled in [false, true] {
            let (h, run) = safe_restored_lease(kind).await;
            h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
                .await;
            let operator = actor("operator", true);
            if already_cancelled {
                h.store
                    .cancel_owned(
                        run,
                        &operator,
                        &attested_reason(CoordinatorReasonCode::RequestWithdrawn, "stop-old-read"),
                    )
                    .await
                    .unwrap();
            }
            h.store
                .set_restore_hold(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "expired-read-history",
                    ),
                )
                .await
                .unwrap();
            h.store
                .complete_execution_recovery(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "complete-history-fenced",
                    ),
                    true,
                    true,
                )
                .await
                .unwrap();
            h.store
                .release_restore_hold(
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::DatabaseRestore,
                        "complete-history-fenced",
                    ),
                )
                .await
                .unwrap();
            assert!(
                !h.store
                    .inspect(run, "binding-a")
                    .await
                    .unwrap()
                    .recovery
                    .retry_allowed
            );
            assert!(h.store.retry_same(run, "binding-a").await.is_err());
            let status = h
                .store
                .cancel_owned(
                    run,
                    &operator,
                    &attested_reason(
                        CoordinatorReasonCode::RequestWithdrawn,
                        "read-deadline-reached",
                    ),
                )
                .await
                .unwrap();
            assert_eq!(status.state, "cancelled");
            assert_eq!(
                h.store
                    .retain_terminal(h.retention_cutoff().await, 100, &operator)
                    .await
                    .unwrap(),
                1
            );
            assert_eq!(
                h.store
                    .inspect(run, "binding-a")
                    .await
                    .unwrap()
                    .recovery
                    .reason,
                Some(RetryBlockReason::PayloadErased)
            );
        }
    }
}

#[tokio::test]
async fn incompatible_restored_lease_rolls_back_all_safe_transitions_and_review_clearance() {
    for corruption in ["snapshot", "command"] {
        let (h, first) = safe_restored_lease("read").await;
        let second = h
            .store
            .admit(
                &h.definition,
                input(Utc::now()),
                "synthetic-producer",
                "another-start",
                "binding-a",
            )
            .await
            .unwrap();
        h.sql("UPDATE {schema}.jobs SET state='leased',attempt=1,next_attempt_at=NULL,attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second',lease_token=gen_random_uuid() WHERE state='pending'").await;
        // UUID order makes a valid row transition before the corrupt row is
        // decoded, proving the whole attested transaction rolls back.
        let corrupt = std::cmp::max(first, second);
        if corruption == "snapshot" {
            h.incompatible_snapshot(corrupt).await;
        } else {
            h.sql(&format!(
                "UPDATE {{schema}}.jobs SET command='{{}}'::jsonb WHERE run_id='{corrupt}'"
            ))
            .await;
        }
        let operator = actor("operator", true);
        h.store
            .set_restore_hold(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "corrupt-lease-history",
                ),
            )
            .await
            .unwrap();
        let completed = h
            .store
            .complete_execution_recovery(
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::DatabaseRestore,
                    "complete-history-fenced",
                ),
                true,
                true,
            )
            .await;
        // A definition that this version refuses says nothing about the lease:
        // the saved step decides, and the run leaves the review like the other.
        if corruption == "snapshot" {
            completed.unwrap();
            for run in [first, second] {
                let status = h.store.status(run).await.unwrap();
                assert!(!status.restore_review_required);
                let inspection = h.store.inspect(run, "binding-a").await.unwrap();
                assert_eq!(inspection.steps.last().unwrap().state, "dead-lettered");
            }
            continue;
        }
        assert_eq!(completed.unwrap_err().code, "restore-lease-incompatible");
        for run in [first, second] {
            let status = h.store.status(run).await.unwrap();
            assert!(status.restore_review_required);
            let inspection = h.store.inspect(run, "binding-a").await.unwrap();
            assert_eq!(inspection.steps.last().unwrap().state, "leased");
        }
        assert!(h.store.doctor().await.unwrap().restore_hold);
    }
}

/// Store operations draw on one pool of PostgreSQL sessions: sequential
/// operations reuse the sessions already open, and a session the server ended
/// is replaced rather than handed out.
#[tokio::test]
async fn store_operations_reuse_pooled_sessions_and_replace_an_ended_one() {
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").expect(
        "COORDINATOR_TEST_DATABASE_URL must name a disposable synthetic PostgreSQL 17+ database",
    );
    let application = format!("coordinator_pool_{}", Uuid::new_v4().simple());
    let separator = if url.contains('?') { '&' } else { '?' };
    let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
    let store = Store::connect(
        &format!("{url}{separator}application_name={application}"),
        &namespace,
    )
    .await
    .expect("local disposable connection");
    store.migrate().await.expect("isolated migration");
    let (admin, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("test connection");
    tokio::spawn(async move {
        connection.await.expect("test connection finishes");
    });
    let sessions = || async {
        admin
            .query(
                "SELECT pid FROM pg_stat_activity WHERE application_name=$1 ORDER BY pid",
                &[&application],
            )
            .await
            .expect("observe the store's sessions")
            .iter()
            .map(|row| row.get::<_, i32>(0))
            .collect::<Vec<_>>()
    };

    for _ in 0..3 {
        store.doctor().await.expect("doctor");
    }
    let open = sessions().await;
    assert!(!open.is_empty(), "the store keeps its sessions open");
    for _ in 0..10 {
        store.doctor().await.expect("doctor");
    }
    assert_eq!(
        sessions().await,
        open,
        "sequential operations open no further session"
    );

    admin
        .execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name=$1",
            &[&application],
        )
        .await
        .expect("end the store's sessions");
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while !sessions().await.is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the ended sessions exit");
    store
        .doctor()
        .await
        .expect("an ended session is replaced, not handed out");
    let replaced = sessions().await;
    assert!(!replaced.is_empty());
    assert!(replaced.iter().all(|pid| !open.contains(pid)));
}

/// How long the pool saturation proof waits for its calls before it reports a
/// hang. Reaching the lock first opens every pooled session the harness has
/// not opened yet, which takes seconds on a loaded runner; the bound only
/// stops a deadlocked or leaking pool from hanging the suite.
const POOL_SATURATION_LIVENESS: std::time::Duration = std::time::Duration::from_secs(30);

async fn assert_all_pool_sessions_reach_the_nested_store_call(
    h: &Harness,
    mut spawn: impl FnMut() -> tokio::task::JoinHandle<registry_coordinator::Result<()>>,
) {
    let _serial = POOL_SATURATION_TEST.acquire().await.unwrap();
    let (mut blocker, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    let lock = blocker.transaction().await.unwrap();
    lock.batch_execute(&format!(
        "LOCK TABLE {}.runs IN ACCESS EXCLUSIVE MODE",
        h.namespace
    ))
    .await
    .unwrap();

    let pool_size =
        registry_platform_config::DatabasePoolConfig::effective_maximum_connections(None);
    let mut calls = Vec::with_capacity(pool_size);
    for _ in 0..pool_size {
        calls.push(spawn());
    }
    tokio::time::timeout(POOL_SATURATION_LIVENESS, async {
        loop {
            let waiting: i64 = lock
                .query_one(
                    "SELECT count(*) FROM pg_locks WHERE relation=to_regclass($1) AND NOT granted",
                    &[&format!("{}.runs", h.namespace)],
                )
                .await
                .unwrap()
                .get(0);
            if waiting == pool_size as i64 {
                break;
            }
            // A call that ends while the lock is held never reached the read
            // and can never be counted, so report its outcome now.
            if let Some(ended) = calls.iter().position(|call| call.is_finished()) {
                let outcome = calls.swap_remove(ended).await.unwrap();
                panic!(
                    "a call ended before reaching the authorization read: {:?}",
                    outcome.map_err(|error| error.code)
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("every pooled session reaches the authorization read");
    lock.commit().await.unwrap();

    tokio::time::timeout(POOL_SATURATION_LIVENESS, async {
        for call in calls {
            if let Err(error) = call.await.unwrap() {
                assert_ne!(error.code, "store-unavailable");
            }
        }
    })
    .await
    .expect("nested store calls complete after the first session is released");
}

#[tokio::test]
async fn pool_saturation_owned_inspection_releases_authorization_before_nested_store_work() {
    let h = harness().await;
    let owner = actor("owner", false);
    let run = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now() - Duration::seconds(1)),
            &owner,
            "pool-saturation",
            "binding-a",
        )
        .await
        .unwrap();
    assert_all_pool_sessions_reach_the_nested_store_call(&h, || {
        let store = h.store.clone();
        let owner = owner.clone();
        tokio::spawn(async move {
            let inspection = store.inspect_owned(run, "binding-a", &owner).await?;
            assert_eq!(inspection.run.run_id, run);
            Ok(())
        })
    })
    .await;
}

#[tokio::test]
async fn pool_saturation_owned_runtime_inspection_releases_authorization_before_nested_store_work()
{
    let h = harness().await;
    let owner = actor("owner", false);
    let run = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now() - Duration::seconds(1)),
            &owner,
            "runtime-pool-saturation",
            "binding-a",
        )
        .await
        .unwrap();
    let document =
        include_str!("../../../products/coordinator/examples/delayed-follow-up/runtime.yaml")
            .replace("  applications:", "  source:")
            .replace("  notices:", "  messages:");
    let path = h
        .project
        .path()
        .canonicalize()
        .unwrap()
        .join("runtime.yaml");
    std::fs::write(&path, document).unwrap();
    let runtime = Arc::new(registry_coordinator::runtime::RuntimeConfig::load(&path).unwrap());
    assert_all_pool_sessions_reach_the_nested_store_call(&h, || {
        let store = h.store.clone();
        let owner = owner.clone();
        let runtime = runtime.clone();
        tokio::spawn(async move {
            let inspection = store.inspect_runtime_owned(run, &runtime, &owner).await?;
            assert_eq!(inspection.run.run_id, run);
            Ok(())
        })
    })
    .await;
}

#[tokio::test]
async fn pool_saturation_owned_retry_releases_authorization_before_nested_store_work() {
    let h = harness().await;
    let owner = actor("owner", false);
    let run = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now() - Duration::seconds(1)),
            &owner,
            "owned-retry-pool-saturation",
            "binding-a",
        )
        .await
        .unwrap();
    assert_all_pool_sessions_reach_the_nested_store_call(&h, || {
        let store = h.store.clone();
        let owner = owner.clone();
        tokio::spawn(async move {
            store
                .retry_same_owned(
                    run,
                    "binding-a",
                    &owner,
                    &attested_reason(CoordinatorReasonCode::ReceiverRecovered, "recover"),
                )
                .await
        })
    })
    .await;
}

#[tokio::test]
async fn pool_saturation_same_command_retry_uses_one_session_before_dispatch_replay() {
    let h = harness().await;
    let run = h.admit().await;
    assert_all_pool_sessions_reach_the_nested_store_call(&h, || {
        let store = h.store.clone();
        tokio::spawn(async move { store.retry_same(run, "binding-a").await })
    })
    .await;
}

#[tokio::test]
async fn retention_rejects_a_cutoff_after_database_transaction_time() {
    let h = harness().await;
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    let database_future: chrono::DateTime<Utc> = client
        .query_one("SELECT clock_timestamp()+interval '1 hour'", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        h.store
            .retain_terminal(database_future, 100, &actor("operator", true))
            .await
            .unwrap_err()
            .code,
        "retention-invalid"
    );
}

#[derive(Clone, Default)]
struct RetentionAuditCapture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for RetentionAuditCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|_| panic!("audit capture mutex poisoned"))
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl RetentionAuditCapture {
    fn entries(&self) -> Vec<registry_platform_audit::StoredAuditEntry> {
        let bytes = self
            .0
            .lock()
            .unwrap_or_else(|_| panic!("audit capture mutex poisoned"));
        let text = std::str::from_utf8(&bytes).unwrap_or_else(|_| panic!("audit output is utf-8"));
        text.lines()
            .map(|line| {
                registry_coordinator::store::parse_audit_entry(line.as_bytes())
                    .unwrap_or_else(|error| panic!("invalid audit entry: {}", error.code))
            })
            .collect()
    }
    fn clear(&self) {
        self.0
            .lock()
            .unwrap_or_else(|_| panic!("audit capture mutex poisoned"))
            .clear();
    }
}

fn store_ok<T>(result: registry_coordinator::Result<T>, context: &str) -> T {
    result.unwrap_or_else(|error| panic!("{context} failed with code {}", error.code))
}

fn pg_ok<T>(result: std::result::Result<T, tokio_postgres::Error>, context: &str) -> T {
    result.unwrap_or_else(|error| {
        panic!(
            "{context} failed (sqlstate {:?})",
            error.code().map(tokio_postgres::error::SqlState::code)
        )
    })
}

async fn retention_pg_client(url: &str) -> tokio_postgres::Client {
    let (client, connection) = pg_ok(
        tokio_postgres::connect(url, tokio_postgres::NoTls).await,
        "connect postgres",
    );
    tokio::spawn(async move {
        pg_ok(connection.await, "postgres connection");
    });
    client
}

async fn sql_count(client: &tokio_postgres::Client, ns: &str, sql: &str, run: Option<Uuid>) -> i64 {
    let sql = sql.replace("{schema}", ns);
    let row = match run {
        Some(id) => pg_ok(client.query_one(&sql, &[&id]).await, "count query"),
        None => pg_ok(client.query_one(&sql, &[]).await, "count query"),
    };
    row.get(0)
}

/// A run with an unknown result and an allowed retry that has not started.
async fn unstarted_retry(h: &Harness) -> Uuid {
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![uncertain()]));
    while worker.tick().await.unwrap() {}
    assert_eq!(h.store.status(run).await.unwrap().state, "attention");
    h.store.retry_same(run, "binding-a").await.unwrap();
    run
}

async fn pass_every_limit(h: &Harness) {
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
}

/// The run needs a person, and its first result still counts as unknown.
async fn assert_unknown_after_the_limit(h: &Harness, run: Uuid) {
    let status = h.store.status(run).await.unwrap();
    assert_eq!(
        (status.state.as_str(), status.failure_code.as_deref()),
        ("attention", Some("deadline-reached"))
    );
    assert!(status.uncertain, "the first result is still unknown");
    let inspected = h.store.inspect(run, "binding-a").await.unwrap();
    let inspected = serde_json::to_value(inspected).unwrap();
    let step = inspected["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["step"] == "message")
        .unwrap();
    assert_eq!(step["uncertain"], true, "{step}");
    assert_eq!(inspected["effects"][0]["step"], "message", "{inspected}");
    assert_eq!(inspected["effects"][0]["state"], "unknown", "{inspected}");
    assert_eq!(inspected["recovery"]["retryAllowed"], false, "{inspected}");
}

/// An allowed retry has not started when its case reaches the limit. The case
/// needs a person, because the first result is still unknown, and the worker
/// goes on with every other case.
#[tokio::test]
async fn a_case_at_its_limit_before_an_allowed_retry_does_not_stop_the_worker() {
    let h = harness().await;
    let run = unstarted_retry(&h).await;
    pass_every_limit(&h).await;
    let other = admit_run(&h, &actor("synthetic-producer", false), "other", true).await;

    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    while worker.tick().await.unwrap() {}

    assert_eq!(h.store.status(other).await.unwrap().state, "finished");
    assert_unknown_after_the_limit(&h, run).await;
    let messages = fake
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request.operation != Operation::ReadRecord)
        .count();
    assert_eq!(messages, 1, "only the other case sent its message");

    // A receipt check can still settle the first result.
    let settled = h
        .store
        .reconcile_owned(
            run,
            "binding-a",
            &actor("operator", true),
            &attested_reason(CoordinatorReasonCode::ResponseLost, "checked-receipt"),
            &ReceiptObservation,
        )
        .await
        .unwrap();
    assert!(!settled.run.uncertain, "{settled:?}");
}

/// A cancelled run never starts its retry, so its limit always finds it like
/// this. The first result stays unknown, and the worker goes on.
#[tokio::test]
async fn a_cancelled_retry_at_its_limit_does_not_stop_the_worker() {
    let h = harness().await;
    let run = unstarted_retry(&h).await;
    let withdrawn = attested_reason(CoordinatorReasonCode::RequestWithdrawn, "withdrawn");
    let status = h
        .store
        .cancel_owned(run, &actor("operator", true), &withdrawn)
        .await
        .unwrap();
    assert_eq!(status.state, "attention");
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    while worker.tick().await.unwrap() {}
    assert!(fake.requests.lock().unwrap().is_empty(), "no retry starts");

    pass_every_limit(&h).await;
    let other = admit_run(&h, &actor("synthetic-producer", false), "other", true).await;
    while worker.tick().await.unwrap() {}
    assert_eq!(h.store.status(other).await.unwrap().state, "finished");
    assert_unknown_after_the_limit(&h, run).await;
}

/// A cancel after the limit does not turn an unknown result into "cancelled".
#[tokio::test]
async fn a_cancel_after_the_limit_keeps_the_unknown_result() {
    let h = harness().await;
    let run = unstarted_retry(&h).await;
    pass_every_limit(&h).await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    while worker.tick().await.unwrap() {}
    let withdrawn = attested_reason(CoordinatorReasonCode::RequestWithdrawn, "withdrawn");
    let status = h
        .store
        .cancel_owned(run, &actor("operator", true), &withdrawn)
        .await
        .unwrap();
    assert_eq!(status.state, "attention");
    while worker.tick().await.unwrap() {}
    assert!(fake.requests.lock().unwrap().is_empty(), "nothing is sent");
    assert_unknown_after_the_limit(&h, run).await;
}

async fn admit_run(
    h: &Harness,
    owner: &registry_coordinator::store::Actor,
    key: &str,
    due_now: bool,
) -> Uuid {
    let at = if due_now {
        Utc::now() - Duration::seconds(1)
    } else {
        Utc::now() + Duration::minutes(10)
    };
    store_ok(
        h.store
            .admit_owned(&h.definition, input(at), owner, key, "binding-a")
            .await,
        "admit_owned",
    )
}

async fn run_state(store: &Store, run: Uuid, owner: &registry_coordinator::store::Actor) -> String {
    store_ok(store.status_owned(run, owner).await, "status_owned").state
}

async fn drain_worker(store: &Arc<Store>, outcomes: Vec<CallOutcome>, max_ticks: usize) {
    let worker = Worker::new(store.clone(), Fake::new(outcomes));
    for _ in 0..max_ticks {
        if !store_ok(worker.tick().await, "worker tick") {
            break;
        }
    }
}

async fn finish_admitted_run(h: &Harness) -> Uuid {
    let run = h.admit().await;
    drain_worker(&h.store, vec![], 5).await;
    assert_eq!(
        store_ok(h.store.status(run).await, "status").state,
        "finished"
    );
    run
}

async fn preview_ok(
    store: &Store,
    before: chrono::DateTime<Utc>,
    limit: u32,
    operator: &registry_coordinator::store::Actor,
) -> u64 {
    store_ok(
        store
            .preview_terminal_retention(before, limit, operator)
            .await,
        "preview_terminal_retention",
    )
}

async fn retain_ok(
    store: &Store,
    before: chrono::DateTime<Utc>,
    limit: u32,
    operator: &registry_coordinator::store::Actor,
) -> u64 {
    store_ok(
        store.retain_terminal(before, limit, operator).await,
        "retain_terminal",
    )
}

async fn open_audited_store(h: &Harness, sink: impl std::io::Write + Send + 'static) -> Store {
    use registry_coordinator::{protected_state::StateKeys, store::StoreSecurity};
    use registry_platform_audit::{AuditProfile, AuditWriter};
    use std::collections::BTreeMap;

    store_ok(
        Store::open(
            &h.url,
            &h.namespace,
            StoreSecurity {
                database_id: h.namespace.clone(),
                keys: StateKeys::new(1, BTreeMap::from([(1, [0x11; 32])]), [0x22; 32]).unwrap(),
                audit: AuditWriter::from_line_sink(
                    Box::new(sink),
                    registry_platform_config::Posture::Production,
                ),
                audit_profile: AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
                    vec![0x33; 32],
                ))
                .unwrap(),
            },
            None,
        )
        .await,
        "open audited store",
    )
}

fn assert_retention_audit_pair(
    entries: &[registry_platform_audit::StoredAuditEntry],
    action: &str,
    outcome: &str,
) -> String {
    assert_eq!(entries.len(), 2, "expected one request/response audit pair");
    let [req, resp] = entries else {
        unreachable!();
    };
    assert!(
        req.schema == registry_coordinator::store::AUDIT_SCHEMA
            && resp.schema == registry_coordinator::store::AUDIT_SCHEMA,
        "audit pair must use current Coordinator audit schema"
    );
    assert!(
        req.phase == registry_platform_audit::AuditPhase::Request
            && resp.phase == registry_platform_audit::AuditPhase::Response,
        "audit pair must record request then response"
    );
    assert!(
        !req.correlation.is_empty() && req.correlation == resp.correlation,
        "audit pair must share a non-empty correlation"
    );
    let req_rec = req.record.as_object().expect("request audit record object");
    let resp_rec = resp
        .record
        .as_object()
        .expect("response audit record object");
    assert_eq!((req_rec.len(), resp_rec.len()), (3, 2));
    assert!(
        req_rec.get("action").and_then(Value::as_str) == Some(action)
            && resp_rec.get("action").and_then(Value::as_str) == Some(action),
        "audit pair must record action {action}"
    );
    assert!(
        matches!(req_rec.get("runRef"), Some(Value::Null)),
        "retention request audit must record null runRef"
    );
    assert!(
        resp_rec.get("outcome").and_then(Value::as_str) == Some(outcome),
        "audit response must record outcome {outcome}"
    );
    let actor_ref = req_rec
        .get("actorRef")
        .and_then(Value::as_str)
        .expect("retention request audit must record string actorRef");
    assert!(!actor_ref.is_empty(), "actorRef must be non-empty");
    actor_ref.to_owned()
}

async fn assert_preview_then_retain(
    store: &Store,
    cutoff: chrono::DateTime<Utc>,
    expected: u64,
    operator: &registry_coordinator::store::Actor,
) {
    let expected_i64 = i64::try_from(expected).expect("expected count fits in i64");
    assert_eq!(
        store_ok(store.doctor().await, "doctor").terminal_payloads,
        expected_i64
    );
    assert_eq!(preview_ok(store, cutoff, 100, operator).await, expected);
    assert_eq!(
        store_ok(store.doctor().await, "doctor").terminal_payloads,
        expected_i64
    );
    assert_eq!(retain_ok(store, cutoff, 100, operator).await, expected);
    assert_eq!(preview_ok(store, cutoff, 100, operator).await, 0);
}

#[tokio::test]
async fn retention_preview_matches_cutoff_limit_and_leaves_payloads_intact() {
    let h = harness().await;
    let owner = actor("owner", false);
    let operator = actor("operator", true);
    let mut runs = Vec::new();
    for key in ["preview-a", "preview-b", "preview-c"] {
        runs.push(admit_run(&h, &owner, key, true).await);
    }
    drain_worker(&h.store, vec![], 30).await;
    for &run in &runs {
        assert_eq!(run_state(&h.store, run, &owner).await, "finished");
    }

    h.sql(&format!(
        "UPDATE {{schema}}.runs SET completed_at=clock_timestamp()-interval '30 minutes' WHERE run_id='{0}';
         UPDATE {{schema}}.runs SET completed_at=clock_timestamp()-interval '20 minutes' WHERE run_id='{1}';
         UPDATE {{schema}}.runs SET completed_at=clock_timestamp()-interval '10 minutes' WHERE run_id='{2}';
         INSERT INTO {{schema}}.completion_waits (run_id, step, wait_key, timeout_at)
         VALUES ('{0}', 'message', 'synthetic-preview-wait', clock_timestamp());",
        runs[0], runs[1], runs[2]
    ))
    .await;

    let client = retention_pg_client(&h.url).await;
    let cutoff_at_b: chrono::DateTime<Utc> = pg_ok(
        client
            .query_one(
                &format!(
                    "SELECT completed_at FROM {}.runs WHERE run_id=$1",
                    h.namespace
                ),
                &[&runs[1]],
            )
            .await,
        "query second run completed_at",
    )
    .get(0);
    let cutoff_after_all = h.retention_cutoff().await;
    let durable_before = h.durable_rows(runs[0]).await;
    assert_eq!(
        store_ok(h.store.doctor().await, "doctor").terminal_payloads,
        3
    );
    assert!(
        store_ok(h.store.status_owned(runs[0], &owner).await, "status_owned")
            .output
            .is_some()
    );

    // Strict `<` cutoff parity (exact equality at runs[1] and newer runs[2] stay out)
    // plus uncapped, capped, and minimum-bound limit counts.
    let mut capped_preview = 0;
    for (case, cutoff, limit, expected) in [
        ("strict-cutoff-at-second-run", cutoff_at_b, 100, 1),
        ("uncapped-limit", cutoff_after_all, 100, 3),
        ("capped-limit", cutoff_after_all, 2, 2),
        ("minimum-limit", cutoff_after_all, 1, 1),
    ] {
        let count = preview_ok(&h.store, cutoff, limit, &operator).await;
        assert_eq!(count, expected, "preview case {case}");
        if case == "capped-limit" {
            capped_preview = count;
        }
    }

    // Preview must not erase run payloads, job commands, or completion waits.
    assert!(
        h.durable_rows(runs[0]).await == durable_before,
        "retention preview must leave durable run and job rows unchanged"
    );
    assert_eq!(
        store_ok(h.store.doctor().await, "doctor").terminal_payloads,
        3
    );
    assert!(
        store_ok(h.store.status_owned(runs[0], &owner).await, "status_owned")
            .output
            .is_some()
    );
    for (label, sql, run, expected) in [
        (
            "erased runs",
            "SELECT count(*) FROM {schema}.runs WHERE payload_erased_at IS NOT NULL",
            None,
            0,
        ),
        (
            "intact run payloads",
            "SELECT count(*) FROM {schema}.runs WHERE snapshot IS NOT NULL AND input IS NOT NULL AND outputs IS NOT NULL AND terminal_output IS NOT NULL",
            None,
            3,
        ),
        (
            "intact job command",
            "SELECT count(*) FROM {schema}.jobs WHERE run_id=$1 AND step='message' AND command IS NOT NULL",
            Some(runs[0]),
            1,
        ),
        (
            "intact completion waits",
            "SELECT count(*) FROM {schema}.completion_waits WHERE run_id=$1",
            Some(runs[0]),
            1,
        ),
    ] {
        assert_eq!(
            sql_count(&client, &h.namespace, sql, run).await,
            expected,
            "{label}"
        );
    }

    // Subsequent uncontended erase matches the capped preview count, then remaining count drops.
    assert_eq!(
        retain_ok(&h.store, cutoff_after_all, 2, &operator).await,
        capped_preview
    );
    assert_eq!(
        sql_count(
            &client,
            &h.namespace,
            "SELECT count(*) FROM {schema}.completion_waits WHERE run_id=$1",
            Some(runs[0]),
        )
        .await,
        0
    );
    assert_preview_then_retain(&h.store, cutoff_after_all, 1, &operator).await;
}

#[tokio::test]
async fn retention_preview_matches_terminal_eligibility_and_excluded_work() {
    let h = harness().await;
    let owner = actor("owner", false);
    let operator = actor("operator", true);
    let withdraw = attested_reason(CoordinatorReasonCode::RequestWithdrawn, "withdraw-run");

    // Eligible: cancelled-after-effect settled through original receipt reconciliation.
    let cancelled_after_effect = admit_run(&h, &owner, "elig-cancelled-after-effect", true).await;
    let uncertain_worker = Worker::new(h.store.clone(), Fake::new(vec![uncertain()]));
    reach_message(&uncertain_worker).await;
    store_ok(uncertain_worker.tick().await, "uncertain worker tick");
    store_ok(
        h.store
            .cancel_owned(cancelled_after_effect, &operator, &withdraw)
            .await,
        "cancel_owned after effect",
    );
    let reconciled = store_ok(
        h.store
            .reconcile_owned(
                cancelled_after_effect,
                "binding-a",
                &operator,
                &attested_reason(CoordinatorReasonCode::ResponseLost, "original-receipt"),
                &ReceiptObservation,
            )
            .await,
        "reconcile_owned",
    );
    assert_eq!(reconciled.run.state, "cancelled-after-effect");

    // Eligible: ordinary cancelled run.
    let cancelled = admit_run(&h, &owner, "elig-cancelled", false).await;
    store_ok(
        h.store.cancel_owned(cancelled, &operator, &withdraw).await,
        "cancel_owned before dispatch",
    );
    assert_eq!(run_state(&h.store, cancelled, &owner).await, "cancelled");

    // One eligible expired run plus five expired runs guarded by job or restore-review state.
    let guarded_expired = [
        ("uncertain", "UPDATE {schema}.jobs SET uncertain=true WHERE run_id=$1"),
        (
            "pending",
            "UPDATE {schema}.jobs SET state='pending',next_attempt_at=clock_timestamp(),expired_at=NULL WHERE run_id=$1",
        ),
        (
            "leased",
            "UPDATE {schema}.jobs SET state='leased',attempt=1,next_attempt_at=NULL,attempt_started_at=clock_timestamp(),lease_expires_at=clock_timestamp()+interval '60 seconds',lease_token=gen_random_uuid(),expired_at=NULL WHERE run_id=$1",
        ),
        (
            "unknown",
            "UPDATE {schema}.jobs SET state='unknown',attempt=1,next_attempt_at=NULL,attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL,expired_at=NULL WHERE run_id=$1",
        ),
        ("restore-review", "UPDATE {schema}.runs SET restore_review_required=true WHERE run_id=$1"),
    ];
    let eligible_expired = admit_run(&h, &owner, "elig-expired", true).await;
    let mut excluded: Vec<(&str, Uuid)> = Vec::with_capacity(guarded_expired.len() + 1);
    for (label, _) in guarded_expired {
        let key = format!("excl-{label}");
        excluded.push((label, admit_run(&h, &owner, &key, true).await));
    }
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second' WHERE state='running'")
        .await;
    drain_worker(&h.store, vec![], 10).await;
    for run in std::iter::once(eligible_expired).chain(excluded.iter().map(|(_, run)| *run)) {
        assert_eq!(run_state(&h.store, run, &owner).await, "expired");
    }

    let client = retention_pg_client(&h.url).await;
    for ((label, sql), (_, run)) in guarded_expired.iter().zip(excluded.iter()) {
        pg_ok(
            client
                .execute(&sql.replace("{schema}", &h.namespace), &[run])
                .await,
            label,
        );
    }

    // Excluded: live running work.
    let live_running = admit_run(&h, &owner, "excl-running", false).await;
    assert_eq!(run_state(&h.store, live_running, &owner).await, "running");
    excluded.push(("running", live_running));

    assert_preview_then_retain(&h.store, h.retention_cutoff().await, 3, &operator).await;
    for (label, run) in excluded {
        assert_eq!(
            sql_count(
                &client,
                &h.namespace,
                "SELECT count(*) FROM {schema}.runs WHERE run_id=$1 AND payload_erased_at IS NOT NULL",
                Some(run),
            )
            .await,
            0,
            "excluded case {label} must remain unerased"
        );
    }

    // Failed runs: delivered current step is eligible, while dead-lettered failure stays excluded.
    let failed_h = invalid_following_wait("message", "42").await;
    let failed_delivered = admit_run(&failed_h, &owner, "elig-failed-delivered", true).await;
    let delivered_worker = Worker::new(failed_h.store.clone(), Fake::new(vec![]));
    for _ in 0..2 {
        assert!(store_ok(delivered_worker.tick().await, "delivered tick"));
    }
    assert_settled_mapping_failure(&failed_h, failed_delivered, "message").await;

    let failed_dead_letter = admit_run(&failed_h, &owner, "excl-failed-dead-letter", true).await;
    let dead_letter_worker = Worker::new(
        failed_h.store.clone(),
        Fake::new(vec![CallOutcome::Refused {
            code: "synthetic-refusal".into(),
        }]),
    );
    for _ in 0..2 {
        assert!(store_ok(
            dead_letter_worker.tick().await,
            "dead-letter tick"
        ));
    }
    let dead_letter = store_ok(
        failed_h
            .store
            .inspect(failed_dead_letter, "binding-a")
            .await,
        "inspect dead-lettered run",
    );
    assert_eq!(dead_letter.run.state, "failed");
    assert!(dead_letter.recovery.retry_allowed);

    assert_preview_then_retain(
        &failed_h.store,
        failed_h.retention_cutoff().await,
        1,
        &operator,
    )
    .await;
    assert!(
        store_ok(
            failed_h
                .store
                .inspect(failed_dead_letter, "binding-a")
                .await,
            "inspect dead-lettered run after retention",
        )
        .recovery
        .retry_allowed
    );
}

#[tokio::test]
async fn retention_preview_enforces_operator_gate_input_bounds_and_distinct_audit() {
    struct FailingAuditSink;
    impl std::io::Write for FailingAuditSink {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("injected audit outage"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let h = harness().await;
    let owner = actor("owner", false);
    let operator = actor("operator", true);
    let _run = finish_admitted_run(&h).await;

    let capture = RetentionAuditCapture::default();
    let audited = open_audited_store(&h, capture.clone()).await;
    let failing = open_audited_store(&h, FailingAuditSink).await;
    let cutoff = h.retention_cutoff().await;

    // Operator gate matches retain_terminal and refuses before writing audit entries.
    let denied = audited
        .preview_terminal_retention(cutoff, 100, &owner)
        .await
        .expect_err("non-operator must be refused");
    assert_eq!(denied.code, "access.denied");
    assert_eq!(
        denied.check,
        Some(registry_platform_authcommon::FailedCheck::Operation)
    );
    assert!(
        capture.entries().is_empty(),
        "operator gate refuses before writing an audit entry"
    );

    // Invalid limits and future cutoffs fail with retention-invalid and audit under retention-preview.
    let client = retention_pg_client(&h.url).await;
    let database_future: chrono::DateTime<Utc> = pg_ok(
        client
            .query_one("SELECT clock_timestamp()+interval '1 hour'", &[])
            .await,
        "query future database clock",
    )
    .get(0);
    for (case, case_cutoff, case_limit) in [
        ("zero-limit", cutoff, 0),
        ("over-max-limit", cutoff, 101),
        ("future-cutoff", database_future, 100),
    ] {
        capture.clear();
        let error = audited
            .preview_terminal_retention(case_cutoff, case_limit, &operator)
            .await
            .expect_err("invalid retention preview input must be refused");
        assert_eq!(error.code, "retention-invalid", "invalid case {case}");
        assert_retention_audit_pair(&capture.entries(), "retention-preview", "unknown");
    }

    // Durable audit outage fails closed without returning a count.
    assert_eq!(
        failing
            .preview_terminal_retention(cutoff, 100, &operator)
            .await
            .expect_err("audit outage must refuse preview")
            .code,
        "audit-unavailable"
    );

    // Preview audits as retention-preview, distinct from retention on the subsequent erase.
    capture.clear();
    assert_eq!(preview_ok(&audited, cutoff, 100, &operator).await, 1);
    let preview_entries = capture.entries();
    let preview_actor_ref =
        assert_retention_audit_pair(&preview_entries, "retention-preview", "accepted");

    capture.clear();
    assert_eq!(retain_ok(&audited, cutoff, 100, &operator).await, 1);
    let retention_entries = capture.entries();
    let retention_actor_ref =
        assert_retention_audit_pair(&retention_entries, "retention", "accepted");
    assert!(
        preview_entries[0].record.get("action") != retention_entries[0].record.get("action"),
        "preview and retention must record distinct audit actions"
    );
    assert!(
        preview_actor_ref == retention_actor_ref,
        "preview and retention must record the same actorRef"
    );
}

#[tokio::test]
async fn retention_preview_does_not_block_on_or_hold_row_write_locks() {
    struct AbortOnDrop<T>(Option<tokio::task::JoinHandle<T>>);
    impl<T> Drop for AbortOnDrop<T> {
        fn drop(&mut self) {
            if let Some(handle) = self.0.take() {
                handle.abort();
            }
        }
    }

    async fn timed_preview_one(
        store: &Store,
        cutoff: chrono::DateTime<Utc>,
        operator: &registry_coordinator::store::Actor,
        phase: &str,
    ) -> std::result::Result<(), String> {
        let count = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            store.preview_terminal_retention(cutoff, 100, operator),
        )
        .await
        .map_err(|_| format!("retention preview timed out ({phase})"))?
        .map_err(|e| format!("retention preview failed ({phase}) with code {}", e.code))?;
        if count != 1 {
            return Err(format!("expected preview count 1 ({phase}), got {count}"));
        }
        Ok(())
    }

    let pg_err = |ctx: &'static str| {
        move |error: tokio_postgres::Error| {
            format!(
                "{ctx} failed (sqlstate {:?})",
                error.code().map(tokio_postgres::error::SqlState::code)
            )
        }
    };

    let h = harness().await;
    let run = finish_admitted_run(&h).await;

    let mut client = retention_pg_client(&h.url).await;
    let holder: i32 = pg_ok(
        client.query_one("SELECT pg_backend_pid()", &[]).await,
        "query holder backend pid",
    )
    .get(0);
    let tx = pg_ok(client.transaction().await, "begin lock-holder transaction");
    pg_ok(
        tx.batch_execute(&format!(
            "SELECT id FROM {ns}.admission_lock WHERE id FOR UPDATE;
             SELECT step FROM {ns}.jobs WHERE run_id='{run}' ORDER BY step FOR UPDATE;
             SELECT run_id FROM {ns}.runs WHERE run_id='{run}' FOR UPDATE;",
            ns = h.namespace,
        ))
        .await,
        "acquire FOR UPDATE row locks",
    );

    let cutoff = h.retention_cutoff().await;
    let operator = actor("operator", true);
    let jobs_relation = format!("{}.jobs", h.namespace);
    // PostgreSQL caches pg_stat_activity for the lifetime of an open transaction,
    // so observe blocked locks on a separate autocommit connection to read a fresh
    // snapshot on each poll.
    let observer = retention_pg_client(&h.url).await;
    let mut retention: AbortOnDrop<registry_coordinator::Result<u64>> = AbortOnDrop(None);

    let locked_checks: std::result::Result<(), String> = async {
        // FOR UPDATE conflicts with every row-level lock mode in PostgreSQL; passing under
        // bounded timeout proves preview acquires no conflicting row lock on admission_lock,
        // jobs, or runs.
        timed_preview_one(&h.store, cutoff, &operator, "under held row write locks").await?;

        // A concurrent retain_terminal waits on the held job lock, while preview remains unblocked.
        let store = h.store.clone();
        retention.0 = Some(tokio::spawn(async move {
            store
                .retain_terminal(cutoff, 100, &actor("operator", true))
                .await
        }));
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if retention.0.as_ref().is_some_and(|h| h.is_finished()) {
                    let outcome = retention
                        .0
                        .take()
                        .expect("retention handle")
                        .await
                        .map_err(|_| "concurrent retention task panicked".to_owned())?;
                    break Err(format!(
                        "concurrent retention ended before blocking on the held job lock: {:?}",
                        outcome.map_err(|error| error.code)
                    ));
                }
                let blocked: bool = observer
                    .query_one(
                        "SELECT EXISTS(\
                            SELECT 1 FROM pg_locks w \
                            JOIN pg_locks j ON j.pid = w.pid AND j.granted \
                              AND j.relation = to_regclass($2) AND j.mode = 'RowShareLock' \
                            JOIN pg_stat_activity a ON a.pid = w.pid \
                            WHERE NOT w.granted AND $1 = ANY(pg_blocking_pids(w.pid)) \
                              AND a.datname = current_database() AND a.wait_event_type = 'Lock' \
                              AND strpos(a.query, $2) > 0 AND strpos(a.query, 'FOR UPDATE') > 0\
                        )",
                        &[&holder, &jobs_relation],
                    )
                    .await
                    .map_err(pg_err("observe blocked erase"))?
                    .get(0);
                if blocked {
                    break Ok(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| {
            "concurrent retention did not block on the held job write lock".to_owned()
        })??;

        timed_preview_one(
            &h.store,
            cutoff,
            &operator,
            "behind blocked concurrent erase",
        )
        .await?;

        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            tx.execute(
                &format!(
                    "UPDATE {}.runs SET state=state WHERE run_id=$1",
                    h.namespace
                ),
                &[&run],
            ),
        )
        .await
        .map_err(|_| "run row did not stay writable by the lock holder after preview".to_owned())?
        .map_err(pg_err("update locked run row"))?;
        Ok(())
    }
    .await;

    if let Err(reason) = locked_checks {
        let mut cleanup_errors = Vec::new();
        let handle = retention.0.take();
        if let Some(ref handle) = handle {
            handle.abort();
        }
        if let Err(error) = tx.rollback().await {
            cleanup_errors.push(pg_err("rollback lock-holder transaction")(error));
        }
        if let Some(handle) = handle {
            match tokio::time::timeout(std::time::Duration::from_secs(1), handle).await {
                Ok(Err(join_error)) => {
                    if !join_error.is_cancelled() {
                        cleanup_errors
                            .push("cleanup retention task failed instead of cancelling".to_owned());
                    }
                }
                Ok(Ok(outcome)) => cleanup_errors.push(format!(
                    "cleanup retention task finished before cancellation: {:?}",
                    outcome.map_err(|error| error.code)
                )),
                Err(_) => cleanup_errors
                    .push("cleanup retention task did not settle within 1s after abort".to_owned()),
            }
        }
        if cleanup_errors.is_empty() {
            panic!("{reason}");
        }
        panic!("{reason}; cleanup errors: {}", cleanup_errors.join("; "));
    }

    pg_ok(tx.commit().await, "commit lock-holder transaction");

    let erased = store_ok(
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            retention.0.take().expect("retention handle"),
        )
        .await
        .expect("concurrent retention finishes once the write lock releases")
        .expect("concurrent retention task did not panic"),
        "concurrent retention",
    );
    assert_eq!(erased, 1);
    assert_eq!(preview_ok(&h.store, cutoff, 100, &operator).await, 0);
}

/// The value of one exposed series, by its full name and labels.
fn sample(store: &Store, series: &str) -> u64 {
    store
        .metrics()
        .render(None, None, None)
        .lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("{series} is exposed"))
        .parse()
        .expect("a counter value")
}

fn finished(state: &str) -> String {
    format!("coordinator_runs_finished_total{{state=\"{state}\"}}")
}

fn attempts(outcome: &str) -> String {
    format!("coordinator_step_attempts_total{{outcome=\"{outcome}\"}}")
}

#[tokio::test]
async fn metrics_count_committed_admissions_attempts_and_terminal_runs_by_closed_class() {
    use registry_coordinator::metrics::DispatchDepth;

    let h = harness().await;
    let value = input(Utc::now() - Duration::seconds(1));
    let admit = || {
        h.store.admit(
            &h.definition,
            value.clone(),
            "producer",
            "start",
            "binding-a",
        )
    };
    let run = admit().await.expect("admission");
    assert_eq!(
        admit().await.expect("replay"),
        run,
        "the idempotency key replays its run"
    );
    assert_eq!(
        sample(&h.store, "coordinator_runs_admitted_total"),
        1,
        "a replayed idempotency key is not a second admission"
    );
    assert_eq!(
        h.store.dispatch_depth(deadline()).await.expect("sampled"),
        DispatchDepth {
            pending: 1,
            leased: 0,
            unknown: 0
        }
    );
    let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
    while worker.tick().await.expect("tick") {}
    assert_eq!(h.store.status(run).await.unwrap().state, "finished");
    assert_eq!(sample(&h.store, &attempts("accepted")), 5);
    assert_eq!(sample(&h.store, &finished("finished")), 1);
    assert_eq!(
        h.store.dispatch_depth(deadline()).await.expect("sampled"),
        DispatchDepth::default()
    );

    let refused = harness().await;
    let run = refused.admit().await;
    let worker = Worker::new(
        refused.store.clone(),
        Fake::new(vec![CallOutcome::Refused {
            code: "product-forbidden".into(),
        }]),
    );
    while worker.tick().await.expect("tick") {}
    assert_eq!(refused.store.status(run).await.unwrap().state, "failed");
    assert_eq!(sample(&refused.store, &attempts("permanent")), 1);
    assert_eq!(sample(&refused.store, &finished("failed")), 1);
    assert_eq!(sample(&refused.store, &finished("finished")), 0);
    // Cancelling the failed run moves it into another terminal state, which
    // is counted as its own move.
    let cancelled = refused
        .store
        .cancel_owned(
            run,
            &actor("operator", true),
            &attested_reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "withdraw-failed-run",
            ),
        )
        .await
        .unwrap();
    assert_eq!(cancelled.state, "cancelled");
    assert_eq!(sample(&refused.store, &finished("cancelled")), 1);
    assert_eq!(sample(&refused.store, &finished("failed")), 1);

    let held = harness().await;
    let run = held.admit().await;
    let worker = Worker::new(held.store.clone(), Fake::new(vec![uncertain()]));
    while worker.tick().await.expect("tick") {}
    assert_eq!(held.store.status(run).await.unwrap().state, "attention");
    assert_eq!(sample(&held.store, &attempts("maybe-sent")), 1);
    for state in [
        "finished",
        "failed",
        "cancelled",
        "cancelled-after-effect",
        "expired",
    ] {
        assert_eq!(
            sample(&held.store, &finished(state)),
            0,
            "a run held for review has not finished"
        );
    }

    let late = harness().await;
    let run = late.admit().await;
    late.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    let worker = Worker::new(late.store.clone(), Fake::new(vec![]));
    while worker.tick().await.expect("tick") {}
    assert_eq!(late.store.status(run).await.unwrap().state, "expired");
    assert_eq!(sample(&late.store, &finished("expired")), 1);

    let withdrawn = harness().await;
    let owner = actor("owner", false);
    let run = withdrawn
        .store
        .admit_owned(
            &withdrawn.definition,
            input(Utc::now() + Duration::hours(1)),
            &owner,
            "pending",
            "binding-a",
        )
        .await
        .unwrap();
    assert_eq!(
        sample(&withdrawn.store, "coordinator_runs_admitted_total"),
        1
    );
    withdrawn
        .store
        .cancel_owned(
            run,
            &owner,
            &attested_reason(CoordinatorReasonCode::RequestWithdrawn, "source-withdrawn"),
        )
        .await
        .unwrap();
    assert_eq!(sample(&withdrawn.store, &finished("cancelled")), 1);
    assert_eq!(
        withdrawn
            .store
            .dispatch_depth(deadline())
            .await
            .expect("sampled"),
        DispatchDepth::default()
    );
}

/// A scrape deadline with the full budget.
fn deadline() -> ScrapeDeadline {
    ScrapeDeadline::from(std::time::Instant::now())
}

/// A scrape deadline short enough for a test to wait out.
fn short_deadline() -> ScrapeDeadline {
    ScrapeDeadline::with_budget(
        std::time::Instant::now(),
        std::time::Duration::from_millis(600),
    )
}

/// Hold an exclusive lock on one table of the harness namespace until the
/// returned client is dropped.
async fn hold_lock(h: &Harness, table: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .expect("lock connection");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
        .batch_execute(&format!(
            "BEGIN; LOCK TABLE {}.{table} IN ACCESS EXCLUSIVE MODE;",
            h.namespace
        ))
        .await
        .expect("lock");
    client
}

/// Sessions of this harness's namespace still waiting on a lock. A read the
/// server cancelled leaves none. A read only the client abandoned would keep
/// waiting.
async fn sessions_waiting_on_a_lock(h: &Harness) -> i64 {
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .expect("observer connection");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    for _ in 0..60 {
        let waiting: i64 = client
            .query_one(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE wait_event_type = 'Lock' AND query LIKE '%' || $1 || '%' \
                   AND pid <> pg_backend_pid()",
                &[&h.namespace],
            )
            .await
            .expect("observe")
            .get(0);
        if waiting == 0 {
            return 0;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    1
}

#[tokio::test]
async fn a_read_that_waits_on_a_lock_is_cancelled_on_the_server_with_its_class() {
    let h = harness().await;
    h.admit().await;
    let _lock = hold_lock(&h, "jobs").await;
    assert_eq!(
        h.store.dispatch_depth(short_deadline()).await,
        Err("timeout".to_owned()),
        "the statement timeout is the time left, and SQLSTATE 57014 is the timeout class"
    );
    assert_eq!(
        sessions_waiting_on_a_lock(&h).await,
        0,
        "the server cancelled the read, so nothing is left waiting"
    );
    let spent = ScrapeDeadline::with_budget(std::time::Instant::now(), std::time::Duration::ZERO);
    assert_eq!(
        h.store.run_holds(spent).await,
        Err("no-time-left".to_owned()),
        "a read that starts with no time left never queries"
    );
}

#[tokio::test]
async fn a_scrape_with_one_read_stuck_omits_its_gauges_counts_it_once_and_keeps_the_rest() {
    let h = harness().await;
    h.admit().await;
    let _lock = hold_lock(&h, "control").await;
    let body = scrape(&h.store, short_deadline()).await;
    assert_eq!(
        sessions_waiting_on_a_lock(&h).await,
        0,
        "the server cancelled the read"
    );
    assert!(
        body.contains("coordinator_dispatch_jobs{state=\"pending\"} 1"),
        "the read before the stuck one still publishes: {body}"
    );
    assert!(
        !body.contains("coordinator_runs_attention{") && !body.contains("coordinator_hold_active{"),
        "the stuck read's gauges are omitted: {body}"
    );
    assert!(body.contains("coordinator_metrics_sample_failures_total{sample=\"run-holds\"} 1"));
    assert!(body.contains("coordinator_metrics_sample_failures_total{sample=\"dispatch-queue\"} 0"));
    assert!(
        body.contains("coordinator_runs_admitted_total 1"),
        "the in-process counters render regardless: {body}"
    );
}

#[tokio::test]
async fn one_stuck_read_spends_the_scrape_deadline_and_the_later_read_has_no_time_left() {
    let h = harness().await;
    h.admit().await;
    let _lock = hold_lock(&h, "jobs").await;
    let started = std::time::Instant::now();
    let body = scrape(&h.store, short_deadline()).await;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "both reads share one deadline: {:?}",
        started.elapsed()
    );
    assert!(body.contains("coordinator_metrics_sample_failures_total{sample=\"dispatch-queue\"} 1"));
    assert!(body.contains("coordinator_metrics_sample_failures_total{sample=\"run-holds\"} 1"));
    assert_eq!(sessions_waiting_on_a_lock(&h).await, 0);
}

#[tokio::test]
async fn a_scrape_with_no_time_left_fails_each_read_as_no_time_left_without_starting_it() {
    use tracing::instrument::WithSubscriber as _;
    let h = harness().await;
    h.admit().await;
    let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
    let spent = ScrapeDeadline::with_budget(std::time::Instant::now(), std::time::Duration::ZERO);
    let body = scrape(&h.store, spent)
        .with_subscriber(logs.subscriber_with_max_level(tracing::Level::WARN))
        .await;
    assert!(body.contains("coordinator_metrics_sample_failures_total{sample=\"dispatch-queue\"} 1"));
    assert!(body.contains("coordinator_metrics_sample_failures_total{sample=\"run-holds\"} 1"));
    assert!(body.contains("coordinator_metrics_sample_failures_total{sample=\"connections\"} 1"));
    let logged = logs.text();
    assert_eq!(logged.matches("no-time-left").count(), 3, "{logged}");
    assert!(!logged.contains("\"timeout\""), "{logged}");
}

#[tokio::test]
async fn run_holds_count_attention_restore_review_holds_and_the_oldest_due_age() {
    use registry_coordinator::metrics::RunHolds;

    let h = harness().await;
    assert_eq!(
        h.store.run_holds(deadline()).await.expect("sampled"),
        RunHolds::default(),
        "an empty store holds nothing"
    );

    let first = h.admit().await;
    let second = h
        .store
        .admit(
            &h.definition,
            input(Utc::now() - Duration::seconds(1)),
            "synthetic-producer",
            "second-start",
            "binding-a",
        )
        .await
        .expect("second admission");
    h.sql(
        "UPDATE {schema}.jobs SET next_attempt_at=now()-interval '2 hours' WHERE state='pending'",
    )
    .await;
    let holds = h.store.run_holds(deadline()).await.expect("sampled");
    assert!(
        (7200..7260).contains(&holds.oldest_due_age_seconds),
        "the oldest pending job was due two hours ago: {}",
        holds.oldest_due_age_seconds
    );
    assert_eq!(
        (holds.attention_other, holds.attention_definition_refused),
        (0, 0)
    );

    let worker = Worker::new(h.store.clone(), Fake::new(vec![uncertain(), uncertain()]));
    while worker.tick().await.expect("tick") {}
    assert_eq!(h.store.status(first).await.unwrap().state, "attention");
    assert_eq!(h.store.status(second).await.unwrap().state, "attention");
    h.sql(&format!(
        "UPDATE {{schema}}.runs SET hold_code='definition-refused',held_at=now() WHERE run_id='{second}'"
    ))
    .await;
    h.sql("UPDATE {schema}.runs SET restore_review_required=true")
        .await;
    h.sql("UPDATE {schema}.control SET restore_hold=true,admissions_hold=true")
        .await;
    assert_eq!(
        h.store.run_holds(deadline()).await.expect("sampled"),
        RunHolds {
            attention_other: 1,
            attention_definition_refused: 1,
            restore_review_required: 2,
            restore_hold: true,
            admissions_hold: true,
            oldest_due_age_seconds: 0,
            withdrawals_unconfirmed: 0,
        },
        "held jobs are not due work, so nothing is overdue"
    );
}

#[tokio::test]
async fn oldest_due_age_ignores_pending_jobs_of_runs_the_worker_cannot_claim() {
    let h = harness().await;
    let held = h.admit().await;
    h.sql(
        "UPDATE {schema}.jobs SET next_attempt_at=now()-interval '2 hours' WHERE state='pending'",
    )
    .await;
    h.sql(&format!(
        "UPDATE {{schema}}.runs SET hold_code='definition-refused', held_at=now() \
         WHERE run_id='{held}'"
    ))
    .await;
    assert_eq!(
        h.store
            .run_holds(deadline())
            .await
            .expect("sampled")
            .oldest_due_age_seconds,
        0,
        "a run held for a refused definition keeps a pending job the worker never claims"
    );

    h.sql(&format!(
        "UPDATE {{schema}}.runs SET hold_code=NULL, held_at=NULL, restore_review_required=true \
         WHERE run_id='{held}'"
    ))
    .await;
    assert_eq!(
        h.store
            .run_holds(deadline())
            .await
            .expect("sampled")
            .oldest_due_age_seconds,
        0,
        "a run flagged for restore review is not claimed either"
    );

    h.sql(&format!(
        "UPDATE {{schema}}.runs SET restore_review_required=false WHERE run_id='{held}'"
    ))
    .await;
    let age = h
        .store
        .run_holds(deadline())
        .await
        .expect("sampled")
        .oldest_due_age_seconds;
    assert!(
        (7200..7260).contains(&age),
        "a claimable run's overdue job counts: {age}"
    );
}

const LABELLED_WORKFLOW: &str = r#"apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: labelled-steps, version: '1'}
workflow:
  input:
    type: object
    additionalProperties: false
    properties:
      hectares: {}
  deadlineSeconds: 86400
  start: size
  steps:
    size:
      label: Check the holding size
      description: Compares the declared holding with the threshold.
      type: choose
      choose:
        type: compare
        all:
          - {value: {type: input, path: /hectares}, greater: 2}
      cases: {matched: large, unmatched: small}
    large: {type: finish, outcome: large, label: Large holding}
    small: {type: finish, outcome: small}
  outcomes:
    large: {type: 'null'}
    small: {type: 'null'}
"#;

/// The same step identities under a later revision: the start step is
/// relabelled, `large` loses its label, and the deadline changes so the
/// revision differs.
fn relabelled_workflow() -> String {
    LABELLED_WORKFLOW
        .replace("version: '1'", "version: '2'")
        .replace("deadlineSeconds: 86400", "deadlineSeconds: 43200")
        .replace("label: Check the holding size", "label: Size the holding")
        .replace(", label: Large holding", "")
}

#[tokio::test]
async fn run_status_carries_the_current_step_label_from_the_package_it_was_admitted_on() {
    let mut h = harness().await;
    std::fs::write(h.project.path().join("workflow.yaml"), LABELLED_WORKFLOW).unwrap();
    h.definition = Definition::load(h.project.path()).expect("labelled workflow");
    let first = h.definition.clone();
    std::fs::write(
        h.project.path().join("workflow.yaml"),
        relabelled_workflow(),
    )
    .unwrap();
    let second = Definition::load(h.project.path()).expect("relabelled workflow");
    assert_ne!(first.digest, second.digest);
    let owner = actor("institution-a", false);
    let flows = [first.workflow.id.clone()];

    let old_large = h
        .store
        .admit_owned(
            &first,
            json!({"hectares": 5}),
            &owner,
            "old-large",
            "binding-a",
        )
        .await
        .unwrap();
    let new_small = h
        .store
        .admit_owned(
            &second,
            json!({"hectares": 1}),
            &owner,
            "new-small",
            "binding-a",
        )
        .await
        .unwrap();
    let new_large = h
        .store
        .admit_owned(
            &second,
            json!({"hectares": 5}),
            &owner,
            "new-large",
            "binding-a",
        )
        .await
        .unwrap();

    // Admitted runs sit on the start step; each reads its own revision's label
    // even after a later revision relabels that step.
    let status = h.store.status_owned(old_large, &owner).await.unwrap();
    assert_eq!(status.step, "size");
    assert_eq!(status.workflow_revision, first.digest);
    assert_eq!(status.step_label.as_deref(), Some("Check the holding size"));
    let status = h.store.status(new_small).await.unwrap();
    assert_eq!(status.workflow_revision, second.digest);
    assert_eq!(status.step_label.as_deref(), Some("Size the holding"));

    // A label is not part of the revision: a relabel-only package keeps the
    // revision, and a run admitted before it keeps the label it was admitted on.
    std::fs::write(
        h.project.path().join("workflow.yaml"),
        LABELLED_WORKFLOW.replace("label: Check the holding size", "label: Weigh the holding"),
    )
    .unwrap();
    let relabelled = Definition::load(h.project.path()).expect("relabel-only workflow");
    assert_eq!(relabelled.digest, first.digest);
    let relabelled_run = h
        .store
        .admit_owned(
            &relabelled,
            json!({"hectares": 1}),
            &owner,
            "relabelled",
            "binding-a",
        )
        .await
        .unwrap();
    assert_eq!(
        h.store
            .status(relabelled_run)
            .await
            .unwrap()
            .step_label
            .as_deref(),
        Some("Weigh the holding")
    );
    assert_eq!(
        h.store
            .status(old_large)
            .await
            .unwrap()
            .step_label
            .as_deref(),
        Some("Check the holding size")
    );

    let worker = Worker::new(h.store.clone(), Arc::new(NoCalls));
    while worker.tick().await.expect("tick") {}

    let labels = |runs: Vec<registry_coordinator::store::RunStatus>| {
        runs.into_iter()
            .map(|run| (run.run_id, (run.step, run.step_label)))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let expected = std::collections::BTreeMap::from([
        (
            old_large,
            ("large".to_owned(), Some("Large holding".to_owned())),
        ),
        (new_small, ("small".to_owned(), None)),
        (new_large, ("large".to_owned(), None)),
        (relabelled_run, ("small".to_owned(), None)),
    ]);
    assert_eq!(labels(h.store.list_runs(10).await.unwrap()), expected);
    assert_eq!(
        labels(h.store.list_owned(10, &owner, &flows).await.unwrap()),
        expected
    );

    // An unlabelled step serializes the member as null, like the other
    // optional status members.
    let unlabelled = serde_json::to_value(h.store.status(new_large).await.unwrap()).unwrap();
    assert_eq!(unlabelled["step"], "large");
    assert_eq!(unlabelled["stepLabel"], Value::Null);
    let labelled = serde_json::to_value(h.store.status(old_large).await.unwrap()).unwrap();
    assert_eq!(labelled["stepLabel"], "Large holding");

    // The history names the step that a run went on to beside its identifier.
    let reader = actor("operator", true);
    let route = |history: registry_coordinator::store::RunHistory| {
        let history = serde_json::to_value(history).unwrap();
        let entries = history["items"].as_array().unwrap().clone();
        let mut chosen = entries
            .iter()
            .filter(|entry| entry["kind"] == "route-chosen");
        let route = chosen.next().expect("one route").clone();
        assert!(chosen.next().is_none());
        let others = entries
            .iter()
            .filter(|entry| entry["kind"] != "route-chosen");
        assert!(others.clone().count() > 0);
        for entry in others {
            assert!(entry.get("resultLabel").is_none(), "{entry}");
        }
        route
    };
    let labelled = route(
        h.store
            .history_owned(old_large, 20, None, &reader)
            .await
            .unwrap(),
    );
    assert_eq!(labelled["result"], "large");
    assert_eq!(labelled["resultLabel"], "Large holding");
    let unlabelled = route(
        h.store
            .history_owned(new_large, 20, None, &reader)
            .await
            .unwrap(),
    );
    assert_eq!(unlabelled["result"], "large");
    assert!(unlabelled.get("resultLabel").is_none(), "{unlabelled}");

    // A definition that cannot be opened has no names, and the rest stays.
    h.sql(&format!(
        "UPDATE {{schema}}.runs SET snapshot=(SELECT snapshot FROM {{schema}}.runs WHERE run_id='{new_large}') WHERE run_id='{old_large}'"
    ))
    .await;
    let nameless = route(
        h.store
            .history_owned(old_large, 20, None, &reader)
            .await
            .unwrap(),
    );
    assert_eq!(nameless["result"], "large");
    assert!(nameless.get("resultLabel").is_none(), "{nameless}");

    // Retention erases the frozen definition with the payload; the label goes
    // with it while the rest of the status remains readable.
    h.sql(&format!(
        "UPDATE {{schema}}.runs SET snapshot=NULL,input=NULL,outputs=NULL,terminal_output=NULL,payload_erased_at=transaction_timestamp() WHERE run_id='{old_large}'"
    ))
    .await;
    let erased = h.store.status_owned(old_large, &owner).await.unwrap();
    assert_eq!(erased.state, "finished");
    assert_eq!(erased.step, "large");
    assert_eq!(erased.step_label, None);
}

struct NoCalls;
#[async_trait]
impl AdapterSet for NoCalls {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }
    async fn call(&self, _request: &CallRequest) -> CallOutcome {
        panic!("a compare workflow makes no call")
    }
}

#[path = "support/state_schema.rs"]
mod state_schema;

#[path = "support/decision_evaluation.rs"]
mod decision_evaluation;

#[path = "support/stopped_runs.rs"]
mod stopped_runs;

#[path = "support/held_runs.rs"]
mod held_runs;

#[path = "support/story.rs"]
mod story;

#[path = "support/run_history.rs"]
mod run_history;

#[path = "support/first_send.rs"]
mod first_send;
#[path = "support/own_database.rs"]
mod own_database;
#[path = "support/postgres_tool.rs"]
mod postgres_tool;
#[path = "support/sent_record.rs"]
mod sent_record;
