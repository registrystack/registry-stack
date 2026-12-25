// SPDX-License-Identifier: Apache-2.0
//! A correction repeats the report and the question that come before the
//! review. Real PostgreSQL checkpoints with synthetic products. As Casework
//! does, the review stand-in recognises a repeated idempotency key and keeps
//! one request for each policy, version of a subject and piece of work.
#![cfg(feature = "postgres-test")]
#[path = "support/correction_notices.rs"]
mod correction_notices;
#[allow(dead_code)]
#[path = "support/office_answer/mod.rs"]
mod office_answer;
#[path = "support/repeat_withdrawals.rs"]
mod repeat_withdrawals;
mod support;

use async_trait::async_trait;
use office_answer::{
    casework::{CaseworkOfficeProfile, NativeCasework},
    require_distinct_databases, LocalDistrictIssuer, CASEWORK_AUDIENCE,
};
use registry_casework_client::{DecisionKind, ReviewRequestLifecycle};
use registry_coordinator::{
    adapters::{ConnectionConfig, HttpAdapters},
    definition::{CompletionDefinition, Definition},
    protocol::{AdapterSet, CallOutcome, CallRequest, CompletionObservation, Operation},
    reason::{CoordinatorReason, CoordinatorReasonCode, OperatorReference},
    runtime::CaseworkConnectionConfig,
    store::{Actor, EffectState, RunInspection, Store},
    worker::Worker,
};
use repeat_withdrawals::TAKE_BACK;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::sync::Notify;
use uuid::Uuid;

const RECORD: &str = "00000000-0000-4000-8000-000000000001";
const QUESTION: &str = "site-question";
const REVIEW: &str = "permit-review";
const OVERDUE: &str = "overdue-correction";

/// Without an answer in time, the officer decides anyway.
const ANSWER_LIMIT_ASKS_THE_OFFICER: [(&str, &str, &str); 3] = [
    (
        "procedure.bpmn",
        r#"sourceRef="AnswerLimit" targetRef="unanswered""#,
        r#"sourceRef="AnswerLimit" targetRef="request-review""#,
    ),
    (
        "procedure.bpmn",
        "<incoming>F29</incoming><incoming>F30</incoming>",
        "<incoming>F29</incoming>",
    ),
    (
        "procedure.bpmn",
        "<incoming>F7</incoming><incoming>F11</incoming>",
        "<incoming>F7</incoming><incoming>F11</incoming><incoming>F30</incoming>",
    ),
];

/// An approval is recorded in the register, on the version that was read.
const RECORD_APPROVAL: [(&str, &str, &str); 6] = [
    (
        "workflow.yaml",
        "  id: repeat-checks\n  version: '1'\n",
        "  id: repeat-checks\n  version: '1'\ncontracts:\n  permits: {type: breg, source: permits.contract.json}\n",
    ),
    (
        "workflow.yaml",
        "    connection: review\nworkflow:\n",
        "    connection: review\n  approve:\n    uses: breg.invoke-action/v1\n    connection: applications\n    action: {contract: permits, id: approve-application}\nworkflow:\n",
    ),
    (
        "workflow.yaml",
        "    approved: {type: finish, outcome: approved}\n",
        r#"    approve:
      type: call
      operation: approve
      ifUnchanged: read-application
      input:
        type: fields
        fields:
          input:
            type: fields
            fields:
              applicationId: {type: step, step: read-application, path: /data/recordId}
              activity: {type: literal, value: Food stall}
              site: {type: literal, value: Market square}
    approved: {type: finish, outcome: approved}
"#,
    ),
    (
        "procedure.bpmn",
        r#"sourceRef="decide" targetRef="approved""#,
        r#"sourceRef="decide" targetRef="approve""#,
    ),
    (
        "procedure.bpmn",
        r#"<endEvent id="approved"><incoming>F19</incoming></endEvent>"#,
        r#"<serviceTask id="approve" name="Record the approval"><incoming>F19</incoming><outgoing>F36</outgoing></serviceTask>
    <endEvent id="approved"><incoming>F36</incoming></endEvent>"#,
    ),
    (
        "procedure.bpmn",
        r#"    <sequenceFlow id="F29""#,
        r#"    <sequenceFlow id="F36" sourceRef="approve" targetRef="approved"/>
    <sequenceFlow id="F29""#,
    ),
];

/// Let the next check of every open wait come due.
const CHECK_NOW: &str =
    "UPDATE {schema}.completion_waits SET not_before=clock_timestamp()-interval '1 second';
     UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'";

/// What an accepted request does before the product answers.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    LoseReply,
    StopWorker,
}

/// What Messaging does with one message in place of accepting it.
enum MessageFault {
    /// It answers this and accepts nothing.
    Answer(CallOutcome),
    /// The worker stops before the message arrives.
    StopBefore,
    /// It answers this and accepts nothing, but only once the test goes on.
    Late(CallOutcome),
    /// It accepts the message, and then this happens.
    After(Fault),
}

#[derive(Default)]
struct World {
    revision: u32,
    submitted_at: Option<Value>,
    /// The state of the site report for each revision.
    reports: BTreeMap<u32, &'static str>,
    calls: Vec<CallRequest>,
    /// Accepted review requests by idempotency key.
    accepted: BTreeMap<String, Value>,
    /// The first submission of each policy and subject version, with its key.
    submitted: Vec<(Value, String)>,
    /// The next status an officer records for a request under each policy.
    decisions: BTreeMap<&'static str, &'static str>,
    results: BTreeMap<String, Value>,
    fault: Option<(&'static str, Fault)>,
    /// The first reply to each withdrawal by idempotency key.
    withdrawals: BTreeMap<String, Value>,
    withdrawal_fault: Option<Fault>,
    /// The next reply to a withdrawal carries this result instead.
    wrong_answer: Option<Value>,
    /// The record version that each register change was prepared on.
    writes: Vec<String>,
    /// Stop the worker while it reads the next review result.
    stop_reading: bool,
    /// The next answers of the register to a lookup and an in-force read.
    register: VecDeque<CallOutcome>,
    /// The public reason that the next decisions give.
    reason: Option<&'static str>,
    /// The messages that Messaging accepted, by idempotency key.
    messages: BTreeMap<String, Value>,
    /// How Messaging meets the next messages. It accepts any other.
    message_faults: VecDeque<MessageFault>,
}

impl World {
    /// Record the decision about a request, with its public reason.
    fn record(&mut self, accepted: &Value, status: &str) -> Value {
        let mut result = result(accepted, status);
        if let Some(reason) = self.reason {
            result["publicReason"] = json!(reason);
        }
        let id = accepted["requestId"].as_str().unwrap().to_owned();
        self.results.insert(id, result.clone());
        result
    }
}

#[derive(Default)]
struct Products {
    world: Mutex<World>,
    stopped: Notify,
    resumed: Notify,
    /// The real product, when a test uses one in place of the stand-in.
    casework: Option<Arc<HttpAdapters>>,
}

/// The end of a review request, as Casework records it now.
fn result(accepted: &Value, status: &str) -> Value {
    let now = chrono::Utc::now();
    let mut result = accepted.clone();
    result["resultId"] = json!(Uuid::new_v4());
    result["status"] = json!(status);
    result["completedAt"] = json!(now);
    result["availableUntil"] = json!(now + chrono::Duration::days(30));
    result
}

impl Products {
    fn report(&self, revision: &str) -> Value {
        let world = self.world.lock().unwrap();
        let state = world.reports[&revision.parse::<u32>().unwrap()];
        json!({"status":200,"body":{"revision":revision,"state":state}})
    }

    fn reports_read(&self) -> Vec<String> {
        let world = self.world.lock().unwrap();
        world
            .calls
            .iter()
            .filter(|call| call.operation == Operation::ExternalGet)
            .map(|call| call.input["query"]["revision"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Every submission under one policy, including repeated ones.
    fn submissions(&self, policy: &str) -> Vec<CallRequest> {
        let world = self.world.lock().unwrap();
        world
            .calls
            .iter()
            .filter(|call| call.input["policy"]["id"] == policy)
            .cloned()
            .collect()
    }

    /// Take a request back unless its office has answered. As Casework does,
    /// repeat the first reply to a repeated key.
    async fn withdraw(&self, request: &CallRequest) -> CallOutcome {
        let (reply, fault) = {
            let mut guard = self.world.lock().unwrap();
            let world = &mut *guard;
            let key = request.idempotency_key.clone().unwrap();
            let accepted = &request.input["request"];
            let id = accepted["requestId"].as_str().unwrap();
            if !world.withdrawals.contains_key(&key) {
                let policy = accepted["policy"]["id"].as_str().unwrap();
                if let Some(status) = world.decisions.remove(policy) {
                    world.record(accepted, status);
                }
                let outcome = if world.results.contains_key(id) {
                    "already-terminal"
                } else {
                    let cancelled = result(accepted, "cancelled");
                    world.results.insert(id.into(), cancelled);
                    "cancelled"
                };
                let reply = json!({"outcome":outcome,"result":world.results[id]});
                world.withdrawals.insert(key.clone(), reply);
            }
            let reply = match world.wrong_answer.take() {
                Some(other) => json!({"outcome":"already-terminal","result":other}),
                None => world.withdrawals[&key].clone(),
            };
            (reply, world.withdrawal_fault.take())
        };
        match fault {
            Some(Fault::StopWorker) => {
                self.stopped.notify_one();
                std::future::pending().await
            }
            Some(Fault::LoseReply) => CallOutcome::UncertainRetryable {
                code: "transport-uncertain".into(),
                retry_after: None,
            },
            None => CallOutcome::Success(reply),
        }
    }

    /// Accept a message once. As Messaging does, answer a repeated key with
    /// its first receipt, and refuse that key for another message.
    async fn take_message(&self, request: &CallRequest) -> CallOutcome {
        let fault = self.world.lock().unwrap().message_faults.pop_front();
        match fault {
            Some(MessageFault::Answer(answer)) => return answer,
            Some(MessageFault::Late(answer)) => {
                self.stopped.notify_one();
                self.resumed.notified().await;
                return answer;
            }
            Some(MessageFault::StopBefore) => {
                self.stopped.notify_one();
                std::future::pending::<()>().await;
            }
            _ => {}
        }
        {
            let mut world = self.world.lock().unwrap();
            let key = request.idempotency_key.clone().unwrap();
            let kept = world
                .messages
                .entry(key)
                .or_insert_with(|| request.input.clone());
            assert_eq!(kept, &request.input, "one key carries one message");
        }
        match fault {
            Some(MessageFault::After(Fault::StopWorker)) => {
                self.stopped.notify_one();
                std::future::pending().await
            }
            Some(MessageFault::After(Fault::LoseReply)) => CallOutcome::Uncertain {
                code: "transport-uncertain".into(),
            },
            _ => CallOutcome::Success(support::receipt()),
        }
    }

    /// The withdrawals of the requests under one policy, with repeated ones.
    fn withdrawn(&self, policy: &str) -> Vec<CallRequest> {
        let world = self.world.lock().unwrap();
        world
            .calls
            .iter()
            .filter(|call| {
                call.operation == Operation::CancelReviewRequest
                    && call.input["request"]["policy"]["id"] == policy
            })
            .cloned()
            .collect()
    }

    /// The distinct requests an officer can see under one policy.
    fn opened(&self, policy: &str) -> usize {
        let world = self.world.lock().unwrap();
        world
            .accepted
            .values()
            .filter(|accepted| accepted["policy"]["id"] == policy)
            .count()
    }
}

#[async_trait]
impl AdapterSet for Products {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn prepare_reviewed_action(
        &self,
        request: &CallRequest,
        target: &str,
        record_type: &str,
    ) -> Result<Option<Vec<u8>>, CallOutcome> {
        assert_eq!(request.operation, Operation::InvokeBregAction);
        assert_eq!(
            (target, record_type),
            ("applicationId", "permit-application")
        );
        let revision = self.world.lock().unwrap().revision;
        Ok(Some(revision.to_string().into_bytes()))
    }

    async fn call_prepared(&self, request: &CallRequest, prepared: Option<&[u8]>) -> CallOutcome {
        if request.operation != Operation::InvokeBregAction {
            return self.call(request).await;
        }
        let version = String::from_utf8(prepared.unwrap().to_vec()).unwrap();
        let mut world = self.world.lock().unwrap();
        assert_eq!(version, world.revision.to_string());
        world.writes.push(version);
        CallOutcome::Success(json!({
            "action":"approve-application","applicationId":request.input["input"]["applicationId"],
            "results":{"decided-application":{"recordType":"permit-application",
                "recordId":request.input["input"]["applicationId"],"revision":world.revision + 1}}
        }))
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        if let (Operation::SubmitReviewRequest | Operation::CancelReviewRequest, Some(casework)) =
            (request.operation, &self.casework)
        {
            self.world.lock().unwrap().calls.push(request.clone());
            return casework.call(request).await;
        }
        if request.operation == Operation::CancelReviewRequest {
            self.world.lock().unwrap().calls.push(request.clone());
            return self.withdraw(request).await;
        }
        if request.operation == Operation::SubmitMessage {
            self.world.lock().unwrap().calls.push(request.clone());
            return self.take_message(request).await;
        }
        let mut key = request.idempotency_key.clone();
        let fault = {
            let mut world = self.world.lock().unwrap();
            world.calls.push(request.clone());
            match request.operation {
                Operation::LookupRecord | Operation::ReadInForce => {
                    return world.register.pop_front().expect("one answer per call");
                }
                Operation::ReadRecord if request.input["collection"] == "inspectors" => {
                    return CallOutcome::Success(json!({
                        "data":{"recordId":request.input["recordId"],"revisionId":"1","domainData":{}},
                        "meta":{"registryId":"permit-register","datasetId":"inspectors",
                            "recordTypeId":"inspector"}
                    }));
                }
                Operation::ReadRecord => {
                    let mut data = json!({"status":"submitted",
                        "digest":format!("sha256:{}", "a".repeat(64))});
                    if let Some(at) = &world.submitted_at {
                        data["submittedAt"] = at.clone();
                    }
                    return CallOutcome::Success(json!({
                        "data":{"recordId":request.input["recordId"],"revisionId":world.revision.to_string(),"domainData":data},
                        "meta":{"registryId":"permit-register","datasetId":"applications",
                            "recordTypeId":"permit-application"}
                    }));
                }
                Operation::ExternalGet => {
                    drop(world);
                    let revision = request.input["query"]["revision"].as_str().unwrap();
                    return CallOutcome::Success(self.report(revision));
                }
                Operation::SubmitReviewRequest => {}
                operation => panic!("unexpected operation {}", operation.as_str()),
            }
            if !world.accepted.contains_key(key.as_ref().unwrap()) {
                let binding = |input: &Value| {
                    let subject = &input["subject"];
                    ["source", "type", "id", "version"]
                        .map(|field| subject[field].clone())
                        .into_iter()
                        .chain([input["policy"]["id"].clone(), input["work"].clone()])
                        .collect::<Vec<_>>()
                };
                let earlier = world
                    .submitted
                    .iter()
                    .find(|(input, _)| binding(input) == binding(&request.input))
                    .cloned();
                match earlier {
                    Some((input, first)) if input == request.input => key = Some(first),
                    // Casework answers 409 `review.submission-conflict`.
                    Some(_) => {
                        return CallOutcome::Refused {
                            code: "product-refused".into(),
                        }
                    }
                    None => {
                        let submitted = (request.input.clone(), key.clone().unwrap());
                        world.submitted.push(submitted);
                    }
                }
            }
            let policy = &request.input["policy"]["id"];
            match world.fault {
                Some((failing, fault)) if policy == failing => {
                    world.fault = None;
                    Some(fault)
                }
                _ => None,
            }
        };
        let accepted = {
            let mut world = self.world.lock().unwrap();
            world
                .accepted
                .entry(key.unwrap())
                .or_insert_with(|| {
                    json!({
                        "requestId":Uuid::new_v4(),
                        "subject":request.input["subject"],
                        "policy":{"id":request.input["policy"]["id"],"version":"1",
                            "digest":format!("sha256:{}", "b".repeat(64))},
                        "submissionDigest":format!("sha256:{}", "c".repeat(64)),
                    })
                })
                .clone()
        };
        match fault {
            Some(Fault::StopWorker) => {
                self.stopped.notify_one();
                std::future::pending().await
            }
            Some(Fault::LoseReply) => CallOutcome::Uncertain {
                code: "response-lost".into(),
            },
            None => CallOutcome::Success(accepted),
        }
    }

    async fn observe_completion(
        &self,
        request: &CallRequest,
        accepted: &Value,
        completion: &CompletionDefinition,
    ) -> CompletionObservation {
        if request.operation == Operation::ExternalGet {
            let revision = request.input["query"]["revision"].as_str().unwrap();
            let body = self.report(revision)["body"].clone();
            return if body["state"] == "pending" {
                CompletionObservation::Pending { retry_after: None }
            } else {
                CompletionObservation::Settled(
                    json!({"state":"complete","result":{"revision":body["revision"],"finding":body["state"]}}),
                )
            };
        }
        if let Some(casework) = &self.casework {
            return casework
                .observe_completion(request, accepted, completion)
                .await;
        }
        let stopped = std::mem::take(&mut self.world.lock().unwrap().stop_reading);
        if stopped {
            self.stopped.notify_one();
            std::future::pending::<()>().await;
        }
        let mut world = self.world.lock().unwrap();
        let id = accepted["requestId"].as_str().unwrap().to_owned();
        if let Some(result) = world.results.get(&id) {
            return CompletionObservation::Settled(result.clone());
        }
        let policy = accepted["policy"]["id"].as_str().unwrap();
        let Some(status) = world.decisions.remove(policy) else {
            return CompletionObservation::Pending { retry_after: None };
        };
        CompletionObservation::Settled(world.record(accepted, status))
    }
}

struct Journey {
    url: String,
    namespace: String,
    store: Arc<Store>,
    products: Arc<Products>,
    definition: Definition,
    run: Uuid,
}

impl Journey {
    /// Start the project that takes its reviews back and records an approval.
    async fn taking_back(casework: Option<Arc<HttpAdapters>>) -> Self {
        Self::start_against(&[TAKE_BACK, &RECORD_APPROVAL[..]].concat(), casework).await
    }

    /// The same project with reports that need no question.
    async fn taking_back_the_review() -> Self {
        let h = Self::taking_back(None).await;
        h.clear_reports();
        h
    }

    fn clear_reports(&self) {
        self.world(|world| {
            world.reports = BTreeMap::from([(1, "clear"), (2, "clear"), (3, "clear")]);
        });
    }

    /// Start with an unclear report, so the site office is asked.
    async fn start() -> Self {
        Self::start_with(&[]).await
    }

    /// Start with changes to the project's files.
    async fn start_with(changes: &[(&str, &str, &str)]) -> Self {
        Self::start_against(changes, None).await
    }

    async fn start_against(
        changes: &[(&str, &str, &str)],
        casework: Option<Arc<HttpAdapters>>,
    ) -> Self {
        Self::admit(Self::project(changes), casework).await
    }

    fn project(changes: &[(&str, &str, &str)]) -> Definition {
        Definition::load(Self::files(changes).path()).unwrap()
    }

    fn files(changes: &[(&str, &str, &str)]) -> tempfile::TempDir {
        let project = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/repeat-checks");
        let copy = tempfile::tempdir().unwrap();
        for name in ["functions.rhai", "workflow.yaml", "procedure.bpmn"] {
            let mut source = std::fs::read_to_string(project.join(name)).unwrap();
            for (_, from, to) in changes.iter().filter(|(file, ..)| *file == name) {
                assert_eq!(source.matches(from).count(), 1, "{from:?}");
                source = source.replace(from, to);
            }
            std::fs::write(copy.path().join(name), source).unwrap();
        }
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(
                "../../products/coordinator/examples/permit-decision/generated/permits.contract.json",
            ),
            copy.path().join("permits.contract.json"),
        )
        .unwrap();
        copy
    }

    async fn admit(definition: Definition, casework: Option<Arc<HttpAdapters>>) -> Self {
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("COORDINATOR_TEST_DATABASE_URL must name a disposable PostgreSQL database");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
        store.migrate().await.unwrap();
        let products = Arc::new(Products {
            casework,
            ..Products::default()
        });
        let mut journey = Self {
            url,
            namespace,
            store,
            products,
            definition,
            run: Uuid::nil(),
        };
        journey.apply_for(RECORD).await;
        journey
    }

    /// Start the case of one application, with products that know no other.
    async fn apply_for(&mut self, record: &str) {
        self.world(|world| {
            *world = World {
                revision: 1,
                reports: BTreeMap::from([(1, "unclear"), (2, "unclear"), (3, "unclear")]),
                ..World::default()
            };
        });
        self.run = self
            .store
            .admit(
                &self.definition,
                json!({"applicationId":record}),
                "producer",
                record,
                "binding-a",
            )
            .await
            .unwrap();
    }

    fn world(&self, change: impl FnOnce(&mut World)) {
        change(&mut self.products.world.lock().unwrap());
    }

    async fn sql(&self, sql: &str) {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        client
            .batch_execute(&sql.replace("{schema}", &self.namespace))
            .await
            .unwrap();
    }

    /// Run a fresh worker until nothing is due.
    async fn drain(&self) {
        let worker = Worker::new(self.store.clone(), self.products.clone());
        while worker.tick().await.unwrap() {}
    }

    /// Let the next check of every open wait come due, then run it.
    async fn check_again(&self) {
        self.sql(CHECK_NOW).await;
        self.drain().await;
    }

    async fn decide(&self, policy: &'static str, status: &'static str) {
        self.world(|world| {
            world.decisions.insert(policy, status);
        });
        self.check_again().await;
    }

    async fn resubmit(&self) {
        self.world(|world| {
            world.revision += 1;
            world.submitted_at = Some(json!(chrono::Utc::now()));
        });
        self.check_again().await;
    }

    /// Answer the question, review the revision and request changes.
    async fn request_changes(&self) {
        self.drain().await;
        self.decide(QUESTION, "answered").await;
        self.decide(REVIEW, "changes-requested").await;
        self.assert_at("read-application").await;
    }

    async fn open_wait_times_out(&self) {
        self.expire_the_open_wait().await;
        self.check_again().await;
    }

    async fn expire_the_open_wait(&self) {
        self.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp(),started_at=clock_timestamp()-interval '14 days'")
            .await;
    }

    /// The office answers after the time limit and before the withdrawal.
    async fn answer_late(&self, policy: &'static str, status: &'static str) {
        self.world(|world| {
            world.decisions.insert(policy, status);
        });
        self.open_wait_times_out().await;
    }

    /// The wait ends without an answer; the withdrawal is due and not sent.
    async fn stop_before_the_withdrawal(&self, withdrawal: &str) {
        self.expire_the_open_wait().await;
        self.sql(
            "UPDATE {schema}.completion_waits SET not_before=clock_timestamp()-interval '1 second';
             UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'",
        )
        .await;
        let worker = Worker::new(self.store.clone(), self.products.clone());
        assert!(worker.tick().await.unwrap());
        self.assert_at(withdrawal).await;
    }

    fn writes(&self) -> Vec<String> {
        self.products.world.lock().unwrap().writes.clone()
    }

    /// The inspection, which the maintained client must be able to read.
    async fn inspect(&self) -> RunInspection {
        let inspection = self.store.inspect(self.run, "binding-a").await.unwrap();
        let sent = serde_json::to_value(&inspection).unwrap();
        let read: registry_coordinator_client::RunInspection = serde_json::from_value(sent.clone())
            .unwrap_or_else(|refusal| panic!("the client refuses it: {refusal}: {sent}"));
        assert_eq!(serde_json::to_value(read).unwrap(), sent);
        inspection
    }

    async fn assert_at(&self, step: &str) {
        let run = self.inspect().await.run;
        assert_eq!(
            (run.state.as_str(), run.step.as_str(), run.failure_code),
            ("running", step, None)
        );
    }

    async fn cancel(&self) -> Result<String, String> {
        let reason = CoordinatorReason {
            reason_code: CoordinatorReasonCode::RequestWithdrawn,
            operator_reference: Some(OperatorReference::parse("ticket-1").unwrap()),
        };
        self.store
            .cancel_owned(self.run, &operator(), &reason)
            .await
            .map(|run| run.state)
            .map_err(|error| error.code)
    }

    /// The run limit ended the case and one office took it over.
    async fn assert_handed_over_once(&self) {
        for _ in 0..2 {
            let ended = self.inspect().await;
            assert_eq!(
                (ended.run.state.as_str(), ended.run.outcome),
                ("expired", None)
            );
            assert!(ended.waits.is_empty());
            let duty = ended.follow_up.expect("one duty");
            assert_eq!((duty.office.as_str(), duty.resolved_at), ("permits", None));
            self.check_again().await;
        }
    }

    async fn reach_the_run_limit(&self) {
        self.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
            .await;
        self.check_again().await;
    }
}

fn operator() -> Actor {
    Actor {
        issuer: "https://issuer.example.invalid".into(),
        subject: "operator".into(),
        client_id: "operator-client".into(),
        operator: true,
    }
}

fn keys(calls: &[CallRequest]) -> Vec<&str> {
    calls
        .iter()
        .map(|call| call.idempotency_key.as_deref().unwrap())
        .collect()
}

#[tokio::test]
async fn the_review_of_a_corrected_revision_sees_the_new_report() {
    let h = Journey::start().await;
    h.world(|world| {
        world.reports.insert(1, "clear");
        world.reports.insert(2, "pending");
    });
    h.drain().await;
    h.decide(REVIEW, "changes-requested").await;
    h.assert_at("read-application").await;
    h.resubmit().await;

    // The report on revision 2 is outstanding. Nothing may use the old one.
    h.assert_at("await-site").await;
    assert_eq!(h.products.reports_read(), ["1", "2"]);
    assert_eq!(h.products.submissions(REVIEW).len(), 1);
    let waiting = h.inspect().await;
    assert_eq!(waiting.waits.len(), 1);
    assert_eq!(
        waiting.waits[0].observations, 1,
        "the wait counts from the new report"
    );
    let opened = waiting.waits[0].timeout_at - waiting.run.admitted_at;
    assert!(opened >= chrono::Duration::days(7));

    h.world(|world| {
        world.reports.insert(2, "unclear");
    });
    h.check_again().await;
    h.decide(QUESTION, "answered").await;
    h.assert_at("await-review").await;
    let reviews = h.products.submissions(REVIEW);
    let seen = |call: &CallRequest| call.input["context"]["snapshot"].clone();
    assert_eq!(
        reviews.iter().map(seen).collect::<Vec<_>>(),
        [
            json!({"finding":"clear","reportRevision":"1"}),
            json!({"finding":"unclear","reportRevision":"2"})
        ]
    );
    h.decide(REVIEW, "approved").await;
    let finished = h.inspect().await;
    assert_eq!(finished.run.outcome.as_deref(), Some("approved"));
    assert!(finished.waits.is_empty() && finished.follow_up.is_none());
}

#[tokio::test]
async fn a_crash_or_lost_reply_repeats_no_question_and_loses_none() {
    for fault in [Fault::LoseReply, Fault::StopWorker] {
        let h = Journey::start().await;
        h.request_changes().await;
        h.world(|world| world.fault = Some((QUESTION, fault)));
        if fault == Fault::LoseReply {
            h.resubmit().await;
            let held = h.inspect().await;
            assert_eq!(
                (held.run.step.as_str(), held.run.uncertain),
                ("ask-site", true)
            );
            h.store.retry_same(h.run, "binding-a").await.unwrap();
        } else {
            tokio::select! {
                () = h.resubmit() => panic!("the worker stops during the question"),
                () = h.products.stopped.notified() => {}
            }
            h.sql(
                "UPDATE {schema}.jobs SET lease_expires_at=clock_timestamp() WHERE state='leased'",
            )
            .await;
            h.drain().await;
            if h.inspect().await.run.uncertain {
                h.store.retry_same(h.run, "binding-a").await.unwrap();
            }
        }
        h.drain().await;
        h.assert_at("await-answer").await;

        let asked = h.products.submissions(QUESTION);
        let keys = keys(&asked);
        assert_eq!(asked.len(), 3);
        assert_ne!(keys[0], keys[1], "a new revision asks a new question");
        assert_eq!(keys[1], keys[2], "recovery repeats the original command");
        assert_eq!(asked[1].input, asked[2].input);
        assert_eq!(h.products.opened(QUESTION), 2);

        h.decide(QUESTION, "answered").await;
        h.decide(REVIEW, "approved").await;
        assert_eq!(h.inspect().await.run.outcome.as_deref(), Some("approved"));
        assert_eq!(h.products.opened(REVIEW), 2);
    }
}

/// Casework would answer the second visit with the first request.
#[tokio::test]
async fn a_repeated_question_about_another_record_stops_before_it_is_sent() {
    let h = Journey::start_with(&[(
        "functions.rhai",
        r#"        policy: #{id: "site-question"},
        subject: subject(data),"#,
        r#"        policy: #{id: "site-question"},
        subject: subject(#{recordId: "plan-7", revisionId: "4", domainData: data.domainData}),"#,
    )])
    .await;
    h.drain().await;
    let stopped = h.inspect().await;
    assert_eq!(
        (stopped.run.state.as_str(), stopped.run.step.as_str()),
        ("failed", "ask-site")
    );
    assert_eq!(
        stopped.run.failure_code.as_deref(),
        Some("review-record-mismatch")
    );
    assert!(!stopped.run.uncertain);
    assert_eq!(stopped.run.office.as_deref(), Some("permits"));
    assert!(h.products.submissions(QUESTION).is_empty());
}

/// The overdue route may not read the officer's old decision as a new answer.
#[tokio::test]
async fn an_overdue_question_under_the_same_policy_stops_before_it_is_sent() {
    let h = Journey::start_with(&[(
        "functions.rhai",
        r#"policy: #{id: "overdue-correction"}"#,
        r#"policy: #{id: "permit-review"}"#,
    )])
    .await;
    h.request_changes().await;
    h.open_wait_times_out().await;
    let stopped = h.inspect().await.run;
    assert_eq!(
        (stopped.state.as_str(), stopped.step.as_str()),
        ("failed", "ask-office")
    );
    assert_eq!(
        stopped.failure_code.as_deref(),
        Some("review-already-requested")
    );
    assert!(!stopped.uncertain);
    assert_eq!(stopped.office.as_deref(), Some("permits"));
    assert_eq!(h.products.submissions(REVIEW).len(), 1);
}

/// A question of the procedure's owner names its own step, so the same policy
/// and version ask somebody, also in a workflow with a correction.
#[tokio::test]
async fn an_owners_question_under_the_same_policy_is_asked() {
    let h = Journey::start_with(&[
        (
            "functions.rhai",
            r#"        policy: #{id: "overdue-correction"},
        subject: args.result.subject,"#,
            r#"        policy: #{id: "permit-review"},
        subject: #{
            source: args.result.subject.source, type: args.result.subject.type,
            id: args.result.subject.id, version: args.result.subject.version
        },"#,
        ),
        (
            "workflow.yaml",
            "    connection: review\nworkflow:\n",
            "    connection: review\n  ask-owner-question:\n    uses: casework.submit-review-request/v1\n    connection: review\n    ownWork: true\nworkflow:\n",
        ),
        (
            "workflow.yaml",
            "      report: {completionOutput: {operation: site-report, name: report}}\n    output: {operationInput: submit-review}\noperations:\n",
            "      report: {completionOutput: {operation: site-report, name: report}}\n    output: {operationInput: ask-owner-question}\noperations:\n",
        ),
        (
            "workflow.yaml",
            "      operation: submit-review\n      input:\n        type: transform\n        transform: overdue-question\n",
            "      operation: ask-owner-question\n      input:\n        type: transform\n        transform: overdue-question\n",
        ),
    ])
    .await;
    h.request_changes().await;
    h.open_wait_times_out().await;
    h.assert_at("await-office").await;
    let asked = h.products.submissions(REVIEW);
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].input.get("work"), None);
    assert_eq!(asked[1].input["work"]["step"], "ask-office");
    assert_eq!(h.products.opened(REVIEW), 2);
}

#[tokio::test]
async fn an_open_repeated_question_is_never_dropped() {
    let h = Journey::start().await;
    h.request_changes().await;
    h.resubmit().await;
    h.assert_at("await-answer").await;
    assert_eq!(h.cancel().await.unwrap_err(), "cancel-refused");
    h.assert_at("await-answer").await;
    h.reach_the_run_limit().await;
    h.assert_handed_over_once().await;
    assert_eq!(h.products.opened(QUESTION), 2);
    assert_eq!(h.products.opened(REVIEW), 1);

    // A question whose reply was lost may be open as well.
    let h = Journey::start().await;
    h.request_changes().await;
    h.world(|world| world.fault = Some((QUESTION, Fault::LoseReply)));
    h.resubmit().await;
    assert!(h.inspect().await.run.uncertain);
    assert_eq!(h.cancel().await.unwrap_err(), "cancel-refused");
}

#[tokio::test]
async fn an_answered_repeated_question_does_not_block_a_cancel() {
    let h = Journey::start().await;
    h.request_changes().await;
    // Every question has its answer while the applicant works.
    assert_eq!(h.cancel().await.unwrap(), "cancelled");
}

fn accepted_effects(run: &RunInspection) -> Vec<&str> {
    run.effects
        .iter()
        .filter(|effect| matches!(effect.state, EffectState::Accepted))
        .map(|effect| effect.step.as_str())
        .collect()
}

/// Casework closes the first question when the second one arrives.
#[tokio::test]
async fn an_unanswered_question_blocks_a_cancel_only_until_it_is_asked_again() {
    let h = Journey::start_with(&ANSWER_LIMIT_ASKS_THE_OFFICER).await;
    h.drain().await;
    h.open_wait_times_out().await;
    h.assert_at("await-review").await;
    h.decide(REVIEW, "changes-requested").await;
    h.assert_at("read-application").await;
    assert_eq!(h.cancel().await.unwrap_err(), "cancel-refused");

    h.resubmit().await;
    h.assert_at("await-answer").await;
    assert_eq!(h.cancel().await.unwrap_err(), "cancel-refused");
    h.decide(QUESTION, "answered").await;
    h.decide(REVIEW, "changes-requested").await;
    h.assert_at("read-application").await;
    assert_eq!(h.products.opened(QUESTION), 2);
    assert_eq!(h.cancel().await.unwrap(), "cancelled");
}

#[tokio::test]
async fn a_skipped_question_stays_visible_while_it_is_open() {
    for answered in [false, true] {
        let h = Journey::start_with(&ANSWER_LIMIT_ASKS_THE_OFFICER).await;
        h.drain().await;
        if answered {
            h.decide(QUESTION, "answered").await;
        } else {
            h.open_wait_times_out().await;
        }
        h.decide(REVIEW, "changes-requested").await;
        h.world(|world| {
            world.reports.insert(2, "clear");
        });
        h.resubmit().await;
        h.decide(REVIEW, "changes-requested").await;
        h.assert_at("read-application").await;
        assert_eq!(h.products.opened(QUESTION), 1, "the second visit skips it");
        let waiting = h.inspect().await;
        if answered {
            assert_eq!(accepted_effects(&waiting), ["request-review"]);
            assert_eq!(h.cancel().await.unwrap(), "cancelled");
        } else {
            assert_eq!(accepted_effects(&waiting), ["ask-site", "request-review"]);
            assert_eq!(h.cancel().await.unwrap_err(), "cancel-refused");
        }
    }
}

/// The real Casework with the two offices of the procedure.
struct Offices {
    casework: NativeCasework,
    adapters: Arc<HttpAdapters>,
    _issuer: LocalDistrictIssuer,
    _register: registry_platform_testing::TestAuthorizationServer,
    _root: tempfile::TempDir,
}

impl Offices {
    async fn start() -> Self {
        require_distinct_databases();
        let issuer = LocalDistrictIssuer::start().await;
        let office = |queue, team, staff_subject, policy_id| CaseworkOfficeProfile {
            queue,
            team,
            staff_subject,
            policy_id,
            policy_version: "1",
        };
        let casework = NativeCasework::start_custom(
            &issuer,
            include_bytes!("fixtures/repeat-checks-casework.yaml"),
            &[
                office("sites", "site-officers", "site-officer-1", QUESTION),
                office("permits", "permit-officers", "permit-officer-1", REVIEW),
            ],
        )
        .await;

        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let other = support::issuer().await;
        let mut config = support::config(
            root.path(),
            &other,
            "http://127.0.0.1:1/",
            "http://127.0.0.1:1/",
        );
        let mut authorization = config.connections["applications"]
            .authorization()
            .unwrap()
            .clone();
        authorization.token_endpoint = issuer.token_endpoint().parse().unwrap();
        authorization.resource = CASEWORK_AUDIENCE.into();
        authorization.scopes = vec!["casework:request".into()];
        config.connections.insert(
            "review".into(),
            ConnectionConfig::CaseworkReviewProducer(CaseworkConnectionConfig {
                maximum_concurrent_calls: None,
                base_url: format!("{}/", casework.origin).parse().unwrap(),
                authorization,
                profile: "requester".into(),
                producer: "coordinator".into(),
                completion: None,
                result_check_seconds: None,
                request_link: None,
            }),
        );
        Self {
            casework,
            adapters: Arc::new(HttpAdapters::new(&config).unwrap()),
            _issuer: issuer,
            _register: other,
            _root: root,
        }
    }
}

/// Run by products/coordinator/scripts/test-office-answer.sh.
#[tokio::test]
#[ignore = "requires built Casework binaries and a Casework test database"]
async fn native_casework_answers_each_visit_and_keeps_one_request_per_version() {
    let offices = Offices::start().await;
    let casework = &offices.casework;
    let h = Journey::start_against(&[], Some(offices.adapters.clone())).await;
    let decide = async |queue: &str, version: &str, decision: Value| {
        let wait = std::time::Duration::from_secs(10);
        let open = casework
            .wait_for_open_task_for_version(queue, RECORD, version, wait)
            .await;
        let key = format!("{queue}-{version}");
        let task = casework
            .claim(queue, open.task_id, open.revision, &key)
            .await;
        let decision: DecisionKind = serde_json::from_value(decision).unwrap();
        let key = format!("{key}-decide");
        casework
            .decide(queue, task.task_id, task.revision, &key, decision)
            .await
            .unwrap();
        h.check_again().await;
    };

    h.drain().await;
    h.assert_at("await-answer").await;
    let noted = json!({"type":"answer","outcome":"noted"});
    let amend = json!({"type":"changes-requested","outcome":"amend","reason":"Clarify the site."});
    let grant = json!({"type":"approve","outcome":"grant"});
    decide("sites", "1", noted.clone()).await;
    decide("permits", "1", amend).await;
    h.assert_at("read-application").await;
    h.resubmit().await;
    h.assert_at("await-answer").await;
    decide("sites", "2", noted).await;
    decide("permits", "2", grant).await;
    let finished = h.inspect().await.run;
    assert_eq!(finished.outcome.as_deref(), Some("approved"));

    // The stand-in above relies on this: another key for the same policy and
    // version returns the first request, and other content is refused.
    let mut again = h.products.submissions(QUESTION).remove(1);
    let product = h.products.casework.as_ref().unwrap();
    let CallOutcome::Success(first) = product.call(&again).await else {
        panic!("Casework replays the original key")
    };
    again.idempotency_key = Some(Uuid::new_v4().to_string());
    let CallOutcome::Success(second) = product.call(&again).await else {
        panic!("Casework recovers the earlier request")
    };
    assert_eq!(first["requestId"], second["requestId"]);
    again.idempotency_key = Some(Uuid::new_v4().to_string());
    again.input["context"]["snapshot"]["revision"] = json!("other");
    assert!(matches!(
        product.call(&again).await,
        CallOutcome::Refused { code } if code == "product-refused"
    ));
}

#[tokio::test]
async fn a_repeated_question_that_nobody_answers_goes_to_the_office() {
    let h = Journey::start().await;
    h.request_changes().await;
    h.resubmit().await;
    h.assert_at("await-answer").await;
    h.open_wait_times_out().await;
    for _ in 0..2 {
        let ended = h.inspect().await;
        assert_eq!(ended.run.outcome.as_deref(), Some("unanswered"));
        assert!(ended.waits.is_empty());
        assert_eq!(ended.follow_up.expect("one duty").office, "permits");
        h.check_again().await;
    }
    assert_eq!(h.products.opened(QUESTION), 2);
    assert_eq!(h.products.opened(REVIEW), 1);
}

#[tokio::test]
async fn a_cancel_is_refused_while_a_worker_reads_a_repeated_answer() {
    let h = Journey::start().await;
    h.request_changes().await;
    h.resubmit().await;
    h.world(|world| world.stop_reading = true);
    tokio::select! {
        () = h.check_again() => panic!("the worker stops during the read"),
        () = h.products.stopped.notified() => {}
    }
    let claimed = h.inspect().await;
    let step = claimed
        .steps
        .iter()
        .find(|step| step.step == "await-answer");
    assert_eq!(step.unwrap().state, "leased");
    assert_eq!(h.cancel().await.unwrap_err(), "cancel-refused");
    assert!(!h.inspect().await.run.cancel_requested);
}

#[tokio::test]
async fn the_run_limit_ends_the_second_correction_once() {
    let h = Journey::start().await;
    h.request_changes().await;
    h.resubmit().await;
    h.decide(QUESTION, "answered").await;
    h.decide(REVIEW, "changes-requested").await;
    h.assert_at("read-application").await;
    let waiting = h.inspect().await;
    assert_eq!(waiting.waits[0].completion, "revision");
    h.reach_the_run_limit().await;
    h.assert_handed_over_once().await;
    assert_eq!(h.products.reports_read(), ["1", "2"]);
    assert_eq!(h.products.opened(QUESTION), 2);
    assert_eq!(h.products.opened(REVIEW), 2);
}

#[tokio::test]
async fn an_overdue_correction_asks_the_office_about_the_returned_version() {
    let h = Journey::start().await;
    h.request_changes().await;
    // The applicant saved a draft. Only the reviewed version may be named.
    h.world(|world| world.revision = 2);
    h.open_wait_times_out().await;
    h.assert_at("await-office").await;
    let asked = h.products.submissions(OVERDUE);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].input["subject"]["version"], "1");
    assert_eq!(asked[0].input["context"]["snapshot"]["finding"], "unclear");
    let review = h.products.submissions(REVIEW);
    assert_eq!(asked[0].input["subject"], review[0].input["subject"]);
    assert_eq!(h.cancel().await.unwrap_err(), "cancel-refused");
    h.decide(OVERDUE, "answered").await;
    let finished = h.inspect().await;
    assert_eq!(finished.run.outcome.as_deref(), Some("office-answered"));
    assert_eq!(h.products.opened(REVIEW), 1);
}

/// The project with two more register reads before the report: the inspector
/// named for this revision, and the officer on duty.
fn with_lookup_and_duty(project: Definition) -> Definition {
    const READS: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: register-reads, version: '1'}
contracts:
  duty: {type: breg, source: duty.json}
operations:
  find-inspector: {uses: breg.lookup-record/v1, connection: applications}
  find-duty: {uses: breg.read-in-force/v1, connection: applications, record: {contract: duty}}
workflow:
  input: {type: object, additionalProperties: false}
  deadlineSeconds: 3600
  start: find-inspector
  steps:
    find-inspector:
      type: call
      operation: find-inspector
      input:
        type: fields
        fields:
          entity: {type: literal, value: inspectors}
          selector: {type: literal, value: by-application-revision}
          values: {type: literal, value: {revision: '1'}}
      next: find-duty
      onDeclaredRefusal: find-duty
    find-duty:
      type: call
      operation: find-duty
      input:
        type: fields
        fields:
          entity: {type: literal, value: duties}
          subject: {type: literal, value: {district: Colombo}}
          date: {type: literal, value: "2026-06-05"}
      next: done
      onDeclaredRefusal: done
    done: {type: finish, outcome: done}
  outcomes:
    done: {type: 'null'}
"#;
    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("workflow.yaml"), READS).unwrap();
    std::fs::write(
        folder.path().join("duty.json"),
        json!({
            "$schema":"https://json-schema.org/draft/2020-12/schema",
            "$id":"urn:breg:record-type:duty","type":"object","additionalProperties":false,
            "required":["district","startsOn"],
            "properties":{"district":{"type":"string"},
                "startsOn":{"type":"string","format":"date"},
                "endsOn":{"type":"string","format":"date"}},
            "x-registry-temporal":{"startProperty":"startsOn","endProperty":"endsOn",
                "valueKind":"date","semantics":"start-inclusive-end-exclusive",
                "route":"duties","nonOverlapScopeProperties":[["district"]]}
        })
        .to_string(),
    )
    .unwrap();
    let frozen = |definition: Definition| -> Value {
        serde_json::from_str(&definition.snapshot().unwrap()).unwrap()
    };
    let reads = frozen(Definition::load(folder.path()).unwrap());
    let mut frozen = frozen(project);
    let identities = frozen["operationIdentities"].as_array_mut().unwrap();
    identities.extend(
        reads["operationIdentities"]
            .as_array()
            .unwrap()
            .iter()
            .cloned(),
    );
    identities.sort_by_key(|identity| identity["id"].as_str().unwrap().to_owned());
    let flow = &mut frozen["workflow"];
    for step in ["find-inspector", "find-duty"] {
        flow["operations"][step] = reads["workflow"]["operations"][step].clone();
        flow["steps"][step] = reads["workflow"]["steps"][step].clone();
    }
    flow["contracts"]["duty"] = reads["workflow"]["contracts"]["duty"].clone();
    let steps = &mut flow["steps"];
    let from = |step: &str, path: &str| json!({"type":"step","step":step,"path":path});
    steps["find-inspector"]["input"]["fields"]["values"] = json!({"type":"fields",
        "fields":{"revision":from("read-application", "/data/revisionId")}});
    let mut read = steps["read-application"].clone();
    read["input"]["fields"] = json!({"collection":{"type":"literal","value":"inspectors"},
        "recordId":from("find-inspector", "/recordId")});
    read["next"] = json!("find-duty");
    steps["read-inspector"] = read;
    steps["find-inspector"]["next"] = json!("read-inspector");
    steps["find-duty"]["next"] = json!("check-site");
    steps["find-duty"]["onDeclaredRefusal"] = json!("check-site");
    steps["read-application"]["next"] = json!("find-inspector");
    Definition::from_snapshot(&frozen.to_string()).unwrap()
}

#[tokio::test]
async fn a_corrected_revision_repeats_lookups_and_in_force_reads() {
    let project = with_lookup_and_duty(Journey::project(&[]));
    let h = Journey::admit(project, None).await;
    let inspector = |id: &str| {
        CallOutcome::Success(json!({"recordId":id,"revisionId":"1","domainData":{},
            "provenance":{"recordId":id,"revisionId":"1","observedAt":"2026-06-05T09:00:00Z"}}))
    };
    let duty = |id: &str| {
        CallOutcome::Success(json!({"recordId":id,"revisionId":"1",
            "domainData":{"district":"Colombo","startsOn":"2026-01-01"},
            "asOf":"2026-06-05","observedAt":"2026-06-05T09:00:00Z"}))
    };
    let refused = |code: &str| {
        CallOutcome::DeclaredRefusal(
            registry_coordinator::protocol::DeclaredRefusal::new(code).unwrap(),
        )
    };
    let (second, third) = (Uuid::new_v4().to_string(), Uuid::new_v4().to_string());
    h.world(|world| {
        world.reports = BTreeMap::from([(1, "clear"), (2, "clear"), (3, "clear")]);
        world.register = VecDeque::from([
            // Nobody is named for the first revision.
            refused("unresolved"),
            duty(&third),
            // The correction names an inspector, and nobody is on duty.
            inspector(&second),
            refused("none-in-force"),
            // The next one names another. The register then holds two duties.
            inspector(&third),
            CallOutcome::Refused {
                code: "in-force-ambiguous".into(),
            },
            duty(&second),
        ]);
    });
    h.drain().await;
    h.decide(REVIEW, "changes-requested").await;
    h.assert_at("read-application").await;
    h.resubmit().await;
    h.assert_at("await-review").await;
    h.decide(REVIEW, "changes-requested").await;
    h.resubmit().await;

    let held = h.inspect().await.run;
    assert_eq!(
        (held.state.as_str(), held.step.as_str()),
        ("attention", "find-duty")
    );
    assert_eq!(
        h.products.submissions(REVIEW).len(),
        2,
        "no review without it"
    );
    h.store.retry_same(h.run, "binding-a").await.unwrap();
    h.drain().await;
    h.decide(REVIEW, "approved").await;
    assert_eq!(h.inspect().await.run.outcome.as_deref(), Some("approved"));

    let world = h.products.world.lock().unwrap();
    assert!(world.register.is_empty());
    let calls = |operation: Operation| -> Vec<&Value> {
        world
            .calls
            .iter()
            .filter(|call| call.operation == operation)
            .map(|call| &call.input)
            .collect()
    };
    let looked_up: Vec<_> = calls(Operation::LookupRecord)
        .iter()
        .map(|input| input["values"]["revision"].clone())
        .collect();
    assert_eq!(looked_up, ["1", "2", "3"], "one lookup per revision");
    assert_eq!(calls(Operation::ReadInForce).len(), 4);
    let inspectors: Vec<_> = calls(Operation::ReadRecord)
        .iter()
        .filter(|input| input["collection"] == "inspectors")
        .map(|input| input["recordId"].clone())
        .collect();
    assert_eq!(
        inspectors,
        [second, third],
        "each visit uses its own answer"
    );
}

/// Both decisions arrive through the withdrawal, one in each visit.
#[tokio::test]
async fn answers_that_beat_the_withdrawal_correct_and_then_approve_the_case() {
    let h = Journey::taking_back_the_review().await;
    h.drain().await;
    h.answer_late(REVIEW, "changes-requested").await;
    h.assert_at("read-application").await;
    // The time for the correction counts from the decision, not from the
    // reply to the withdrawal.
    let returned = {
        let world = h.products.world.lock().unwrap();
        let result = world.results.values().next().unwrap();
        chrono::DateTime::parse_from_rfc3339(result["completedAt"].as_str().unwrap()).unwrap()
    };
    let waiting = h.inspect().await;
    assert_eq!(waiting.waits[0].completion, "revision");
    let window = waiting.waits[0].timeout_at - returned.to_utc();
    assert!(
        (window - chrono::Duration::days(14)).abs() < chrono::Duration::milliseconds(1),
        "{window}"
    );

    h.resubmit().await;
    h.assert_at("await-review").await;
    assert!(h.writes().is_empty());
    h.answer_late(REVIEW, "approved").await;
    let finished = h.inspect().await;
    assert_eq!(finished.run.outcome.as_deref(), Some("approved"));
    assert!(finished.waits.is_empty() && finished.follow_up.is_none());
    assert_eq!(h.writes(), ["2"], "one change, on the approved version");

    let withdrawn = h.products.withdrawn(REVIEW);
    let versions: Vec<_> = withdrawn
        .iter()
        .map(|call| call.input["request"]["subject"]["version"].clone())
        .collect();
    assert_eq!(versions, ["1", "2"], "each visit withdraws its own request");
    let keys = keys(&withdrawn);
    assert_ne!(keys[0], keys[1]);
}

/// The decision of the first visit still stands under the wait. It asked for
/// changes to another version, and says nothing about this one.
#[tokio::test]
async fn a_withdrawal_in_the_second_visit_ends_the_case_without_a_decision() {
    let h = Journey::taking_back_the_review().await;
    h.drain().await;
    h.decide(REVIEW, "changes-requested").await;
    h.resubmit().await;
    h.assert_at("await-review").await;
    h.open_wait_times_out().await;
    let ended = h.inspect().await;
    assert_eq!(ended.run.outcome.as_deref(), Some("unanswered"));
    assert!(ended.waits.is_empty());
    assert!(h.writes().is_empty());
    assert_eq!(h.products.reports_read(), ["1", "2"], "no third visit");
    assert_eq!(h.products.opened(REVIEW), 2);
    assert_eq!(h.products.withdrawn(REVIEW).len(), 1);
}

#[tokio::test]
async fn the_result_of_the_first_visit_never_answers_the_second() {
    for status in ["changes-requested", "approved"] {
        let h = Journey::taking_back_the_review().await;
        h.drain().await;
        h.decide(REVIEW, "changes-requested").await;
        h.resubmit().await;
        h.world(|world| {
            let mut earlier = world.results.values().next().unwrap().clone();
            earlier["status"] = json!(status);
            world.wrong_answer = Some(earlier);
        });
        h.open_wait_times_out().await;
        let held = h.inspect().await.run;
        assert_eq!(
            (held.state.as_str(), held.step.as_str()),
            ("attention", "take-back-review"),
            "{status}"
        );
        assert_eq!(held.failure_code.as_deref(), Some("invalid-response"));
        assert!(h.writes().is_empty());
        assert_eq!(h.cancel().await.unwrap_err(), "cancel-refused");

        // Nothing of it was stored: the true reply still has one outcome.
        h.store.retry_same(h.run, "binding-a").await.unwrap();
        h.drain().await;
        let ended = h.inspect().await.run;
        assert_eq!(ended.outcome.as_deref(), Some("unanswered"), "{status}");
        assert!(h.writes().is_empty());
    }
}

#[tokio::test]
async fn a_lost_reply_repeats_the_withdrawal_of_its_own_visit() {
    let h = Journey::taking_back(None).await;
    h.drain().await;
    for (answer, next) in [(None, "changes-requested"), (Some("answered"), "approved")] {
        h.assert_at("await-answer").await;
        h.world(|world| {
            world.withdrawal_fault = Some(Fault::LoseReply);
            if let Some(status) = answer {
                world.decisions.insert(QUESTION, status);
            }
        });
        h.open_wait_times_out().await;
        let repeating = h.inspect().await.run;
        assert_eq!(
            (repeating.state.as_str(), repeating.step.as_str()),
            ("running", "take-back-question")
        );
        h.check_again().await;
        h.assert_at("await-review").await;
        h.decide(REVIEW, next).await;
        if next == "changes-requested" {
            h.resubmit().await;
        }
    }
    assert_eq!(h.inspect().await.run.outcome.as_deref(), Some("approved"));
    assert_eq!(h.writes(), ["2"]);
    let sent = h.products.withdrawn(QUESTION);
    let keys = keys(&sent);
    assert_eq!(keys.len(), 4);
    assert_eq!(keys[0], keys[1], "the same withdrawal again");
    assert_ne!(keys[1], keys[2], "another request, another withdrawal");
    assert_eq!(keys[2], keys[3]);
    assert_eq!(sent[2].input, sent[3].input);
    // Casework answered both officers' requests, and each was asked once.
    assert_eq!(h.products.opened(QUESTION), 2);
    assert_eq!(h.products.opened(REVIEW), 2);
}

/// The decision of the officer is in the lost reply, in both visits.
#[tokio::test]
async fn a_lost_reply_keeps_the_decision_that_came_first() {
    let h = Journey::taking_back_the_review().await;
    h.drain().await;
    for decision in ["changes-requested", "approved"] {
        h.assert_at("await-review").await;
        h.world(|world| world.withdrawal_fault = Some(Fault::LoseReply));
        h.answer_late(REVIEW, decision).await;
        let repeating = h.inspect().await.run;
        assert_eq!(
            (repeating.state.as_str(), repeating.step.as_str()),
            ("running", "take-back-review")
        );
        assert!(h.writes().is_empty(), "nothing changes without the reply");
        h.check_again().await;
        if decision == "changes-requested" {
            h.assert_at("read-application").await;
            h.resubmit().await;
        }
    }
    assert_eq!(h.inspect().await.run.outcome.as_deref(), Some("approved"));
    assert_eq!(h.writes(), ["2"]);
    let sent = h.products.withdrawn(REVIEW);
    let keys = keys(&sent);
    assert_eq!(keys.len(), 4);
    assert_eq!(keys[0], keys[1]);
    assert_ne!(keys[1], keys[2]);
    assert_eq!(keys[2], keys[3]);
    assert_eq!(h.products.opened(REVIEW), 2);
}

#[tokio::test]
async fn an_unconfirmed_withdrawal_in_the_second_visit_ends_with_one_duty() {
    let h = Journey::taking_back_the_review().await;
    h.drain().await;
    h.answer_late(REVIEW, "changes-requested").await;
    h.resubmit().await;
    h.assert_at("await-review").await;
    h.world(|world| world.withdrawal_fault = Some(Fault::LoseReply));
    h.open_wait_times_out().await;
    h.reach_the_run_limit().await;
    h.assert_handed_over_once().await;
    let ended = h.inspect().await;
    let code = ended.run.failure_code.as_deref();
    assert_eq!(code, Some("withdrawal-unconfirmed"));
    assert!(ended.follow_up.unwrap().request_may_be_open);
    let effect = ended
        .effects
        .iter()
        .find(|effect| effect.step == "take-back-review");
    assert!(matches!(effect.unwrap().state, EffectState::Unknown));
    assert!(h.writes().is_empty());
    assert_eq!(h.products.withdrawn(REVIEW).len(), 2, "one in each visit");

    let settled = CoordinatorReason {
        reason_code: CoordinatorReasonCode::SettledOutOfBand,
        operator_reference: Some(OperatorReference::parse("OFFICE-1").unwrap()),
    };
    h.store
        .resolve_follow_up_owned(h.run, &operator(), &settled)
        .await
        .unwrap();
    let duty = h.inspect().await.follow_up.unwrap();
    assert!(duty.resolved_at.is_some() && !duty.request_may_be_open);
}

/// The officer's request for changes comes in the reply to the withdrawal.
/// Meanwhile the register no longer names the person of the case.
#[tokio::test]
async fn a_late_correction_looks_up_the_person_again() {
    let project = Journey::project(&[TAKE_BACK, &RECORD_APPROVAL[..]].concat());
    let mut frozen: Value =
        serde_json::from_str(&with_lookup_and_duty(project).snapshot().unwrap()).unwrap();
    frozen["workflow"]["steps"]["find-inspector"]["onDeclaredRefusal"] = json!("not-approved");
    let project = Definition::from_snapshot(&frozen.to_string()).unwrap();
    let h = Journey::admit(project, None).await;
    h.clear_reports();
    let refused = |code: &str| {
        CallOutcome::DeclaredRefusal(
            registry_coordinator::protocol::DeclaredRefusal::new(code).unwrap(),
        )
    };
    let person = Uuid::new_v4().to_string();
    h.world(|world| {
        world.register = VecDeque::from([
            CallOutcome::Success(json!({"recordId":&person,"revisionId":"1","domainData":{},
                "provenance":{"recordId":&person,"revisionId":"1",
                    "observedAt":"2026-06-05T09:00:00Z"}})),
            refused("none-in-force"),
            refused("unresolved"),
        ]);
    });
    h.drain().await;
    h.answer_late(REVIEW, "changes-requested").await;
    h.assert_at("read-application").await;
    h.resubmit().await;
    let ended = h.inspect().await.run;
    assert_eq!(ended.outcome.as_deref(), Some("not-approved"));
    assert_eq!(h.products.opened(REVIEW), 1, "no second review");
    assert!(h.writes().is_empty());
}

/// A withdrawn question is closed. A later visit that does not ask it again
/// must not find it open.
#[tokio::test]
async fn a_cancel_sees_only_the_question_that_is_open() {
    for asked_again in [false, true] {
        let h = Journey::taking_back(None).await;
        h.drain().await;
        h.open_wait_times_out().await;
        h.assert_at("await-review").await;
        h.decide(REVIEW, "changes-requested").await;
        h.assert_at("read-application").await;
        let state = if asked_again { "unclear" } else { "clear" };
        h.world(|world| {
            world.reports.insert(2, state);
        });
        h.resubmit().await;
        if asked_again {
            h.assert_at("await-answer").await;
            assert_eq!(h.cancel().await.unwrap_err(), "cancel-refused");
            h.open_wait_times_out().await;
        }
        h.decide(REVIEW, "changes-requested").await;
        h.assert_at("read-application").await;
        let waiting = h.inspect().await;
        if !asked_again {
            assert!(!accepted_effects(&waiting).contains(&"ask-site"));
        }
        assert_eq!(h.cancel().await.unwrap(), "cancelled", "{asked_again}");
        let visits = if asked_again { 2 } else { 1 };
        assert_eq!(h.products.withdrawn(QUESTION).len(), visits);
    }
}

#[tokio::test]
async fn a_restart_keeps_the_withdrawal_of_the_second_visit() {
    for stopped in ["before", "during"] {
        let mut h = Journey::taking_back_the_review().await;
        h.drain().await;
        h.answer_late(REVIEW, "changes-requested").await;
        h.resubmit().await;
        h.stop_before_the_withdrawal("take-back-review").await;
        h.world(|world| {
            world.decisions.insert(REVIEW, "approved");
        });
        if stopped == "during" {
            h.world(|world| world.withdrawal_fault = Some(Fault::StopWorker));
            tokio::select! {
                () = h.drain() => panic!("the worker stops during the withdrawal"),
                () = h.products.stopped.notified() => {}
            }
            h.sql(
                "UPDATE {schema}.jobs SET lease_expires_at=clock_timestamp() WHERE state='leased'",
            )
            .await;
        }
        h.store = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
        h.check_again().await;
        h.check_again().await;
        assert_eq!(
            h.inspect().await.run.outcome.as_deref(),
            Some("approved"),
            "{stopped}"
        );
        assert_eq!(h.writes(), ["2"], "{stopped}");
        let sent = h.products.withdrawn(REVIEW);
        let second: Vec<_> = sent[1..].iter().map(|call| &call.idempotency_key).collect();
        assert_eq!(second.len(), if stopped == "during" { 2 } else { 1 });
        assert!(second.iter().all(|key| *key == second[0]));
    }
}

/// Run by products/coordinator/scripts/test-office-answer.sh.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and a Casework test database"]
async fn a_second_decision_and_a_withdrawal_at_once_have_one_outcome() {
    // Milliseconds the decision starts after the withdrawal, which needs
    // longer to reach Casework.
    const LEADS: [u64; 10] = [0, 5, 10, 15, 20, 25, 30, 40, 50, 80];
    const ROUNDS: usize = 60;
    let offices = Offices::start().await;
    let casework = &offices.casework;
    let mut h = Journey::taking_back(Some(offices.adapters.clone())).await;
    let mut approved = 0;
    for round in 0..ROUNDS {
        // The journey starts with the case of the first round. No other case
        // may be open: the helpers move every wait and job that is due.
        let mut record = RECORD.to_owned();
        if round > 0 {
            record = Uuid::new_v4().to_string();
            h.apply_for(&record).await;
        }
        h.clear_reports();
        h.drain().await;
        let claim = async |version: &str| {
            let patience = std::time::Duration::from_secs(20);
            let open = casework
                .wait_for_open_task_for_version("permits", &record, version, patience)
                .await;
            let key = format!("claim-{}", open.task_id);
            casework
                .claim("permits", open.task_id, open.revision, &key)
                .await
        };
        let decision =
            |decision: Value| -> DecisionKind { serde_json::from_value(decision).unwrap() };
        let first = claim("1").await;
        let amend =
            json!({"type":"changes-requested","outcome":"amend","reason":"Clarify the site."});
        casework
            .decide(
                "permits",
                first.task_id,
                first.revision,
                &format!("decide-{}", first.task_id),
                decision(amend),
            )
            .await
            .unwrap();
        h.check_again().await;
        h.assert_at("read-application").await;
        h.resubmit().await;
        let second = claim("2").await;
        h.stop_before_the_withdrawal("take-back-review").await;
        let key = format!("decide-{}", second.task_id);
        let (granted, ()) = tokio::join!(
            async {
                let lead = std::time::Duration::from_millis(LEADS[round % LEADS.len()]);
                tokio::time::sleep(lead).await;
                let grant = decision(json!({"type":"approve","outcome":"grant"}));
                casework
                    .decide("permits", second.task_id, second.revision, &key, grant)
                    .await
                    .is_ok()
            },
            h.drain()
        );
        let ended = h.inspect().await.run;
        let request = casework.review_request(second.request_id).await;
        if granted {
            approved += 1;
            assert_eq!(ended.outcome.as_deref(), Some("approved"), "{ended:?}");
            assert_eq!(h.writes(), ["2"]);
            assert_ne!(request.lifecycle, ReviewRequestLifecycle::Cancelled);
        } else {
            assert_eq!(ended.outcome.as_deref(), Some("unanswered"), "{ended:?}");
            assert!(h.writes().is_empty());
            assert_eq!(request.lifecycle, ReviewRequestLifecycle::Cancelled);
        }
        assert_eq!(h.products.withdrawn(REVIEW).len(), 1);
    }
    println!("SECOND_VISIT_RACE rounds={ROUNDS} approved={approved}");
    assert!(
        approved > 0 && approved < ROUNDS,
        "each side won: {approved}"
    );
}
