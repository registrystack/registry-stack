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
        AdapterSet, AttemptCaller, CallOutcome, CallRequest, CompletionObservation, Operation,
        ReadyCall, ReconciliationOutcome,
    },
    reason::{CoordinatorReason, CoordinatorReasonCode, OperatorReference},
    store::{Actor, ExpectedCancel, Job, RunListFilter, Store, JOB_COLUMNS},
    worker::Worker,
};
use registry_platform_crypto::delivery_signature::{sign, DeliveryKey, DeliveryKeys};
use registry_platform_dispatch::postgres::{
    DispatchStore, Disposition, JobKey, Transition, TransitionAudit,
};
use registry_platform_testing::CapturedDiagnosticLogs;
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
#[path = "support/story.rs"]
mod story;
mod support;

const CLEANUP_POLICY: &str = "cleanup-review";
const OTHER_REQUEST: &str = "7b2e5f90-3c1d-4a68-8e47-5d9f0a1b2c3e";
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
            // give cleanup-wait its own independent submission step. It asks
            // under a policy of its own, or Casework would return the first
            // request.
            steps.insert(
                "cleanup-submit".into(),
                json!({
                    "type": "call",
                    "operation": "submit-review-request",
                    "input": {"type": "transform", "transform": "cleanup-request", "inputs": {"input": {"type": "input"}}},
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
    if on_timeout && cleanup_wait {
        let mut transform = project["transforms"]["review-request"].clone();
        transform["source"] = json!("cleanup.rhai");
        project["transforms"]["cleanup-request"] = transform;
    }
    let workflow = &mut project["workflow"];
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

/// The cleanup question has a policy of its own, so Casework opens another
/// request for it.
fn accepted_under(policy: &str) -> Value {
    let mut accepted = accepted();
    if policy == CLEANUP_POLICY {
        accepted["requestId"] = json!(OTHER_REQUEST);
        accepted["policy"]["id"] = json!(policy);
    }
    accepted
}

/// The end of the cleanup question.
fn cleanup_result(status: &str) -> Value {
    let mut result = result(status);
    let accepted = accepted_under(CLEANUP_POLICY);
    for member in ["requestId", "policy"] {
        result[member] = accepted[member].clone();
    }
    result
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
        "availableUntil": "2126-11-11T10:00:00Z",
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
    submit_caller: Option<[u8; 32]>,
    pause_before_repeat: Option<Semaphore>,
    cancel_results: Mutex<VecDeque<CallOutcome>>,
    message_results: Mutex<VecDeque<CallOutcome>>,
    unresolved_reminder: Option<&'static str>,
    pause_receipt: Option<Semaphore>,
    pause_before_message: bool,
    /// Hold the reply to a message.
    pause_message: Option<Semaphore>,
    /// Hold the reply to a withdrawal that Casework received.
    pause_withdrawal: Option<Semaphore>,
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
            submit_caller: None,
            pause_before_repeat: None,
            cancel_results: Mutex::new(cancel_results.into()),
            message_results: Mutex::new(VecDeque::new()),
            unresolved_reminder: None,
            pause_receipt: None,
            pause_before_message: false,
            pause_message: None,
            pause_withdrawal: None,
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

    async fn ready_call<'a>(
        &'a self,
        request: &'a CallRequest,
        prepared: Option<&'a [u8]>,
        final_attempt: bool,
        caller: AttemptCaller<'a>,
    ) -> Result<ReadyCall<'a>, CallOutcome> {
        if let Some(gate) = &self.pause_before_repeat {
            if request.operation == Operation::SubmitReviewRequest && !self.operations().is_empty()
            {
                self.entered.notify_one();
                gate.acquire().await.unwrap().forget();
            }
        }
        let call = self.call_attempt_as(request, prepared, final_attempt, caller);
        Ok(
            ReadyCall::new(request.operation, std::time::Duration::ZERO, call)
                .signed_in_as(self.submit_caller),
        )
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        if self.pause_before_message && request.operation == Operation::SubmitMessage {
            self.call_entered.notify_one();
            std::future::pending::<()>().await;
        }
        self.calls.lock().unwrap().push(request.clone());
        if request.operation == Operation::SubmitMessage {
            if let Some(gate) = &self.pause_message {
                self.call_entered.notify_one();
                gate.acquire().await.unwrap().forget();
            }
        }
        if request.operation == Operation::CancelReviewRequest {
            if let Some(gate) = &self.pause_withdrawal {
                self.call_entered.notify_one();
                gate.acquire().await.unwrap().forget();
            }
        }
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
                        .unwrap_or_else(|| {
                            CallOutcome::Success(accepted_under(
                                request.input["policy"]["id"].as_str().unwrap(),
                            ))
                        })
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
            Operation::SubmitMessage => self.message_results.lock().unwrap().pop_front().unwrap_or_else(||CallOutcome::Success(
                json!({"id": MESSAGE,"status":"queued","links":{"self":format!("/v1/messages/{MESSAGE}"),"cancel":format!("/v1/messages/{MESSAGE}/cancel")}}),
            )),
            operation => panic!("unexpected operation {}", operation.as_str()),
        }
    }

    async fn reconcile(&self, request: &CallRequest, _: Option<&Value>) -> ReconciliationOutcome {
        if request.operation != Operation::SubmitMessage {
            return ReconciliationOutcome::Unresolved {
                code: "reconciliation-unavailable".into(),
            };
        }
        if let Some(code) = self.unresolved_reminder {
            return ReconciliationOutcome::Unresolved { code: code.into() };
        }
        let calls = self.requests();
        assert_eq!(request.idempotency_key, calls[1].idempotency_key);
        assert_eq!(request.input, calls[1].input);
        if let Some(gate) = &self.pause_receipt {
            self.entered.notify_one();
            gate.acquire().await.unwrap().forget();
        }
        ReconciliationOutcome::Confirmed(
            json!({"id": MESSAGE,"status":"queued","links":{"self":format!("/v1/messages/{MESSAGE}"),"cancel":format!("/v1/messages/{MESSAGE}/cancel")}}),
        )
    }

    async fn observe_completion(
        &self,
        request: &CallRequest,
        accepted_request: &Value,
        _completion: &registry_coordinator::definition::CompletionDefinition,
    ) -> CompletionObservation {
        let connection = request.connection.as_str();
        assert_eq!(connection, "review");
        let policy = accepted_request["policy"]["id"].as_str().unwrap();
        assert_eq!(accepted_request, &accepted_under(policy));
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

async fn conditional_wait() -> Harness {
    let mut h = harness(false).await;
    let mut frozen: Value = serde_json::from_str(&h.definition.snapshot().unwrap()).unwrap();
    let flow = &mut frozen["workflow"];
    flow["steps"]["await-review"]["onTimeout"] = json!("overdue");
    flow["steps"]["overdue"] = json!({"type":"finish","outcome":"overdue"});
    flow["outcomes"]["overdue"] = json!({"type":"null"});
    flow["completionCutoffs"] = json!(["await-review"]);
    flow["reminders"] = json!({"await-review":{"afterSeconds":604800,
        "call":flow["steps"]["notify"]["call"],
        "input":{"type":"literal","value":{
            "senderProfile":"transactional","to":{"email":"permits@example.invalid"},
            "template":{"id":"check-the-review","version":"1"},"locale":"en",
            "data":{"office":"permits"}
        }}
    }});
    flow["followUp"] = json!({"overdue":{"office":"permits","work":"Check the original request","resolution":"recorded-reference"}});
    flow["deadlineFollowUp"] = json!({"office":"permits","work":"Confirm any earlier effects"});
    h.definition = Definition::from_snapshot(&frozen.to_string()).unwrap();
    h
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

fn unknown_reminders() -> RunListFilter {
    RunListFilter {
        unknown_reminders: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn failed_reminders_leave_the_review_running_and_reconcile_without_repeating_it() {
    for (failure, state) in [
        (
            CallOutcome::Uncertain {
                code: "transport-uncertain".into(),
            },
            "unknown",
        ),
        (
            CallOutcome::Refused {
                code: "product-forbidden".into(),
            },
            "rejected",
        ),
    ] {
        let h = conditional_wait().await;
        let run = h.admit().await;
        let fake = Fake::new(vec![
            CompletionObservation::Pending { retry_after: None },
            CompletionObservation::Settled(result("rejected")),
        ]);
        fake.message_results.lock().unwrap().push_back(failure);
        let worker = Worker::new(h.store.clone(), fake.clone());
        assert!(worker.tick().await.unwrap());
        h.sql(
            "UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'",
        )
        .await;
        h.drain(&worker).await;
        assert_eq!(h.store.status(run).await.unwrap().step, "await-review");
        h.make_due(run).await;
        let restarted = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
        h.drain(&Worker::new(restarted.clone(), fake.clone())).await;
        let status = restarted.inspect(run, "binding-a").await.unwrap();
        assert_eq!(status.run.outcome.as_deref(), Some("rejected"));
        assert_eq!(status.reminders[0].state, state);
        let flows = std::slice::from_ref(&h.definition.workflow.id);
        if state == "unknown" {
            let page = restarted
                .list_owned_page(10, None, unknown_reminders(), &operator(), flows)
                .await
                .unwrap();
            assert_eq!(page.runs.len(), 1);
            assert_eq!(page.runs[0].run_id, run);
            assert_eq!(page.runs[0].state, "finished");
            let doctor = restarted.doctor().await.unwrap();
            assert_eq!(doctor.terminal_payloads, 0);
            assert_eq!(doctor.revisions[0].uncertain, 1);
            let why = reason(CoordinatorReasonCode::ResponseLost, "notice-1");
            let wrong_visit = restarted
                .reconcile_reminder_owned(run, "await-review", 2, &operator(), &why, fake.as_ref())
                .await
                .unwrap_err();
            assert_eq!(wrong_visit.code, "reminder-refused");
            let reconciled = restarted
                .reconcile_reminder_owned(run, "await-review", 1, &operator(), &why, fake.as_ref())
                .await
                .unwrap();
            assert_eq!(reconciled.reminders[0].state, "accepted");
            assert_eq!(reconciled.run.outcome, status.run.outcome);
        }
        let told = story::assert_tells_the_state(&restarted, run).await;
        let reminder: Vec<_> = told
            .iter()
            .filter(|line| line.starts_with("reminder-") || line.starts_with("receipt-"))
            .map(String::as_str)
            .collect();
        let expected: &[&str] = if state == "unknown" {
            &[
                "reminder-sent await-review",
                "receipt-check await-review > confirmed",
                "reminder-settled await-review > accepted",
            ]
        } else {
            &[
                "reminder-sent await-review",
                "reminder-settled await-review > rejected",
            ]
        };
        assert_eq!(reminder, expected);
        assert!(restarted
            .list_owned_page(10, None, unknown_reminders(), &operator(), flows)
            .await
            .unwrap()
            .runs
            .is_empty());
        assert_eq!(restarted.doctor().await.unwrap().terminal_payloads, 1);
        assert_eq!(
            fake.operations(),
            [Operation::SubmitReviewRequest, Operation::SubmitMessage]
        );
    }
}

/// No later attempt sends a reminder again, so its refusal stays certain when
/// the worker has lost its lease.
#[tokio::test]
async fn a_refused_reminder_counts_also_without_the_lease() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let pending = || CompletionObservation::Pending { retry_after: None };
    let fake = Arc::new(Fake {
        pause_message: Some(Semaphore::new(0)),
        ..Fake::with(vec![pending(), pending()], vec![], false, None)
    });
    fake.message_results
        .lock()
        .unwrap()
        .push_back(CallOutcome::Refused {
            code: "product-forbidden".into(),
        });
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    let late = async {
        while worker.tick().await? {}
        Ok::<_, registry_coordinator::CoordinatorError>(())
    };
    tokio::pin!(late);
    tokio::select! {
        _ = &mut late => panic!("the answer is late"),
        () = fake.call_entered.notified() => {}
    }
    // Another service takes the step over while the first one stands still.
    h.sql("UPDATE {schema}.jobs SET lease_token=gen_random_uuid() WHERE state='leased'")
        .await;
    fake.pause_message.as_ref().unwrap().add_permits(1);
    assert_eq!(late.await.unwrap_err().code, "worker-unavailable");
    let seen = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(seen.reminders[0].state, "rejected");
}

/// The table itself asks for who, when and a reference, whoever writes the row,
/// and every reader treats such a message as settled.
#[tokio::test]
async fn a_message_can_be_resolved_only_with_who_when_and_a_reference() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![CompletionObservation::Pending { retry_after: None }]);
    fake.message_results.lock().unwrap().push_back(unclear());
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    h.drain(&worker).await;
    h.incompatible_snapshot(run).await;
    h.make_due(run).await;
    h.drain(&worker).await;
    let client = h.client().await;
    let resolve = |set: &str| {
        let sql = format!(
            "UPDATE {}.run_work SET state='resolved'{set} WHERE visit>0",
            h.namespace
        );
        let client = &client;
        async move { client.execute(&sql, &[]).await }
    };
    let (receipt, when, who) = (
        ",receipt='{}'",
        ",resolved_at=clock_timestamp()",
        ",resolved_by='person'",
    );
    for missing in [
        String::new(),
        format!("{when}{who}"),
        format!("{receipt}{who}"),
        format!("{receipt}{when}"),
    ] {
        let refused = resolve(&missing).await.unwrap_err();
        assert_eq!(
            refused.code(),
            Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION),
            "{missing}"
        );
    }
    let flows = std::slice::from_ref(&h.definition.workflow.id);
    let unconfirmed = || async {
        let page = h
            .store
            .list_owned_page(10, None, unknown_reminders(), &operator(), flows)
            .await
            .unwrap();
        page.runs.len()
    };
    assert_eq!(unconfirmed().await, 1);
    assert_eq!(resolve(&format!("{receipt}{when}{who}")).await.unwrap(), 1);
    assert_eq!(unconfirmed().await, 0);

    // Nobody knows whether the message arrived, so the end does not deny it.
    h.sql("UPDATE {schema}.jobs SET command=NULL").await;
    cancel_open_review(&h, run).await.unwrap();
    assert_eq!(status(&h, run).await.0, "cancelled-after-effect");
    let seen = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(seen.reminders[0].state, "unknown");
    assert!(seen.reminders[0].resolved_by.is_some());
    // It keeps neither the work of the office nor the case.
    let settled = reason(CoordinatorReasonCode::SettledOutOfBand, "OFFICE-1");
    h.store
        .resolve_follow_up_owned(run, &operator(), &settled)
        .await
        .unwrap();
    assert_eq!(h.erase().await, 1);
}

#[tokio::test]
async fn the_reminder_answer_says_whether_the_caller_may_retry() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![]);
    fake.message_results
        .lock()
        .unwrap()
        .push_back(CallOutcome::Uncertain {
            code: "transport-uncertain".into(),
        });
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    h.drain(&worker).await;
    let office = support::operator_http::OperatorHttp::new(
        h._project.path(),
        &h.definition.workflow.id,
        h.store.clone(),
        fake.clone(),
    )
    .await;
    let settled = office
        .post(
            run,
            "reconcile-reminder",
            json!({"step":"await-review","visit":1,"reasonCode":"response-lost"}),
        )
        .await;
    assert_eq!(settled["reminders"][0]["state"], "accepted");
    assert_eq!(settled["recovery"]["retryAuthorized"], true, "{settled}");
}

#[tokio::test]
async fn reminder_receipt_cannot_claim_success_after_concurrent_settlement_and_retention() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![
        CompletionObservation::Pending { retry_after: None },
        CompletionObservation::Settled(result("rejected")),
    ]);
    fake.message_results
        .lock()
        .unwrap()
        .push_back(CallOutcome::Uncertain {
            code: "transport-uncertain".into(),
        });
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    h.drain(&worker).await;
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(h.store.status(run).await.unwrap().state, "finished");

    let slow = Fake {
        calls: Mutex::new(fake.requests()),
        pause_receipt: Some(Semaphore::new(0)),
        ..Fake::with(vec![], vec![], false, None)
    };
    let who = operator();
    let why = reason(CoordinatorReasonCode::ResponseLost, "notice-1");
    let pending = h
        .store
        .reconcile_reminder_owned(run, "await-review", 1, &who, &why, &slow);
    tokio::pin!(pending);
    tokio::select! {
        () = slow.entered.notified() => {}
        _ = &mut pending => panic!("lookup finished before the receipt was available"),
    }
    let cutoff = database_clock::retention_cutoff(&h.client().await).await;
    assert_eq!(h.store.retain_terminal(cutoff, 1, &who).await.unwrap(), 0);
    let settled = h
        .store
        .reconcile_reminder_owned(run, "await-review", 1, &who, &why, fake.as_ref())
        .await
        .unwrap();
    assert_eq!(settled.reminders[0].state, "accepted");
    assert_eq!(h.store.retain_terminal(cutoff, 1, &who).await.unwrap(), 1);
    slow.pause_receipt.as_ref().unwrap().add_permits(1);
    assert_eq!(pending.await.unwrap_err().code, "reconcile-raced");
    assert!(h
        .store
        .inspect(run, "binding-a")
        .await
        .unwrap()
        .reminders
        .is_empty());
    assert_eq!(
        fake.operations(),
        [Operation::SubmitReviewRequest, Operation::SubmitMessage]
    );
}

#[tokio::test]
async fn unknown_reminders_are_scoped_to_the_operator_workflows_and_cursor() {
    let h = conditional_wait().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let older = h.admit().await;
    let newer = h.admit().await;
    h.drain(&worker).await;
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    for run in [older, newer] {
        fake.message_results
            .lock()
            .unwrap()
            .push_back(CallOutcome::Uncertain {
                code: "transport-uncertain".into(),
            });
        h.make_due(run).await;
        h.drain(&worker).await;
    }
    // A newer run without a reminder must not take a place on either page.
    h.admit().await;
    let flows = std::slice::from_ref(&h.definition.workflow.id);
    let requester = Actor {
        operator: false,
        ..operator()
    };
    assert_eq!(
        h.store
            .list_owned_page(1, None, unknown_reminders(), &requester, flows)
            .await
            .unwrap_err()
            .code,
        "access.denied"
    );
    assert!(h
        .store
        .list_owned_page(1, None, unknown_reminders(), &operator(), &["other".into()])
        .await
        .unwrap()
        .runs
        .is_empty());
    let first = h
        .store
        .list_owned_page(1, None, unknown_reminders(), &operator(), flows)
        .await
        .unwrap();
    assert_eq!(first.runs[0].run_id, newer);
    let cursor = first.next_cursor.as_deref().expect("older reminder");
    let second = h
        .store
        .list_owned_page(1, Some(cursor), unknown_reminders(), &operator(), flows)
        .await
        .unwrap();
    assert_eq!(second.runs[0].run_id, older);
    assert!(second.next_cursor.is_none());
    assert_eq!(
        h.store
            .list_owned_page(
                1,
                Some(cursor),
                RunListFilter::default(),
                &operator(),
                flows
            )
            .await
            .unwrap_err()
            .code,
        "request.invalid"
    );
}

#[tokio::test]
async fn unknown_reminder_reserved_before_a_worker_crash_is_listed_without_redispatch() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let fake = Arc::new(Fake {
        pause_before_message: true,
        ..Fake::with(vec![], vec![], false, None)
    });
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    // Drop the tick after the reservation commits, before the adapter sends anything.
    tokio::select! {
        () = fake.call_entered.notified() => {}
        _ = worker.tick() => panic!("worker finished before reaching the reminder"),
    }
    drop(worker);
    assert_eq!(fake.operations(), [Operation::SubmitReviewRequest]);
    h.sql("UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '31 seconds',
           lease_expires_at=clock_timestamp()-interval '1 second' WHERE step='await-review' AND state='leased'")
        .await;
    let restarted = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
    let recovered = Fake::new(vec![]);
    let worker = Worker::new(restarted.clone(), recovered.clone());
    let logs = CapturedDiagnosticLogs::default();
    let captured = tracing::dispatcher::set_default(&logs.subscriber());
    h.drain(&worker).await;
    drop(captured);
    // The wait goes on, and the log says that this reminder needs a person.
    assert_eq!(restarted.status(run).await.unwrap().state, "running");
    let lines = needs_a_person(&logs);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["step"], "await-review");
    assert_eq!(lines[0]["state"], "running");
    assert_eq!(lines[0]["code"], "reminder-unconfirmed");
    // Read again once the recovered wait is running and the reminder is still due.
    for _ in 0..2 {
        h.make_due(run).await;
        h.drain(&worker).await;
    }
    assert_eq!(recovered.reads(), 2);
    assert!(recovered.operations().is_empty());
    let why = reason(CoordinatorReasonCode::ResponseLost, "notice-1");
    for (code, expected) in [
        ("receipt-unresolved", "reminder-uncertain"),
        ("observation-unavailable", "observation-unavailable"),
        ("observation-refused", "observation-unavailable"),
        ("private-adapter-detail", "reminder-uncertain"),
    ] {
        let lookup = Fake {
            unresolved_reminder: Some(code),
            ..Fake::with(vec![], vec![], false, None)
        };
        let error = restarted
            .reconcile_reminder_owned(run, "await-review", 1, &operator(), &why, &lookup)
            .await
            .unwrap_err();
        assert_eq!(error.code, expected);
        assert!(!error.to_string().contains("private-adapter-detail"));
        assert!(lookup.operations().is_empty());
        let inspection = restarted.inspect(run, "binding-a").await.unwrap();
        assert_eq!(inspection.reminders[0].state, "unknown");
        assert_eq!(inspection.run.state, "running");
    }
    let flows = std::slice::from_ref(&h.definition.workflow.id);
    let page = restarted
        .list_owned_page(1, None, unknown_reminders(), &operator(), flows)
        .await
        .unwrap();
    assert_eq!(page.runs[0].run_id, run);
    assert_eq!(page.runs[0].state, "running");
}

#[tokio::test]
async fn a_reminder_in_doubt_is_named_when_its_wait_stops_too() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let fake = Arc::new(Fake {
        pause_before_message: true,
        ..Fake::with(vec![], vec![], false, None)
    });
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    tokio::select! {
        () = fake.call_entered.notified() => {}
        _ = worker.tick() => panic!("worker finished before reaching the reminder"),
    }
    h.sql("UPDATE {schema}.jobs SET attempt=10,attempt_started_at=clock_timestamp()-interval '31 seconds',
           lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'")
        .await;
    let logs = CapturedDiagnosticLogs::default();
    let _captured = tracing::dispatcher::set_default(&logs.subscriber());
    h.drain(&Worker::new(h.store.clone(), Fake::new(vec![])))
        .await;
    assert_eq!(status(&h, run).await.0, "attention");
    let lines = needs_a_person(&logs);
    let codes: Vec<_> = lines.iter().map(|line| &line["code"]).collect();
    assert_eq!(codes, ["lease-lapsed", "reminder-unconfirmed"]);
    assert!(lines.iter().all(|line| line["state"] == "attention"));
}

#[tokio::test]
async fn no_reminder_if_completion_wakes_the_wait_during_the_pending_read() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let fake = Arc::new(Fake::with(
        vec![
            CompletionObservation::Pending { retry_after: None },
            CompletionObservation::Settled(result("rejected")),
        ],
        vec![],
        false,
        Some(Semaphore::new(0)),
    ));
    let worker = Arc::new(Worker::new(h.store.clone(), fake.clone()));
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    let reading = tokio::spawn({
        let worker = worker.clone();
        async move { worker.tick().await }
    });
    fake.entered.notified().await;
    assert_eq!(
        complete(&h, fake.as_ref(), REQUEST).await,
        StatusCode::NO_CONTENT
    );
    fake.release.as_ref().unwrap().add_permits(2);
    assert!(reading.await.unwrap().unwrap());
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(
        h.store.status(run).await.unwrap().outcome.as_deref(),
        Some("rejected")
    );
    assert_eq!(fake.operations(), [Operation::SubmitReviewRequest]);
}

#[tokio::test]
async fn no_reminder_at_the_inclusive_completion_cutoff_or_on_a_late_decision() {
    for (delay, outcome) in [(0, "rejected"), (1, "overdue")] {
        let h = conditional_wait().await;
        let run = h.admit().await;
        let fake = Fake::new(vec![]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        assert!(worker.tick().await.unwrap());
        let cutoff:chrono::DateTime<Utc>=h.client().await.query_one(&format!(
            "UPDATE {}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second', started_at=clock_timestamp()-interval '1209601 seconds' RETURNING timeout_at",h.namespace),&[]).await.unwrap().get(0);
        let mut refusal = result("rejected");
        refusal["completedAt"] = json!(cutoff + chrono::Duration::microseconds(delay));
        refusal["availableUntil"] = json!(cutoff + chrono::Duration::days(1));
        fake.reads
            .lock()
            .unwrap()
            .push_back(CompletionObservation::Settled(refusal));
        h.drain(&worker).await;
        assert_eq!(
            h.store.status(run).await.unwrap().outcome.as_deref(),
            Some(outcome)
        );
        assert_eq!(fake.operations(), [Operation::SubmitReviewRequest]);
    }
}

#[tokio::test]
async fn no_reminder_without_fresh_pending_evidence() {
    for read in [
        CompletionObservation::Settled(result("rejected")),
        CompletionObservation::Retryable {
            code: "transport-unavailable".into(),
            retry_after: None,
        },
    ] {
        let h = conditional_wait().await;
        let run = h.admit().await;
        let fake = Fake::new(vec![read]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        assert!(worker.tick().await.unwrap());
        h.sql(
            "UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'",
        )
        .await;
        h.drain(&worker).await;
        assert!(h
            .store
            .inspect(run, "binding-a")
            .await
            .unwrap()
            .reminders
            .is_empty());
        assert_eq!(fake.operations(), [Operation::SubmitReviewRequest]);
    }
}

#[tokio::test]
async fn one_reminder_and_one_handover_survive_restarts() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    h.drain(&worker).await;
    assert_eq!(fake.operations(), [Operation::SubmitReviewRequest]);
    let deadline = h.store.status(run).await.unwrap().deadline_at;
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    let cutoff = h.store.inspect(run, "binding-a").await.unwrap().waits[0].timeout_at;
    for _ in 0..2 {
        h.make_due(run).await;
        h.store
            .wake("review", Uuid::parse_str(REQUEST).unwrap())
            .await
            .unwrap();
        let restarted = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
        h.drain(&Worker::new(restarted, fake.clone())).await;
        assert_eq!(
            h.store.inspect(run, "binding-a").await.unwrap().waits[0].timeout_at,
            cutoff
        );
    }
    assert_eq!(
        fake.operations(),
        [Operation::SubmitReviewRequest, Operation::SubmitMessage]
    );
    let calls = fake.requests();
    assert_ne!(calls[0].idempotency_key, calls[1].idempotency_key);
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second'")
        .await;
    h.make_due(run).await;
    h.drain(&worker).await;
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(inspection.run.deadline_at, deadline);
    assert_eq!(inspection.run.outcome.as_deref(), Some("overdue"));
    assert_eq!(inspection.reminders.len(), 1);
    assert_eq!(inspection.reminders[0].state, "accepted");
    assert_eq!(inspection.follow_up.unwrap().office, "permits");
    assert_eq!(h.store.doctor().await.unwrap().terminal_payloads, 0);
    assert_eq!(fake.operations().len(), 2);
    let reason = reason(CoordinatorReasonCode::SettledOutOfBand, "receipt-1");
    let mut requester = operator();
    requester.operator = false;
    let office = registry_coordinator::store::RunListFilter {
        office: Some("permits".into()),
        ..Default::default()
    };
    let flows = vec![h.definition.workflow.id.clone()];
    assert_eq!(
        h.store
            .list_owned_page(10, None, office.clone(), &operator(), &flows)
            .await
            .unwrap()
            .runs[0]
            .run_id,
        run
    );
    assert!(h
        .store
        .list_owned_page(10, None, office.clone(), &requester, &flows)
        .await
        .is_err());
    assert!(h
        .store
        .resolve_follow_up_owned(run, &requester, &reason)
        .await
        .is_err());
    // The work keeps the rule that it was opened with, so a definition that
    // this version refuses does not keep it open.
    h.incompatible_snapshot(run).await;
    assert_eq!(h.store.doctor().await.unwrap().held_run_count, 1);
    assert_eq!(h.store.status(run).await.unwrap().state, "finished");
    h.store
        .resolve_follow_up_owned(run, &operator(), &reason)
        .await
        .unwrap();
    assert_eq!(h.store.doctor().await.unwrap().held_run_count, 0);
    assert!(h
        .store
        .list_owned_page(10, None, office, &operator(), &flows)
        .await
        .unwrap()
        .runs
        .is_empty());
    assert_eq!(h.store.doctor().await.unwrap().terminal_payloads, 1);
    let cutoff = database_clock::retention_cutoff(&h.client().await).await;
    assert_eq!(
        h.store
            .retain_terminal(cutoff, 1, &operator())
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        h.client()
            .await
            .query_one(
                &format!("SELECT count(*) FROM {}.run_work", h.namespace),
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
}

#[tokio::test]
async fn cancelling_an_expired_run_preserves_its_resolvable_handover() {
    let mut h = conditional_wait().await;
    let mut snapshot: Value = serde_json::from_str(&h.definition.snapshot().unwrap()).unwrap();
    snapshot["workflow"]["deadlineFollowUp"]["resolution"] = json!("recorded-reference");
    h.definition = Definition::from_snapshot(&snapshot.to_string()).unwrap();
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    h.drain(&worker).await;
    let before = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(before.run.state, "expired");
    h.store
        .cancel_owned(
            run,
            &operator(),
            &reason(CoordinatorReasonCode::RequestWithdrawn, "withdrawn"),
        )
        .await
        .unwrap();
    let after = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(
        serde_json::to_value(before).unwrap(),
        serde_json::to_value(after).unwrap()
    );
    h.store
        .resolve_follow_up_owned(
            run,
            &operator(),
            &reason(CoordinatorReasonCode::SettledOutOfBand, "receipt-1"),
        )
        .await
        .unwrap();
    let cutoff = database_clock::retention_cutoff(&h.client().await).await;
    assert_eq!(
        h.store
            .retain_terminal(cutoff, 1, &operator())
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn outer_expiry_after_the_timeout_read_wins_before_the_finish() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second',started_at=clock_timestamp()-interval '15 days'").await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(h.store.status(run).await.unwrap().step, "overdue");
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    h.drain(&worker).await;
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(inspection.run.state, "expired");
    assert!(inspection.run.stopped_at > Some(inspection.run.admitted_at));
    assert_eq!(
        inspection.follow_up.unwrap().work,
        "Confirm any earlier effects"
    );
}

#[tokio::test]
async fn outer_expiry_keeps_its_handover_and_suppresses_the_reminder() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    h.drain(&worker).await;
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(inspection.run.state, "expired");
    assert_eq!(
        inspection.follow_up.unwrap().work,
        "Confirm any earlier effects"
    );
    assert_eq!(h.erase().await, 0);
    assert!(inspection.reminders.is_empty());
    assert_eq!(fake.operations(), [Operation::SubmitReviewRequest]);
}

async fn harness_with_cancel(on_timeout: bool, on_cancel: bool) -> Harness {
    harness_with_options(on_timeout, on_cancel, false).await
}

async fn harness_with_options(on_timeout: bool, on_cancel: bool, cleanup_wait: bool) -> Harness {
    let cleanup = FUNCTIONS.replace("application-review", CLEANUP_POLICY);
    harness_with_cleanup(on_timeout, on_cancel, cleanup_wait, &cleanup).await
}

async fn harness_with_cleanup(
    on_timeout: bool,
    on_cancel: bool,
    cleanup_wait: bool,
    cleanup: &str,
) -> Harness {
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
    if on_timeout && cleanup_wait {
        std::fs::write(project.path().join("cleanup.rhai"), cleanup).expect("cleanup transform");
    }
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
        self.change_snapshot(run, |_| {}).await;
    }

    /// Save a definition that this version refuses, with one more change.
    async fn change_snapshot(&self, run: Uuid, change: impl FnOnce(&mut Value)) {
        use base64::Engine as _;
        use registry_platform_crypto::sealed_value::{seal, Context};
        let mut snapshot: Value =
            serde_json::from_str(&self.definition.snapshot().unwrap()).unwrap();
        snapshot["interpreterAbi"] = json!("unsupported-interpreter-abi");
        change(&mut snapshot);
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

/// Casework would return the first request and its answer, or refuse another
/// text about the same version. The run stops before it sends either.
#[tokio::test]
async fn a_second_question_under_the_same_policy_and_version_is_never_sent() {
    let other_text = FUNCTIONS.replace(
        "applicationId: input.applicationId,\n",
        "applicationId: \"another text\",\n",
    );
    assert_ne!(other_text, FUNCTIONS);
    // The first request was withdrawn by a person or at the time limit. Its
    // answer is final either way, and Casework keeps it.
    for (cleanup, at_the_limit) in [(FUNCTIONS, false), (&other_text, false), (FUNCTIONS, true)] {
        let h = harness_with_cleanup(true, true, true, cleanup).await;
        let fake = Fake::new(vec![]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        assert!(worker.tick().await.unwrap(), "submit the review request");
        if at_the_limit {
            h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second', started_at=clock_timestamp()-interval '1209601 seconds'")
                .await;
            h.make_due(run).await;
        } else {
            h.store
                .cancel_owned(
                    run,
                    &operator(),
                    &reason(
                        CoordinatorReasonCode::RequestWithdrawn,
                        "synthetic-second-question",
                    ),
                )
                .await
                .unwrap();
        }
        h.drain(&worker).await;
        let stopped = h.store.status(run).await.unwrap();
        assert_eq!(
            (stopped.state.as_str(), stopped.step.as_str()),
            ("failed", "cleanup-submit")
        );
        assert_eq!(
            stopped.failure_code.as_deref(),
            Some("review-already-requested")
        );
        assert!(!stopped.uncertain);
        assert_eq!(
            fake.operations(),
            [
                Operation::SubmitReviewRequest,
                Operation::CancelReviewRequest
            ]
        );
    }
}

/// Two connections can lead to one Casework, which then returns the request of
/// the first step. Whatever Casework compares, no step takes over the request
/// of another one, because its answer would count twice.
#[tokio::test]
async fn a_step_never_takes_over_the_request_of_another_step() {
    let h = harness_with_options(true, true, true).await;
    let mut again = accepted_under(CLEANUP_POLICY);
    again["requestId"] = json!(REQUEST.to_uppercase());
    let replies = vec![
        CallOutcome::Success(accepted()),
        CallOutcome::Success(again),
    ];
    let fake = Fake::with_submit(replies, vec![], None);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    h.store
        .cancel_owned(
            run,
            &operator(),
            &reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "synthetic-returned-request",
            ),
        )
        .await
        .unwrap();
    h.drain(&worker).await;
    let held = h.store.status(run).await.unwrap();
    assert_eq!(
        (held.state.as_str(), held.step.as_str()),
        ("attention", "cleanup-submit")
    );
    assert_eq!(held.failure_code.as_deref(), Some("invalid-response"));
    assert_eq!(fake.reads(), 1, "the answer of the first step is not read");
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
    let told = story::assert_tells_the_state(&h.store, run).await;
    let ends: Vec<_> = told
        .iter()
        .filter(|line| line.starts_with("wait-") || line.starts_with("limit-"))
        .collect();
    assert_eq!(
        ends,
        [
            "wait-started await-review",
            "wait-ended await-review (time-limit)"
        ],
        "two reads are not entries of their own"
    );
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
        let told = story::assert_tells_the_state(&h.store, run).await;
        let ended = if expected == "notice-sent" {
            "wait-ended await-review (answer)"
        } else {
            "wait-ended await-review (service-deadline)"
        };
        assert!(told.iter().any(|line| line == ended), "{told:?}");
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
    let told = story::assert_tells_the_state(&h.store, run).await;
    assert_eq!(
        told[told.len() - 3..told.len() - 1],
        [
            "operator-action await-review > cancel",
            "wait-ended await-review (cancelled)"
        ]
    );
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
            CompletionObservation::Settled(cleanup_result("cancelled")),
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

    let status = h
        .store
        .cancel_owned(
            run,
            &operator(),
            &reason(CoordinatorReasonCode::Incident, "synthetic-held-wait"),
        )
        .await
        .expect("a cancel ends a run whose definition is refused");
    assert_eq!(status.step, "await-review");
    assert_eq!(status.state, "cancelled-after-effect");
    assert_eq!(
        status.failure_code.as_deref(),
        Some("review-left-open"),
        "nobody withdraws the review, so the run names it"
    );
    assert!(!status.authored_cancel_requested);
    assert!(h.wait_row(run).await.is_none());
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

async fn cancel_open_review(h: &Harness, run: Uuid) -> registry_coordinator::Result<String> {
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
        .map(|status| status.state)
}

#[tokio::test]
async fn cancelling_an_open_review_with_a_deadline_duty_keeps_the_wait() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
    assert!(worker.tick().await.unwrap());

    let refusal = cancel_open_review(&h, run).await.unwrap_err();
    assert_eq!(refusal.code, "cancel-refused", "{refusal}");
    assert!(h.wait_row(run).await.is_some());
    assert_eq!(h.job_state(run).await, "pending");
    let kept = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(kept.run.state, "running");
    assert!(kept.follow_up.is_none());

    // Observation continues, so the run deadline still hands the work over.
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    h.drain(&worker).await;
    let expired = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(expired.run.state, "expired");
    assert_eq!(expired.follow_up.unwrap().office, "permits");
}

#[tokio::test]
async fn a_held_open_review_is_handed_over_only_once_the_run_deadline_passes() {
    let h = conditional_wait().await;
    let fake = Fake::new(vec![observation_failure(CallOutcome::Refused {
        code: "product-forbidden".into(),
    })]);
    let worker = Worker::new(h.store.clone(), fake);
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "attention");

    // Before the deadline a held read can still be retried.
    let refusal = cancel_open_review(&h, run).await.unwrap_err();
    assert_eq!(refusal.code, "cancel-refused", "{refusal}");
    assert!(h.wait_row(run).await.is_some());

    // Afterwards nothing else reaches a held wait.
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "expired");
    assert!(h.wait_row(run).await.is_none());
    let expired = h.store.inspect(run, "binding-a").await.unwrap();
    assert!(expired.run.stopped_at > Some(expired.run.admitted_at));
    assert_eq!(expired.follow_up.unwrap().office, "permits");
    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "expired");
    let told = story::assert_tells_the_state(&h.store, run).await;
    assert_eq!(
        told[told.len() - 5..],
        [
            "operator-action await-review > cancel",
            "work-opened await-review",
            "wait-ended await-review (case-limit)",
            "limit-reached await-review",
            "ended await-review > expired (deadline-reached)"
        ],
        "a refused cancel and a repeated one are not entries"
    );
}

#[tokio::test]
async fn an_operator_reads_the_names_and_the_handover_time_of_a_case_in_the_list() {
    let h = conditional_wait().await.edited(|flow| {
        flow["presentation"]["label"] = json!("Permit application");
        flow["presentation"]["offices"] = json!({"permits":"Permit office"});
    });
    let mut requester = operator();
    requester.operator = false;
    let input = json!({
        "applicationId": APPLICATION,
        "applicationVersion": "1",
        "applicationDigest": format!("sha256:{}", "a".repeat(64)),
        "email": "applicant@example.invalid",
    });
    let run = h
        .store
        .admit_owned(&h.definition, input, &requester, "named-run", "binding-a")
        .await
        .unwrap();
    let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
    h.drain(&worker).await;
    let flows = vec![h.definition.workflow.id.clone()];
    let listed = |actor: Actor| {
        let (store, flows) = (h.store.clone(), flows.clone());
        async move {
            let page = store
                .list_owned_page(10, None, RunListFilter::default(), &actor, &flows)
                .await
                .unwrap();
            page.runs.into_iter().next().unwrap()
        }
    };
    let waiting = listed(operator()).await;
    assert_eq!(
        waiting.workflow_label.as_deref(),
        Some("Permit application")
    );
    assert_eq!((waiting.office, waiting.office_label), (None, None));
    assert_eq!(waiting.follow_up_recorded_at, None);

    // A wait has the connection of the request that it observes.
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    let connections: std::collections::BTreeMap<_, _> = inspection
        .steps
        .iter()
        .map(|step| (step.step.as_str(), step.connection.as_deref()))
        .collect();
    assert_eq!(inspection.run.step, "await-review");
    assert_eq!(connections["await-review"], Some("review"));
    assert_eq!(connections["submit-review"], Some("review"));
    assert_eq!(inspection.recovery.connection.as_deref(), Some("review"));
    assert_eq!(inspection.effects[0].connection, "review");
    assert_eq!(inspection.receipt_check, None);

    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second',started_at=clock_timestamp()-interval '15 days'")
        .await;
    h.make_due(run).await;
    h.drain(&worker).await;
    let inspection = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(inspection.run.outcome.as_deref(), Some("overdue"));
    let handed_over = listed(operator()).await;
    assert_eq!(handed_over.office.as_deref(), Some("permits"));
    assert_eq!(handed_over.office_label.as_deref(), Some("Permit office"));
    assert_eq!(
        handed_over.follow_up_recorded_at,
        Some(inspection.follow_up.unwrap().recorded_at)
    );
    let seen = h.store.status_owned(run, &operator()).await.unwrap();
    assert_eq!(
        seen.follow_up_recorded_at,
        handed_over.follow_up_recorded_at
    );

    // The requester reads the title of the case, and nothing about the office.
    let own = listed(requester).await;
    assert_eq!(own.workflow_label.as_deref(), Some("Permit application"));
    assert_eq!((own.office, own.office_label), (None, None));
    assert_eq!(own.follow_up_recorded_at, None);
}

impl Harness {
    /// Name the office that gets a case that reaches its limit.
    fn handed_over_at_the_limit(self) -> Self {
        self.edited(|flow| {
            flow["deadlineFollowUp"] = json!({"office":LIMIT_OFFICE,"work":"Check the case and any earlier effects","resolution":"recorded-reference"});
        })
    }

    /// Use this harness's workflow with `edit` applied to its snapshot.
    fn edited(mut self, edit: impl FnOnce(&mut Value)) -> Self {
        let mut snapshot: Value =
            serde_json::from_str(&self.definition.snapshot().unwrap()).unwrap();
        edit(&mut snapshot["workflow"]);
        self.definition = Definition::from_snapshot(&snapshot.to_string()).unwrap();
        self
    }

    /// The runs on the permits office's outstanding-work list.
    async fn permits_list(&self) -> Vec<Uuid> {
        let filter = RunListFilter {
            office: Some("permits".into()),
            ..Default::default()
        };
        let flows = vec![self.definition.workflow.id.clone()];
        let page = self
            .store
            .list_owned_page(10, None, filter, &operator(), &flows)
            .await
            .unwrap();
        for run in &page.runs {
            assert_eq!(run.office.as_deref(), Some("permits"));
        }
        page.runs.iter().map(|run| run.run_id).collect()
    }

    async fn handovers(&self, run: Uuid) -> i64 {
        self.client()
            .await
            .query_one(
                &format!(
                    "SELECT count(*) FROM {}.run_work WHERE run_id=$1 AND visit=0",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn office(&self, run: Uuid) -> Option<String> {
        let status = self.store.status_owned(run, &operator()).await.unwrap();
        let inspected = self.store.inspect(run, "binding-a").await.unwrap();
        assert_eq!(status.office, inspected.run.office);
        status.office
    }
}

const LIMIT_OFFICE: &str = "permits";

/// A review whose timeout has no route, with an office for the run limit.
async fn unrouted_wait() -> Harness {
    harness(false).await.handed_over_at_the_limit()
}

#[tokio::test]
async fn a_run_that_ends_in_failure_is_handed_to_the_deadline_office_once() {
    // A wait that ends without a route, and an accepted call whose next wait
    // cannot be correlated: neither run can continue.
    for (code, uncorrelated) in [("wait-timed-out", false), ("protected-state-invalid", true)] {
        let h = unrouted_wait().await;
        let mut receipt = accepted();
        if uncorrelated {
            receipt["requestId"] = json!("00000000-0000-0000-0000-000000000000");
        }
        let fake = Fake::with_submit(vec![CallOutcome::Success(receipt)], vec![], None);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        if !uncorrelated {
            assert_eq!(h.office(run).await, None, "a waiting run is not stopped");
            assert!(h.permits_list().await.is_empty());
            h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second', started_at=clock_timestamp()-interval '1209601 seconds'").await;
            h.make_due(run).await;
            h.drain(&worker).await;
        }
        assert_eq!(
            status(&h, run).await,
            ("failed".into(), None, Some(code.into()))
        );
        let handed = h.store.inspect(run, "binding-a").await.unwrap();
        let duty = handed.follow_up.expect("the failure is handed over");
        assert_eq!(
            (duty.office.as_str(), duty.work.as_str(), duty.resolved_at),
            (LIMIT_OFFICE, "Check the case and any earlier effects", None)
        );
        assert_eq!(h.office(run).await.as_deref(), Some(LIMIT_OFFICE));
        assert_eq!(h.permits_list().await, [run]);

        // Neither the run limit nor a cancel replaces or repeats the duty.
        h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
            .await;
        h.drain(&worker).await;
        assert_eq!(cancel_open_review(&h, run).await.unwrap(), "failed");
        assert_eq!(h.handovers(run).await, 1);
        let cutoff = database_clock::retention_cutoff(&h.client().await).await;
        assert_eq!(
            h.store
                .retain_terminal(cutoff, 1, &operator())
                .await
                .unwrap(),
            0
        );

        let settled = reason(CoordinatorReasonCode::SettledOutOfBand, "receipt-1");
        h.store
            .resolve_follow_up_owned(run, &operator(), &settled)
            .await
            .unwrap();
        assert_eq!(
            status(&h, run).await.0,
            "failed",
            "settling is not an outcome"
        );
        assert_eq!(h.office(run).await, None);
        assert!(h.permits_list().await.is_empty());
        let cutoff = database_clock::retention_cutoff(&h.client().await).await;
        assert_eq!(
            h.store
                .retain_terminal(cutoff, 1, &operator())
                .await
                .unwrap(),
            1
        );
        assert_eq!(h.store.status(run).await.unwrap().office, None);
    }
}

#[tokio::test]
async fn a_held_run_names_the_deadline_office_until_it_resumes() {
    let h = conditional_wait().await;
    let refused = || {
        observation_failure(CallOutcome::Refused {
            code: "product-forbidden".into(),
        })
    };
    let pending = CompletionObservation::Pending { retry_after: None };
    let worker = Worker::new(
        h.store.clone(),
        Fake::new(vec![refused(), pending, refused()]),
    );
    let mut requester = operator();
    requester.operator = false;
    let input = json!({
        "applicationId": APPLICATION,
        "applicationVersion": "1",
        "applicationDigest": format!("sha256:{}", "a".repeat(64)),
        "email": "applicant@example.invalid",
    });
    let run = h
        .store
        .admit_owned(&h.definition, input, &requester, "held-run", "binding-a")
        .await
        .unwrap();
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "attention");
    assert_eq!(h.office(run).await.as_deref(), Some(LIMIT_OFFICE));
    assert_eq!(h.permits_list().await, [run]);
    let held = h.store.inspect(run, "binding-a").await.unwrap();
    // This package names no office, and nobody has taken the work over.
    assert_eq!(held.run.office_label, None);
    assert_eq!(held.run.follow_up_recorded_at, None);
    assert!(
        held.follow_up.is_none(),
        "a held run has not been handed over"
    );
    assert!(held.recovery.retry_allowed);

    // The office name is for operators, like the list it comes from.
    let seen = h.store.status_owned(run, &requester).await.unwrap();
    assert_eq!((seen.state.as_str(), seen.office), ("attention", None));
    let flows = vec![h.definition.workflow.id.clone()];
    let own = h
        .store
        .list_owned_page(10, None, RunListFilter::default(), &requester, &flows)
        .await
        .unwrap();
    assert_eq!((own.runs.len(), own.runs[0].office.as_ref()), (1, None));

    h.store.retry_same(run, "binding-a").await.unwrap();
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "running");
    assert_eq!(h.office(run).await, None);
    assert!(h.permits_list().await.is_empty());
    assert_eq!(h.handovers(run).await, 0);

    // Held again past the run limit, it still has one owner and one duty.
    h.make_due(run).await;
    h.drain(&worker).await;
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    h.drain(&worker).await;
    assert_eq!(h.permits_list().await, [run]);
    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "expired");
    assert_eq!(h.permits_list().await, [run]);
    assert_eq!(h.handovers(run).await, 1);
}

impl Harness {
    /// A cancelled run leaves its one duty with the deadline office until an
    /// operator records how the office settled the work.
    async fn assert_cancelled_with_one_duty(&self, run: Uuid, state: &str, case: &str) {
        for _ in 0..2 {
            assert_eq!(status(self, run).await.0, state, "{case}");
            assert_eq!(self.handovers(run).await, 1, "{case}");
            assert_eq!(self.permits_list().await, [run], "{case}");
            // A repeated cancel changes nothing.
            assert_eq!(cancel_open_review(self, run).await.unwrap(), state);
        }
        let cutoff = database_clock::retention_cutoff(&self.client().await).await;
        let erased = self.store.retain_terminal(cutoff, 1, &operator()).await;
        assert_eq!(erased.unwrap(), 0, "{case}: open work keeps the run");
        let confirm = self
            .store
            .confirm_follow_up_owned(
                run,
                &operator(),
                &CoordinatorReason {
                    reason_code: CoordinatorReasonCode::SettledOutOfBand,
                    operator_reference: None,
                },
                Fake::new(vec![]).as_ref(),
            )
            .await
            .unwrap_err();
        assert!(
            confirm
                .to_string()
                .contains("declares no source confirmation"),
            "{case}: {confirm}"
        );
        let settled = reason(CoordinatorReasonCode::SettledOutOfBand, "receipt-1");
        self.store
            .resolve_follow_up_owned(run, &operator(), &settled)
            .await
            .unwrap();
        assert_eq!(status(self, run).await.0, state, "{case}");
        assert_eq!(self.office(run).await, None, "{case}");
        assert!(self.permits_list().await.is_empty(), "{case}");
    }
}

/// The review of this fixture as a question that the procedure's owner wrote.
async fn own_question() -> Harness {
    let mut h = harness(false).await;
    let mut authored = registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(workflow_with_cancel(false, false, false).as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value();
    authored["operations"]["submit-review-request"]["ownWork"] = json!(true);
    let transforms = authored["transforms"].as_object_mut().unwrap();
    transforms.remove("review-request").unwrap();
    authored["workflow"]["steps"]["submit-review"]["input"] = json!({"type":"fields","fields":{
        "policy":{"type":"literal","value":{"id":"public-places-answer"}},
        "subject":{"type":"fields","fields":{
            "source":{"type":"literal","value":"applications"},
            "type":{"type":"literal","value":"application"},
            "id":{"type":"input","path":"/applicationId"},
            "version":{"type":"input","path":"/applicationVersion"}}},
        "requesterReference":{"type":"input","path":"/applicationId"},
        "title":{"type":"literal","value":"Is the place free on this day?"},
        "context":{"type":"literal","value":{"mode":"submitted","snapshot":{}}}
    }});
    std::fs::write(
        h._project.path().join("workflow.yaml"),
        authored.to_string(),
    )
    .unwrap();
    h.definition = Definition::load(h._project.path()).unwrap();
    // A drawn question always has a limit that a late answer cannot pass.
    h.handed_over_at_the_limit().edited(|flow| {
        flow["steps"]["await-review"]["onTimeout"] = json!("overdue");
        flow["steps"]["overdue"] = json!({"type":"finish","outcome":"overdue"});
        flow["outcomes"]["overdue"] = json!({"type":"null"});
        flow["completionCutoffs"] = json!(["await-review"]);
    })
}

#[tokio::test]
async fn a_refused_question_of_the_owner_is_repeated_as_it_was_or_cancelled() {
    for code in [
        "office-policy-changed",
        "question-changed",
        "review-result-expired",
        "casework-too-old",
        "casework-contract-differs",
    ] {
        for lost_reply in [false, true] {
            let case = format!("{code}, lost reply: {lost_reply}");
            let refused = || CallOutcome::Refused { code: code.into() };
            let mut answers = vec![refused(), refused()];
            if lost_reply {
                answers.insert(
                    0,
                    CallOutcome::Uncertain {
                        code: "transport-uncertain".into(),
                    },
                );
            }
            let h = own_question().await;
            let fake = Fake::with_submit(answers, vec![], None);
            let worker = Worker::new(h.store.clone(), fake.clone());
            let run = h.admit().await;
            h.drain(&worker).await;
            if lost_reply {
                h.store.retry_same(run, "binding-a").await.unwrap();
                h.drain(&worker).await;
            }
            assert_eq!(
                status(&h, run).await,
                ("attention".into(), None, Some(code.into())),
                "{case}"
            );
            // A refusal says nothing about an earlier attempt without a reply.
            // Only the conflict proves that this run has no open request.
            let unknown = lost_reply && code != "question-changed";
            let held = h.store.inspect(run, "binding-a").await.unwrap();
            assert_eq!(held.run.uncertain, unknown, "{case}");
            assert_eq!(held.effects.len(), usize::from(unknown), "{case}");
            assert!(held.recovery.retry_allowed, "{case}");

            // Held again, then accepted: the same request and the same key.
            h.store.retry_same(run, "binding-a").await.unwrap();
            h.drain(&worker).await;
            assert_eq!(status(&h, run).await.0, "attention", "{case}");
            h.store.retry_same(run, "binding-a").await.unwrap();
            h.drain(&worker).await;
            assert_eq!(status(&h, run).await.0, "running", "{case}");
            let sent = fake.requests();
            assert_eq!(sent.len(), 3 + usize::from(lost_reply), "{case}");
            assert!(sent[0].idempotency_key.is_some());
            for request in &sent {
                assert_eq!(request.input, sent[0].input, "{case}");
                assert_eq!(request.idempotency_key, sent[0].idempotency_key, "{case}");
            }
            assert_eq!(
                sent[0].input["work"],
                json!({"procedure":"reviewed-notice","step":"submit-review","round":1})
            );
        }

        // A person can end the case instead, and the open duty stays.
        for lost_reply in [false, true] {
            let case = format!("{code}, lost reply: {lost_reply}");
            let h = own_question().await;
            let mut answers = vec![CallOutcome::Refused { code: code.into() }];
            if lost_reply {
                let code = "transport-uncertain".into();
                answers.insert(0, CallOutcome::Uncertain { code });
            }
            let worker = Worker::new(h.store.clone(), Fake::with_submit(answers, vec![], None));
            let run = h.admit().await;
            h.drain(&worker).await;
            if lost_reply {
                h.store.retry_same(run, "binding-a").await.unwrap();
                h.drain(&worker).await;
            }
            if !lost_reply || code == "question-changed" {
                assert_eq!(
                    cancel_open_review(&h, run).await.unwrap(),
                    "cancelled",
                    "{case}"
                );
                // The step still names the reason, and claims no effect.
                let ended = h.inspected(run).await;
                assert_eq!(ended["effects"], json!([]), "{case}");
                let mut steps = ended["steps"].as_array().unwrap().iter();
                let asked = steps.find(|step| step["step"] == "submit-review").unwrap();
                assert_eq!(asked["failureCode"], code, "{case}: {ended}");
                // The office can close the work.
                h.assert_cancelled_with_one_duty(run, "cancelled", &case)
                    .await;
                continue;
            }
            // The first attempt may have left a request open at the office.
            let refusal = cancel_open_review(&h, run).await.unwrap_err();
            assert_eq!(refusal.code, "cancel-refused", "{case}: {refusal}");
            h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
                .await;
            assert_eq!(
                cancel_open_review(&h, run).await.unwrap(),
                "expired",
                "{case}"
            );
            assert_eq!(h.handovers(run).await, 1, "{case}");
            let refusal = h.close(run, "OFFICE-1").await.unwrap_err();
            assert!(refusal.contains("submit-review"), "{case}: {refusal}");
        }
    }
}

/// A decision names one exact version of its policy. When Casework has another
/// one, only a person can put that right, so each `retry-same` asks once and the
/// case never repeats by itself.
#[tokio::test]
async fn a_decision_under_another_policy_waits_for_a_person_and_asks_once_for_each_retry() {
    let refused = || CallOutcome::Refused {
        code: "review-policy-differs".into(),
    };
    let held = (
        "attention".into(),
        None,
        Some("review-policy-differs".into()),
    );

    // The policy is put back after two more tries.
    let h = harness(false).await;
    let fake = Fake::with_submit(vec![refused(), refused(), refused()], vec![], None);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    for sent in 1..=3 {
        h.drain(&worker).await;
        assert_eq!(status(&h, run).await, held);
        assert_eq!(fake.requests().len(), sent);
        let inspected = h.store.inspect(run, "binding-a").await.unwrap();
        assert_eq!(inspected.run.next_due_at, None, "nothing goes by itself");
        assert!(!inspected.run.uncertain);
        assert!(inspected.effects.is_empty());
        assert!(inspected.recovery.retry_allowed);
        h.store.retry_same(run, "binding-a").await.unwrap();
    }
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "running");
    let sent = fake.requests();
    assert_eq!(sent.len(), 4);
    for request in &sent {
        assert_eq!(request.input, sent[0].input);
        assert_eq!(request.idempotency_key, sent[0].idempotency_key);
    }

    // The new policy stays, so the case ends and starts again on a procedure
    // that names it. Nothing is open in Casework.
    let h = harness(false).await.handed_over_at_the_limit();
    let worker = Worker::new(
        h.store.clone(),
        Fake::with_submit(vec![refused()], vec![], None),
    );
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await, held);
    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "cancelled");
    h.assert_cancelled_with_one_duty(run, "cancelled", "another policy")
        .await;
}

#[tokio::test]
async fn an_answer_that_this_version_does_not_know_holds_the_case_until_it_is_cancelled() {
    let h = own_question().await.edited(|flow| {
        let cases = flow["steps"]["decide"]["cases"].as_object_mut().unwrap();
        let next = cases.remove("rejected").unwrap();
        cases["changes-requested"] = next;
    });
    let read = CompletionObservation::Settled(result("rejected"));
    let fake = Fake::new(vec![read]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        (
            "attention".into(),
            None,
            Some("office-policy-changed".into())
        )
    );
    let held = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(held.run.step, "decide");
    assert!(!held.run.uncertain);
    // The answer is saved, so a repeat is neither offered nor taken.
    assert!(!held.recovery.retry_allowed);
    let refused = h.store.retry_same(run, "binding-a").await.unwrap_err();
    assert!(refused.to_string().contains("the office's answer is saved"));
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "attention");
    assert_eq!(fake.requests().len(), 1);

    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "cancelled");
    h.assert_cancelled_with_one_duty(run, "cancelled", "unknown answer")
        .await;
}

#[tokio::test]
async fn a_saved_answer_is_used_after_the_worker_stopped_at_the_choice() {
    let h = own_question().await;
    let fake = Fake::new(vec![CompletionObservation::Settled(result("approved"))]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    while h.store.status(run).await.unwrap().step != "decide" {
        assert!(worker.tick().await.unwrap(), "the case reaches its choice");
    }
    h.sql("UPDATE {schema}.jobs SET state='leased',attempt=1,next_attempt_at=NULL,attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second',lease_token=gen_random_uuid() WHERE state='pending' AND step='decide'").await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        ("running".into(), None, Some("lease-lapsed".into()))
    );
    assert_eq!(h.store.status(run).await.unwrap().step, "decide");

    h.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'")
        .await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        ("finished".into(), Some("notice-sent".into()), None)
    );
    // The office was asked once, and its answer was read once.
    assert_eq!(fake.reads(), 1);
    assert_eq!(
        fake.operations(),
        [Operation::SubmitReviewRequest, Operation::SubmitMessage]
    );
}

// A step that keeps waiting ends with its case. Coordinator looks from time to
// time, so only an answer that it reads before the limit counts.
#[tokio::test]
async fn an_answer_shortly_before_the_limit_of_the_case_counts_when_it_is_read_in_time() {
    for read_in_time in [true, false] {
        let h = own_question().await;
        let fake = Fake::new(vec![
            CompletionObservation::Pending { retry_after: None },
            CompletionObservation::Settled(result("approved")),
        ]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        assert_eq!(fake.reads(), 1, "{read_in_time}");
        // The wait ends with the case, as the engine cuts it.
        let limit = |left: &str| {
            format!("WITH due AS (UPDATE {{schema}}.runs SET deadline_at=clock_timestamp()+interval '{left}' RETURNING run_id,deadline_at) UPDATE {{schema}}.completion_waits w SET timeout_at=due.deadline_at FROM due WHERE w.run_id=due.run_id")
        };
        if read_in_time {
            h.sql(&limit("5 minutes")).await;
            h.make_due(run).await;
            h.drain(&worker).await;
            assert_eq!(fake.reads(), 2);
            assert_eq!(
                status(&h, run).await,
                ("finished".into(), Some("notice-sent".into()), None)
            );
            assert_eq!(h.handovers(run).await, 0);
        } else {
            // The office answered, and the limit came before the next look.
            h.sql(&limit("0 seconds")).await;
            h.make_due(run).await;
            h.drain(&worker).await;
            assert_eq!(fake.reads(), 1);
            assert_eq!(status(&h, run).await.0, "expired");
            assert_eq!(h.handovers(run).await, 1);
            assert_eq!(h.permits_list().await, [run]);
        }
    }
}

#[tokio::test]
async fn a_cancelled_run_keeps_its_office_whatever_it_was_doing() {
    // Refused: the call had no effect, and the run could still be retried.
    let h = unrouted_wait().await;
    let refused = CallOutcome::Refused {
        code: "product-forbidden".into(),
    };
    let worker = Worker::new(
        h.store.clone(),
        Fake::with_submit(vec![refused], vec![], None),
    );
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "failed");
    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "cancelled");
    h.assert_cancelled_with_one_duty(run, "cancelled", "refused")
        .await;

    // Held, before and after the run limit.
    for overdue in [false, true] {
        let h = unrouted_wait().await;
        let read = observation_failure(CallOutcome::Refused {
            code: "product-forbidden".into(),
        });
        let worker = Worker::new(h.store.clone(), Fake::new(vec![read]));
        let run = h.admit().await;
        h.drain(&worker).await;
        assert_eq!(status(&h, run).await.0, "attention");
        if overdue {
            h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
                .await;
            h.drain(&worker).await;
        }
        cancel_open_review(&h, run).await.unwrap();
        h.assert_cancelled_with_one_duty(run, "cancelled", "held")
            .await;
    }

    // Pending: Dispatch cancels the step after the request commits.
    let h = unrouted_wait().await;
    let run = h.admit().await;
    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "cancelled");
    h.assert_cancelled_with_one_duty(run, "cancelled", "pending")
        .await;

    // In flight: the accepted call ends the run when it returns.
    let h = unrouted_wait().await;
    let gated = GatedSubmit::start(&h, vec![], vec![]).await;
    assert_eq!(
        cancel_open_review(&h, gated.run).await.unwrap(),
        "attention"
    );
    assert_eq!(h.handovers(gated.run).await, 0);
    let (_, run) = gated.finish(&h).await;
    h.assert_cancelled_with_one_duty(run, "cancelled-after-effect", "in flight")
        .await;
}

#[tokio::test]
async fn a_stopped_case_links_the_review_that_its_office_must_close() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/permit-decision/runtime.yaml");
    let config = std::fs::read_to_string(source).unwrap().replace(
        "    producer: coordinator\n",
        "    producer: coordinator\n    requestLink: https://staff.example.test/tasks#requestId={requestId}\n",
    );
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("runtime.yaml");
    std::fs::write(&path, config).unwrap();
    let runtime = registry_coordinator::runtime::RuntimeConfig::load(&path).unwrap();
    let link = format!("https://staff.example.test/tasks#requestId={REQUEST}");
    for (case, state, linked) in [
        ("before the request", "cancelled", false),
        ("in flight", "cancelled-after-effect", true),
        ("waiting", "cancelled", true),
        ("held", "cancelled", true),
        ("timed out", "failed", true),
        ("run limit", "expired", true),
    ] {
        let h = unrouted_wait().await;
        let run = if case == "in flight" {
            let gated = GatedSubmit::start(&h, vec![], vec![]).await;
            cancel_open_review(&h, gated.run).await.unwrap();
            gated.finish(&h).await.1
        } else {
            let run = h.admit().await;
            let read = match case {
                "held" => observation_failure(CallOutcome::Refused {
                    code: "product-forbidden".into(),
                }),
                _ => CompletionObservation::Pending { retry_after: None },
            };
            let worker = Worker::new(h.store.clone(), Fake::new(vec![read]));
            if case != "before the request" {
                h.drain(&worker).await;
            }
            match case {
                "timed out" => {
                    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second', started_at=clock_timestamp()-interval '1209601 seconds'").await;
                    h.make_due(run).await;
                    h.drain(&worker).await;
                }
                "run limit" => {
                    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
                        .await;
                    h.drain(&worker).await;
                }
                _ => {
                    cancel_open_review(&h, run).await.unwrap();
                }
            }
            run
        };
        assert_eq!(status(&h, run).await.0, state, "{case}");
        let binding = runtime.binding_digest_for(&h.definition.workflow).unwrap();
        h.sql(&format!(
            "UPDATE {{schema}}.runs SET binding_digest='{binding}'"
        ))
        .await;
        let shown = || async {
            h.store
                .inspect_runtime_owned(run, &runtime, &operator())
                .await
                .unwrap()
                .follow_up
                .unwrap()
                .request_link
        };
        assert_eq!(shown().await, linked.then(|| link.clone()), "{case}");
        let settled = reason(CoordinatorReasonCode::SettledOutOfBand, "receipt-1");
        h.store
            .resolve_follow_up_owned(run, &operator(), &settled)
            .await
            .unwrap();
        assert_eq!(shown().await, None, "{case}: closed work needs no link");
    }
}

#[tokio::test]
async fn a_cancel_that_meets_the_run_limit_records_one_duty() {
    for order in ["cancel", "limit", "both", "both", "both", "both"] {
        let h = unrouted_wait().await;
        let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
        let run = h.admit().await;
        h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
            .await;
        match order {
            "cancel" => assert_eq!(cancel_open_review(&h, run).await.unwrap(), "cancelled"),
            "limit" => h.drain(&worker).await,
            _ => {
                let (cancelled, ticked) = tokio::join!(cancel_open_review(&h, run), worker.tick());
                ticked.unwrap();
                // The loser of the race reads the ending the winner recorded.
                cancelled.unwrap();
            }
        }
        h.drain(&worker).await;
        let state = status(&h, run).await.0;
        assert!(
            ["cancelled", "expired"].contains(&state.as_str()),
            "{state}"
        );
        h.assert_cancelled_with_one_duty(run, &state, order).await;
    }
}

impl Harness {
    /// A run of the permit example, which can change the register.
    async fn permit_decision() -> Self {
        let mut h = harness(false).await;
        h.definition = Definition::load(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples/permit-decision"),
        )
        .unwrap();
        h
    }

    async fn admit_permit(&self) -> Uuid {
        self.store
            .admit(
                &self.definition,
                json!({"applicationId": APPLICATION}),
                "synthetic-producer",
                &Uuid::new_v4().to_string(),
                "binding-a",
            )
            .await
            .unwrap()
    }

    async fn inspected(&self, run: Uuid) -> Value {
        read_by_the_client(self.store.inspect(run, "binding-a").await.unwrap())
    }

    /// Close the handover on an operator's word, or give the refusal.
    async fn close(&self, run: Uuid, ticket: &str) -> Result<Value, String> {
        let settled = reason(CoordinatorReasonCode::SettledOutOfBand, ticket);
        self.store
            .resolve_follow_up_owned(run, &operator(), &settled)
            .await
            .map(read_by_the_client)
            .map_err(|refusal| {
                assert!(refusal.code.starts_with("handover-"), "{refusal}");
                refusal.message
            })
    }

    async fn erase(&self) -> u64 {
        let cutoff = database_clock::retention_cutoff(&self.client().await).await;
        self.store
            .retain_terminal(cutoff, 1, &operator())
            .await
            .unwrap()
    }

    async fn step_state(&self, run: Uuid, step: &str) -> String {
        self.client()
            .await
            .query_one(
                &format!(
                    "SELECT state FROM {}.jobs WHERE run_id=$1 AND step=$2",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// Leave a step unknown, as a lapsed lease does.
    async fn strand(&self, step: &str, uncertain: bool) {
        self.sql(&format!("UPDATE {{schema}}.jobs SET state='unknown',uncertain={uncertain},attempt=GREATEST(attempt,1),attempt_started_at=NULL,next_attempt_at=NULL,delivered_at=NULL WHERE step='{step}'")).await;
    }

    /// Let the lease of whichever worker holds a step run out.
    async fn lapse(&self) {
        self.sql("UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'").await;
    }
}

#[tokio::test]
async fn a_person_closes_the_duty_of_a_stopped_case_that_can_change_records() {
    for ending in ["expired", "cancelled"] {
        let h = Harness::permit_decision().await;
        let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
        let run = h.admit_permit().await;
        if ending == "expired" {
            h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
                .await;
            h.drain(&worker).await;
        } else {
            assert_eq!(cancel_open_review(&h, run).await.unwrap(), ending);
        }
        let open = h.inspected(run).await;
        assert_eq!(open["run"]["state"], ending);
        assert_eq!(open["run"]["followUpResolvedBy"], Value::Null);
        assert_eq!(open["followUp"]["resolution"], "recorded-reference");
        assert!(open["followUp"].get("requestMayBeOpen").is_none());
        assert!(open["followUp"]["resolvedAt"].is_null());
        assert!(open["followUp"].get("resolvedBy").is_none());
        assert_eq!(h.permits_list().await, [run]);
        assert_eq!(h.erase().await, 0);
        assert_eq!(h.store.doctor().await.unwrap().revisions.len(), 1);

        let closed = h.close(run, "OFFICE-1").await.unwrap();
        assert_eq!(closed["followUp"]["resolvedBy"], "person");
        assert!(closed["followUp"]["resolvedAt"].is_string());
        assert_eq!(closed["run"]["followUpResolvedBy"], "person");
        for kept in ["state", "outcome", "failureCode"] {
            assert_eq!(closed["run"][kept], open["run"][kept], "{kept}");
        }
        assert!(!closed.to_string().contains("OFFICE-1"));
        assert!(h.permits_list().await.is_empty());
        let flows = [h.definition.workflow.id.clone()];
        let listed = h
            .store
            .list_owned_page(10, None, RunListFilter::default(), &operator(), &flows)
            .await
            .unwrap();
        let listed = serde_json::to_value(&listed.runs[0]).unwrap();
        assert_eq!(listed["followUpResolvedBy"], "person");

        // The same statement again is a lost reply. Another one is not recorded.
        let repeated = h.close(run, "OFFICE-1").await.unwrap();
        assert_eq!(repeated["followUp"], closed["followUp"]);
        let refusal = h.close(run, "OFFICE-2").await.unwrap_err();
        assert!(refusal.contains("already closed"), "{refusal}");
        assert_eq!(h.inspected(run).await["followUp"], closed["followUp"]);

        assert!(h.store.doctor().await.unwrap().revisions.is_empty());
        assert_eq!(h.erase().await, 1);
    }
}

#[tokio::test]
async fn closing_by_a_person_names_the_effect_that_is_still_uncertain() {
    // A review request whose reply was lost has no receipt lookup.
    let h = conditional_wait().await;
    let lost = || CallOutcome::Uncertain {
        code: "transport-uncertain".into(),
    };
    let worker = Worker::new(
        h.store.clone(),
        Fake::with_submit(vec![lost()], vec![], None),
    );
    let run = h.admit().await;
    h.drain(&worker).await;
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "expired");
    assert_eq!(h.handovers(run).await, 1);
    let refusal = h.close(run, "OFFICE-1").await.unwrap_err();
    assert!(refusal.contains("submit-review"), "{refusal}");
    assert!(refusal.contains("no receipt lookup"), "{refusal}");
    assert_eq!(h.erase().await, 0);

    // A reminder and a message can be looked up. Neither is sent again.
    let h = conditional_wait().await;
    let fake = Fake::new(vec![]);
    fake.message_results.lock().unwrap().push_back(lost());
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    h.drain(&worker).await;
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "expired");
    let refusal = h.close(run, "OFFICE-1").await.unwrap_err();
    assert!(refusal.contains("reconcile-reminder"), "{refusal}");
    assert!(
        refusal.contains("await-review") && refusal.contains("visit 1"),
        "{refusal}"
    );

    // The receipt and the person arrive together: the duty closes once, and
    // only after the receipt settled the reminder.
    let why = reason(CoordinatorReasonCode::ResponseLost, "notice-1");
    let actor = operator();
    let (reconciled, raced) = tokio::join!(
        h.store
            .reconcile_reminder_owned(run, "await-review", 1, &actor, &why, fake.as_ref()),
        h.close(run, "OFFICE-1"),
    );
    assert!(reconciled.unwrap().reminders[0].state == "accepted");
    if let Err(refusal) = raced {
        assert!(refusal.contains("reconcile-reminder"), "{refusal}");
    }
    let closed = h.close(run, "OFFICE-1").await.unwrap();
    assert_eq!(closed["followUp"]["resolvedBy"], "person");
    assert_eq!(h.handovers(run).await, 1);
    assert_eq!(h.erase().await, 1);
    assert_eq!(
        fake.operations(),
        [Operation::SubmitReviewRequest, Operation::SubmitMessage]
    );
}

#[tokio::test]
async fn a_person_and_a_receipt_that_settles_a_cancelled_call_close_the_case_once() {
    for _ in 0..4 {
        let h = unrouted_wait().await;
        let fake = Fake::new(vec![CompletionObservation::Settled(result("approved"))]);
        fake.message_results
            .lock()
            .unwrap()
            .push_back(CallOutcome::Uncertain {
                code: "transport-uncertain".into(),
            });
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        assert_eq!(cancel_open_review(&h, run).await.unwrap(), "attention");
        let refusal = h.close(run, "OFFICE-1").await.unwrap_err();
        assert!(
            refusal.contains("notify") && refusal.contains("reconcile"),
            "{refusal}"
        );

        let why = reason(CoordinatorReasonCode::ResponseLost, "notice-1");
        let actor = operator();
        let (reconciled, raced) = tokio::join!(
            h.store
                .reconcile_owned(run, "binding-a", &actor, &why, fake.as_ref()),
            h.close(run, "OFFICE-1"),
        );
        reconciled.unwrap();
        if let Err(refusal) = raced {
            assert!(refusal.contains("notify"), "{refusal}");
        }
        assert_eq!(status(&h, run).await.0, "cancelled-after-effect");
        let closed = h.close(run, "OFFICE-1").await.unwrap();
        assert_eq!(closed["followUp"]["resolvedBy"], "person");
        assert_eq!(h.handovers(run).await, 1);
        let told = story::assert_tells_the_state(&h.store, run).await;
        for once in ["work-opened ", "work-closed ", "receipt-check "] {
            let count = told.iter().filter(|line| line.starts_with(once)).count();
            assert_eq!(count, 1, "{once}: {told:?}");
        }
        assert_eq!(h.erase().await, 1);
    }
}

#[tokio::test]
async fn a_step_that_sent_nothing_settles_with_the_cancelled_case() {
    // The worker stops while it holds a wait. Its lease can run out before or
    // after the cancel.
    for lapse_first in [true, false] {
        let h = unrouted_wait().await;
        let fake = Arc::new(Fake::with(vec![], vec![], false, Some(Semaphore::new(0))));
        let late = Arc::new(Worker::new(h.store.clone(), fake.clone()));
        let run = h.admit().await;
        assert!(late.tick().await.unwrap());
        let reading = tokio::spawn({
            let late = late.clone();
            async move { late.tick().await }
        });
        fake.entered.notified().await;
        let other = Worker::new(h.store.clone(), Fake::new(vec![]));
        if lapse_first {
            h.lapse().await;
            h.drain(&other).await;
            assert_eq!(status(&h, run).await.0, "running");
            cancel_open_review(&h, run).await.unwrap();
        } else {
            cancel_open_review(&h, run).await.unwrap();
            h.lapse().await;
            h.drain(&other).await;
        }
        assert_eq!(status(&h, run).await.0, "cancelled", "{lapse_first}");
        let settled = h.step_state(run, "await-review").await;
        assert!(
            ["cancelled", "dead-lettered"].contains(&settled.as_str()),
            "{lapse_first}: {settled}"
        );

        // The first worker returns after all.
        fake.release.as_ref().unwrap().add_permits(1);
        let _stale = reading.await.unwrap();
        assert_eq!(status(&h, run).await.0, "cancelled");
        assert_eq!(h.step_state(run, "await-review").await, settled);
        assert_eq!(h.handovers(run).await, 1);
        h.close(run, "OFFICE-1").await.unwrap();
        assert_eq!(h.erase().await, 1);
        assert_eq!(fake.operations(), [Operation::SubmitReviewRequest]);
    }

    // The same for the first read of a record.
    let h = Harness::permit_decision().await;
    let run = h.admit_permit().await;
    h.sql("UPDATE {schema}.jobs SET state='leased',attempt=1,next_attempt_at=NULL,attempt_started_at=clock_timestamp(),lease_expires_at=clock_timestamp()+interval '30 seconds',lease_token=gen_random_uuid()").await;
    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "attention");
    h.lapse().await;
    h.drain(&Worker::new(h.store.clone(), Fake::new(vec![])))
        .await;
    assert_eq!(status(&h, run).await.0, "cancelled");
    h.close(run, "OFFICE-1").await.unwrap();
    assert_eq!(h.erase().await, 1);
}

#[tokio::test]
async fn a_wait_that_a_cancel_route_leaves_settles_when_its_worker_stopped() {
    for lapse_first in [true, false] {
        let h = harness_with_cancel(true, true).await;
        let fake = Arc::new(Fake::with(vec![], vec![], false, Some(Semaphore::new(0))));
        let late = Arc::new(Worker::new(h.store.clone(), fake.clone()));
        let run = h.admit().await;
        assert!(late.tick().await.unwrap());
        let reading = tokio::spawn({
            let late = late.clone();
            async move { late.tick().await }
        });
        fake.entered.notified().await;
        let next = Fake::new(vec![]);
        let other = Worker::new(h.store.clone(), next.clone());
        if lapse_first {
            h.lapse().await;
            h.drain(&other).await;
            assert_eq!(status(&h, run).await.0, "running");
            cancel_open_review(&h, run).await.unwrap();
        } else {
            cancel_open_review(&h, run).await.unwrap();
            h.lapse().await;
        }
        h.drain(&other).await;
        let settled = h.step_state(run, "await-review").await;
        assert!(
            ["cancelled", "dead-lettered"].contains(&settled.as_str()),
            "{lapse_first}: {settled}"
        );

        // The first worker returns after all.
        fake.release.as_ref().unwrap().add_permits(1);
        let _stale = reading.await.unwrap();
        assert_eq!(h.step_state(run, "await-review").await, settled);
        let ended = h.store.status(run).await.unwrap();
        assert_eq!(ended.outcome.as_deref(), Some("withdrawn"));
        assert_eq!(next.operations(), [Operation::CancelReviewRequest]);
        assert_eq!(h.erase().await, 1, "{lapse_first}");
    }
}

#[tokio::test]
async fn a_repeated_cancel_settles_a_step_that_met_the_first_one() {
    // Up to v0.62.0 a lapse that read the case just before the cancel committed
    // left its step unknown on a case that has ended. Such rows can still exist.
    for on_cancel in [false, true] {
        let h = if on_cancel {
            harness_with_cancel(true, true).await
        } else {
            unrouted_wait().await
        };
        let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
        let run = h.admit().await;
        h.drain(&worker).await;
        cancel_open_review(&h, run).await.unwrap();
        h.drain(&worker).await;
        let ended = status(&h, run).await;
        h.strand("await-review", false).await;
        if !on_cancel {
            h.close(run, "OFFICE-1").await.unwrap_err();
        }
        assert_eq!(h.erase().await, 0);
        assert_eq!(cancel_open_review(&h, run).await.unwrap(), ended.0);
        assert_eq!(status(&h, run).await, ended);
        assert_eq!(h.step_state(run, "await-review").await, "cancelled");
        if !on_cancel {
            h.close(run, "OFFICE-1").await.unwrap();
        }
        assert_eq!(h.erase().await, 1);
    }

    // A call that may have reached its service stays uncertain.
    let h = unrouted_wait().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
    let run = h.admit().await;
    h.drain(&worker).await;
    cancel_open_review(&h, run).await.unwrap();
    h.strand("submit-review", true).await;
    cancel_open_review(&h, run).await.unwrap();
    assert_eq!(h.step_state(run, "submit-review").await, "unknown");
    h.close(run, "OFFICE-1").await.unwrap_err();
}

#[tokio::test]
async fn a_step_that_may_have_sent_something_stays_uncertain_after_a_cancel() {
    let h = unrouted_wait().await;
    let gated = GatedSubmit::start(&h, vec![], vec![]).await;
    let run = gated.run;
    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "attention");
    h.lapse().await;
    h.drain(&Worker::new(h.store.clone(), Fake::new(vec![])))
        .await;
    let held = h.store.status(run).await.unwrap();
    assert_eq!((held.state.as_str(), held.uncertain), ("attention", true));
    assert_eq!(h.step_state(run, "submit-review").await, "unknown");
    gated.fake.call_release.as_ref().unwrap().add_permits(1);
    let _stale = gated.tick.await.unwrap();
    let held = h.store.status(run).await.unwrap();
    assert_eq!((held.state.as_str(), held.uncertain), ("attention", true));
    assert_eq!(h.handovers(run).await, 0);
    let refusal = h.close(run, "OFFICE-1").await.unwrap_err();
    assert!(refusal.contains("submit-review"), "{refusal}");
    assert_eq!(h.erase().await, 0);
}

#[tokio::test]
async fn an_authored_cancellation_keeps_its_own_ending() {
    let h = harness_with_cancel(true, true).await.edited(|flow| {
        flow["deadlineFollowUp"] = json!({"office":LIMIT_OFFICE,"work":"Check the case and any earlier effects","resolution":"recorded-reference"});
    });
    let pending = CompletionObservation::Pending { retry_after: None };
    let worker = Worker::new(h.store.clone(), Fake::new(vec![pending]));
    let run = h.admit().await;
    h.drain(&worker).await;
    cancel_open_review(&h, run).await.unwrap();
    h.drain(&worker).await;
    let ended = status(&h, run).await;
    assert_eq!(
        (ended.0.as_str(), ended.1.as_deref()),
        ("finished", Some("withdrawn"))
    );
    assert_eq!(h.handovers(run).await, 0);
    assert_eq!(h.office(run).await, None);
}

#[tokio::test]
async fn an_owner_never_settles_an_unknown_or_refused_call() {
    for (outcome, state, uncertain) in [
        (
            CallOutcome::Uncertain {
                code: "response-lost".into(),
            },
            "attention",
            true,
        ),
        (
            CallOutcome::Refused {
                code: "product-forbidden".into(),
            },
            "failed",
            false,
        ),
    ] {
        let h = unrouted_wait().await;
        let fake = Fake::with_submit(vec![outcome], vec![], None);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        let held = h.store.inspect(run, "binding-a").await.unwrap();
        assert_eq!(
            (held.run.state.as_str(), held.run.uncertain),
            (state, uncertain)
        );
        assert_eq!(held.run.office.as_deref(), Some(LIMIT_OFFICE));
        assert!(held.follow_up.is_none());
        assert_eq!(h.permits_list().await, [run]);
        let settled = reason(CoordinatorReasonCode::SettledOutOfBand, "receipt-1");
        let refusal = h
            .store
            .resolve_follow_up_owned(run, &operator(), &settled)
            .await;
        let expected = if uncertain {
            "handover-call-uncertain"
        } else {
            "handover-refused"
        };
        assert_eq!(refusal.unwrap_err().code, expected);
        let cutoff = database_clock::retention_cutoff(&h.client().await).await;
        assert_eq!(
            h.store
                .retain_terminal(cutoff, 1, &operator())
                .await
                .unwrap(),
            0
        );

        h.store.retry_same(run, "binding-a").await.unwrap();
        h.drain(&worker).await;
        assert_eq!(status(&h, run).await.0, "running");
        assert_eq!(h.office(run).await, None);
        assert_eq!(h.handovers(run).await, 0);
        let calls = fake.requests();
        assert_eq!(calls[0].idempotency_key, calls[1].idempotency_key);
    }
}

#[tokio::test]
async fn a_run_held_for_its_definition_still_names_its_office() {
    let h = conditional_wait().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
    let run = h.admit().await;
    h.drain(&worker).await;
    h.incompatible_snapshot(run).await;
    h.make_due(run).await;
    let _refused = worker.tick().await;
    let held = h.store.status_owned(run, &operator()).await.unwrap();
    assert_eq!(held.failure_code.as_deref(), Some("definition-refused"));
    assert_eq!(
        (held.state.as_str(), held.office.as_deref()),
        ("attention", Some(LIMIT_OFFICE))
    );
    assert_eq!(h.permits_list().await, [run]);
}

/// A run that ends without its definition still hands its work to the office of
/// its limit, and a person closes it. An office that cannot be read gets none.
#[tokio::test]
async fn the_office_of_a_held_run_gets_its_work_and_a_person_closes_it() {
    for (by_cancel, readable_office) in [(true, true), (false, true), (true, false), (false, false)]
    {
        let h = unrouted_wait().await;
        let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
        let run = h.admit().await;
        h.drain(&worker).await;
        h.incompatible_snapshot(run).await;
        if !readable_office {
            h.change_snapshot(run, |snapshot| {
                snapshot["workflow"]["deadlineFollowUp"] = json!("not readable");
            })
            .await;
        }
        h.make_due(run).await;
        h.drain(&worker).await;
        if by_cancel {
            assert_eq!(
                cancel_open_review(&h, run).await.unwrap(),
                "cancelled-after-effect"
            );
        } else {
            h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
                .await;
            assert!(!h.store.sweep_held_runs().await);
            assert_eq!(status(&h, run).await.0, "expired");
        }
        assert_eq!(h.handovers(run).await, i64::from(readable_office));
        if !readable_office {
            continue;
        }
        let inspected = h.store.inspect(run, "binding-a").await.unwrap();
        let work = inspected.follow_up.unwrap();
        assert_eq!(work.office, LIMIT_OFFICE);
        // Nobody withdrew the review, after a cancel and at the limit.
        assert!(work.request_may_be_open, "by a cancel: {by_cancel}");
        assert_eq!(h.erase().await, 0, "open work keeps the run");
        h.close(run, "OFFICE-1").await.unwrap();
        assert_eq!(h.erase().await, 1);
    }
}

/// A held withdrawal follows the rule of a readable one at the limit: the
/// office finds out whether the request is closed.
#[tokio::test]
async fn a_held_withdrawal_goes_to_the_office_at_the_limit() {
    let h = answerable_withdrawal(true).await;
    let fake = Fake::new(vec![CompletionObservation::Pending { retry_after: None }]);
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), fake.clone());
    h.drain(&worker).await;
    h.time_out(run).await;
    fake.cancel_results.lock().unwrap().push_back(unclear());
    h.drain(&worker).await;
    let before = h.store.status(run).await.unwrap();
    assert_eq!((before.step.as_str(), before.uncertain), ("withdraw", true));
    h.incompatible_snapshot(run).await;
    h.withdraw_again().await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await.2.as_deref(),
        Some("definition-refused")
    );
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    assert!(!h.store.sweep_held_runs().await);
    assert_unconfirmed(&h, run).await;
    let ended = h.store.inspect(run, "binding-a").await.unwrap();
    assert!(!ended.run.uncertain);
    assert!(ended.follow_up.unwrap().request_may_be_open);
    assert_eq!(h.open_and_unconfirmed().await, [[run], [run]]);
    h.close(run, "OFFICE-1").await.unwrap();
    assert_eq!(h.open_and_unconfirmed().await, [vec![], vec![run]]);
}

/// Without an office, the lists keep a held withdrawal that nobody confirmed
/// until the case is erased. A cancel before the limit ends it the same way.
#[tokio::test]
async fn a_held_withdrawal_without_an_office_stays_in_the_lists() {
    for by_cancel in [true, false] {
        let h = answerable_withdrawal(false).await;
        let run = h.held_withdrawal(unclear()).await;
        if by_cancel {
            assert_eq!(
                cancel_open_review(&h, run).await.unwrap(),
                "cancelled-after-effect"
            );
        } else {
            h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
                .await;
            assert!(!h.store.sweep_held_runs().await);
            assert_unconfirmed(&h, run).await;
        }
        let ended = h.store.status(run).await.unwrap();
        assert_eq!(
            ended.failure_code.as_deref(),
            Some("withdrawal-unconfirmed")
        );
        assert!(!ended.uncertain, "a mark that nobody could clear");
        assert_eq!(h.open_and_unconfirmed().await, [[run], [run]]);
        assert_eq!(h.erase().await, 1);
        assert!(h.open_and_unconfirmed().await[0].is_empty());
    }
}

/// A failure that nobody can recover has ended. Its unknown reminder settles
/// from the saved request, so the office can close the work.
#[tokio::test]
async fn an_unknown_reminder_of_a_settled_failure_settles_without_the_definition() {
    // The wait has no route for its time limit, so the run fails for good.
    let h = conditional_wait().await.edited(|flow| {
        let wait = flow["steps"]["await-review"].as_object_mut().unwrap();
        wait.remove("onTimeout");
        flow["steps"].as_object_mut().unwrap().remove("overdue");
        flow["outcomes"].as_object_mut().unwrap().remove("overdue");
        flow.as_object_mut().unwrap().remove("followUp");
    });
    let run = h.admit().await;
    let fake = Fake::new(vec![CompletionObservation::Pending { retry_after: None }]);
    fake.message_results.lock().unwrap().push_back(unclear());
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    let failed = ("failed".into(), None, Some("wait-timed-out".into()));
    assert_eq!(status(&h, run).await, failed);
    assert_eq!(h.handovers(run).await, 1);

    h.incompatible_snapshot(run).await;
    assert!(
        h.close(run, "OFFICE-1").await.is_err(),
        "not while the reminder is unknown"
    );
    let why = reason(CoordinatorReasonCode::ResponseLost, "notice-1");
    let settled = h
        .store
        .reconcile_reminder_owned(run, "await-review", 1, &operator(), &why, fake.as_ref())
        .await
        .unwrap();
    assert_eq!(settled.reminders[0].state, "accepted");
    h.close(run, "OFFICE-1").await.unwrap();
    assert_eq!(h.erase().await, 1);
}

/// Each check of a wait raises the generation, so a confirmation from an
/// earlier inspection cancels nothing.
#[tokio::test]
async fn a_check_of_a_wait_makes_an_earlier_cancel_confirmation_stale() {
    let h = harness_with_cancel(true, true).await;
    let run = h.admit().await;
    let pending = || CompletionObservation::Pending { retry_after: None };
    let worker = Worker::new(h.store.clone(), Fake::new(vec![pending(), pending()]));
    h.drain(&worker).await;
    let inspected = || async {
        let seen = h.store.inspect(run, "binding-a").await.unwrap();
        let step = seen.steps.iter().find(|s| s.step == "await-review");
        ExpectedCancel {
            step: "await-review".into(),
            generation: step.unwrap().generation,
            held: false,
            checked: None,
            attempt: None,
        }
    };
    let expected = inspected().await;
    h.make_due(run).await;
    h.drain(&worker).await;
    let why = reason(CoordinatorReasonCode::RequestWithdrawn, "withdrawal-1");
    let actor = operator();
    let cancel = |expected: ExpectedCancel| {
        let (store, why, actor) = (&h.store, &why, &actor);
        async move {
            store
                .cancel_owned_if(run, actor, why, Some(&expected))
                .await
        }
    };
    let refusal = cancel(expected).await.unwrap_err();
    assert_eq!(refusal.code, "cancel-refused");
    assert!(refusal.message.contains("generation"), "{refusal:?}");
    cancel(inspected().await).await.unwrap();
}

/// Without an office, the lists keep a review that a held run left open until
/// the case is erased.
#[tokio::test]
async fn a_review_left_open_without_an_office_stays_in_the_lists() {
    for step in ["await-review", "withdraw"] {
        for by_cancel in [true, false] {
            let h = harness(true).await;
            let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
            let run = h.admit().await;
            h.drain(&worker).await;
            if step == "withdraw" {
                // The wait is over, and its withdrawal was not prepared yet.
                h.time_out(run).await;
                assert!(worker.tick().await.unwrap());
            }
            assert_eq!(h.store.status(run).await.unwrap().step, step);
            h.incompatible_snapshot(run).await;
            h.sql(
                "UPDATE {schema}.runs SET hold_code='definition-refused',held_at=clock_timestamp()",
            )
            .await;
            let state = if by_cancel {
                cancel_open_review(&h, run).await.unwrap()
            } else {
                h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
                    .await;
                assert!(!h.store.sweep_held_runs().await);
                status(&h, run).await.0
            };
            let expected = if by_cancel {
                "cancelled-after-effect"
            } else {
                "expired"
            };
            assert_eq!(state, expected, "{step}");
            let code = status(&h, run).await.2;
            assert_eq!(code.as_deref(), Some("review-left-open"), "{step}, {state}");
            assert_eq!(h.open_and_unconfirmed().await[0], [run]);
            assert_eq!(h.erase().await, 1);
            assert!(h.open_and_unconfirmed().await[0].is_empty());
        }
    }
}

/// The office still has the review, and a message has no known result. The
/// limit names the review, and the message keeps its doubt.
#[tokio::test]
async fn a_held_run_can_end_with_an_open_review_and_an_unknown_call() {
    let h = harness(false).await.edited(|flow| {
        let mut call = flow["steps"]["notify"].clone();
        call["input"] = json!({"type":"literal","value":{
            "senderProfile":"transactional","to":{"email":"permits@example.invalid"},
            "template":{"id":"check-the-review","version":"1"},"locale":"en",
            "data":{"office":"permits"}
        }});
        call["next"] = json!("overdue");
        flow["steps"]["tell-office"] = call;
        flow["steps"]["await-review"]["onTimeout"] = json!("tell-office");
        flow["steps"]["overdue"] = json!({"type":"finish","outcome":"overdue"});
        flow["outcomes"]["overdue"] = json!({"type":"null"});
    });
    let fake = Fake::new(vec![]);
    let lost = CallOutcome::Uncertain {
        code: "transport-uncertain".into(),
    };
    fake.message_results.lock().unwrap().push_back(lost);
    let worker = Worker::new(h.store.clone(), fake);
    let run = h.admit().await;
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    h.incompatible_snapshot(run).await;
    h.sql("UPDATE {schema}.runs SET hold_code='definition-refused',held_at=clock_timestamp(),deadline_at=clock_timestamp()").await;
    assert!(!h.store.sweep_held_runs().await);

    let ended = h.store.status(run).await.unwrap();
    assert_eq!(
        (ended.state.as_str(), ended.step.as_str()),
        ("expired", "tell-office")
    );
    assert_eq!(ended.failure_code.as_deref(), Some("review-left-open"));
    assert!(ended.uncertain);
    assert_eq!(h.step_state(run, "tell-office").await, "unknown");
    assert_eq!(h.open_and_unconfirmed().await[0], [run]);
    assert_eq!(h.erase().await, 0, "the doubt keeps the case");
}

/// A failure that nobody can recover keeps its state and its reason.
#[tokio::test]
async fn the_limit_never_rewrites_a_failed_run_that_was_handed_over() {
    let h = unrouted_wait().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![]));
    let run = h.admit().await;
    h.drain(&worker).await;
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second', started_at=clock_timestamp()-interval '1209601 seconds'").await;
    h.make_due(run).await;
    h.drain(&worker).await;
    let failed = ("failed".into(), None, Some("wait-timed-out".into()));
    assert_eq!(status(&h, run).await, failed);
    assert_eq!(h.handovers(run).await, 1);

    h.incompatible_snapshot(run).await;
    h.sql("UPDATE {schema}.runs SET hold_code='definition-refused',held_at=clock_timestamp(),deadline_at=clock_timestamp()").await;
    assert!(!h.store.sweep_held_runs().await);
    let row = h
        .client()
        .await
        .query_one(
            &format!(
                "SELECT state,failure_code FROM {}.runs WHERE run_id=$1",
                h.namespace
            ),
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(
        (row.get::<_, String>(0), row.get::<_, String>(1)),
        ("failed".to_owned(), "wait-timed-out".to_owned())
    );
}

/// Casework no longer keeps the result, which proves that the request has
/// ended. The office is not sent to look for it.
#[tokio::test]
async fn a_held_withdrawal_of_an_ended_request_leaves_nothing_open() {
    for by_cancel in [true, false] {
        let h = answerable_withdrawal(true).await;
        let run = h.held_withdrawal(refusal("review-result-expired")).await;
        if by_cancel {
            cancel_open_review(&h, run).await.unwrap();
        } else {
            h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
                .await;
            assert!(!h.store.sweep_held_runs().await);
        }
        let ended = h.store.inspect(run, "binding-a").await.unwrap();
        let expected = if by_cancel {
            ("cancelled-after-effect", "cancelled")
        } else {
            ("expired", "deadline-reached")
        };
        assert_eq!(
            (
                ended.run.state.as_str(),
                ended.run.failure_code.as_deref().unwrap()
            ),
            expected
        );
        assert!(!ended.run.uncertain);
        assert!(!ended.follow_up.unwrap().request_may_be_open);
    }
}

/// A reminder without an answer does not keep a run open for ever.
#[tokio::test]
async fn an_unknown_reminder_of_an_ended_run_settles_without_the_definition() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![CompletionObservation::Pending { retry_after: None }]);
    fake.message_results.lock().unwrap().push_back(unclear());
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    h.drain(&worker).await;
    h.incompatible_snapshot(run).await;
    h.make_due(run).await;
    h.drain(&worker).await;
    let why = reason(CoordinatorReasonCode::ResponseLost, "notice-1");
    let who = operator();
    let check = || {
        h.store
            .reconcile_reminder_owned(run, "await-review", 1, &who, &why, fake.as_ref())
    };
    let refusal = check().await.unwrap_err();
    assert_eq!(refusal.code, "definition.abi", "the run is still held");
    cancel_open_review(&h, run).await.unwrap();
    assert!(h.close(run, "OFFICE-1").await.is_err(), "not while unknown");
    let settled = check().await.unwrap();
    assert_eq!(settled.reminders[0].state, "accepted");
    h.close(run, "OFFICE-1").await.unwrap();
}

/// Messaging has no receipt. Two people hear so before one of them closes the
/// message.
struct NoReceipt(tokio::sync::Barrier);

#[async_trait]
impl AdapterSet for NoReceipt {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }
    async fn call(&self, _: &CallRequest) -> CallOutcome {
        panic!("a settlement sends no message")
    }
    async fn reconcile(&self, _: &CallRequest, _: Option<&Value>) -> ReconciliationOutcome {
        self.0.wait().await;
        ReconciliationOutcome::Unresolved {
            code: "receipt-unresolved".into(),
        }
    }
}

/// A closed message keeps neither the work of the office, nor the workflow, nor
/// the case. Of two people, one closes it.
#[tokio::test]
async fn a_message_closed_by_one_of_two_people_keeps_nothing_open() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![CompletionObservation::Pending { retry_after: None }]);
    fake.message_results.lock().unwrap().push_back(unclear());
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "finished");
    h.close(run, "OFFICE-1").await.unwrap_err();
    let kept = || async { h.store.doctor().await.unwrap().revisions.len() };
    assert_eq!(kept().await, 1, "the workflow is still needed");

    let sent = fake.requests().len();
    let service = NoReceipt(tokio::sync::Barrier::new(2));
    let settle = |ticket: &'static str| {
        let (store, service) = (&h.store, &service);
        async move {
            let why = reason(CoordinatorReasonCode::SettledOutOfBand, ticket);
            store
                .settle_reminder_owned(run, "await-review", 1, &operator(), &why, service)
                .await
        }
    };
    let (one, two) = tokio::join!(settle("ticket-1"), settle("ticket-2"));
    let (closed, refusal) = match (one, two) {
        (Ok(closed), Err(refusal)) | (Err(refusal), Ok(closed)) => (closed, refusal),
        both => panic!("exactly one of them closes it: {both:?}"),
    };
    assert_eq!(refusal.code, "reconcile-raced");
    let shown = read_by_the_client(closed);
    assert_eq!(shown["reminders"][0]["state"], "unknown");
    assert_eq!(shown["reminders"][0]["resolvedBy"], "person");
    assert_eq!(fake.requests().len(), sent, "nothing was sent again");

    assert_eq!(kept().await, 1, "the work of the office is still open");
    h.close(run, "OFFICE-1").await.unwrap();
    assert_eq!(kept().await, 0, "the workflow can be removed");
    assert_eq!(h.erase().await, 1);
}

/// A worker stands still past its lease, the wait ends without it, and a person
/// closes the message. The receipt that the worker still brings wins.
#[tokio::test]
async fn a_receipt_from_a_late_worker_wins_over_the_person() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let fake = Arc::new(Fake {
        pause_message: Some(Semaphore::new(0)),
        ..Fake::with(vec![], vec![], false, None)
    });
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '7 days'")
        .await;
    let late = async { while worker.tick().await.is_ok_and(|worked| worked) {} };
    tokio::pin!(late);
    tokio::select! {
        _ = &mut late => panic!("the answer is late"),
        () = fake.call_entered.notified() => {}
    }
    h.lapse().await;
    let other = Worker::new(h.store.clone(), Fake::new(vec![]));
    h.drain(&other).await;
    assert_eq!(status(&h, run).await.0, "running");
    h.time_out(run).await;
    h.drain(&other).await;
    assert_eq!(status(&h, run).await.0, "finished");
    let service = NoReceipt(tokio::sync::Barrier::new(1));
    let why = reason(CoordinatorReasonCode::SettledOutOfBand, "ticket-1");
    let closed = h
        .store
        .settle_reminder_owned(run, "await-review", 1, &operator(), &why, &service)
        .await
        .unwrap();
    assert_eq!(closed.reminders[0].state, "unknown");
    assert!(closed.reminders[0].resolved_by.is_some());

    fake.pause_message.as_ref().unwrap().add_permits(1);
    late.await;
    let seen = h.store.inspect(run, "binding-a").await.unwrap();
    assert_eq!(seen.reminders[0].state, "accepted");
    assert!(seen.reminders[0].resolved_by.is_none());
    assert_eq!(status(&h, run).await.0, "finished");
}

#[tokio::test]
async fn a_stopped_run_without_a_deadline_office_names_none() {
    let h = harness(false).await;
    let fake = Fake::with_submit(
        vec![CallOutcome::Refused {
            code: "product-forbidden".into(),
        }],
        vec![],
        None,
    );
    let run = h.admit().await;
    h.drain(&Worker::new(h.store.clone(), fake)).await;
    assert_eq!(status(&h, run).await.0, "failed");
    assert_eq!(h.office(run).await, None);
}

#[tokio::test]
async fn cancelling_is_refused_while_a_review_submission_is_in_flight() {
    let h = conditional_wait().await;
    let fake = Fake::with_submit(vec![], vec![], Some(Semaphore::new(0)));
    let worker = Arc::new(Worker::new(h.store.clone(), fake.clone()));
    let run = h.admit().await;
    let submitting = tokio::spawn({
        let worker = worker.clone();
        async move { worker.tick().await }
    });
    fake.call_entered.notified().await;

    let refusal = cancel_open_review(&h, run).await.unwrap_err();
    assert_eq!(refusal.code, "cancel-refused", "{refusal}");

    fake.call_release.as_ref().unwrap().add_permits(1);
    assert!(submitting.await.unwrap().unwrap());
    assert_eq!(status(&h, run).await.0, "running");
    let refusal = cancel_open_review(&h, run).await.unwrap_err();
    assert_eq!(refusal.code, "cancel-refused", "{refusal}");

    // Nothing has been sent for a run that has not started, so it can stop.
    let unsent = h.admit().await;
    assert!(cancel_open_review(&h, unsent).await.is_ok());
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

/// Casework counts every `2xx` as delivered and does not send the event again.
/// So a deployment that is held takes the event and loses nothing by it: the
/// event carries no result, and the step reads the result itself once a person
/// lets it go on.
#[tokio::test]
async fn a_result_that_arrives_under_the_restore_hold_is_read_after_the_release() {
    let person = operator();
    let recovery = reason(CoordinatorReasonCode::DatabaseRestore, "synthetic-recovery");
    for recovered_before_it_arrives in [false, true] {
        let h = harness(true).await;
        let fake = Fake::new(vec![
            CompletionObservation::Pending { retry_after: None },
            CompletionObservation::Settled(result("approved")),
        ]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        assert_eq!(fake.reads(), 1);
        // The pause between two reads is over, so only the hold stops the read.
        h.sql(
            "UPDATE {schema}.completion_waits SET not_before=clock_timestamp()-interval '1 second'",
        )
        .await;

        h.store.set_restore_hold(&person, &recovery).await.unwrap();
        let recover = || {
            h.store
                .complete_execution_recovery(&person, &recovery, true, true)
        };
        if recovered_before_it_arrives {
            recover().await.unwrap();
        }
        assert_eq!(
            complete(&h, fake.as_ref(), REQUEST).await,
            StatusCode::NO_CONTENT
        );
        assert!(h.wait_row(run).await.expect("the wait goes on").woken);
        assert!(!worker.tick().await.unwrap());
        assert_eq!(fake.reads(), 1, "nothing is read under the hold");
        if !recovered_before_it_arrives {
            assert!(h.due_in(run).await.unwrap() <= 0.0, "the read is due");
            recover().await.unwrap();
        }

        h.store
            .release_restore_hold(&person, &recovery)
            .await
            .unwrap();
        assert!(!worker.tick().await.unwrap(), "a person repeats the step");
        h.store.retry_same(run, "binding-a").await.unwrap();
        h.drain(&worker).await;
        assert_eq!(fake.reads(), 2);
        assert_eq!(
            status(&h, run).await,
            ("finished".into(), Some("notice-sent".into()), None)
        );
        assert_eq!(
            fake.operations(),
            [Operation::SubmitReviewRequest, Operation::SubmitMessage]
        );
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
    let asked = |told: Vec<String>| {
        told.iter()
            .filter(|line| line.ends_with("> check-now"))
            .count()
    };
    assert_eq!(asked(story::story(&h.store, run).await), 2);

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
        Self::start_fake(h, fake).await
    }

    async fn start_fake(h: &Harness, fake: Arc<Fake>) -> Self {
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
}

#[tokio::test]
async fn a_cancel_stops_a_review_repeat_in_flight_or_already_pending() {
    let lost = || CallOutcome::Uncertain {
        code: "transport-uncertain".into(),
    };
    let busy = CallOutcome::UncertainRetryable {
        code: "transport-uncertain".into(),
        retry_after: Some(std::time::Duration::ZERO),
    };
    for (when, caller, outcome) in [
        ("sending", Some([1; 32]), lost()),
        ("pending", Some([1; 32]), lost()),
        ("claimed", Some([1; 32]), lost()),
        ("sending", None, busy),
    ] {
        let h = harness_with_cancel(true, true).await;
        let mut fake = Fake::with_submit(
            vec![outcome, CallOutcome::Success(accepted())],
            vec![],
            Some(Semaphore::new(0)),
        );
        let setup = Arc::get_mut(&mut fake).unwrap();
        setup.submit_caller = caller;
        setup.pause_before_repeat = (when == "claimed").then(|| Semaphore::new(0));
        let gated = GatedSubmit::start_fake(&h, fake).await;
        if when == "sending" {
            let deferred = cancel_request(&h, gated.run, "synthetic-cancel-during-send").await;
            assert!(deferred.authored_cancel_requested);
            assert!(!deferred.cancel_requested);
        }
        let (retry_fake, retry_worker, retry_run) = gated.release_tick(2).await;
        if when != "sending" {
            let pending = h.store.status(retry_run).await.unwrap();
            assert_eq!(pending.state, "running");
            assert!(pending.uncertain && pending.next_due_at.is_some());
            if let Some(gate) = &retry_fake.pause_before_repeat {
                let changed = h.client().await.execute(
                    &format!("UPDATE {}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND step='submit-review' AND state='pending'", h.namespace),
                    &[&retry_run],
                ).await.unwrap();
                assert_eq!(changed, 1);
                let (tick, ()) = tokio::join!(retry_worker.tick(), async {
                    tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        retry_fake.entered.notified(),
                    )
                    .await
                    .unwrap();
                    cancel_request(&h, retry_run, "synthetic-cancel-before-mark").await;
                    gate.add_permits(2);
                });
                assert!(tick.unwrap());
            } else {
                cancel_request(&h, retry_run, "synthetic-cancel-before-repeat").await;
            }
        }
        let held = h.store.status(retry_run).await.unwrap();
        assert_eq!(held.step, "submit-review");
        assert_eq!(held.state, "attention");
        assert!(held.authored_cancel_requested);
        assert!(!held.cancel_requested);
        assert!(held.uncertain && held.next_due_at.is_none());
        assert_eq!(retry_fake.operations(), [Operation::SubmitReviewRequest]);
        h.store.retry_same(retry_run, "binding-a").await.unwrap();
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
            "operator retry after cancellation preserves the original submit idempotency key"
        );
    }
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
    assert_eq!(
        still_held.failure_code.as_deref(),
        Some("refused-after-doubt")
    );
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
    std::fs::write(
        h._project.path().join("workflow.yaml"),
        include_str!("../../../products/coordinator/examples/payment-collections/workflow.yaml"),
    )
    .unwrap();
    let procedure =
        include_str!("../../../products/coordinator/examples/payment-collections/procedure.bpmn");
    let (process, _) = procedure.split_once("  <bpmndi:BPMNDiagram").unwrap();
    let mut procedure = format!("{process}</bpmn:definitions>\n");
    for (before, cancellation) in [
        (
            "  <bpmn:process ",
            r#"  <bpmn:message id="Cancel" name="Run cancelled"/>
"#,
        ),
        (
            r#"    <bpmn:exclusiveGateway id="route-collection""#,
            r#"    <bpmn:boundaryEvent id="Cancelled" attachedToRef="await-collection" cancelActivity="true">
      <bpmn:outgoing>Flow_cancel</bpmn:outgoing>
      <bpmn:messageEventDefinition messageRef="Cancel"/>
    </bpmn:boundaryEvent>
"#,
        ),
        (
            "      <bpmn:incoming>Flow_4</bpmn:incoming>",
            "      <bpmn:incoming>Flow_cancel</bpmn:incoming>\n",
        ),
        (
            "  </bpmn:process>",
            r#"    <bpmn:sequenceFlow id="Flow_cancel" sourceRef="Cancelled" targetRef="collection-unresolved"/>
"#,
        ),
    ] {
        assert_eq!(procedure.matches(before).count(), 1, "{before}");
        procedure = procedure.replacen(before, &format!("{cancellation}{before}"), 1);
    }
    std::fs::write(h._project.path().join("procedure.bpmn"), procedure).unwrap();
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

const WITHDRAWAL_WORK: &str = "Find out whether the request is closed";

/// The review whose withdrawal hands an earlier answer to the wait, with an
/// office for the run limit.
async fn answerable_withdrawal(duty: bool) -> Harness {
    harness(true).await.edited(|flow| {
        flow["steps"]["withdraw"]["resultOf"] = json!("await-review");
        // The ending shows when the answer it used was recorded.
        flow["steps"]["notice-sent"]["output"]["fields"]["recordedAt"] =
            json!({"type":"step","step":"await-review","path":"/completedAt"});
        flow["outcomes"]["notice-sent"]["properties"]["recordedAt"] = json!({"type":"string"});
        if duty {
            flow["completionCutoffs"] = json!(["await-review"]);
            flow["deadlineFollowUp"] = json!({"office":LIMIT_OFFICE,"work":WITHDRAWAL_WORK,"resolution":"recorded-reference"});
        }
    })
}

fn repeated(reply: fn() -> CallOutcome, times: usize) -> Vec<CallOutcome> {
    std::iter::repeat_with(reply).take(times).collect()
}

fn casework_down() -> CallOutcome {
    CallOutcome::Retryable {
        code: "transport-unavailable".into(),
        retry_after: None,
    }
}

fn unclear() -> CallOutcome {
    CallOutcome::UncertainRetryable {
        code: "transport-uncertain".into(),
        retry_after: None,
    }
}

fn too_late(result: Value) -> CallOutcome {
    CallOutcome::Success(json!({"outcome": "already-terminal", "result": result}))
}

impl Harness {
    /// Let the wait time out and prepare the withdrawal.
    async fn time_out(&self, run: Uuid) {
        self.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second', started_at=clock_timestamp()-interval '1209601 seconds'").await;
        self.make_due(run).await;
    }

    /// Let the pause before the next attempt of the withdrawal pass.
    async fn withdraw_again(&self) {
        self.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE step='withdraw' AND state='pending'").await;
    }

    async fn withdraw_due(&self, run: Uuid) -> chrono::DateTime<Utc> {
        self.client()
            .await
            .query_one(
                &format!("SELECT next_attempt_at FROM {}.jobs WHERE run_id=$1 AND step='withdraw' AND state='pending'", self.namespace),
                &[&run],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// The runs that need somebody, and those with an unconfirmed withdrawal.
    async fn open_and_unconfirmed(&self) -> [Vec<Uuid>; 2] {
        let current = RunListFilter {
            current: true,
            ..Default::default()
        };
        let code = RunListFilter {
            failure_code: Some("withdrawal-unconfirmed".into()),
            ..Default::default()
        };
        let flows = [self.definition.workflow.id.clone()];
        let mut found = [vec![], vec![]];
        for (runs, filter) in found.iter_mut().zip([current, code]) {
            let page = self
                .store
                .list_owned_page(10, None, filter, &operator(), &flows)
                .await
                .unwrap();
            runs.extend(page.runs.iter().map(|run| run.run_id));
        }
        found
    }

    /// A run whose withdrawal got this reply, held before the next attempt.
    async fn held_withdrawal(&self, reply: CallOutcome) -> Uuid {
        let fake = Fake::with_cancel(vec![], vec![reply]);
        let worker = Worker::new(self.store.clone(), fake);
        let run = self.admit().await;
        self.drain(&worker).await;
        self.time_out(run).await;
        self.drain(&worker).await;
        assert_eq!(self.store.status(run).await.unwrap().step, "withdraw");
        self.incompatible_snapshot(run).await;
        self.sql(
            "UPDATE {schema}.runs SET hold_code='definition-refused',held_at=clock_timestamp()",
        )
        .await;
        run
    }

    async fn unconfirmed(&self) -> i64 {
        self.store
            .run_holds(registry_platform_metrics::ScrapeDeadline::from(
                std::time::Instant::now(),
            ))
            .await
            .unwrap()
            .withdrawals_unconfirmed
    }
}

/// The inspection in its public form. The maintained client reads it whole:
/// it refuses evidence that disagrees and drops what it does not know.
fn read_by_the_client(inspection: registry_coordinator::store::RunInspection) -> Value {
    let sent = serde_json::to_value(inspection).unwrap();
    let read: registry_coordinator_client::RunInspection = serde_json::from_value(sent.clone())
        .unwrap_or_else(|refusal| panic!("the client refuses this inspection: {refusal}: {sent}"));
    assert_eq!(serde_json::to_value(read).unwrap(), sent);
    sent
}

fn step<'a>(inspected: &'a Value, name: &str) -> &'a Value {
    inspected["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["step"] == name)
        .unwrap_or_else(|| panic!("no step {name}: {inspected}"))
}

#[tokio::test]
async fn an_answer_before_the_withdrawal_is_the_result_of_the_wait() {
    let h = answerable_withdrawal(true).await;
    let fake = Fake::with_cancel(vec![], vec![too_late(result("approved"))]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    let finished = h.store.status(run).await.unwrap();
    assert_eq!(finished.outcome.as_deref(), Some("notice-sent"));
    // Casework withdrew nothing, so the withdrawal is not among the effects.
    let effects = h.inspected(run).await["effects"].clone();
    let steps = effects.as_array().unwrap().iter();
    let steps: Vec<_> = steps.map(|effect| effect["step"].clone()).collect();
    assert_eq!(steps, ["submit-review", "notify"]);
    let readable = effects;
    h.incompatible_snapshot(run).await;
    assert_eq!(h.inspected(run).await["effects"], readable);
    // The answer counts from when Casework recorded it, not from the reply.
    assert_eq!(
        finished.output,
        Some(
            json!({"messageId": MESSAGE, "resultId": RESULT, "recordedAt": "2026-10-11T10:00:00Z"})
        )
    );
    assert_eq!(
        fake.operations(),
        [
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest,
            Operation::SubmitMessage
        ]
    );
    assert!(h.wait_row(run).await.is_none());
}

#[tokio::test]
async fn a_withdrawal_that_came_first_leaves_the_wait_without_a_result() {
    // The second reply is Casework naming our own withdrawal as the end.
    for reply in [
        CallOutcome::Success(json!({"outcome": "cancelled", "result": result("cancelled")})),
        too_late(result("cancelled")),
    ] {
        let h = answerable_withdrawal(true).await;
        let fake = Fake::with_cancel(vec![], vec![reply]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        h.time_out(run).await;
        h.drain(&worker).await;
        assert_eq!(
            status(&h, run).await,
            ("finished".into(), Some("withdrawn".into()), None)
        );
        assert_eq!(effect(&h.inspected(run).await, "withdraw"), "accepted");
        assert_eq!(
            fake.operations(),
            [
                Operation::SubmitReviewRequest,
                Operation::CancelReviewRequest
            ]
        );
    }
}

/// Casework ignores the cutoff of the wait when it answers a withdrawal, so
/// `resultOf` also uses a decision that the wait itself refuses as too late.
#[tokio::test]
async fn a_decision_after_the_cutoff_counts_if_it_came_before_the_withdrawal() {
    for (door, outcome) in [
        ("withdrawal", "notice-sent"),
        ("second wait", "notice-sent"),
        ("withdrawal without resultOf", "withdrawn"),
    ] {
        let h = answerable_withdrawal(true).await.edited(|flow| match door {
            "second wait" => {
                let mut again = flow["steps"]["await-review"].clone();
                again["resultOf"] = json!("await-review");
                flow["steps"]["wait-again"] = again;
                flow["steps"]["await-review"]["onTimeout"] = json!("wait-again");
            }
            "withdrawal" => {}
            _ => {
                let withdraw = flow["steps"]["withdraw"].as_object_mut().unwrap();
                withdraw.remove("resultOf");
            }
        });
        let fake = Fake::new(vec![CompletionObservation::Pending { retry_after: None }]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        // The cutoff has passed by a second when the office approves.
        h.time_out(run).await;
        let mut late = result("approved");
        late["completedAt"] = json!(Utc::now().to_rfc3339());
        {
            let mut reads = fake.reads.lock().unwrap();
            reads.push_back(CompletionObservation::Settled(late.clone()));
            if door == "second wait" {
                reads.push_back(CompletionObservation::Settled(late.clone()));
            }
        }
        let withdrawal = too_late(late.clone());
        fake.cancel_results.lock().unwrap().push_back(withdrawal);
        h.drain(&worker).await;
        let finished = h.store.status(run).await.unwrap();
        assert_eq!(finished.outcome.as_deref(), Some(outcome), "{door}");
        assert!(fake.reads.lock().unwrap().is_empty(), "{door}: read again");
        if outcome == "notice-sent" {
            let output = finished.output.unwrap();
            assert_eq!(output["recordedAt"], late["completedAt"], "{door}");
        }
    }
}

#[tokio::test]
async fn both_doors_refuse_an_answer_that_is_not_about_the_accepted_request() {
    let other = |digit: &str| json!(format!("sha256:{}", digit.repeat(64)));
    for (pointer, value) in [
        ("/requestId", json!(Uuid::new_v4())),
        ("/subject/id", json!(Uuid::new_v4())),
        ("/subject/version", json!("2")),
        ("/subject/digest", other("e")),
        ("/policy/id", json!("another-policy")),
        ("/policy/version", json!("2")),
        ("/policy/digest", other("e")),
        ("/submissionDigest", other("e")),
        ("/status", json!("undecided")),
    ] {
        let mut wrong = result("approved");
        *wrong.pointer_mut(pointer).unwrap() = value;
        for through_withdrawal in [false, true] {
            let h = answerable_withdrawal(true).await;
            let fake = if through_withdrawal {
                Fake::with_cancel(vec![], vec![too_late(wrong.clone())])
            } else {
                Fake::new(vec![CompletionObservation::Settled(wrong.clone())])
            };
            let worker = Worker::new(h.store.clone(), fake.clone());
            let run = h.admit().await;
            h.drain(&worker).await;
            if through_withdrawal {
                h.time_out(run).await;
                h.drain(&worker).await;
            }
            let at = format!("{pointer}, through the withdrawal: {through_withdrawal}");
            let held = h.store.status(run).await.unwrap();
            assert_eq!(held.state, "attention", "{at}");
            // The withdrawal's own reply contract refuses the status first.
            let code = if pointer == "/status" && !through_withdrawal {
                "completion-invalid-response"
            } else {
                "invalid-response"
            };
            assert_eq!(held.failure_code.as_deref(), Some(code), "{at}");
            assert!(
                !fake.operations().contains(&Operation::SubmitMessage),
                "{at}"
            );
            // Nothing is sent again by itself.
            h.withdraw_again().await;
            h.drain(&worker).await;
            let withdrawals = usize::from(through_withdrawal);
            assert_eq!(fake.operations().len(), 1 + withdrawals, "{at}");
        }
    }
}

#[tokio::test]
async fn a_lost_reply_repeats_the_same_withdrawal_across_a_restart() {
    let h = answerable_withdrawal(true).await;
    let mut replies = repeated(unclear, 3);
    replies.push(too_late(result("approved")));
    let fake = Fake::with_cancel(vec![], replies);
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), fake.clone());
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    drop(worker);
    for attempt in 1..=3 {
        let waiting = h.inspected(run).await;
        assert_eq!(waiting["run"]["state"], "running", "{waiting}");
        assert_eq!(waiting["run"]["step"], "withdraw");
        let withdraw = step(&waiting, "withdraw");
        assert_eq!(withdraw["attempt"], attempt);
        assert_eq!(withdraw["uncertain"], true);
        assert_eq!(withdraw["failureCode"], "transport-uncertain");
        assert_eq!(
            fake.operations().len(),
            1 + attempt,
            "only withdrawals repeat"
        );
        h.withdraw_again().await;
        let restarted = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
        h.drain(&Worker::new(restarted, fake.clone())).await;
    }
    assert_eq!(status(&h, run).await.1.as_deref(), Some("notice-sent"));
    let sent = fake
        .requests()
        .into_iter()
        .filter(|call| call.operation == Operation::CancelReviewRequest)
        .collect::<Vec<_>>();
    assert_eq!(sent.len(), 4);
    for call in &sent {
        assert_eq!(call.idempotency_key, sent[0].idempotency_key);
        assert_eq!(call.input, sent[0].input);
    }
}

/// The repeat belongs to the operation, so a definition without `resultOf`
/// has it on its timeout route and on its cancel route.
#[tokio::test]
async fn a_lost_reply_repeats_a_withdrawal_without_result_of() {
    for operator_cancels in [false, true] {
        let h = harness_with_cancel(true, true).await;
        let fake = Fake::with_cancel(vec![], vec![unclear(), too_late(result("approved"))]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        if operator_cancels {
            h.store
                .cancel_owned(
                    run,
                    &operator(),
                    &reason(CoordinatorReasonCode::RequestWithdrawn, "synthetic"),
                )
                .await
                .unwrap();
        } else {
            h.time_out(run).await;
        }
        h.drain(&worker).await;
        assert_eq!(status(&h, run).await.0, "running");
        h.withdraw_again().await;
        h.drain(&worker).await;
        assert_eq!(status(&h, run).await.1.as_deref(), Some("withdrawn"));
        let sent = fake.requests();
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[1].idempotency_key, sent[2].idempotency_key);
        assert_eq!(sent[1].input, sent[2].input);
    }
}

#[tokio::test]
async fn a_worker_that_stops_during_a_withdrawal_sends_the_same_one_again() {
    let h = answerable_withdrawal(true).await;
    let run = h.admit().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    h.drain(&worker).await;
    h.time_out(run).await;
    assert!(worker.tick().await.unwrap(), "the wait times out");
    let stopped = Arc::new(Fake {
        pause_withdrawal: Some(Semaphore::new(0)),
        ..Fake::with(vec![], vec![], false, None)
    });
    let crashing = Worker::new(h.store.clone(), stopped.clone());
    tokio::select! {
        () = stopped.call_entered.notified() => {}
        _ = crashing.tick() => panic!("the worker finished before the reply was lost"),
    }
    drop(crashing);
    h.lapse().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "running");
    h.withdraw_again().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.1.as_deref(), Some("withdrawn"));
    let first = &stopped.requests()[0];
    let second = &fake.requests()[1];
    assert_eq!(second.operation, Operation::CancelReviewRequest);
    assert_eq!(first.idempotency_key, second.idempotency_key);
    assert_eq!(first.input, second.input);
}

#[tokio::test]
async fn a_withdrawal_that_keeps_failing_is_counted_until_it_is_confirmed() {
    let h = answerable_withdrawal(true).await;
    let mut replies = repeated(unclear, 6);
    replies.extend(repeated(casework_down, 6));
    let fake = Fake::with_cancel(vec![], replies);
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), fake.clone());
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    for attempt in 1..=12 {
        assert_eq!(status(&h, run).await.0, "running", "{attempt}");
        assert_eq!(h.unconfirmed().await, i64::from(attempt > 10), "{attempt}");
        let pause = h.withdraw_due(run).await - Utc::now();
        assert!(
            pause <= chrono::Duration::seconds(901),
            "{attempt}: {pause}"
        );
        if attempt == 12 {
            assert!(pause >= chrono::Duration::seconds(445), "{pause}");
        }
        h.withdraw_again().await;
        h.drain(&worker).await;
    }
    assert_eq!(status(&h, run).await.1.as_deref(), Some("withdrawn"));
    assert_eq!(h.unconfirmed().await, 0);
}

#[tokio::test]
async fn the_run_limit_and_not_the_pause_ends_an_unconfirmed_withdrawal() {
    let h = answerable_withdrawal(true).await;
    let fake = Fake::with_cancel(vec![], repeated(unclear, 12));
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), fake.clone());
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    // Ten attempts later the ordinary pause is about fifteen minutes.
    h.sql("UPDATE {schema}.jobs SET attempt=11 WHERE step='withdraw'")
        .await;
    let limit = |seconds: u32| {
        format!(
            "UPDATE {{schema}}.runs SET deadline_at=clock_timestamp()+interval '{seconds} seconds'"
        )
    };
    h.sql(&limit(240)).await;
    h.withdraw_again().await;
    h.drain(&worker).await;
    let deadline = h.store.status(run).await.unwrap().deadline_at;
    assert_eq!(status(&h, run).await.0, "running", "no early expiry");
    assert_eq!(
        deadline - h.withdraw_due(run).await,
        chrono::Duration::seconds(30),
        "the last attempt starts shortly before the limit"
    );
    // That attempt fails too: only the limit is left.
    h.sql(&limit(25)).await;
    h.withdraw_again().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.0, "running");
    let deadline = h.store.status(run).await.unwrap().deadline_at;
    assert_eq!(h.withdraw_due(run).await, deadline);
    assert_eq!(fake.operations().len(), 4);

    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    h.drain(&worker).await;
    assert_unconfirmed(&h, run).await;
    assert_eq!(
        fake.operations().len(),
        4,
        "nothing is sent after the limit"
    );
    assert_eq!(h.office(run).await.as_deref(), Some(LIMIT_OFFICE));
    assert_eq!(h.permits_list().await, [run]);
    let ended = h.inspected(run).await;
    assert_eq!(ended["followUp"]["work"], WITHDRAWAL_WORK);
    assert!(ended["followUp"]["resolvedAt"].is_null());
    assert_eq!(ended["followUp"]["requestMayBeOpen"], true);
    assert_eq!(h.handovers(run).await, 1);
    let closed = h.close(run, "OFFICE-1").await.unwrap();
    assert!(closed["followUp"].get("requestMayBeOpen").is_none());
    assert_eq!(h.erase().await, 1, "a closed duty no longer holds the case");
}

/// The run expired, and says that nobody knows whether the request is closed.
async fn assert_unconfirmed(h: &Harness, run: Uuid) {
    let ended = h.inspected(run).await;
    assert_eq!(ended["run"]["state"], "expired", "{ended}");
    assert_eq!(ended["run"]["failureCode"], "withdrawal-unconfirmed");
    assert_eq!(
        step(&ended, "withdraw")["failureCode"],
        "withdrawal-unconfirmed"
    );
    assert_eq!(effect(&ended, "withdraw"), "unknown");
    assert_eq!(step(&ended, "withdraw")["uncertain"], true);
}

fn effect<'a>(inspected: &'a Value, name: &str) -> &'a Value {
    let effects = inspected["effects"].as_array().unwrap();
    let effect = effects.iter().find(|effect| effect["step"] == name);
    &effect.unwrap_or_else(|| panic!("no effect of {name}: {inspected}"))["state"]
}

#[tokio::test]
async fn a_withdrawal_casework_never_received_ends_at_the_limit_as_well() {
    let h = answerable_withdrawal(true).await;
    let fake = Fake::with_cancel(vec![], repeated(casework_down, 2));
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), fake.clone());
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    h.drain(&worker).await;
    assert_unconfirmed(&h, run).await;
    assert_eq!(h.permits_list().await, [run]);
}

#[tokio::test]
async fn an_operator_cancel_while_a_withdrawal_repeats_never_hides_the_open_request() {
    // An office answers for the run limit: the cancel is refused and the
    // withdrawal goes on.
    let h = answerable_withdrawal(true).await;
    let fake = Fake::with_cancel(vec![], vec![unclear()]);
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), fake.clone());
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    let refusal = cancel_open_review(&h, run).await.unwrap_err();
    assert_eq!(refusal.code, "cancel-refused", "{refusal}");
    h.withdraw_again().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.1.as_deref(), Some("withdrawn"));

    // Without one the run is held, sends nothing again, and ends at the limit.
    let h = answerable_withdrawal(false).await;
    let fake = Fake::with_cancel(vec![], vec![unclear()]);
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), fake.clone());
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "attention");
    h.withdraw_again().await;
    h.drain(&worker).await;
    assert_eq!(fake.operations().len(), 2, "nothing is sent after a cancel");
    let held = h.inspected(run).await;
    assert_eq!(held["run"]["state"], "attention");
    assert_eq!(step(&held, "withdraw")["uncertain"], true);
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    h.drain(&worker).await;
    assert_unconfirmed(&h, run).await;
}

#[tokio::test]
async fn a_result_casework_no_longer_keeps_is_held_for_a_person() {
    let h = answerable_withdrawal(true).await;
    let fake = Fake::with_cancel(
        vec![],
        vec![CallOutcome::Refused {
            code: "review-result-expired".into(),
        }],
    );
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), fake.clone());
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        (
            "attention".into(),
            None,
            Some("review-result-expired".into())
        )
    );
}

#[tokio::test]
async fn a_second_wait_stores_the_answer_under_the_first() {
    let h = answerable_withdrawal(true).await.edited(|flow| {
        let mut again = flow["steps"]["await-review"].clone();
        again["resultOf"] = json!("await-review");
        flow["steps"]["wait-again"] = again;
        flow["steps"]["await-review"]["onTimeout"] = json!("wait-again");
    });
    let fake = Fake::new(vec![CompletionObservation::Pending { retry_after: None }]);
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap());
    h.time_out(run).await;
    assert!(worker.tick().await.unwrap());
    fake.reads
        .lock()
        .unwrap()
        .push_back(CompletionObservation::Settled(result("approved")));
    h.drain(&worker).await;
    let finished = h.store.status(run).await.unwrap();
    assert_eq!(finished.outcome.as_deref(), Some("notice-sent"));
    assert_eq!(finished.output.unwrap()["resultId"], RESULT);
    assert_eq!(
        fake.operations(),
        [Operation::SubmitReviewRequest, Operation::SubmitMessage]
    );
}

fn refusal(code: &str) -> CallOutcome {
    CallOutcome::Refused { code: code.into() }
}

/// Every reply that ends the repeats of a withdrawal without a confirmation.
fn replies_that_hold() -> Vec<(&'static str, Vec<CallOutcome>)> {
    let mut other_policy = result("approved");
    other_policy["policy"]["version"] = json!("2");
    vec![
        ("credential-refused", vec![refusal("credential-refused")]),
        (
            "a lost reply, then credential-refused",
            vec![unclear(), refusal("credential-refused")],
        ),
        (
            "a lost reply, then product-forbidden",
            vec![unclear(), refusal("product-forbidden")],
        ),
        ("product-not-found", vec![refusal("product-not-found")]),
        (
            "a lost reply, then product-not-found",
            vec![unclear(), refusal("product-not-found")],
        ),
        ("invalid-command", vec![refusal("invalid-command")]),
        (
            "review-result-expired",
            vec![refusal("review-result-expired")],
        ),
        (
            "a lost reply, then review-result-expired",
            vec![unclear(), refusal("review-result-expired")],
        ),
        ("receipt-expired", vec![CallOutcome::ReceiptExpired]),
        (
            "a lost reply, then receipt-expired",
            vec![unclear(), CallOutcome::ReceiptExpired],
        ),
        (
            "invalid-response",
            vec![CallOutcome::Uncertain {
                code: "invalid-response".into(),
            }],
        ),
        (
            "an answer about another policy",
            vec![too_late(other_policy)],
        ),
    ]
}

/// A held withdrawal waits for a person. After the run limit the only way out
/// is a cancel, which must leave a duty that the office can close and a case
/// that retention can erase.
#[tokio::test]
async fn a_held_withdrawal_can_always_be_ended_closed_and_erased() {
    for (name, _) in replies_that_hold() {
        for (duty, operator_route) in [(true, false), (false, false), (true, true), (false, true)] {
            let at = format!("{name}, office: {duty}, through onCancel: {operator_route}");
            // Without `resultOf` nothing uses the answer, so nothing is held.
            if operator_route && name == "an answer about another policy" {
                continue;
            }
            let replies = replies_that_hold()
                .into_iter()
                .find(|(other, _)| *other == name)
                .unwrap()
                .1;
            let attempts = replies.len();
            let h = answerable_withdrawal(duty).await.edited(|flow| {
                if operator_route {
                    let steps = flow["steps"].as_object_mut().unwrap();
                    steps["withdraw"]
                        .as_object_mut()
                        .unwrap()
                        .remove("resultOf");
                    steps["await-review"]["onCancel"] = json!("withdraw");
                }
            });
            let fake = Fake::with_cancel(vec![], replies);
            let worker = Worker::new(h.store.clone(), fake.clone());
            let run = h.admit().await;
            h.drain(&worker).await;
            if operator_route {
                cancel_open_review(&h, run).await.unwrap();
            } else {
                h.time_out(run).await;
            }
            h.drain(&worker).await;
            for _ in 1..attempts {
                h.withdraw_again().await;
                h.drain(&worker).await;
            }
            let held = h.inspected(run).await;
            assert!(
                ["attention", "failed"].contains(&held["run"]["state"].as_str().unwrap()),
                "{at}: {held}"
            );
            assert_eq!(held["run"]["step"], "withdraw", "{at}");
            assert!(held.get("followUp").is_none(), "{at}: {held}");
            assert_eq!(
                held["recovery"]["retryAllowed"],
                !name.ends_with("receipt-expired"),
                "{at}: {held}"
            );

            // The run limit alone changes nothing: nobody sends this again.
            h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
                .await;
            h.drain(&worker).await;
            assert_eq!(
                h.inspected(run).await["run"]["state"],
                held["run"]["state"],
                "{at}"
            );

            assert_eq!(
                cancel_open_review(&h, run).await.unwrap(),
                "expired",
                "{at}"
            );
            // A result that Casework no longer keeps belongs to a request that
            // has ended. After every other reply it may still be open.
            let may_be_open = !name.ends_with("review-result-expired");
            assert_eq!(h.handovers(run).await, i64::from(duty), "{at}");
            // The same cancel again is a lost reply.
            for _ in 0..2 {
                if may_be_open {
                    assert_unconfirmed(&h, run).await;
                } else {
                    let ended = h.inspected(run).await;
                    assert_eq!(ended["run"]["failureCode"], "deadline-reached", "{at}");
                    assert_eq!(
                        step(&ended, "withdraw")["failureCode"],
                        "review-result-expired",
                        "{at}"
                    );
                }
                assert_eq!(cancel_open_review(&h, run).await.unwrap(), "expired");
            }
            let duty_says = h.inspected(run).await["followUp"]["requestMayBeOpen"].clone();
            let expected = (duty && may_be_open).then_some(true);
            assert_eq!(duty_says, json!(expected), "{at}");
            if duty {
                assert_eq!(h.permits_list().await, [run], "{at}");
                assert_eq!(h.erase().await, 0, "{at}: the office still has work");
                let closed = h.close(run, "OFFICE-1").await;
                let closed = closed.unwrap_or_else(|refusal| panic!("{at}: {refusal}"));
                assert!(
                    closed["followUp"].get("requestMayBeOpen").is_none(),
                    "{at}: the member goes with the open duty"
                );
                assert!(h.permits_list().await.is_empty(), "{at}");
            }
            assert_eq!(h.erase().await, 1, "{at}");
            assert_eq!(
                fake.operations().len(),
                1 + attempts,
                "{at}: nothing is sent by a cancel"
            );
        }
    }
}

/// A person lets a held withdrawal go out again, but the run limit passes
/// before the worker starts it. The run ends like every other unconfirmed
/// withdrawal, and the worker does not stop at it.
#[tokio::test]
async fn a_withdrawal_whose_allowed_retry_never_started_ends_at_the_limit() {
    for replies in [
        vec![refusal("credential-refused")],
        vec![unclear(), refusal("credential-refused")],
    ] {
        let sent = 1 + replies.len();
        let h = answerable_withdrawal(true).await;
        let fake = Fake::with_cancel(vec![], replies);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        h.time_out(run).await;
        h.drain(&worker).await;
        h.withdraw_again().await;
        h.drain(&worker).await;
        let held = h.inspected(run).await;
        assert_eq!(held["recovery"]["retryAllowed"], true, "{held}");

        h.store.retry_same(run, "binding-a").await.unwrap();
        h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
            .await;
        h.drain(&worker).await;
        assert_unconfirmed(&h, run).await;
        assert_eq!(fake.operations().len(), sent, "the retry is not sent");
        assert_eq!(h.permits_list().await, [run]);
        assert_eq!(h.handovers(run).await, 1);
    }
}

/// Without an office the operator may cancel a held withdrawal before the run
/// limit. The outcome is unknown then, and the limit still ends the case.
#[tokio::test]
async fn a_cancel_before_the_limit_does_not_block_the_one_after_it() {
    let h = answerable_withdrawal(false).await;
    let fake = Fake::with_cancel(vec![], vec![unclear(), refusal("credential-refused")]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    h.withdraw_again().await;
    h.drain(&worker).await;
    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "attention");
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    h.drain(&worker).await;
    assert_eq!(cancel_open_review(&h, run).await.unwrap(), "expired");
    assert_unconfirmed(&h, run).await;
    // No office is told, so the lists keep the run until it is erased.
    assert_eq!(h.open_and_unconfirmed().await, [[run], [run]]);
    assert_eq!(h.erase().await, 1);
    assert!(h.open_and_unconfirmed().await[0].is_empty());
}

/// Casework repeats its stored reply, also after the result in it expired.
/// The wait would not have seen that result any more.
#[tokio::test]
async fn an_answer_that_expired_before_its_reply_arrived_is_held() {
    for (seconds, state) in [(-5, "attention"), (3600, "finished")] {
        let mut answer = result("approved");
        answer["availableUntil"] =
            json!((Utc::now() + chrono::Duration::seconds(seconds)).to_rfc3339());
        let h = answerable_withdrawal(true).await;
        let fake = Fake::with_cancel(vec![], vec![unclear(), too_late(answer)]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        h.drain(&worker).await;
        h.time_out(run).await;
        h.drain(&worker).await;
        h.withdraw_again().await;
        h.drain(&worker).await;
        let (reached, _, code) = status(&h, run).await;
        assert_eq!(reached, state);
        let used = fake.operations().contains(&Operation::SubmitMessage);
        assert_eq!(used, state == "finished");
        if state == "attention" {
            assert_eq!(code.as_deref(), Some("review-result-expired"));
        }
    }
}

/// While one worker waits for the reply, another one does not send. After the
/// lease of the first one lapsed, the second one repeats the same withdrawal,
/// and the late reply of the first one changes nothing.
#[tokio::test]
async fn two_workers_give_a_withdrawal_one_outcome() {
    let h = answerable_withdrawal(true).await;
    let run = h.admit().await;
    let fake = Fake::with_cancel(vec![], vec![too_late(result("approved"))]);
    let second = Worker::new(h.store.clone(), fake.clone());
    h.drain(&second).await;
    h.time_out(run).await;
    assert!(second.tick().await.unwrap(), "the wait times out");
    let slow = Arc::new(Fake {
        pause_withdrawal: Some(Semaphore::new(0)),
        ..Fake::with(vec![], vec![], false, None)
    });
    let first = Worker::new(
        Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap()),
        slow.clone(),
    );
    let late = tokio::spawn(async move { first.tick().await });
    slow.call_entered.notified().await;
    assert!(!second.tick().await.unwrap(), "the step has one worker");

    h.lapse().await;
    h.drain(&second).await;
    h.withdraw_again().await;
    h.drain(&second).await;
    assert_eq!(status(&h, run).await.1.as_deref(), Some("notice-sent"));
    slow.pause_withdrawal.as_ref().unwrap().add_permits(1);
    // Whether the first worker reports an error is its own matter.
    let _reported = late.await.unwrap();
    h.drain(&second).await;
    assert_eq!(status(&h, run).await.1.as_deref(), Some("notice-sent"));
    assert_eq!(
        fake.operations(),
        [
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest,
            Operation::SubmitMessage
        ]
    );
    let (first, second) = (&slow.requests()[0], &fake.requests()[1]);
    assert_eq!(first.idempotency_key, second.idempotency_key);
    assert_eq!(first.input, second.input);
}

/// A service deadline that passes while the withdrawal repeats does not stop
/// it: only the reply says how to go on.
#[tokio::test]
async fn a_service_deadline_never_interrupts_a_withdrawal() {
    let h = answerable_withdrawal(false).await.edited(|flow| {
        flow["serviceDeadline"] = json!({"seconds":60,"next":"service-expired"});
        flow["steps"]["service-expired"] = json!({"type":"finish","outcome":"service-expired"});
        flow["outcomes"]["service-expired"] = json!({"type":"null"});
        flow["steps"]["await-review"]["timeoutSeconds"] = json!(30);
    });
    let fake = Fake::with_cancel(vec![], vec![unclear(), too_late(result("approved"))]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    h.time_out(run).await;
    h.drain(&worker).await;
    h.sql("UPDATE {schema}.runs SET service_deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    h.drain(&worker).await;
    let repeating = h.inspected(run).await;
    assert_eq!(repeating["run"]["step"], "withdraw", "{repeating}");
    assert_eq!(repeating["run"]["state"], "running");
    h.withdraw_again().await;
    h.drain(&worker).await;
    assert_eq!(status(&h, run).await.1.as_deref(), Some("notice-sent"));
    assert_eq!(fake.operations().len(), 4);
}

impl Harness {
    /// Let time pass until the waiting step is due: move everything that the
    /// wait and its step remember into the past, together.
    async fn pass_the_pause(&self, run: Uuid) {
        let pause = self.due_in(run).await.expect("the wait has a next attempt");
        let seconds = pause.max(0.0) + 0.001;
        self.sql(&format!(
            "UPDATE {{schema}}.completion_waits SET not_before=not_before-interval '{seconds} seconds',
               read_at=read_at-interval '{seconds} seconds',started_at=started_at-interval '{seconds} seconds',
               timeout_at=timeout_at-interval '{seconds} seconds' WHERE run_id='{run}';
             UPDATE {{schema}}.jobs SET next_attempt_at=next_attempt_at-interval '{seconds} seconds'
               WHERE run_id='{run}' AND step='await-review' AND state='pending'"
        ))
        .await;
    }

    /// Read the result until the read is in flight, and kill the worker there.
    async fn stop_during_the_read(&self, run: Uuid) {
        let fake = Arc::new(Fake::with(vec![], vec![], false, Some(Semaphore::new(0))));
        let worker = Worker::new(self.store.clone(), fake.clone());
        tokio::select! {
            () = fake.entered.notified() => {}
            finished = worker.tick() => panic!("no read was due for {run}: {finished:?}"),
        }
        self.lapse().await;
    }

    async fn attempt(&self, run: Uuid) -> i16 {
        self.client()
            .await
            .query_one(
                &format!(
                    "SELECT attempt FROM {}.jobs WHERE run_id=$1 AND step='await-review'",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .unwrap()
            .get(0)
    }
}

/// Each read of a wait is reserved before it goes out. A lapse waits at least
/// until the next read is allowed. An earlier claim would only pause, and that
/// pause would give the attempts back.
#[tokio::test]
async fn a_wait_whose_worker_dies_at_every_read_needs_a_person_after_ten() {
    for final_read in [false, true] {
        let h = if final_read {
            conditional_wait().await
        } else {
            harness_with_cancel(true, true).await
        };
        let run = h.admit().await;
        let quiet = Fake::new(vec![]);
        let worker = Worker::new(h.store.clone(), quiet.clone());
        assert!(worker.tick().await.unwrap(), "submit the review request");
        let logs = CapturedDiagnosticLogs::default();
        let captured = tracing::dispatcher::set_default(&logs.subscriber());
        for lapse in 1..=10_i16 {
            h.stop_during_the_read(run).await;
            assert!(!worker.tick().await.unwrap(), "only settle the lapse");
            assert_eq!(h.attempt(run).await, lapse);
            if lapse < 10 {
                assert_eq!(status(&h, run).await.0, "running");
                let pause = h.due_in(run).await.expect("a next attempt");
                assert!(pause > 25.0, "the pause covers the read spacing: {pause}");
                h.pass_the_pause(run).await;
            }
        }
        drop(captured);
        assert_eq!(
            status(&h, run).await,
            ("attention".into(), None, Some("lease-lapsed".into()))
        );
        assert_eq!(h.job_state(run).await, "unknown");
        assert_eq!(needs_a_person(&logs).len(), 1, "{}", logs.text());
        assert_eq!(quiet.reads(), 0);
    }
}

/// The attempts are for one read. A read that answers gives them all back.
#[tokio::test]
async fn a_read_that_answers_gives_a_wait_its_attempts_back() {
    let h = harness_with_cancel(true, true).await;
    let run = h.admit().await;
    let fake = Fake::new(vec![
        CompletionObservation::Pending { retry_after: None },
        CompletionObservation::Settled(result("rejected")),
    ]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap(), "submit the review request");
    h.stop_during_the_read(run).await;
    assert!(!worker.tick().await.unwrap(), "only settle the lapse");
    assert_eq!(h.attempt(run).await, 1);
    h.pass_the_pause(run).await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(fake.reads(), 1);
    assert_eq!(h.attempt(run).await, 0);
    h.pass_the_pause(run).await;
    h.drain(&worker).await;
    let ended = h.store.status(run).await.unwrap();
    assert_eq!(ended.outcome.as_deref(), Some("rejected"));
}

/// After ten lapses a person decides, and each way out still works on a wait.
#[tokio::test]
async fn a_wait_held_after_its_tenth_lapse_is_read_again_or_cancelled() {
    for (choice, routed) in [("retry", true), ("cancel", true), ("cancel", false)] {
        let h = harness_with_cancel(true, routed).await;
        let run = h.admit().await;
        let fake = Fake::new(vec![CompletionObservation::Settled(result("approved"))]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        assert!(worker.tick().await.unwrap(), "submit the review request");
        h.stop_during_the_read(run).await;
        h.sql("UPDATE {schema}.jobs SET attempt=10 WHERE state='leased'")
            .await;
        assert!(!worker.tick().await.unwrap(), "only settle the lapse");
        let held = h.store.status(run).await.unwrap();
        assert_eq!(held.state, "attention");
        assert_eq!(held.failure_code.as_deref(), Some("lease-lapsed"));
        assert!(
            !held.uncertain,
            "nothing was sent that can change something"
        );

        if choice == "retry" {
            h.store.retry_same(run, "binding-a").await.unwrap();
        } else if routed {
            cancel_request(&h, run, "synthetic-cancel").await;
        } else {
            cancel_open_review(&h, run).await.unwrap();
            h.drain(&worker).await;
            assert_eq!(status(&h, run).await.0, "cancelled");
            assert_eq!(fake.operations(), [Operation::SubmitReviewRequest]);
            continue;
        }
        h.drain(&worker).await;
        if choice == "retry" {
            h.pass_the_pause(run).await;
            h.drain(&worker).await;
        }
        let ended = h.store.status(run).await.unwrap();
        let (outcome, reads) = if choice == "retry" {
            ("notice-sent", 1)
        } else {
            ("withdrawn", 0)
        };
        assert_eq!(ended.outcome.as_deref(), Some(outcome));
        assert_eq!(fake.reads(), reads);
    }
}

/// A read is lost shortly before the end of its wait. The answer can be there
/// already, so one last read comes before the route for a wait without an
/// answer, also when Casework reports the answer meanwhile.
#[tokio::test]
async fn a_lapsed_wait_reads_once_more_before_its_timeout_route() {
    for (woken, answer, outcome) in [
        (false, Some("approved"), "notice-sent"),
        (true, Some("approved"), "notice-sent"),
        (false, None, "withdrawn"),
        (true, None, "withdrawn"),
    ] {
        let h = harness_with_cancel(true, true).await;
        let run = h.admit().await;
        let fake = Fake::new(vec![answer.map_or(
            CompletionObservation::Pending { retry_after: None },
            |status| CompletionObservation::Settled(result(status)),
        )]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        assert!(worker.tick().await.unwrap(), "submit the review request");
        h.stop_during_the_read(run).await;
        h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()+interval '20 seconds'")
            .await;
        assert!(!worker.tick().await.unwrap(), "only settle the lapse");
        if woken {
            h.store
                .wake("review", Uuid::parse_str(REQUEST).unwrap())
                .await
                .unwrap();
        }
        let pause = h.due_in(run).await.expect("a next attempt");
        assert!(
            pause > 25.0,
            "woken: {woken}, the next read is allowed: {pause}"
        );
        h.pass_the_pause(run).await;
        h.drain(&worker).await;
        let ended = h.store.status(run).await.unwrap();
        assert_eq!(ended.outcome.as_deref(), Some(outcome), "woken: {woken}");
        assert_eq!(fake.reads(), 1, "woken: {woken}, {outcome}");
    }
}

/// The limit of the case passed while the service was down. The office gets
/// its work, and nobody has to act on the lapse first.
#[tokio::test]
async fn a_wait_that_lapsed_past_the_limit_of_the_case_hands_over_to_the_office() {
    let h = conditional_wait().await;
    let run = h.admit().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap(), "submit the review request");
    h.stop_during_the_read(run).await;
    h.sql(
        "UPDATE {schema}.runs SET admitted_at=admitted_at-interval '1 hour',
             deadline_at=clock_timestamp()-interval '1 second'",
    )
    .await;
    h.drain(&worker).await;
    assert_eq!(
        status(&h, run).await,
        ("expired".into(), None, Some("deadline-reached".into()))
    );
    assert_eq!(h.handovers(run).await, 1);
    assert!(h.wait_row(run).await.is_none());
    story::assert_tells_the_state(&h.store, run).await;
    h.close(run, "OFFICE-1").await.unwrap();
    assert_eq!(h.erase().await, 1);
    assert_eq!(fake.reads(), 0);
}

impl Harness {
    /// What a lapse of the wait decides from the run as it is now.
    async fn lapse_decision(&self, run: Uuid) -> TransitionAudit<Job> {
        let row = self
            .client()
            .await
            .query_one(
                &format!(
                    "SELECT state.generation, {JOB_COLUMNS}
                     FROM {0}.jobs state JOIN {0}.runs run USING (run_id) JOIN {0}.control control ON control.id
                     WHERE run.run_id=$1 AND state.state='leased'",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .unwrap();
        TransitionAudit {
            key: JobKey::new(run, "await-review").unwrap(),
            generation: row.get(0),
            attempt: 1,
            record: self.store.decode_expired(&row, 1).unwrap(),
            transition: Transition::LeaseLapsed(Disposition::RetryPending),
        }
    }

    /// Whether the store accepts this decision now. Nothing of it is kept.
    async fn accepts(&self, audit: &TransitionAudit<Job>) -> bool {
        let mut client = self.client().await;
        let transaction = client.transaction().await.unwrap();
        let accepted = self.store.write_transition(&transaction, audit).await;
        transaction.rollback().await.unwrap();
        accepted.is_ok()
    }
}

/// A lapse reads the run without a lock, so a cancel can commit between that
/// read and the write. The next pass decides anew and takes the cancel route.
#[tokio::test]
async fn a_lapse_that_did_not_see_the_cancel_of_a_wait_is_decided_again() {
    let h = harness_with_cancel(true, true).await;
    let run = h.admit().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap(), "submit the review request");
    h.stop_during_the_read(run).await;
    let decision = h.lapse_decision(run).await;
    assert!(h.accepts(&decision).await, "without a cancel it holds");
    let asked = cancel_request(&h, run, "synthetic-cancel").await;
    assert!(asked.authored_cancel_requested);
    assert!(!asked.cancel_requested);
    assert!(
        !h.accepts(&decision).await,
        "the decision is older than the cancel"
    );

    h.drain(&worker).await;
    let ended = h.store.status(run).await.unwrap();
    assert_eq!(ended.outcome.as_deref(), Some("withdrawn"));
    assert_eq!(
        fake.operations(),
        [
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest
        ]
    );
    assert_eq!(fake.reads(), 0);
    assert!(!["pending", "leased"].contains(&h.job_state(run).await.as_str()));
    assert!(h.wait_row(run).await.is_none());
    let told = story::assert_tells_the_state(&h.store, run).await;
    let ends = told.iter().filter(|line| line.starts_with("ended "));
    assert_eq!(ends.count(), 1, "{told:?}");
    assert_eq!(h.erase().await, 1);
}

/// After the cancel route has begun, the run is no longer waiting for a cancel.
/// A worker that dies on that route does not stop it, and a second cancel
/// changes nothing.
#[tokio::test]
async fn a_lapse_on_the_cancel_route_goes_on() {
    let h = harness_with_cancel(true, true).await;
    let run = h.admit().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    assert!(worker.tick().await.unwrap(), "submit the review request");
    cancel_request(&h, run, "synthetic-cancel").await;
    assert!(worker.tick().await.unwrap(), "withdraw the review request");
    let ending = h.store.status(run).await.unwrap().step;
    assert_ne!(ending, "await-review");
    h.sql("UPDATE {schema}.jobs SET state='leased',attempt=1,lease_token=gen_random_uuid(),next_attempt_at=NULL,
             attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second'
           WHERE state='pending'").await;
    cancel_request(&h, run, "synthetic-second-cancel").await;
    assert!(!worker.tick().await.unwrap(), "only settle the lapse");
    assert_eq!(status(&h, run).await.0, "running");
    h.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'")
        .await;
    h.drain(&worker).await;
    let ended = h.store.status(run).await.unwrap();
    assert_eq!(ended.outcome.as_deref(), Some("withdrawn"));
    assert_eq!(
        fake.operations(),
        [
            Operation::SubmitReviewRequest,
            Operation::CancelReviewRequest
        ]
    );
    story::assert_tells_the_state(&h.store, run).await;
}
