// SPDX-License-Identifier: Apache-2.0
//! What happens between the claim of a step and the record of its result: an
//! answer that does not prove itself is not stored, and a withdrawal that
//! could not go out names the cause.

use super::*;
use crate::{
    definition::{CompletionDefinition, Definition},
    protocol::Operation,
};
use registry_platform_dispatch::postgres::Claim;
use serde_json::json;
use tokio_postgres::NoTls;
use uuid::Uuid;

const FIXTURE: &str = include_str!("../fixtures/review-wait/workflow.yaml");
const FUNCTIONS: &str = include_str!("../fixtures/review-wait/functions.rhai");
const APPLICATION: &str = "00000000-0000-4000-8000-000000000001";

fn accepted_request() -> Value {
    json!({
        "requestId": "00000000-0000-4000-8000-000000000010",
        "subject": {"source":"applications","type":"application","id":APPLICATION,
            "version":"3","digest":format!("sha256:{}", "a".repeat(64))},
        "policy": {"id":"application-review","version":"1","digest":format!("sha256:{}", "b".repeat(64))},
        "submissionDigest": format!("sha256:{}", "c".repeat(64)),
    })
}

fn approval() -> Value {
    let mut result = accepted_request();
    result["resultId"] = json!("00000000-0000-4000-8000-000000000011");
    result["status"] = json!("approved");
    result["completedAt"] = json!("2026-10-11T10:00:00Z");
    result["availableUntil"] = json!("2126-10-11T10:00:00Z");
    result
}

/// Accepts the review request and never answers it.
struct Office;
#[async_trait]
impl AdapterSet for Office {
    fn binding_digest(&self) -> &str {
        "review-binding"
    }
    async fn call(&self, request: &CallRequest) -> CallOutcome {
        assert!(
            request.operation == Operation::SubmitReviewRequest,
            "a withdrawal that may not go out was sent"
        );
        CallOutcome::Success(accepted_request())
    }
    async fn observe_completion(
        &self,
        _: &CallRequest,
        _: &Value,
        _: &CompletionDefinition,
    ) -> CompletionObservation {
        CompletionObservation::Pending { retry_after: None }
    }
}

struct Leased {
    client: tokio_postgres::Client,
    namespace: String,
    store: Arc<Store>,
    worker: Worker,
    run: Uuid,
    job: LeasedJob<Job>,
}

/// A run whose step `step`, the wait or its withdrawal, a worker has claimed.
async fn leased(step: &str) -> Leased {
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
        .expect("COORDINATOR_TEST_DATABASE_URL must name a disposable PostgreSQL database");
    let (client, connection) = tokio_postgres::connect(&url, NoTls).await.unwrap();
    tokio::spawn(connection);
    let project = tempfile::tempdir().unwrap();
    let next = "      next: confirm-withdrawal\n";
    assert_eq!(FIXTURE.matches(next).count(), 1);
    std::fs::write(
        project.path().join("workflow.yaml"),
        FIXTURE.replace(next, &format!("{next}      resultOf: await-review\n")),
    )
    .unwrap();
    std::fs::write(project.path().join("functions.rhai"), FUNCTIONS).unwrap();
    let definition = Definition::load(project.path()).unwrap();
    let namespace = format!("coordinator_withdraw_{}", Uuid::new_v4().simple());
    let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
    store.migrate().await.unwrap();
    let run = store
        .admit(
            &definition,
            json!({"applicationId":APPLICATION,"applicationVersion":"3",
                "applicationDigest":format!("sha256:{}", "a".repeat(64)),
                "email":"applicant@example.invalid"}),
            "synthetic-producer",
            "start",
            "review-binding",
        )
        .await
        .unwrap();
    let worker = Worker::new(store.clone(), Arc::new(Office));
    while worker.tick().await.unwrap() {}
    client
        .batch_execute(&format!(
            "UPDATE {namespace}.completion_waits SET started_at=clock_timestamp()-interval '1209601 seconds',
                timeout_at=clock_timestamp()-interval '1 second',not_before=clock_timestamp();
             UPDATE {namespace}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'"
        ))
        .await
        .unwrap();
    if step == "withdraw" {
        assert!(worker.tick().await.unwrap(), "the wait times out");
    }
    let Claim::Leased(job) = store.dispatcher().unwrap().claim().await.unwrap() else {
        panic!("{step} is due")
    };
    assert_eq!(job.key.part(), step);
    Leased {
        client,
        namespace,
        store,
        worker,
        run,
        job,
    }
}

/// The worker proves an answer before it reports it. The record of the result
/// proves it again, so a report that skipped the proof changes nothing.
#[tokio::test]
async fn an_answer_that_does_not_prove_itself_is_never_stored() {
    for step in ["await-review", "withdraw"] {
        let leased = leased(step).await;
        let dispatcher = leased.store.dispatcher().unwrap();
        let reported = |answer: Value| {
            let mut detail = advance("decide".into(), Some(answer));
            detail.result_of = (step == "withdraw").then(|| "await-review".into());
            accepted(detail)
        };
        for (pointer, value) in [
            ("/requestId", json!(Uuid::new_v4())),
            ("/subject/version", json!("4")),
            ("/policy/version", json!("2")),
            ("/submissionDigest", json!("sha256:other")),
        ] {
            let mut wrong = approval();
            *wrong.pointer_mut(pointer).unwrap() = value;
            let stored = dispatcher.finish(&leased.job, reported(wrong)).await;
            assert!(stored.is_err(), "{step}: {pointer}");
            let status = leased.store.status(leased.run).await.unwrap();
            assert_eq!(status.step, step, "{pointer}");
            assert_eq!(status.state, "running", "{pointer}");
        }
        dispatcher
            .finish(&leased.job, reported(approval()))
            .await
            .unwrap();
        assert_eq!(
            leased.store.status(leased.run).await.unwrap().step,
            "decide"
        );
    }
}

/// A withdrawal that may not go out stays due, and its status does not blame
/// the run deadline for something else.
#[tokio::test]
async fn a_withdrawal_that_may_not_go_out_names_the_cause() {
    for (change, cause) in [
        ("runs SET cancel_requested=true", "cancelled"),
        (
            "runs SET restore_review_required=true",
            "restore-review-required",
        ),
        ("control SET restore_hold=true", "restore-hold"),
        ("runs SET deadline_at=clock_timestamp()", "deadline-reached"),
    ] {
        let leased = leased("withdraw").await;
        leased
            .client
            .batch_execute(&format!("UPDATE {}.{change}", leased.namespace))
            .await
            .unwrap();
        let sent = leased.worker.send(&leased.job).await.unwrap();
        assert_eq!(sent.detail.failure_code, Some(cause));
        assert!(matches!(sent.outcome, SendOutcome::Transient { .. }));
        assert!(!sent.detail.uncertain, "nothing was sent");
    }
}

/// Never confirms a withdrawal, and is told who signed in for it.
struct SilentOffice {
    caller: std::sync::Mutex<[u8; 32]>,
    withdrawals: std::sync::atomic::AtomicUsize,
}
#[async_trait]
impl AdapterSet for SilentOffice {
    fn binding_digest(&self) -> &str {
        "review-binding"
    }
    async fn ready_call<'a>(
        &'a self,
        request: &'a CallRequest,
        _: Option<&'a [u8]>,
        _: bool,
        _: AttemptCaller<'a>,
    ) -> std::result::Result<ReadyCall<'a>, CallOutcome> {
        let caller = *self.caller.lock().unwrap();
        let call = ReadyCall::new(request.operation, Duration::ZERO, self.call(request));
        Ok(call.signed_in_as(Some(caller)))
    }
    async fn call(&self, request: &CallRequest) -> CallOutcome {
        assert_eq!(request.operation, Operation::CancelReviewRequest);
        self.withdrawals
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        CallOutcome::UncertainRetryable {
            code: "transport-uncertain".into(),
            retry_after: None,
        }
    }
}

/// A second withdrawal closes nothing more. So one in doubt goes out again by
/// itself, also when the service has another identity and another database.
#[tokio::test]
async fn a_withdrawal_in_doubt_goes_again_as_another_caller_from_another_database() {
    let leased = leased("withdraw").await;
    let office = Arc::new(SilentOffice {
        caller: std::sync::Mutex::new([1; 32]),
        withdrawals: 0.into(),
    });
    let worker = Worker::new(leased.store.clone(), office.clone());
    let sent = worker.send(&leased.job).await.unwrap();
    let dispatcher = leased.store.dispatcher().unwrap();
    dispatcher.finish(&leased.job, sent).await.unwrap();
    assert!(leased.store.status(leased.run).await.unwrap().uncertain);

    *office.caller.lock().unwrap() = [2; 32];
    let namespace = &leased.namespace;
    leased
        .client
        .batch_execute(&format!(
            "ALTER TABLE {namespace}.control RENAME TO control_before;
             CREATE TABLE {namespace}.control (LIKE {namespace}.control_before INCLUDING ALL);
             INSERT INTO {namespace}.control SELECT * FROM {namespace}.control_before;
             DROP TABLE {namespace}.control_before;
             UPDATE {namespace}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'"
        ))
        .await
        .unwrap();
    assert!(worker.tick().await.unwrap());
    let withdrawals = &office.withdrawals;
    assert_eq!(withdrawals.load(std::sync::atomic::Ordering::SeqCst), 2);
    let status = leased.store.status(leased.run).await.unwrap();
    assert_eq!(status.state, "running");
    assert_eq!(status.failure_code.as_deref(), Some("transport-uncertain"));
    assert!(status.uncertain);
}
