// SPDX-License-Identifier: Apache-2.0
//! Run the promoted source with its installed packs and a durable worker.
use super::{assigned, examples, installation, plan, promote, run, save};
use async_trait::async_trait;
use registry_coordinator::{
    definition::Definition,
    protocol::{AdapterSet, CallOutcome, CallRequest, Operation},
    store::{RunInspection, Store},
    worker::Worker,
};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    fs,
    sync::{Arc, Mutex},
};
use uuid::Uuid;

fn promoted() -> Definition {
    let draft = installation();
    save(draft.path(), &plan(draft.path(), &assigned(), true));
    let report = promote(draft.path(), &examples(), true);
    let checked = installation();
    let root = checked.path();
    fs::create_dir(root.join("fixtures")).unwrap();
    for (name, source) in report["files"].as_object().unwrap() {
        fs::write(root.join(name), source.as_str().unwrap()).unwrap();
    }
    let check = run(root, "check", &["--deny-warnings"], true);
    let definition = Definition::load(root).expect("load checked source alongside district packs");
    assert_eq!(check["workflowRevision"], definition.digest);
    definition
}

pub(crate) type Read = (&'static str, Value, Value);
pub(crate) struct Reads(Mutex<VecDeque<Read>>);

impl Reads {
    pub(crate) fn scripted(reads: impl Into<VecDeque<Read>>) -> Arc<Self> {
        Arc::new(Self(Mutex::new(reads.into())))
    }
}

pub(crate) fn report(revision: &str, finding: &str) -> Read {
    (
        "authority",
        json!({"path":"stops/assessment","query":{"route":"R11","stop":"S7","planRevision":"2"}}),
        json!({"route":"R11","stop":"S7","planRevision":revision,"finding":finding}),
    )
}

#[async_trait]
impl AdapterSet for Reads {
    fn binding_digest(&self) -> &str {
        "journey-test-binding"
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        let (connection, input, body) =
            self.0.lock().unwrap().pop_front().expect("unexpected read");
        assert_eq!(request.operation, Operation::ExternalGet);
        assert_eq!(request.connection, connection);
        assert_eq!(request.input, input);
        CallOutcome::Success(json!({"status":200,"body":body}))
    }
}

pub(crate) async fn drain(worker: &Worker, reads: &Reads) {
    for _ in 0..10 {
        if !worker.tick().await.unwrap() {
            assert!(reads.0.lock().unwrap().is_empty(), "expected another read");
            return;
        }
    }
    panic!("the promoted procedure did not quiesce");
}

pub(crate) async fn fresh_store() -> (Arc<Store>, String, String) {
    let url =
        std::env::var("COORDINATOR_TEST_DATABASE_URL").expect("disposable PostgreSQL is required");
    let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
    let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
    store.migrate().await.unwrap();
    (store, url, namespace)
}

async fn start(store: &Arc<Store>, reads: &Arc<Reads>) -> Uuid {
    let run = store
        .admit(
            &promoted(),
            json!({"application":"application-21"}),
            "district",
            "application-21",
            reads.binding_digest(),
        )
        .await
        .unwrap();
    drain(&Worker::new(store.clone(), reads.clone()), reads).await;
    run
}

async fn resume(revision: &str, finding: &str, at_limit: bool) -> RunInspection {
    let (run, url, namespace) = {
        let (store, url, namespace) = fresh_store().await;
        let reads = Reads::scripted([
            (
                "district",
                json!({"path":"applications/selection","query":{"application":"application-21"}}),
                json!({"state":"selected","application":"application-21",
                    "journey":{"route":"R11","stop":"S7","planRevision":"2"}}),
            ),
            // The initial GET is the first observation.
            report("2", "pending"),
        ]);
        let run = start(&store, &reads).await;
        let before = store.inspect(run, reads.binding_digest()).await.unwrap();
        assert_eq!(before.run.state, "running");
        assert_eq!(before.run.step, "wait-work-2");
        assert!(before.follow_up.is_none());
        assert_eq!(before.waits.len(), 1);
        let wait = &before.waits[0];
        assert_eq!(wait.accepted_step, "work-2");
        assert_eq!(wait.completion, "report");
        assert_eq!(wait.minimum_interval_seconds, 21600);
        assert_eq!(wait.observations, 1);
        assert_eq!(wait.observation_limit, 5);
        (run, url, namespace)
    };

    let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
    let reads = Reads::scripted([report(revision, finding)]);
    let worker = Worker::new(store.clone(), reads.clone());
    assert!(
        !worker.tick().await.unwrap(),
        "restart must respect the poll floor"
    );

    // Advance only this test's durable clock, without waiting six hours.
    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    if at_limit {
        let expire = format!(
            "UPDATE {namespace}.completion_waits
             SET started_at=clock_timestamp()-interval '86401 seconds',
                 timeout_at=clock_timestamp()-interval '1 second'"
        );
        client.batch_execute(&expire).await.unwrap();
    }
    let advance = format!(
        "UPDATE {namespace}.completion_waits SET not_before=clock_timestamp()-interval '1 second';
         UPDATE {namespace}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'"
    );
    client.batch_execute(&advance).await.unwrap();
    drain(&worker, &reads).await;
    store.inspect(run, reads.binding_digest()).await.unwrap()
}

#[tokio::test]
async fn the_opening_assessment_alone_can_settle_or_hold_the_run() {
    for (revision, finding, expected) in [
        ("2", "served", Some("end-2")),
        ("2", "withheld", Some("end-5")),
        ("3", "served", None),
        ("3", "pending", None),
    ] {
        let (store, _, _) = fresh_store().await;
        let reads = Reads::scripted([
            (
                "district",
                json!({"path":"applications/selection","query":{"application":"application-21"}}),
                json!({"state":"selected","application":"application-21",
                "journey":{"route":"R11","stop":"S7","planRevision":"2"}}),
            ),
            report(revision, finding),
        ]);
        let run = start(&store, &reads).await;
        let inspected = store.inspect(run, reads.binding_digest()).await.unwrap();
        assert_eq!(inspected.run.outcome.as_deref(), expected);
        if expected.is_some() {
            assert_eq!(inspected.run.state, "finished");
            assert!(inspected.waits.is_empty());
        } else {
            assert_eq!(inspected.run.state, "attention");
            assert_eq!(inspected.waits[0].observations, 1);
            assert!(inspected.follow_up.is_none());
        }
    }
}

#[tokio::test]
async fn incomplete_selection_assigns_transport_without_contacting_the_authority() {
    let (store, _, _) = fresh_store().await;
    let reads = Reads::scripted([(
        "district",
        json!({"path":"applications/selection","query":{"application":"application-21"}}),
        json!({"state":"incomplete","application":"application-21"}),
    )]);
    let run = start(&store, &reads).await;
    let after = store.inspect(run, reads.binding_digest()).await.unwrap();
    assert_eq!(after.run.state, "finished");
    assert_eq!(after.run.outcome.as_deref(), Some("end-1"));
    assert!(after.waits.is_empty());
    let duty = after.follow_up.unwrap();
    assert_eq!(duty.office, "transport");
    assert_eq!(duty.work, "Ask the family to complete their selection.");
}

#[tokio::test]
async fn correlated_report_after_restart_assigns_the_accessibility_office() {
    let after = resume("2", "conditional", false).await;
    assert_eq!(after.run.state, "finished");
    assert_eq!(after.run.outcome.as_deref(), Some("end-3"));
    assert!(after.waits.is_empty());
    let duty = after.follow_up.unwrap();
    assert_eq!(duty.office, "accessibility");
    assert_eq!(duty.work, "Check access before seat review.");
    assert!(duty.resolved_at.is_none());
}

#[tokio::test]
async fn a_different_plan_revision_cannot_assign_work_after_restart() {
    let after = resume("3", "conditional", false).await;
    assert_eq!(after.run.state, "attention");
    assert_eq!(after.run.step, "wait-work-2");
    assert_eq!(
        after.run.failure_code.as_deref(),
        Some("completion-interpretation-failed")
    );
    assert_eq!(after.waits[0].observations, 2);
    assert!(after.run.outcome.is_none());
    assert!(after.follow_up.is_none());
}

#[tokio::test]
async fn still_pending_on_the_final_read_assigns_the_transport_office() {
    let after = resume("2", "pending", true).await;
    assert_eq!(after.run.state, "finished");
    assert_eq!(after.run.outcome.as_deref(), Some("end-6"));
    assert!(after.waits.is_empty());
    let duty = after.follow_up.unwrap();
    assert_eq!(duty.office, "transport");
    assert_eq!(duty.work, "Check the outstanding report.");
}
