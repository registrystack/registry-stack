// SPDX-License-Identifier: Apache-2.0
//! Exercise the generated decision with the durable worker and synthetic sampling data.
use super::checked;
use async_trait::async_trait;
use registry_coordinator::{
    definition::Definition,
    protocol::{AdapterSet, CallOutcome, CallRequest, Operation},
    store::{RunInspection, Store},
    worker::Worker,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

struct SamplingDesk(Mutex<Option<Value>>);

#[async_trait]
impl AdapterSet for SamplingDesk {
    fn binding_digest(&self) -> &str {
        "sampling-test-binding"
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        assert_eq!(request.operation, Operation::ExternalGet);
        assert_eq!(request.connection, "testing");
        assert_eq!(
            request.input,
            json!({"path":"samples/reading","query":{"sample":"sample-8"}})
        );
        let body = self
            .0
            .lock()
            .unwrap()
            .take()
            .expect("unexpected second read");
        CallOutcome::Success(json!({"status":200,"body":body}))
    }
}

async fn store() -> Arc<Store> {
    let url =
        std::env::var("COORDINATOR_TEST_DATABASE_URL").expect("disposable PostgreSQL is required");
    let schema = format!("coordinator_{}", Uuid::new_v4().simple());
    let store = Arc::new(Store::connect(&url, &schema).await.unwrap());
    store.migrate().await.unwrap();
    store
}

async fn assess(
    store: &Arc<Store>,
    definition: &Definition,
    sample: &str,
    code: &str,
) -> RunInspection {
    let body = json!({"sample":sample,"state":"recorded","measurement":code});
    let desk = Arc::new(SamplingDesk(Mutex::new(Some(body))));
    let run = store
        .admit(
            definition,
            json!({"sample":"sample-8"}),
            "stations",
            &Uuid::new_v4().to_string(),
            desk.binding_digest(),
        )
        .await
        .unwrap();
    let worker = Worker::new(store.clone(), desk.clone());
    for _ in 0..6 {
        if !worker.tick().await.unwrap() {
            assert!(desk.0.lock().unwrap().is_none(), "missing sample read");
            let after = store.inspect(run, desk.binding_digest()).await.unwrap();
            assert_eq!(after.run.workflow_revision, definition.digest);
            assert!(after.effects.is_empty());
            return after;
        }
    }
    panic!("the sample check did not quiesce");
}

#[tokio::test]
async fn the_worker_applies_each_promoted_table_to_the_same_provider_codes() {
    let store = store().await;
    let installed = Definition::load(checked(false).path()).unwrap();
    let local = Definition::load(checked(true).path()).unwrap();
    assert_ne!(installed.digest, local.digest);
    for (code, original, revised) in [
        ("A", "end-1", "end-2"),
        ("B", "end-2", "end-1"),
        ("C", "end-3", "end-3"),
    ] {
        for (definition, expected) in [(&installed, original), (&local, revised)] {
            let after = assess(&store, definition, "sample-8", code).await;
            assert_eq!(after.run.state, "finished");
            assert_eq!(after.run.outcome.as_deref(), Some(expected));
        }
    }
}

#[tokio::test]
async fn an_unrelated_sample_or_unknown_reading_cannot_produce_a_finding() {
    let store = store().await;
    let definition = Definition::load(checked(true).path()).unwrap();
    for (sample, code, step, failure) in [
        ("sample-9", "A", "result-work-1", "mapping-invalid"),
        ("sample-8", "unknown", "work-1", "invalid-response"),
    ] {
        let after = assess(&store, &definition, sample, code).await;
        assert_eq!(after.run.state, "failed");
        assert_eq!(after.run.step, step);
        assert_eq!(after.run.failure_code.as_deref(), Some(failure));
        assert!(after.run.outcome.is_none());
        assert!(after.run.output.is_none());
        assert!(after.follow_up.is_none());
    }
}
