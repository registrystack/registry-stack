// SPDX-License-Identifier: Apache-2.0
//! A selected release interprets both the opening GET and the resumed poll.
use super::checked_assessment;
use crate::examples::runtime::{drain, fresh_store, report, Read, Reads};
use registry_coordinator::{
    definition::Definition, protocol::AdapterSet, store::Store, worker::Worker,
};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

fn recorded(shelter: &str) -> Read {
    let mut read = report("2", "recorded");
    read.2["accessCode"] = json!("CLEAR");
    read.2["stopCode"] = json!(shelter);
    read
}

#[tokio::test]
async fn provider_upgrade_interprets_the_first_read_and_the_poll_after_restart() {
    let (run, revision, url, namespace) = {
        let definition = Definition::load(checked_assessment(true).path()).unwrap();
        let (store, url, namespace) = fresh_store().await;
        let open = async |first: Read| {
            let reads = Reads::scripted([
                (
                    "district",
                    json!({"path":"applications/selection","query":{"application":"application-21"}}),
                    json!({"state":"selected","application":"application-21",
                        "journey":{"route":"R11","stop":"S7","planRevision":"2"}}),
                ),
                first,
            ]);
            let run = store
                .admit(
                    &definition,
                    json!({"application":"application-21"}),
                    "district",
                    &Uuid::new_v4().to_string(),
                    reads.binding_digest(),
                )
                .await
                .unwrap();
            drain(&Worker::new(store.clone(), reads.clone()), &reads).await;
            store.inspect(run, reads.binding_digest()).await.unwrap()
        };
        let immediate = open(recorded("CLEAR")).await;
        assert_eq!(immediate.run.state, "finished");
        assert_eq!(immediate.run.outcome.as_deref(), Some("end-2"));
        assert_eq!(immediate.follow_up.unwrap().office, "placements");
        assert!(immediate.waits.is_empty());

        let pending = open(report("2", "pending")).await;
        assert_eq!(pending.run.state, "running");
        assert_eq!(pending.run.step, "wait-work-2");
        assert!(pending.follow_up.is_none());
        assert_eq!(pending.waits.len(), 1);
        assert_eq!(pending.waits[0].observations, 1);
        assert_eq!(pending.waits[0].minimum_interval_seconds, 21600);
        (pending.run.run_id, definition.digest, url, namespace)
    };

    let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
    let reads = Reads::scripted([recorded("FAIL")]);
    let worker = Worker::new(store.clone(), reads.clone());
    assert!(
        !worker.tick().await.unwrap(),
        "restart must respect the poll floor"
    );
    // Advance this isolated wait to the next observation without a real six-hour delay.
    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    client
        .batch_execute(&format!(
        "UPDATE {namespace}.completion_waits SET not_before=clock_timestamp()-interval '1 second';
         UPDATE {namespace}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'"
    ))
        .await
        .unwrap();
    drain(&worker, &reads).await;
    let after = store.inspect(run, reads.binding_digest()).await.unwrap();
    assert_eq!(after.run.workflow_revision, revision);
    assert_eq!(after.run.state, "finished");
    assert_eq!(after.run.outcome.as_deref(), Some("end-4"));
    assert_eq!(after.follow_up.unwrap().office, "transport");
    assert!(after.waits.is_empty());
}
