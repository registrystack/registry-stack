// SPDX-License-Identifier: Apache-2.0
//! Definitions that were sealed with every limit in seconds, before a limit
//! could name calendar days, months or years. An open case keeps the exact
//! bytes it was admitted with. A digest that moves here is a revision that no
//! caller expects, and a snapshot that is refused here holds every open case.
//! So the files under `golden/sealed-with-seconds` are never sealed again.
use registry_coordinator::definition::Definition;
use std::{fs, path::PathBuf};

const SEALED: [(&str, &str); 4] = [
    (
        "review",
        "sha256:e533dc1723a79219b892a5bfca798a6a0ff6408f8fad65494dc74b096cdbf6e5",
    ),
    // A decision cutoff, a reminder and a window for the corrected record.
    (
        "correction",
        "sha256:bc8e5ea126c0318385dc72cd8bfd0ccc94571560cd995068b915f0804042d21b",
    ),
    (
        "service-deadline",
        "sha256:710d3db34a558086e5c1dfc02079426bb1c01b67f1a06a536a151341b998234c",
    ),
    // A withdrawal that hands an earlier answer to the wait.
    (
        "result-of",
        "sha256:28756a57ab16cd976e1a3ca436b56fddc38ea44826e17246de4fe2e7f2ff8184",
    ),
];

fn project(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/sealed-with-seconds")
        .join(name)
}

fn snapshot(name: &str) -> String {
    fs::read_to_string(project(name).join("snapshot.json")).unwrap()
}

#[test]
fn a_stored_definition_restores_to_the_same_bytes_and_digest() {
    for (name, digest) in SEALED {
        let stored = snapshot(name);
        let restored = Definition::from_snapshot(&stored).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(restored.digest, digest, "{name}");
        assert_eq!(restored.snapshot().unwrap(), stored, "{name}");
    }
}

/// The digests that the same projects had right before a limit could name
/// calendar days. They differ from the stored ones where the contract of a
/// product changed after those were sealed, for example the submission of a
/// review. Such a change moves these digests. A new form of a limit must not.
#[test]
fn a_project_with_seconds_seals_as_it_did_before_calendar_limits() {
    for (name, digest) in [
        (
            "review",
            "sha256:14b10c489b7bcf0dfa09c30d53b3d83029363aedec7976fa0140f2c3550b111e",
        ),
        (
            "correction",
            "sha256:b91dce9a298745e750901610200b79de131c0807852f57d4dee2ef9bc190f9da",
        ),
        (
            "service-deadline",
            "sha256:710d3db34a558086e5c1dfc02079426bb1c01b67f1a06a536a151341b998234c",
        ),
        (
            "result-of",
            "sha256:1ee6333d0695ce52bcc33d9458fcf6edb2ff97cf19cc26ac37b37c028095a250",
        ),
    ] {
        let authored = Definition::load(&project(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(authored.digest, digest, "{name}");
    }
}

#[cfg(feature = "postgres-test")]
mod postgres {
    use super::*;
    use async_trait::async_trait;
    use chrono::{DateTime, Duration, Utc};
    use registry_coordinator::{
        definition::CompletionDefinition,
        protocol::{AdapterSet, CallOutcome, CallRequest, CompletionObservation, Operation},
        store::Store,
        worker::Worker,
    };
    use serde_json::{json, Value};
    use std::sync::Arc;
    use uuid::Uuid;

    const REQUEST: &str = "6f1d4c1e-2b7a-4c55-9a3e-1d2c3b4a5f60";

    fn digest(digit: &str) -> String {
        format!("sha256:{}", digit.repeat(64))
    }

    fn input() -> Value {
        json!({"policy":{"id":"notice-review","version":"1","digest":digest("b")},
            "subject":{"source":"notices","type":"notice","id":"notice-7","version":"3","digest":digest("a")},
            "requesterReference":"notice-request-7",
            "context":{"mode":"submitted","snapshot":{"summary":"A notice"}}})
    }

    fn accepted() -> Value {
        json!({"requestId":REQUEST,"subject":input()["subject"],"policy":input()["policy"],
            "submissionDigest":digest("c")})
    }

    fn approval() -> Value {
        let mut result = accepted();
        result["resultId"] = json!("0b9e8d7c-6a5f-4e3d-8c2b-1a0f9e8d7c6b");
        result["status"] = json!("approved");
        result["outcome"] = json!("approved");
        result["completedAt"] = json!("2026-10-11T10:00:00Z");
        result["availableUntil"] = json!("2126-10-11T10:00:00Z");
        result
    }

    /// The office answers when a wait reads the result, or only when the
    /// request is withdrawn.
    struct Office {
        answers_the_wait: bool,
    }

    #[async_trait]
    impl AdapterSet for Office {
        fn binding_digest(&self) -> &str {
            "review-binding"
        }
        async fn call(&self, request: &CallRequest) -> CallOutcome {
            match request.operation {
                Operation::SubmitReviewRequest => CallOutcome::Success(accepted()),
                Operation::CancelReviewRequest => {
                    CallOutcome::Success(json!({"outcome":"already-terminal","result":approval()}))
                }
                operation => panic!("unexpected operation {}", operation.as_str()),
            }
        }
        async fn observe_completion(
            &self,
            _: &CallRequest,
            _: &Value,
            _: &CompletionDefinition,
        ) -> CompletionObservation {
            if self.answers_the_wait {
                CompletionObservation::Settled(approval())
            } else {
                CompletionObservation::Pending { retry_after: None }
            }
        }
    }

    async fn drain(store: &Arc<Store>, answers_the_wait: bool) {
        let worker = Worker::new(store.clone(), Arc::new(Office { answers_the_wait }));
        while worker.tick().await.unwrap() {}
    }

    /// The case is admitted from the stored bytes, so the database holds what
    /// the earlier version wrote. Another process then restores and ends it.
    #[tokio::test]
    async fn an_open_case_ends_as_it_was_admitted_after_a_restart() {
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("COORDINATOR_TEST_DATABASE_URL must name a disposable PostgreSQL database");
        let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        for (name, answers_the_wait) in [("review", true), ("result-of", false)] {
            let definition = Definition::from_snapshot(&snapshot(name)).unwrap();
            let namespace = format!("coordinator_sealed_{}", Uuid::new_v4().simple());
            let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
            store.migrate().await.unwrap();
            let run = store
                .admit(
                    &definition,
                    input(),
                    "producer",
                    "one-case",
                    "review-binding",
                )
                .await
                .unwrap();
            drain(&store, false).await;
            let row = client
                .query_one(
                    &format!("SELECT r.admitted_at,r.deadline_at,w.started_at,w.timeout_at FROM {namespace}.runs r JOIN {namespace}.completion_waits w USING (run_id)"),
                    &[],
                )
                .await
                .unwrap();
            let at = |column: usize| row.get::<_, DateTime<Utc>>(column);
            assert_eq!(at(1), at(0) + Duration::days(30), "{name}");
            assert_eq!(at(3), at(2) + Duration::days(14), "{name}");
            drop(store);

            // Move the whole wait back so that its end has passed.
            client
                .batch_execute(&format!(
                    "UPDATE {namespace}.completion_waits SET started_at=clock_timestamp()-interval '14 days 1 second',
                        timeout_at=clock_timestamp()-interval '1 second',not_before=clock_timestamp()-interval '1 second';
                     UPDATE {namespace}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'"
                ))
                .await
                .unwrap();
            let restarted = Arc::new(Store::connect(&url, &namespace).await.unwrap());
            drain(&restarted, answers_the_wait).await;
            let ended = restarted.status(run).await.unwrap();
            assert_eq!(ended.state, "finished", "{name}: {ended:?}");
            assert_eq!(ended.outcome.as_deref(), Some("review-result"), "{name}");
            assert_eq!(ended.output, Some(approval()), "{name}");
            client
                .batch_execute(&format!("DROP SCHEMA {namespace} CASCADE"))
                .await
                .unwrap();
        }
    }
}
