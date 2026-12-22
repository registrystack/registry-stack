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
#[path = "support/review_office.rs"]
mod review_office;

#[cfg(feature = "postgres-test")]
mod postgres {
    use super::{
        review_office::{approval, input, work, Office, BINDING},
        *,
    };
    use chrono::{DateTime, Duration, Utc};
    use registry_coordinator::store::Store;
    use std::sync::Arc;
    use uuid::Uuid;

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
        let answer = approval("2026-10-11T10:00:00Z");
        let read = Office {
            answer: Some(answer.clone()),
            ..Office::default()
        };
        let withdrawn = Office {
            before_withdrawal: Some(answer.clone()),
            ..Office::default()
        };
        for (name, office) in [("review", read), ("result-of", withdrawn)] {
            let definition = Definition::from_snapshot(&snapshot(name)).unwrap();
            let namespace = format!("coordinator_sealed_{}", Uuid::new_v4().simple());
            let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
            store.migrate().await.unwrap();
            let run = store
                .admit(&definition, input(), "producer", "one-case", BINDING)
                .await
                .unwrap();
            work(&store, Office::default()).await;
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
            work(&restarted, office).await;
            let ended = restarted.status(run).await.unwrap();
            assert_eq!(ended.state, "finished", "{name}: {ended:?}");
            assert_eq!(ended.outcome.as_deref(), Some("review-result"), "{name}");
            assert_eq!(ended.output, Some(answer.clone()), "{name}");
            client
                .batch_execute(&format!("DROP SCHEMA {namespace} CASCADE"))
                .await
                .unwrap();
        }
    }
}
