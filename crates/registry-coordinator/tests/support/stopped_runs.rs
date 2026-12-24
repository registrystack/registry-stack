// SPDX-License-Identifier: Apache-2.0
//! A run that needs a person writes one line to the service log.
use super::*;
use registry_platform_testing::CapturedDiagnosticLogs;
use tracing::instrument::WithSubscriber as _;

const ONE: &str = "a run needs a person";
const MANY: &str = "runs need a person";

/// The lines about stopped runs, by their exact message.
fn lines(logs: &CapturedDiagnosticLogs) -> Vec<Value> {
    logs.text()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON log line"))
        .filter(|line| [ONE, MANY].contains(&line["fields"]["message"].as_str().unwrap_or("")))
        .map(|line| {
            assert_eq!(line["level"], "WARN", "{line}");
            line["fields"].clone()
        })
        .collect()
}

/// Capture what every task of this test writes until the guard is dropped. The
/// dispatcher finishes an attempt in a task of its own, which a subscriber on
/// one future does not reach. These tests run on one thread.
#[must_use]
fn capture(logs: &CapturedDiagnosticLogs) -> tracing::dispatcher::DefaultGuard {
    tracing::dispatcher::set_default(&logs.subscriber())
}

async fn drain(h: &Harness, fake: Arc<Fake>, logs: &CapturedDiagnosticLogs) {
    let worker = Worker::new(h.store.clone(), fake);
    let _capture = capture(logs);
    while worker.tick().await.expect("tick") {}
}

#[tokio::test]
async fn an_unknown_result_writes_one_line_without_personal_data() {
    let h = harness().await;
    let run = h.admit().await;
    let logs = CapturedDiagnosticLogs::default();
    drain(&h, Fake::new(vec![uncertain()]), &logs).await;
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "attention");
    assert_eq!(
        lines(&logs),
        [json!({
            "message": ONE, "run": run.to_string(), "workflow": status.workflow,
            "step": "message", "state": "attention", "code": status.failure_code.unwrap(),
        })]
    );
    let text = logs.text();
    for marker in [
        "synthetic-contact-canary",
        "synthetic-destination-canary",
        "synthetic-producer",
        "Synthetic appointment reminder",
        "safe-code",
    ] {
        assert!(!text.contains(marker), "{marker} reached the log: {text}");
    }
}

#[tokio::test]
async fn a_failed_run_writes_a_line_and_a_finished_one_does_not() {
    let h = harness().await;
    h.admit().await;
    let logs = CapturedDiagnosticLogs::default();
    drain(&h, Fake::new(vec![]), &logs).await;
    assert!(lines(&logs).is_empty(), "{}", logs.text());

    let refused = harness().await;
    refused.admit().await;
    let logs = CapturedDiagnosticLogs::default();
    let refusal = CallOutcome::Refused {
        code: "product-forbidden".into(),
    };
    drain(&refused, Fake::new(vec![refusal]), &logs).await;
    let written = lines(&logs);
    assert_eq!(written.len(), 1, "{written:?}");
    assert_eq!(written[0]["state"], "failed");
    assert_eq!(written[0]["code"], "product-forbidden");

    // The call succeeded, and the step after it could not be prepared.
    let mapping = invalid_following_wait("read", "42").await;
    mapping.admit().await;
    let logs = CapturedDiagnosticLogs::default();
    drain(&mapping, Fake::new(vec![]), &logs).await;
    let written = lines(&logs);
    assert_eq!(written.len(), 1, "{written:?}");
    assert_eq!(written[0]["state"], "failed");
    assert_eq!(written[0]["code"], "mapping-invalid");
}

#[tokio::test]
async fn a_change_that_does_not_commit_writes_no_line_and_the_lapsed_lease_writes_one() {
    let h = harness().await;
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![uncertain()]));
    reach_message(&worker).await;
    h.sql(
        "CREATE FUNCTION {schema}.refuse_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
         RAISE EXCEPTION 'synthetic commit refusal'; END $$; \
         CREATE CONSTRAINT TRIGGER refuse_commit AFTER UPDATE ON {schema}.runs \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.state='attention') \
         EXECUTE FUNCTION {schema}.refuse_commit()",
    )
    .await;
    let logs = CapturedDiagnosticLogs::default();
    let refused = capture(&logs);
    assert!(worker.tick().await.is_err());
    drop(refused);
    assert_eq!(h.store.status(run).await.unwrap().state, "running");
    assert!(lines(&logs).is_empty(), "{}", logs.text());

    h.sql(
        "DROP TRIGGER refuse_commit ON {schema}.runs; DROP FUNCTION {schema}.refuse_commit(); \
         UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',\
         lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'",
    )
    .await;
    let lapsed = capture(&logs);
    while worker.tick().await.expect("tick") {}
    drop(lapsed);
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "attention");
    let written = lines(&logs);
    assert_eq!(written.len(), 1, "{written:?}");
    assert_eq!(written[0]["code"], json!(status.failure_code));
}

#[tokio::test]
async fn a_cancel_while_a_step_is_running_writes_one_line() {
    let h = harness().await;
    let run = h.admit().await;
    let fake = Arc::new(Fake {
        outcomes: Mutex::new(VecDeque::new()),
        requests: Mutex::new(vec![]),
        allowed: true,
        entered: Notify::new(),
        release: Some(Semaphore::new(0)),
    });
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    let attempt = tokio::spawn(async move { worker.tick().await });
    fake.entered.notified().await;
    let logs = CapturedDiagnosticLogs::default();
    for reference in ["first-cancel", "second-cancel"] {
        let status = h
            .store
            .cancel_owned(
                run,
                &actor("operator", true),
                &attested_reason(CoordinatorReasonCode::RequestWithdrawn, reference),
            )
            .with_subscriber(logs.subscriber())
            .await
            .unwrap();
        assert_eq!(status.state, "attention");
    }
    let written = lines(&logs);
    assert_eq!(written.len(), 1, "a repeated cancel adds none: {written:?}");
    assert_eq!(written[0]["step"], "message");
    assert_eq!(written[0]["code"], "cancel-requested");
    fake.release.as_ref().unwrap().add_permits(1);
    assert!(attempt.await.unwrap().unwrap());
}

#[tokio::test]
async fn a_definition_that_cannot_be_read_writes_one_line() {
    let h = harness().await;
    let run = h.admit().await;
    h.incompatible_snapshot(run).await;
    let logs = CapturedDiagnosticLogs::default();
    drain(&h, Fake::new(vec![]), &logs).await;
    assert_eq!(h.store.status(run).await.unwrap().state, "attention");
    let written = lines(&logs);
    assert_eq!(written.len(), 1, "{written:?}");
    assert_eq!(written[0]["run"], run.to_string());
    assert_eq!(written[0]["code"], "definition-refused");
}

#[tokio::test]
async fn a_restore_hold_over_many_runs_writes_one_line_with_the_number() {
    let h = harness().await;
    for start in 0..50 {
        h.store
            .admit(
                &h.definition,
                input(Utc::now() + Duration::hours(1)),
                "synthetic-producer",
                &format!("start-{start}"),
                "binding-a",
            )
            .await
            .unwrap();
    }
    let logs = CapturedDiagnosticLogs::default();
    for reference in ["restored-backup", "restored-again"] {
        h.store
            .set_restore_hold(
                &actor("operator", true),
                &attested_reason(CoordinatorReasonCode::DatabaseRestore, reference),
            )
            .with_subscriber(logs.subscriber())
            .await
            .unwrap();
    }
    assert_eq!(
        lines(&logs),
        [json!({"message": MANY, "code": "restore-review-required", "runs": 50})]
    );
}

pub(super) fn forbidden() -> CallOutcome {
    CallOutcome::Refused {
        code: "product-forbidden".into(),
    }
}

async fn stopped_at(h: &Harness, run: Uuid) -> Option<chrono::DateTime<Utc>> {
    h.store.status(run).await.unwrap().stopped_at
}

#[tokio::test]
async fn a_run_that_fails_again_has_the_time_of_its_last_stop() {
    let h = harness().await;
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![forbidden(), forbidden()]));
    assert_eq!(stopped_at(&h, run).await, None, "a new run goes on");
    while worker.tick().await.unwrap() {}
    assert_eq!(h.store.status(run).await.unwrap().state, "failed");
    let first = stopped_at(&h, run).await.expect("a failed run stopped");

    h.store.retry_same(run, "binding-a").await.unwrap();
    assert_eq!(h.store.status(run).await.unwrap().state, "running");
    assert_eq!(stopped_at(&h, run).await, None, "a retried run goes on");
    while worker.tick().await.unwrap() {}
    assert_eq!(h.store.status(run).await.unwrap().state, "failed");
    let second = stopped_at(&h, run).await.expect("it stopped again");
    assert!(second > first, "{second} is not after {first}");

    h.store.retry_same(run, "binding-a").await.unwrap();
    while worker.tick().await.unwrap() {}
    assert_eq!(h.store.status(run).await.unwrap().state, "finished");
    assert!(stopped_at(&h, run).await.unwrap() > second);
}

#[tokio::test]
async fn a_restore_hold_keeps_the_time_of_a_run_that_had_stopped() {
    let h = harness().await;
    let stopped = h.admit().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![forbidden()]));
    while worker.tick().await.unwrap() {}
    let before = stopped_at(&h, stopped).await.unwrap();
    let running = h
        .store
        .admit(
            &h.definition,
            input(Utc::now() + Duration::hours(1)),
            "synthetic-producer",
            "second-start",
            "binding-a",
        )
        .await
        .unwrap();
    let hold = |reference: &'static str| {
        let store = h.store.clone();
        async move {
            store
                .set_restore_hold(
                    &actor("operator", true),
                    &attested_reason(CoordinatorReasonCode::DatabaseRestore, reference),
                )
                .await
                .unwrap();
        }
    };
    hold("restored-backup").await;
    for run in [stopped, running] {
        assert_eq!(h.store.status(run).await.unwrap().state, "attention");
    }
    assert_eq!(stopped_at(&h, stopped).await, Some(before));
    let held = stopped_at(&h, running).await.expect("the hold stopped it");
    assert!(held > before);
    hold("restored-again").await;
    assert_eq!(stopped_at(&h, running).await, Some(held));
}

#[tokio::test]
async fn a_repeated_cancel_of_a_run_in_attention_keeps_its_time() {
    let h = harness().await;
    let run = h.admit().await;
    let worker = Worker::new(h.store.clone(), Fake::new(vec![uncertain()]));
    while worker.tick().await.unwrap() {}
    let before = stopped_at(&h, run).await.expect("the result is unknown");
    for reference in ["first-cancel", "second-cancel"] {
        h.store
            .cancel_owned(
                run,
                &actor("operator", true),
                &attested_reason(CoordinatorReasonCode::RequestWithdrawn, reference),
            )
            .await
            .unwrap();
        assert_eq!(h.store.status(run).await.unwrap().state, "attention");
        assert_eq!(stopped_at(&h, run).await, Some(before));
    }
}

#[tokio::test]
async fn an_expired_and_a_cancelled_run_have_the_time_of_their_end() {
    let late = harness().await;
    let expired = late.admit().await;
    late.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    let before = late.retention_cutoff().await;
    let worker = Worker::new(late.store.clone(), Fake::new(vec![]));
    while worker.tick().await.unwrap() {}
    assert_eq!(late.store.status(expired).await.unwrap().state, "expired");
    let mut ends = vec![("expired", before, stopped_at(&late, expired).await)];

    let withdrawn = harness().await;
    let cancelled = withdrawn.admit().await;
    let before = withdrawn.retention_cutoff().await;
    let status = withdrawn
        .store
        .cancel_owned(
            cancelled,
            &actor("operator", true),
            &attested_reason(CoordinatorReasonCode::RequestWithdrawn, "source-withdrawn"),
        )
        .await
        .unwrap();
    assert_eq!(status.state, "cancelled");
    ends.push(("cancelled", before, status.stopped_at));

    let refused = harness().await;
    let held = refused.admit().await;
    refused.incompatible_snapshot(held).await;
    let before = refused.retention_cutoff().await;
    let worker = Worker::new(refused.store.clone(), Fake::new(vec![]));
    while worker.tick().await.unwrap() {}
    ends.push(("refused", before, stopped_at(&refused, held).await));

    ends.retain(|(_, before, stopped)| stopped.is_none_or(|stopped| stopped < *before));
    assert!(ends.is_empty(), "not the time of the end: {ends:?}");
}
