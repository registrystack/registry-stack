// SPDX-License-Identifier: Apache-2.0
//! The history tells what happened to a run, once, and names no person.
use super::*;
use registry_coordinator::store::{RanOut, RunListFilter};
use story::{assert_tells_the_state, entries, story};

fn withdrawn(reference: &str) -> CoordinatorReason {
    attested_reason(CoordinatorReasonCode::RequestWithdrawn, reference)
}

fn forbidden() -> CallOutcome {
    CallOutcome::Refused {
        code: "product-forbidden".into(),
    }
}

async fn finish(h: &Harness, outcomes: Vec<CallOutcome>) {
    let worker = Worker::new(h.store.clone(), Fake::new(outcomes));
    while worker.tick().await.unwrap() {}
}

async fn lapse(h: &Harness) {
    h.sql(
        "UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',\
         lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'",
    )
    .await;
}

/// The runs that the list finds past the limit of the case.
async fn past_their_limit(h: &Harness) -> Vec<Uuid> {
    let now = Utc::now();
    let filter = RunListFilter {
        ran_out: Some(RanOut::Case),
        ran_out_after: Some(now - Duration::days(1)),
        ran_out_before: Some(now + Duration::minutes(1)),
        ..RunListFilter::default()
    };
    let flows = [h.definition.workflow.id.clone()];
    let page = h
        .store
        .list_owned_page(10, None, filter, &actor("operator", true), &flows)
        .await
        .unwrap();
    page.runs.iter().map(|run| run.run_id).collect()
}

/// The stored entries as text, with the sealed part as it is stored.
async fn stored(h: &Harness) -> String {
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    client
        .query_one(
            &format!(
                "SELECT COALESCE(string_agg(row_to_json(h)::text,'' ORDER BY seq),'') FROM {}.run_history h",
                h.namespace
            ),
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

const BEFORE_THE_MESSAGE: [&str; 4] = [
    "started wait (request)",
    "timer-passed wait > read",
    "call-accepted read > choose",
    "route-chosen choose > message",
];

/// `BEFORE_THE_MESSAGE` and then `rest`.
fn told(rest: &[&str]) -> Vec<String> {
    BEFORE_THE_MESSAGE
        .iter()
        .chain(rest)
        .map(|line| (*line).to_owned())
        .collect()
}

#[tokio::test]
async fn an_entry_that_leads_to_a_step_names_that_step() {
    let mut h = harness().await;
    let mut frozen: Value = serde_json::from_str(&h.definition.snapshot().unwrap()).unwrap();
    frozen["workflow"]["presentation"] = json!({"steps": {
        "read": {"label": "Read the case"},
        "choose": {"label": "Look at the case"},
        "done": {"label": "The letter is sent"},
        "message": {"label": "Send the letter"},
    }});
    h.definition = Definition::from_snapshot(&frozen.to_string()).unwrap();
    let run = h.admit().await;
    finish(&h, vec![]).await;
    let named: Vec<_> = entries(&h.store, run)
        .await
        .into_iter()
        .filter_map(|entry| Some((entry.kind, entry.result?, entry.result_label?)))
        .collect();
    let named: Vec<_> = named
        .iter()
        .map(|(kind, step, label)| (kind.as_str(), step.as_str(), label.as_str()))
        .collect();
    assert_eq!(
        named,
        [
            ("timer-passed", "read", "Read the case"),
            ("call-accepted", "choose", "Look at the case"),
            ("route-chosen", "message", "Send the letter"),
            ("call-accepted", "done", "The letter is sent"),
        ]
    );
}

#[tokio::test]
async fn a_finished_run_tells_every_step_once_and_pages_in_a_stable_order() {
    let h = harness().await;
    let run = h.admit().await;
    finish(&h, vec![]).await;
    assert_eq!(
        assert_tells_the_state(&h.store, run).await,
        told(&[
            "call-sent message",
            "call-accepted message > done",
            "ended done > finished (sent)",
        ])
    );
    let whole = entries(&h.store, run).await;
    let accepted = &whole[5];
    assert_eq!((accepted.visit, accepted.attempts), (Some(1), Some(1)));
    assert_eq!(whole[0].visit, None);
    assert!(whole
        .windows(2)
        .all(|pair| pair[0].recorded_at <= pair[1].recorded_at));

    let reader = actor("operator", true);
    let mut paged = vec![];
    let mut cursor: Option<String> = None;
    loop {
        let page = h
            .store
            .history_owned(run, 2, cursor.as_deref(), &reader)
            .await
            .unwrap();
        paged.extend(page.items.iter().map(story::line));
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(paged, whole.iter().map(story::line).collect::<Vec<_>>());

    let page = h.store.history_owned(run, 2, None, &reader).await.unwrap();
    let cursor = page.next_cursor.unwrap();
    let other = h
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
    for (run, limit, cursor, code) in [
        (other, 2, Some(cursor.as_str()), "request.invalid"),
        (run, 2, Some(""), "request.invalid"),
        (run, 2, Some("AAAA"), "request.invalid"),
        (run, 0, None, "list-limit-invalid"),
        (run, 101, None, "list-limit-invalid"),
    ] {
        let refusal = h
            .store
            .history_owned(run, limit, cursor, &reader)
            .await
            .unwrap_err();
        assert_eq!(refusal.code, code);
    }
    assert!(h
        .store
        .history_owned(run, 2, None, &actor("owner", false))
        .await
        .is_err());
}

#[tokio::test]
async fn an_unknown_result_and_what_operators_do_are_told_without_a_person_or_a_value() {
    let h = harness().await;
    let run = h.admit().await;
    finish(&h, vec![uncertain()]).await;
    let code = h.store.status(run).await.unwrap().failure_code.unwrap();
    // The second cancel changes nothing.
    for reference in ["first-reference", "second-reference"] {
        h.store
            .cancel_owned(run, &actor("operator", true), &withdrawn(reference))
            .await
            .unwrap();
    }
    assert_eq!(
        assert_tells_the_state(&h.store, run).await,
        told(&[
            "call-sent message",
            &format!("call-uncertain message ({code})"),
            &format!("stopped message > attention ({code})"),
            "operator-action message > cancel",
        ])
    );
    let action = entries(&h.store, run).await.pop().unwrap();
    assert_eq!(action.reason_code.as_deref(), Some("request-withdrawn"));
    assert_eq!(
        action.operator_reference.as_deref(),
        Some("first-reference")
    );

    let stored = stored(&h).await;
    assert!(stored.contains("call-uncertain"));
    for marker in [
        "synthetic-contact-canary",
        "synthetic-destination-canary",
        "synthetic-producer",
        "Synthetic appointment reminder",
        "\"operator\"",
        "first-reference",
        "request-withdrawn",
    ] {
        assert!(!stored.contains(marker), "{marker} is in the history");
    }
}

#[tokio::test]
async fn a_retry_after_a_failure_tells_the_second_call_and_the_later_end() {
    let h = harness().await;
    let run = h.admit().await;
    finish(&h, vec![forbidden()]).await;
    assert_tells_the_state(&h.store, run).await;
    h.store.retry_same(run, "binding-a").await.unwrap();
    finish(&h, vec![]).await;
    assert_eq!(
        assert_tells_the_state(&h.store, run).await,
        told(&[
            "call-sent message",
            "call-failed message (product-forbidden)",
            "stopped message > failed (product-forbidden)",
            "operator-action message > retry-same",
            "call-sent message",
            "call-accepted message > done",
            "ended done > finished (sent)",
        ])
    );
}

#[tokio::test]
async fn a_lost_commit_and_a_restart_tell_the_unknown_call_once() {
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
    assert!(worker.tick().await.is_err());
    assert_eq!(story(&h.store, run).await, told(&["call-sent message"]));

    h.sql("DROP TRIGGER refuse_commit ON {schema}.runs; DROP FUNCTION {schema}.refuse_commit()")
        .await;
    lapse(&h).await;
    let restarted = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
    let worker = Worker::new(restarted.clone(), Fake::new(vec![]));
    while worker.tick().await.unwrap() {}
    let code = restarted.status(run).await.unwrap().failure_code.unwrap();
    assert_eq!(
        assert_tells_the_state(&restarted, run).await,
        told(&[
            "call-sent message",
            &format!("call-uncertain message ({code})"),
            &format!("stopped message > attention ({code})"),
        ])
    );
}

#[tokio::test]
async fn receipt_checks_with_the_same_answer_are_one_entry() {
    let h = harness().await;
    let owner = actor("owner", false);
    let run = h
        .store
        .admit_owned(
            &h.definition,
            input(Utc::now() - Duration::seconds(1)),
            &owner,
            "receipt-history",
            "binding-a",
        )
        .await
        .unwrap();
    let fake = Fake::new(vec![uncertain()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    reach_message(&worker).await;
    assert!(worker.tick().await.unwrap());
    let before = story(&h.store, run).await;
    let why = attested_reason(CoordinatorReasonCode::ResponseLost, "check-the-receipt");
    for (answer, times) in [("receipt-unresolved", 10), ("outcome-unknown", 2)] {
        for _ in 0..times {
            h.store
                .reconcile_owned(run, "binding-a", &owner, &why, &NoReceipt(Some(answer)))
                .await
                .unwrap();
        }
    }
    let found = OriginalReceiptObservation::new(&fake, false);
    h.store
        .reconcile_owned(run, "binding-a", &owner, &why, found.as_ref())
        .await
        .unwrap();
    while worker.tick().await.unwrap() {}
    assert_eq!(
        assert_tells_the_state(&h.store, run).await[before.len()..],
        [
            "receipt-check message > not-confirmed",
            "receipt-check message > still-unknown",
            "receipt-check message > confirmed",
            "call-accepted message > done",
            "ended done > finished (sent)",
        ]
    );
}

#[tokio::test]
async fn each_way_to_end_is_told_with_the_state_of_the_run() {
    // Before the first call: the limit of the case, and a cancel.
    let h = harness().await;
    let run = h.admit().await;
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    finish(&h, vec![]).await;
    let expired = assert_tells_the_state(&h.store, run).await;
    let reached: Vec<_> = expired
        .iter()
        .filter(|line| line.starts_with("limit-reached"))
        .collect();
    assert_eq!(reached, ["limit-reached wait"], "{expired:?}");
    assert_eq!(h.store.status(run).await.unwrap().state, "expired");
    assert_eq!(past_their_limit(&h).await, [run]);

    // An unknown result at the limit needs a person, so the run has not ended.
    let h = harness().await;
    let run = h.admit().await;
    finish(&h, vec![uncertain()]).await;
    let before = story(&h.store, run).await;
    h.store.retry_same(run, "binding-a").await.unwrap();
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    finish(&h, vec![]).await;
    assert_eq!(h.store.status(run).await.unwrap().state, "attention");
    assert_eq!(
        assert_tells_the_state(&h.store, run).await[before.len()..],
        [
            "operator-action message > retry-same",
            "limit-reached message",
            "stopped message > attention (deadline-reached)",
        ]
    );
    assert_eq!(past_their_limit(&h).await, [run]);

    let h = harness().await;
    let run = h.admit().await;
    for reference in ["first-reference", "second-reference"] {
        let status = h
            .store
            .cancel_owned(run, &actor("operator", true), &withdrawn(reference))
            .await
            .unwrap();
        assert_eq!(status.state, "cancelled");
    }
    let cancelled = assert_tells_the_state(&h.store, run).await;
    assert_eq!(cancelled.len(), 3, "{cancelled:?}");
    assert_eq!(cancelled[1], "operator-action wait > cancel");

    // A cancel while the call is in flight stops the run, and its answer ends it.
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
    h.store
        .cancel_owned(run, &actor("operator", true), &withdrawn("first-reference"))
        .await
        .unwrap();
    let stopped = story(&h.store, run).await;
    assert_eq!(
        stopped,
        told(&[
            "call-sent message",
            "operator-action message > cancel",
            "stopped message > attention (cancel-requested)",
        ])
    );
    fake.release.as_ref().unwrap().add_permits(1);
    assert!(attempt.await.unwrap().unwrap());
    let ended = assert_tells_the_state(&h.store, run).await;
    assert_eq!(ended[..stopped.len()], stopped);
    assert_eq!(ended[stopped.len()], "call-accepted message");
    assert_eq!(
        h.store.status(run).await.unwrap().state,
        "cancelled-after-effect"
    );
}

#[tokio::test]
async fn a_hold_is_told_once_and_so_is_its_end() {
    let h = harness().await;
    let run = h.admit().await;
    let why = |reference| attested_reason(CoordinatorReasonCode::DatabaseRestore, reference);
    for reference in ["restored-backup", "restored-again"] {
        h.store
            .set_restore_hold(&actor("operator", true), &why(reference))
            .await
            .unwrap();
    }
    assert_eq!(
        story(&h.store, run).await,
        ["started wait (request)", "held wait (restore-review)"]
    );
    h.store
        .complete_execution_recovery(&actor("operator", true), &why("reviewed"), true, true)
        .await
        .unwrap();
    let lifted = story(&h.store, run).await;
    assert_eq!(
        lifted
            .iter()
            .filter(|line| *line == "hold-lifted wait (restore-review)")
            .count(),
        1,
        "{lifted:?}"
    );

    let h = harness().await;
    let run = h.admit().await;
    h.incompatible_snapshot(run).await;
    finish(&h, vec![]).await;
    assert_eq!(
        story(&h.store, run).await,
        ["started wait (request)", "held wait (definition-refused)"]
    );
}

#[tokio::test]
async fn retention_erases_the_history_with_the_case_and_no_other() {
    let h = harness().await;
    let erased = h.admit().await;
    finish(&h, vec![]).await;
    let kept = h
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
    let operator = actor("operator", true);
    let count = h
        .store
        .retain_terminal(h.retention_cutoff().await, 100, &operator)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let refusal = h
        .store
        .history_owned(erased, 20, None, &operator)
        .await
        .unwrap_err();
    assert_eq!(refusal.code, "payload-erased");
    let stored = stored(&h).await;
    assert!(!stored.contains(&erased.to_string()));
    assert!(stored.contains(&kept.to_string()));
    assert_eq!(
        story(&h.store, kept).await,
        ["started wait (request)"],
        "the other run keeps its history"
    );
}
