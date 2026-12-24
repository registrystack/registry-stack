// SPDX-License-Identifier: Apache-2.0
//! A run whose definition cannot be read is held. The hold has a place of its
//! own, so the run below it stays as it was.
use super::*;

const HOLD: &str = "hold_code='definition-refused',held_at=clock_timestamp()";

/// The stored run and its current step, without what a hold may write.
async fn stored(h: &Harness, run: Uuid) -> Value {
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(connection);
    client
        .query_one(
            &format!(
                "SELECT jsonb_build_object('run',to_jsonb(r)-'hold_code'-'held_at'-'snapshot',
                   'step',to_jsonb(j)-'updated_at'-'next_attempt_at')
                 FROM {0}.runs r JOIN {0}.jobs j ON j.run_id=r.run_id AND j.step=r.step WHERE r.run_id=$1",
                h.namespace
            ),
            &[&run],
        )
        .await
        .unwrap()
        .get(0)
}

async fn mark(h: &Harness, run: Uuid) {
    h.sql(&format!(
        "UPDATE {{schema}}.runs SET {HOLD} WHERE run_id='{run}'"
    ))
    .await;
}

async fn lift(h: &Harness, run: Uuid) {
    h.sql(&format!(
        "UPDATE {{schema}}.runs SET hold_code=NULL,held_at=NULL WHERE run_id='{run}'"
    ))
    .await;
}

#[tokio::test]
async fn a_hold_covers_the_state_of_a_live_run_and_gives_it_back() {
    for (outcomes, state) in [
        (None, "running"),
        (Some(vec![uncertain()]), "attention"),
        (Some(vec![stopped_runs::forbidden()]), "failed"),
    ] {
        let h = harness().await;
        let run = h.admit().await;
        if let Some(outcomes) = outcomes {
            let worker = Worker::new(h.store.clone(), Fake::new(outcomes));
            while worker.tick().await.unwrap() {}
        }
        let before = h.store.status(run).await.unwrap();
        assert_eq!(before.state, state);

        mark(&h, run).await;
        let held = h.store.status(run).await.unwrap();
        assert_eq!(
            (held.state.as_str(), held.failure_code.as_deref()),
            ("attention", Some("definition-refused")),
            "{state}"
        );
        assert_eq!(held.failure_path, None);
        assert!(held.stopped_at > before.stopped_at, "{state}");
        assert!(held.stopped_at.is_some());

        lift(&h, run).await;
        let after = h.store.status(run).await.unwrap();
        assert_eq!(
            (after.state, after.failure_code, after.stopped_at),
            (before.state, before.failure_code, before.stopped_at)
        );
    }
}

#[tokio::test]
async fn a_hold_says_nothing_about_a_run_that_has_ended() {
    let h = harness().await;
    let run = finish_admitted_run(&h).await;
    let before = h.store.status(run).await.unwrap();
    mark(&h, run).await;
    let after = h.store.status(run).await.unwrap();
    assert_eq!(
        (after.state, after.failure_code, after.stopped_at),
        (before.state, before.failure_code, before.stopped_at)
    );
}

#[tokio::test]
async fn a_worker_that_holds_a_run_leaves_its_step_as_it_was() {
    let h = harness().await;
    let run = h.admit().await;
    let doubted = harness().await;
    let doubt = unstarted_retry(&doubted).await;
    for (h, run, uncertain) in [(&h, run, false), (&doubted, doubt, true)] {
        let before = stored(h, run).await;
        assert_eq!(before["step"]["state"], "pending");
        assert_eq!(before["step"]["uncertain"], uncertain);
        h.incompatible_snapshot(run).await;
        let fake = Fake::new(vec![]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        while worker.tick().await.unwrap() {}
        assert_eq!(stored(h, run).await, before, "uncertain: {uncertain}");
        assert!(fake.requests.lock().unwrap().is_empty());
        let status = h.store.status(run).await.unwrap();
        assert_eq!(status.failure_code.as_deref(), Some("definition-refused"));
    }

    // Read again and not held any more, the run goes on from there.
    h.replace_protected(run, "snapshot", &h.definition.snapshot().unwrap())
        .await;
    let refusal = h.store.retry_same(run, "binding-a").await.unwrap_err();
    assert_eq!(refusal.code, "retry-refused", "only a start lifts the hold");
    assert!(
        refusal.message.contains("restart the service"),
        "{refusal:?}"
    );
    lift(&h, run).await;
    drain_worker(&h.store, vec![], 5).await;
    assert_eq!(h.store.status(run).await.unwrap().state, "finished");
}
