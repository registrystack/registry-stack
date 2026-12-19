// SPDX-License-Identifier: Apache-2.0

//! Hold the first worker's COMMIT reply until a second worker has changed
//! the same row. Only the first worker connects through the proxy.
use super::*;
use registry_platform_testing::CommitProxy;

async fn worker(harness: &Harness) -> (Dispatcher<TestStore>, CommitProxy) {
    let proxy = CommitProxy::start(&harness.url).await;
    let mut store = dispatcher(harness).store().clone();
    store.url = proxy.url().to_owned();
    let worker = Dispatcher::new(store, dispatch_config(harness)).unwrap();
    (worker, proxy)
}

// A deferred trigger refuses just the first update, at COMMIT. The proxy
// withholds the refusal so the caller cannot tell that PostgreSQL rolled back.
async fn refuse_next_commit(harness: &Harness) {
    let schema = &harness.schema;
    harness
        .admin
        .batch_execute(&format!(
            "CREATE SEQUENCE {schema}.updates;
             CREATE FUNCTION {schema}.refuse_once() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF nextval('{schema}.updates') = 1 THEN
                     RAISE EXCEPTION 'refused at commit';
                 END IF;
                 RETURN NULL;
             END $$;
             CREATE CONSTRAINT TRIGGER refuse_once AFTER UPDATE ON {schema}.{JOB_TABLE}
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {schema}.refuse_once();"
        ))
        .await
        .unwrap();
}

fn retry() -> Sent<()> {
    Sent {
        outcome: transient(),
        detail: (),
    }
}

#[tokio::test]
async fn a_rolled_back_finish_cannot_claim_a_retry_scheduled_by_the_reaper() {
    let harness = harness().await;
    let key = enqueue_message(
        &harness,
        &Message {
            on_uncertain: "retry",
            initial_backoff_ms: 60_000,
            maximum_backoff_ms: 60_000,
            ..Message::default()
        },
    )
    .await;
    let (first, proxy) = worker(&harness).await;
    let job = first.claim().await.unwrap().leased().unwrap();
    refuse_next_commit(&harness).await;

    let (result, ()) = proxy
        .lose_reply(first.finish(&job, retry()), async {
            lapse_lease(&harness, &key).await;
            assert!(matches!(
                dispatcher(&harness).claim().await.unwrap(),
                Claim::Idle
            ));
            let row = state_row(&harness, &key).await;
            assert_eq!(
                (row.state.as_str(), row.generation, row.attempt),
                ("pending", 1, 1)
            );
        })
        .await;

    assert_eq!(result, Err(DispatchError::Unavailable));
    assert_eq!(
        audit_trail(&harness, &key).await,
        [
            "attempt_started:leased:g1:a1",
            "lease-lapsed:retry-pending:g1:a1",
            "attempt_interrupted:unknown:g1:a1",
        ]
    );
}

#[tokio::test]
async fn a_lost_retry_reply_stays_unknown_after_exhaustion_and_replay() {
    let harness = harness().await;
    let key = enqueue_message(
        &harness,
        &Message {
            maximum_attempts: 2,
            ..Message::default()
        },
    )
    .await;
    let (first, proxy) = worker(&harness).await;
    let job = first.claim().await.unwrap().leased().unwrap();

    let (result, ()) = proxy
        .lose_reply(first.finish(&job, retry()), async {
            make_due(&harness, &key).await;
            let other = dispatcher(&harness);
            let last = other.claim().await.unwrap().leased().unwrap();
            assert_eq!(
                other.finish(&last, retry()).await,
                Ok(DispatchOutcome::DeadLettered)
            );
            assert_eq!(other.replay(&key, 1).await, Ok(2));
        })
        .await;

    assert_eq!(result, Err(DispatchError::Unavailable));
    assert_eq!(
        audit_trail(&harness, &key).await,
        [
            "attempt_started:leased:g1:a1",
            "attempt_started:leased:g1:a2",
            "attempt_finished:dead-lettered:g1:a2",
            "replay_requested:replay-pending:g2:a0",
            "replay_committed:replay-pending:g2:a0",
            "attempt_interrupted:unknown:g1:a1",
        ]
    );
}

#[tokio::test]
async fn a_rolled_back_replay_cannot_claim_the_generation_of_a_competing_replay() {
    let harness = harness().await;
    let key = enqueue_message(
        &harness,
        &Message {
            maximum_attempts: 1,
            ..Message::default()
        },
    )
    .await;
    let (first, proxy) = worker(&harness).await;
    let job = first.claim().await.unwrap().leased().unwrap();
    assert_eq!(
        first.finish(&job, retry()).await,
        Ok(DispatchOutcome::DeadLettered)
    );
    refuse_next_commit(&harness).await;

    let (result, ()) = proxy
        .lose_reply(first.replay(&key, 1), async {
            assert_eq!(dispatcher(&harness).replay(&key, 1).await, Ok(2));
        })
        .await;

    assert_eq!(result, Err(DispatchError::Unavailable));
    let row = state_row(&harness, &key).await;
    assert_eq!(
        (row.state.as_str(), row.generation, row.attempt),
        ("pending", 2, 0)
    );
    assert_eq!(
        audit_trail(&harness, &key).await,
        [
            "attempt_started:leased:g1:a1",
            "attempt_finished:dead-lettered:g1:a1",
            "replay_requested:replay-pending:g2:a0",
            "replay_requested:replay-pending:g2:a0",
            "replay_committed:replay-pending:g2:a0",
            "replay_unfinished:unknown:g2:a0",
        ]
    );
}
