// SPDX-License-Identifier: Apache-2.0
//! A planned stop, shorter or longer than `maximumDelaySeconds`, with running
//! workers before and after it. Each test requires its own empty disposable
//! PostgreSQL ledger. `late_start` covers the single decisions.
use super::desk::{admit, desk, reach, went_on, Desk};
use super::*;
use crate::engine::Engine;
use std::{
    sync::atomic::Ordering,
    time::{Duration as StdDuration, Instant},
};
use tokio::time::sleep;
use uuid::Uuid;

const RUNS: [&str; 3] = ["a", "b", "c"];

/// Three runs wait for a desk that is asked every 2 s. The workers stop for
/// `pause` seconds, and the desk answers meanwhile. Returns the runs that are
/// blocked after the start, and those that went on after one `reconcile`.
async fn planned_stop(margin: u64, pause: u64, available: i64) -> (usize, usize) {
    let owner = Arc::new(Desk::default());
    owner.available_seconds.store(available, Ordering::SeqCst);
    let (flow, caller, _dir) = desk(owner.clone(), 2).await;
    let delay = StdDuration::from_secs(margin);
    let engine = Engine::start(flow.clone(), delay).await.unwrap();
    let mut runs = vec![];
    for key in RUNS {
        runs.push(admit(&flow, &caller, key, "clear").await);
    }
    for run in &runs {
        reach(&flow, &engine, &caller, *run, &["waiting"], 30).await;
    }
    engine.stop().await.unwrap();
    owner.answered.store(true, Ordering::SeqCst);
    sleep(StdDuration::from_secs(pause)).await;
    let engine = Engine::start(flow.clone(), delay).await.unwrap();
    let mut blocked = vec![];
    for run in &runs {
        let s = reach(&flow, &engine, &caller, *run, &["blocked", "completed"], 30).await;
        if s.state == "blocked" {
            blocked.push(*run);
        }
    }
    // Neither more sweeps nor a signed hint moves a blocked run.
    let mut recovered = 0;
    if let Some(run) = blocked.first() {
        for _ in 0..10 {
            engine.sweep().await.unwrap();
            sleep(StdDuration::from_millis(500)).await;
        }
        flow.wake(&caller, *run, "hint").await.unwrap();
        engine.sweep().await.unwrap();
        sleep(StdDuration::from_secs(1)).await;
    }
    for run in &blocked {
        command(&flow, &caller, *run, Action::Reconcile).await;
        let s = reach(&flow, &engine, &caller, *run, &["completed", "blocked"], 60).await;
        recovered += usize::from(went_on(&s));
    }
    engine.stop().await.unwrap();
    let asked = owner
        .modes
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, m)| *m == Mode::Dispatch)
        .count();
    assert_eq!(asked, 3, "no question may be sent twice");
    (blocked.len(), recovered)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_runs_go_on_after_a_stop_longer_than_permitted() {
    let (blocked, _) = planned_stop(5, 10, 7200).await;
    assert_eq!(
        blocked, 0,
        "a waiting run must not be blocked after a planned stop"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_runs_go_on_after_a_permitted_stop() {
    assert_eq!(planned_stop(60, 10, 7200).await.0, 0);
}

/// The answer was given in time, but its window ends during the stop. This
/// blocks for its own reason, and one `reconcile` still finds the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_window_that_ends_in_a_permitted_stop_needs_one_reconcile() {
    assert_eq!(planned_stop(60, 20, 12).await, (3, 3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_window_that_ends_in_a_longer_stop_needs_one_reconcile() {
    assert_eq!(planned_stop(5, 20, 12).await, (3, 3));
}

/// A question left the house and its result is unknown. It must never be
/// asked again, and the run must not go on before the desk itself answers.
struct LostSend {
    owner: Arc<Desk>,
    flow: Flow,
    caller: Principal,
    run: Uuid,
    engine: Engine,
    _dir: tempfile::TempDir,
}

impl LostSend {
    async fn begin(margin: u64) -> Self {
        let owner = Arc::new(Desk {
            hang: true,
            ..Desk::default()
        });
        owner.lost_lookups.store(1_000_000, Ordering::SeqCst);
        let (flow, caller, _dir) = desk(owner.clone(), 2).await;
        let engine = Engine::start(flow.clone(), StdDuration::from_secs(margin))
            .await
            .unwrap();
        let run = admit(&flow, &caller, "a", "blocked").await;
        let mut lost = Self {
            owner,
            flow,
            caller,
            run,
            engine,
            _dir,
        };
        let began = Instant::now();
        while lost.owner.modes(run).is_empty() {
            assert!(began.elapsed() < StdDuration::from_secs(30));
            lost.watch(0).await;
        }
        lost
    }

    async fn restart(mut self, margin: u64, pause: u64) -> Self {
        self.engine.stop().await.unwrap();
        sleep(StdDuration::from_secs(pause)).await;
        self.engine = Engine::start(self.flow.clone(), StdDuration::from_secs(margin))
            .await
            .unwrap();
        self
    }

    /// Sweeps for some seconds and returns the last state and the asked modes.
    async fn watch(&mut self, seconds: u64) -> (Status, usize, usize) {
        self.watch_until(Instant::now() + StdDuration::from_secs(seconds))
            .await
    }

    async fn watch_until(&mut self, deadline: Instant) -> (Status, usize, usize) {
        loop {
            self.engine.sweep().await.unwrap();
            sleep(StdDuration::from_millis(200)).await;
            let s = self.flow.status(&self.caller, self.run).await.unwrap();
            let sent = self.owner.sends(self.run);
            assert!(sent <= 1, "asked twice");
            assert!(!went_on(&s), "went on without a known result");
            if Instant::now() >= deadline {
                return (s, sent, self.owner.modes(self.run).len() - sent);
            }
        }
    }

    async fn phase(&self) -> String {
        self.flow
            .db
            .protected_session()
            .await
            .unwrap()
            .query_one(
                "SELECT phase FROM flow_effects WHERE run_id=$1",
                &[&self.run],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// The desk finds the question again: the run goes on, asked once.
    async fn found_again(self) {
        self.owner.found.store(true, Ordering::SeqCst);
        self.owner.answered.store(true, Ordering::SeqCst);
        self.owner.lost_lookups.store(0, Ordering::SeqCst);
        reach(
            &self.flow,
            &self.engine,
            &self.caller,
            self.run,
            &["completed"],
            30,
        )
        .await;
        self.engine.stop().await.unwrap();
        assert_eq!(self.owner.sends(self.run), 1, "asked twice");
    }
}

/// The stop hits the send itself. The step stays reserved for four attempt
/// timeouts (120 s here), then the desk is only looked up.
async fn stop_during_a_send(margin: u64) {
    let mut lost = LostSend::begin(margin).await.restart(margin, 10).await;
    let (_, sent, lookups) = lost.watch(135).await;
    assert_eq!(sent, 1);
    assert!(lookups > 0, "nobody looked for the lost question");
    lost.found_again().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_cut_by_a_longer_stop_is_looked_up_and_never_repeated() {
    stop_during_a_send(5).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_cut_by_a_permitted_stop_is_looked_up_and_never_repeated() {
    stop_during_a_send(60).await;
}

/// The lost send is already recorded as unknown and its next lookup falls due
/// during the stop.
async fn stop_after_an_unknown_send(margin: u64) -> LostSend {
    let mut lost = LostSend::begin(margin).await;
    let began = Instant::now();
    while lost.phase().await != "unknown" {
        assert!(began.elapsed() < StdDuration::from_secs(60));
        lost.watch(1).await;
    }
    let mut lost = lost.restart(margin, 20).await;
    let (_, sent, _) = lost.watch(15).await;
    assert_eq!((sent, lost.phase().await.as_str()), (1, "unknown"));
    // A lookup may be under way right now. The run waits again after it.
    let s = reach(
        &lost.flow,
        &lost.engine,
        &lost.caller,
        lost.run,
        &["waiting", "blocked"],
        5,
    )
    .await;
    assert_eq!(s.state, "waiting", "a late lookup must go on: {s:?}");
    lost
}

/// A late lookup is as safe as one on time: it asks by the same key. Only the
/// end of the recovery time stops the run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_send_is_looked_up_after_a_longer_stop() {
    stop_after_an_unknown_send(5).await.found_again().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_send_is_looked_up_after_a_permitted_stop() {
    stop_after_an_unknown_send(60).await.found_again().await;
}

/// Nobody ever finds the question again. The recovery time is set back in the
/// ledger, as the recovery tests do, instead of waiting for one hour.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_send_after_its_recovery_time_waits_for_an_operator() {
    let mut lost = stop_after_an_unknown_send(60).await;
    let deadline = Instant::now() + StdDuration::from_secs(15);
    // A lookup writes back the cutoff it read when it took its lease.
    // Take the worker's run lock and expire the effect only between lookups.
    let mut db = lost.flow.db.protected_session().await.unwrap();
    loop {
        let tx = db.transaction().await.unwrap();
        tx.query_one(
            "SELECT run_id FROM flow_runs WHERE run_id=$1 FOR UPDATE",
            &[&lost.run],
        )
        .await
        .unwrap();
        let changed = tx
            .execute(
                "UPDATE flow_effects SET recovery_until=clock_timestamp()
                 WHERE run_id=$1 AND phase='unknown' AND leased_until IS NULL",
                &[&lost.run],
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        if changed != 0 {
            assert_eq!(changed, 1);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "lookup did not release its lease"
        );
        sleep(StdDuration::from_millis(50)).await;
    }
    drop(db);
    let (s, ..) = lost.watch_until(deadline).await;
    assert_eq!(s.state, "blocked", "{s:?}");
    // The desk knows the question after all. Each reconcile is one lookup now:
    // the first finds the acceptance, the second the answer.
    lost.owner.found.store(true, Ordering::SeqCst);
    lost.owner.lost_lookups.store(0, Ordering::SeqCst);
    command(&lost.flow, &lost.caller, lost.run, Action::Reconcile).await;
    let (s, ..) = lost.watch(5).await;
    lost.owner.answered.store(true, Ordering::SeqCst);
    if s.state == "blocked" {
        command(&lost.flow, &lost.caller, lost.run, Action::Reconcile).await;
    }
    lost.found_again().await;
}
