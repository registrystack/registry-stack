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

/// Three runs wait for a desk that is asked every 2 s, and the workers stop.
struct Stopped {
    owner: Arc<Desk>,
    flow: Flow,
    caller: Principal,
    runs: Vec<Uuid>,
    margin: StdDuration,
    _dir: tempfile::TempDir,
}

impl Stopped {
    async fn begin(margin: u64, available: i64) -> Self {
        let owner = Arc::new(Desk::default());
        owner.available_seconds.store(available, Ordering::SeqCst);
        let (flow, caller, _dir) = desk(owner.clone(), 2).await;
        let margin = StdDuration::from_secs(margin);
        let engine = Engine::start(flow.clone(), margin).await.unwrap();
        let mut runs = vec![];
        for key in RUNS {
            runs.push(admit(&flow, &caller, key, "clear").await);
        }
        for run in &runs {
            reach(&flow, &engine, &caller, *run, &["waiting"], 30).await;
        }
        engine.stop().await.unwrap();
        Self {
            owner,
            flow,
            caller,
            runs,
            margin,
            _dir,
        }
    }

    /// For how many runs the desk could still find a lost receipt.
    async fn open_windows(&self) -> i64 {
        self.flow
            .db
            .protected_session()
            .await
            .unwrap()
            .query_one(
                "SELECT count(*) FROM flow_effects
                 WHERE phase='accepted'
                 AND (acceptance->>'availableUntil')::timestamptz>clock_timestamp()",
                &[],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// Start again after `pause` seconds and wait until every run went on.
    /// The desk is asked exactly once for each run, and nothing is sent.
    async fn start_again(&self, pause: u64) -> Engine {
        sleep(StdDuration::from_secs(pause)).await;
        let before = self.lookups();
        let engine = Engine::start(self.flow.clone(), self.margin).await.unwrap();
        for (run, before) in self.runs.iter().zip(before) {
            let any = ["blocked", "completed"];
            let s = reach(&self.flow, &engine, &self.caller, *run, &any, 30).await;
            assert!(went_on(&s), "{s:?}");
            assert_eq!(self.lookups_of(*run), before + 1);
            assert_eq!(self.owner.sends(*run), 1, "asked twice");
        }
        engine
    }

    fn lookups_of(&self, run: Uuid) -> usize {
        let modes = self.owner.modes(run);
        modes.iter().filter(|m| **m == Mode::Lookup).count()
    }

    fn lookups(&self) -> Vec<usize> {
        self.runs.iter().map(|run| self.lookups_of(*run)).collect()
    }
}

/// The desk answers during the stop, and every run goes on by itself.
async fn answered_during_a_stop(margin: u64, pause: u64, available: i64) {
    let stopped = Stopped::begin(margin, available).await;
    stopped.owner.answered.store(true, Ordering::SeqCst);
    assert_eq!(stopped.open_windows().await, 3, "the answer came too late");
    let engine = stopped.start_again(pause).await;
    engine.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_runs_go_on_after_a_stop_longer_than_permitted() {
    answered_during_a_stop(5, 10, 7200).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_runs_go_on_after_a_permitted_stop() {
    answered_during_a_stop(60, 10, 7200).await;
}

/// The answer was given before the stop, and the time in which the desk could
/// find a lost receipt ends during it. Nobody has to release the run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_given_before_its_window_ended_in_a_permitted_stop_is_found() {
    answered_during_a_stop(60, 20, 15).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_given_before_its_window_ended_in_a_longer_stop_is_found() {
    answered_during_a_stop(5, 20, 15).await;
}

/// The desk has no answer when the workers start again, and it could no longer
/// find a lost receipt. Every run goes on asking, and the answer that comes
/// later counts without a person.
async fn answered_after_a_stop(margin: u64) {
    let stopped = Stopped::begin(margin, 15).await;
    sleep(StdDuration::from_secs(20)).await;
    assert_eq!(stopped.open_windows().await, 0);
    let before = stopped.lookups();
    let (flow, caller) = (&stopped.flow, &stopped.caller);
    let engine = Engine::start(flow.clone(), stopped.margin).await.unwrap();
    let began = Instant::now();
    let asked_twice = || {
        let mut runs = stopped.lookups().into_iter().zip(&before);
        runs.all(|(now, before)| now >= before + 2)
    };
    while !asked_twice() {
        assert!(began.elapsed() < StdDuration::from_secs(30));
        engine.sweep().await.unwrap();
        sleep(StdDuration::from_millis(100)).await;
    }
    for run in &stopped.runs {
        let s = reach(flow, &engine, caller, *run, &["waiting", "blocked"], 5).await;
        assert_eq!(s.state, "waiting", "{s:?}");
        assert!(!went_on(&s), "went on without an answer");
    }
    stopped.owner.answered.store(true, Ordering::SeqCst);
    for run in &stopped.runs {
        let s = reach(flow, &engine, caller, *run, &["completed", "blocked"], 30).await;
        assert!(went_on(&s), "{s:?}");
        let modes = stopped.owner.modes(*run);
        assert_eq!(modes[0], Mode::Dispatch);
        assert!(modes[1..].iter().all(|mode| *mode == Mode::Lookup));
    }
    engine.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_question_is_asked_again_after_a_permitted_stop() {
    answered_after_a_stop(60).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_question_is_asked_again_after_a_longer_stop() {
    answered_after_a_stop(5).await;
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

/// A late lookup asks by the same key while the desk still keeps the receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_send_is_looked_up_after_a_longer_stop() {
    stop_after_an_unknown_send(5).await.found_again().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_send_is_looked_up_after_a_permitted_stop() {
    stop_after_an_unknown_send(60).await.found_again().await;
}

/// Move the first handover and the send window back together so the desk's
/// two hours for keeping the receipt have ended.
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
                "UPDATE flow_effects SET first_handed_at=first_handed_at-interval '2 hours',
                 recovery_until=recovery_until-interval '2 hours',next_check=clock_timestamp()
                 WHERE run_id=$1 AND phase='unknown' AND first_handed_at IS NOT NULL AND leased_until IS NULL",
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
    let (s, sent, _) = lost.watch_until(deadline).await;
    assert_eq!(sent, 1);
    assert_eq!(s.state, "blocked", "{s:?}");
    assert_eq!(s.reason.as_deref(), Some("recovery-expired"));
    assert_eq!(s.next_action.as_deref(), Some("operator-reconcile"));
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
