// SPDX-License-Identifier: Apache-2.0
//! A start after a long pause. Lateness alone never decides about a request.
//! Each test requires its own empty disposable PostgreSQL ledger.
use super::scripted::{disposition, Scripted};
use super::*;
use crate::engine::Engine;
use std::{
    sync::atomic::Ordering,
    time::{Duration as StdDuration, Instant},
};
use uuid::Uuid;

fn accepted() -> Option<Observation> {
    let now = Utc::now();
    Some(Observation::Accepted(Acceptance {
        binding: json!({"id":"task"}),
        created_at: now,
        due_at: None,
        available_until: now + Duration::hours(12),
    }))
}

fn known() -> Option<Observation> {
    Some(Observation::Confirmed {
        output: json!({"status":"known"}),
        evidence: json!({"kept":true}),
        completed_at: Some(Utc::now() + Duration::seconds(1)),
    })
}

/// One question, asked again every `interval` seconds until it is answered.
async fn question(
    owner: Arc<Scripted>,
    kind: Kind,
    interval: u32,
) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    let office = kind == Kind::Review;
    let mut files = recovery::project(office);
    if office {
        let mut export: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
        export["operations"]["check"][0]["recovery"]["reconciliationIntervalSeconds"] =
            json!(interval);
        files.insert(
            recovery::PROVIDER.into(),
            serde_json::to_vec(&export).unwrap(),
        );
    }
    let (flow, caller, dir) = customer_fixture(owner, office, files).await;
    let run = flow
        .admit(&caller, "accept", "root", json!({"finding":"clear"}), None)
        .await
        .unwrap()
        .run;
    (flow, caller, run, dir)
}

async fn until_wait(flow: &Flow, run: Uuid, at: &mut i64) -> u64 {
    loop {
        let turn = step(flow, run, *at, false).await;
        *at += 1;
        match turn {
            Turn::Continue => {}
            Turn::Wait(ms) => return ms,
            _ => panic!("the run must wait"),
        }
    }
}

/// Every appointment passes while no worker runs. The margin is 5 seconds.
async fn pause(flow: &Flow, run: Uuid) {
    let db = flow.db.protected_session().await.unwrap();
    for sql in [
        "UPDATE flow_runs SET check_expected_at=clock_timestamp()-interval '50 minutes'
         WHERE run_id=$1 AND wait_revision=revision",
        "UPDATE flow_effects SET next_check=clock_timestamp()-interval '50 minutes'
         WHERE run_id=$1 AND next_check IS NOT NULL",
    ] {
        assert_eq!(db.execute(sql, &[&run]).await.unwrap(), 1);
    }
}

#[tokio::test]
async fn an_accepted_question_is_asked_for_its_answer_after_a_long_pause() {
    let owner = Scripted::new([accepted(), Some(Observation::Pending), known()]);
    let (flow, caller, run, _dir) = question(owner.clone(), Kind::Review, 3600).await;
    let mut at = 1;
    assert!(until_wait(&flow, run, &mut at).await > 3_500_000);
    pause(&flow, run).await;
    // The answer moves the run on to its own appointment in 14 days.
    assert!(until_wait(&flow, run, &mut at).await > 3_600_000);
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
    assert_eq!(disposition(&flow, run).await, "committed");
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(
        (status.state.as_str(), status.waiting_for.as_deref()),
        ("waiting", Some("timer"))
    );
    assert_eq!(flow.late.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_lost_reply_is_looked_up_and_never_sent_again_after_a_long_pause() {
    let owner = Scripted::new([
        Some(Observation::Unknown),
        Some(Observation::Unknown),
        accepted(),
        known(),
    ]);
    let (flow, _, run, _dir) = question(owner.clone(), Kind::Review, 3600).await;
    let mut at = 1;
    until_wait(&flow, run, &mut at).await;
    pause(&flow, run).await;
    // The owner still gives no answer. The run waits and does not go on.
    until_wait(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    pause(&flow, run).await;
    until_wait(&flow, run, &mut at).await;
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Lookup, Mode::Lookup]
    );
    assert_eq!(disposition(&flow, run).await, "committed");
    assert_eq!(flow.late.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn a_read_without_an_answer_is_tried_again_after_a_long_pause() {
    let owner = Scripted::new([Some(Observation::Unknown), known()]);
    let (flow, _, run, _dir) = question(owner.clone(), Kind::Read, 0).await;
    let mut at = 1;
    until_wait(&flow, run, &mut at).await;
    pause(&flow, run).await;
    until_wait(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiting_runs_go_on_when_the_worker_was_away_longer_than_permitted() {
    let owner = Scripted::new([accepted(), Some(Observation::Pending), known()]);
    let (flow, caller, run, _dir) = question(owner.clone(), Kind::Review, 3600).await;
    let db = flow.db.protected_session().await.unwrap();
    // The engine creates the timer shortly after the run has recorded its wait.
    let timer = "SELECT 1 FROM registry_flow_engine.orchestrator_queue
        WHERE instance_id=$1::uuid::text AND visible_at>clock_timestamp()+interval '1 minute'";
    let waits = async |engine: &Engine, asked: usize| {
        let began = Instant::now();
        loop {
            assert_eq!(engine.sweep().await.unwrap().interrupted, 0);
            let status = flow.status(&caller, run).await.unwrap();
            assert_ne!(status.state, "blocked", "{status:?}");
            if status.state == "waiting"
                && owner.modes().len() == asked
                && db.query_opt(timer, &[&run]).await.unwrap().is_some()
            {
                return;
            }
            assert!(began.elapsed() < StdDuration::from_secs(30), "{status:?}");
            tokio::time::sleep(StdDuration::from_millis(50)).await;
        }
    };
    let start = || Engine::start(flow.clone(), StdDuration::from_secs(1200));
    let engine = start().await.unwrap();
    waits(&engine, 2).await;
    engine.stop().await.unwrap();
    pause(&flow, run).await;
    // The timer of the engine is not due, so a hint takes its place.
    let due = "UPDATE registry_flow_engine.orchestrator_queue SET visible_at=clock_timestamp()";
    assert_eq!(db.execute(due, &[]).await.unwrap(), 1);
    let engine = start().await.unwrap();
    waits(&engine, 3).await;
    engine.stop().await.unwrap();
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
    assert_eq!(flow.late.load(Ordering::Relaxed), 1);
}
