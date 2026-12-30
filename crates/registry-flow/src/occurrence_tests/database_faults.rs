// SPDX-License-Identifier: Apache-2.0
//! Database faults while the engine and its activities work. Each test
//! requires its own empty disposable PostgreSQL database and a superuser.
//! The two restart tests also need `FLOW_TEST_RESTART_CONTAINER`, the name of
//! a disposable container that they may restart.
use super::desk::{accepted, admit, desk, reach, went_on, Desk};
use super::*;
use crate::engine::Engine;
use std::{
    sync::atomic::Ordering,
    time::{Duration as StdDuration, Instant},
};
use tokio::time::sleep;

/// The ledger is locked or its sessions are lost while the owner answers.
async fn database_trouble(kind: &str) {
    let owner = Arc::new(Desk::default());
    owner.pause.store(true, Ordering::SeqCst);
    let (flow, caller, _dir) = desk(owner.clone(), 2).await;
    let run = admit(&flow, &caller, "one", "clear").await;
    let engine = Engine::start(flow.clone(), StdDuration::from_secs(120))
        .await
        .unwrap();
    engine.sweep().await.unwrap();
    tokio::time::timeout(StdDuration::from_secs(30), owner.in_flight.notified())
        .await
        .unwrap();
    let url = std::env::var("FLOW_TEST_DATABASE_URL").unwrap();
    let docker = |args: &[&str]| {
        assert!(std::process::Command::new("docker")
            .args(args)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success())
    };
    match kind {
        "none" => owner.release.notify_one(),
        "lock" => {
            let (admin, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(connection);
            admin.batch_execute("BEGIN; LOCK TABLE registry_flow.flow_activity_receipts IN ACCESS EXCLUSIVE MODE").await.unwrap();
            owner.release.notify_one();
            sleep(StdDuration::from_secs(33)).await;
            admin.batch_execute("ROLLBACK").await.unwrap();
        }
        "drop" => {
            let (admin, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(connection);
            admin.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()", &[]).await.unwrap();
            owner.release.notify_one();
        }
        "restart" => {
            let name = std::env::var("FLOW_TEST_RESTART_CONTAINER").unwrap();
            docker(&["stop", "-t", "5", &name]);
            owner.release.notify_one();
            sleep(StdDuration::from_secs(1)).await;
            docker(&["start", &name]);
        }
        _ => unreachable!(),
    }
    sleep(StdDuration::from_secs(12)).await;
    let mut interrupted = 0;
    for _ in 0..40 {
        if let Ok(report) = engine.sweep().await {
            interrupted += report.interrupted;
        }
        if interrupted > 0 {
            break;
        }
        sleep(StdDuration::from_millis(500)).await;
    }
    let s = flow.status(&caller, run).await.unwrap();
    owner.found.store(true, Ordering::SeqCst);
    owner.answered.store(true, Ordering::SeqCst);
    if s.state == "blocked" {
        command(&flow, &caller, run, Action::Reconcile).await;
    }
    // If the answer was not recorded, its request keeps the lease.
    let lease: Option<f64> = flow
        .db
        .protected_session()
        .await
        .unwrap()
        .query_one(
            "SELECT extract(epoch FROM max(leased_until)-clock_timestamp())::float8
             FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    let limit = 90.max(lease.map_or(0, |left| left.max(0.0) as u64 + 30));
    let ends = ["completed", "blocked"];
    let s2 = reach(&flow, &engine, &caller, run, &ends, limit).await;
    engine.stop().await.unwrap();
    assert!(went_on(&s2), "{s2:?}");
    let modes = owner.modes(run);
    let sent = modes.iter().filter(|m| **m == Mode::Dispatch).count();
    assert_eq!(sent, 1, "{modes:?}");
    assert_eq!(
        interrupted, 0,
        "a short database error must not end the execution"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_without_a_database_fault_continues_the_run() {
    database_trouble("none").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_statement_limit_while_recording_does_not_block_the_run() {
    database_trouble("lock").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_sessions_during_an_answer_do_not_block_the_run() {
    database_trouble("drop").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "restarts the disposable container FLOW_TEST_RESTART_CONTAINER"]
async fn a_database_restart_during_an_answer_does_not_block_the_run() {
    database_trouble("restart").await;
}

const CUT: &str = "SELECT count(*) FILTER (WHERE active AND query LIKE '%ack_orchestration_item%'),
    count(*) FILTER (WHERE active AND query LIKE '%flow\\_%' AND query NOT LIKE '%registry_flow_engine%'),
    count(*) FROM (SELECT query, state='active' active, pg_terminate_backend(pid) FROM pg_stat_activity
    WHERE datname=current_database() AND pid<>pg_backend_pid() AND application_name<>'flow-test-admin'
    AND ($1='any' OR $1='idle' AND state='idle' OR state='active' AND query LIKE $2) OFFSET 0) x";

async fn admin() -> Option<tokio_postgres::Client> {
    let url =
        std::env::var("FLOW_TEST_DATABASE_URL").unwrap() + "?application_name=flow-test-admin";
    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .ok()?;
    tokio::spawn(connection);
    Some(client)
}

/// Twenty runs wait for a desk that is asked every second. The database ends
/// sessions, either exactly those at work in `target`, or all of them, or it
/// restarts. Nobody sweeps meanwhile, so only the engine itself is judged.
async fn cut(target: &str, rounds: usize) {
    const RUNS: usize = 20;
    let owner = Arc::new(Desk::default());
    let (flow, caller, _dir) = desk(owner.clone(), 1).await;
    let engine = Engine::start(flow.clone(), StdDuration::from_secs(3600))
        .await
        .unwrap();
    let mut runs = vec![];
    for i in 0..RUNS {
        runs.push(admit(&flow, &caller, &format!("r{i}"), "clear").await);
    }
    accepted(&flow, &engine, RUNS as i64).await;
    let mut db = admin().await.unwrap();
    // A statement that waits in a trigger is easy to hit. Only the slow
    // targets use one, "any" and "restart" meet the engine at full speed.
    let (table, pattern) = match target {
        "commit" => ("registry_flow_engine.history", "%.ack_orchestration_item(%"),
        "handler" => (
            "registry_flow.flow_activity_receipts",
            "%flow_activity_receipts%",
        ),
        _ => ("", ""),
    };
    if !table.is_empty() {
        db.batch_execute(&format!(
            "CREATE FUNCTION public.flow_test_slow() RETURNS trigger LANGUAGE plpgsql AS
             'BEGIN PERFORM pg_sleep(0.2); RETURN NULL; END';
             CREATE TRIGGER flow_test_slow AFTER INSERT ON {table} FOR EACH STATEMENT EXECUTE FUNCTION public.flow_test_slow()"
        ))
        .await
        .unwrap();
    }
    let (mut commits, mut statements, mut sessions, mut done) = (0, 0, 0, 0);
    let began = Instant::now();
    while done < rounds && began.elapsed() < StdDuration::from_secs(240) {
        if target == "restart" {
            let name = std::env::var("FLOW_TEST_RESTART_CONTAINER").unwrap();
            assert!(std::process::Command::new("docker")
                .args(["restart", "-t", "10", &name])
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap()
                .success());
            done += 1;
            sleep(StdDuration::from_millis(8000 + 137 * done as u64)).await;
            continue;
        }
        let row = db.query_one(CUT, &[&target, &pattern]).await.unwrap();
        commits += row.get::<_, i64>(0);
        statements += row.get::<_, i64>(1);
        sessions += row.get::<_, i64>(2);
        if target == "any" || target == "idle" {
            done += 1;
            sleep(StdDuration::from_millis(1000 + 37 * (done as u64 % 13))).await;
        } else {
            // The engine writes "Failed" in a second commit right after a lost
            // one. One cut at a time leaves that second commit alone.
            let hit = sessions as usize > done;
            done = sessions as usize;
            sleep(StdDuration::from_millis(if hit { 1500 } else { 50 })).await;
        }
    }
    if target == "restart" {
        db = loop {
            if let Some(db) = admin().await {
                break db;
            }
            sleep(StdDuration::from_millis(500)).await;
        };
    }
    if !table.is_empty() {
        db.batch_execute(&format!("DROP TRIGGER flow_test_slow ON {table}"))
            .await
            .unwrap();
    }
    // Longer than the engine's own lock on an instance it lost.
    sleep(StdDuration::from_secs(40)).await;
    let ended: i64 = db
        .query_one(
            "SELECT count(*) FROM registry_flow_engine.executions WHERE status='Failed'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let mut interrupted = 0;
    for _ in 0..6 {
        interrupted += engine.sweep().await.map_or(0, |r| r.interrupted);
        sleep(StdDuration::from_millis(500)).await;
    }
    owner.answered.store(true, Ordering::SeqCst);
    let (mut blocked, mut repaired, mut alone) = (0, 0, 0);
    for run in &runs {
        let s = flow.status(&caller, *run).await.unwrap();
        let was = s.state == "blocked";
        if was {
            blocked += 1;
            command(&flow, &caller, *run, Action::Reconcile).await;
        }
        let s = reach(
            &flow,
            &engine,
            &caller,
            *run,
            &["completed", "blocked"],
            180,
        )
        .await;
        if was {
            repaired += usize::from(went_on(&s));
        } else {
            alone += usize::from(went_on(&s));
        }
    }
    let twice = runs
        .iter()
        .filter(|run| {
            owner
                .modes(**run)
                .iter()
                .filter(|m| **m == Mode::Dispatch)
                .count()
                != 1
        })
        .count();
    engine.stop().await.unwrap();
    assert_eq!(twice, 0, "a question was asked again");
    assert_eq!(repaired, blocked, "one reconcile must repair a run");
    assert_eq!(
        (blocked, interrupted, alone),
        (0, 0, RUNS),
        "a run needs an operator after {done} rounds with {sessions} lost sessions, \
         {commits} in a commit and {statements} in an activity. {ended} executions ended."
    );
    match target {
        "commit" => assert!(commits > 0),
        "handler" => assert!(statements > 0),
        _ => {}
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_lost_in_an_engine_commit_block_no_run() {
    cut("commit", 12).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_lost_in_an_activity_statement_block_no_run() {
    cut("handler", 12).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_lost_at_any_moment_block_no_run() {
    cut("any", 60).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "restarts the disposable container FLOW_TEST_RESTART_CONTAINER"]
async fn database_restarts_block_no_run() {
    cut("restart", 12).await;
}
/// Only connections that wait unused in a pool are ended, never a statement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_unused_sessions_block_no_run() {
    cut("idle", 60).await;
}
