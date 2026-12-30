// SPDX-License-Identifier: Apache-2.0
//! An owner that gives no answer to the check before a call. Each test
//! requires its own empty disposable PostgreSQL ledger.
use super::not_dispatched::{attempts, known, write_once};
use super::scripted::{disposition, work, Scripted};
use super::*;
use std::time::Instant;
use uuid::Uuid;

const WRITE: &str = "question";

fn accepted(seconds: i64) -> Option<Observation> {
    let now = Utc::now();
    Some(Observation::Accepted(Acceptance {
        binding: json!({"id":"task"}),
        created_at: now,
        due_at: None,
        available_until: now + Duration::seconds(seconds),
    }))
}

fn answered() -> Option<Observation> {
    Some(Observation::Confirmed {
        output: json!({"status":"known"}),
        evidence: json!({"kept":true}),
        completed_at: Some(Utc::now() + Duration::seconds(1)),
    })
}

fn register(answers: impl IntoIterator<Item = Option<Observation>>) -> Arc<Scripted> {
    Scripted::prepared(Some(json!({"command":"frozen"})), answers)
}

/// Take turns until the owner was called this many times.
async fn until_called(flow: &Flow, run: Uuid, owner: &Scripted, calls: usize) -> i64 {
    for at in 1..60 {
        if owner.modes().len() == calls {
            return at;
        }
        if let Turn::Wait(ms) = step(flow, run, at, false).await {
            tokio::time::sleep(std::time::Duration::from_millis(ms.min(2000) + 20)).await;
        }
    }
    panic!("the owner was not called {calls} times")
}

#[tokio::test]
async fn a_change_waits_for_a_register_that_is_away() {
    let owner = register([known()]);
    owner.absent(WRITE, 3);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let started = Instant::now();
    assert!(matches!(step(&flow, run, 1, false).await, Turn::Continue));
    assert!(matches!(step(&flow, run, 2, false).await, Turn::Continue));
    assert!(matches!(step(&flow, run, 3, false).await, Turn::Wait(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "waiting");
    assert_eq!(status.reason.as_deref(), Some("owner-unavailable"));
    assert_eq!(status.next_action.as_deref(), Some("await-owner"));
    assert!(status.check_expected_at.is_some());
    assert!(owner.modes().is_empty());
    let mut at = 4;
    work(&flow, run, &mut at).await;
    // Three waits of the usual delay, and no tight loop.
    assert!(started.elapsed() >= std::time::Duration::from_secs(2));
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(attempts(&flow, run).await, 1);
    assert_eq!(disposition(&flow, run).await, "committed");
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.reason, None);
}

#[tokio::test]
async fn one_command_renews_a_send_that_outlasted_its_recovery_time() {
    let owner = register([known()]);
    owner.absent(WRITE, usize::MAX);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 3).await;
    let mut at = 1;
    work(&flow, run, &mut at).await;
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "blocked");
    assert_eq!(status.reason.as_deref(), Some("owner-unavailable"));
    assert_eq!(status.next_action.as_deref(), Some("operator-reconcile"));
    // The recovery time is over for certain.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    owner.absent(WRITE, 0);
    command(&flow, &caller, run, Action::Reconcile).await;
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(attempts(&flow, run).await, 1);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_question_keeps_its_own_time_while_the_office_is_away() {
    // The office is away for longer than the question had for its creation.
    let owner = Scripted::new([accepted(7200), answered()]);
    let (flow, _, run, _dir) = write_once(owner.clone(), Kind::Review, 2).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    owner.absent(WRITE, 4);
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    assert_eq!(disposition(&flow, run).await, "committed");
    assert!(flow.db.inspect().await.unwrap().blocked.is_empty());
}

#[tokio::test]
async fn an_absent_office_cannot_extend_the_time_of_a_question() {
    let owner = Scripted::new([accepted(4), answered()]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Review, 60).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    owner.absent(WRITE, usize::MAX);
    work(&flow, run, &mut at).await;
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "blocked");
    assert_eq!(status.reason.as_deref(), Some("recovery-expired"));
    // One command still finds an answer that was given in time.
    owner.absent(WRITE, 0);
    command(&flow, &caller, run, Action::Reconcile).await;
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_stopped_run_asks_an_absent_owner_again_without_spinning() {
    let owner = register([Some(Observation::Unknown), known()]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    owner.absent(WRITE, 2);
    command(&flow, &caller, run, Action::Cancel).await;
    let started = Instant::now();
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert!(started.elapsed() >= std::time::Duration::from_secs(1));
    assert!(at < 20, "{at} turns");
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    assert_eq!(flow.status(&caller, run).await.unwrap().state, "cancelled");
}

#[tokio::test]
async fn a_branch_goes_on_while_the_owner_of_another_is_away() {
    let owner = Scripted::new([known(), known()]);
    owner.absent("a", 2);
    let (flow, caller, _dir) = customer_fixture(
        owner.clone(),
        false,
        fair_lookup::parallel(false, &["a", "b"]),
    )
    .await;
    let run = flow
        .admit(&caller, "accept", "root", json!({"finding":"clear"}), None)
        .await
        .unwrap()
        .run;
    let mut at = until_called(&flow, run, &owner, 1).await;
    let db = flow.db.protected_session().await.unwrap();
    let done: String = db
        .query_one(
            "SELECT request #>> '{protected,step}' FROM flow_effects
             WHERE run_id=$1 AND disposition='committed'",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(done, "b");
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch; 2]);
    assert!(flow.db.inspect().await.unwrap().blocked.is_empty());
}

#[tokio::test]
async fn nothing_leaves_without_its_audit_entry() {
    let owner = register([]);
    let (flow, caller, run, dir) = write_once(owner.clone(), Kind::Exclusive, 4).await;
    let journal = dir.path().join("journal");
    std::fs::rename(&journal, dir.path().join("moved")).unwrap();
    let mut at = 1;
    let mut waited = false;
    loop {
        let turn = step(&flow, run, at, false).await;
        at += 1;
        let status = flow.status(&caller, run).await.unwrap();
        if status.state == "blocked" {
            assert_eq!(status.reason.as_deref(), Some("audit-unavailable"));
            break;
        }
        if let Turn::Wait(ms) = turn {
            assert_eq!(status.reason.as_deref(), Some("audit-unavailable"));
            waited = true;
            tokio::time::sleep(std::time::Duration::from_millis(ms.min(2000) + 20)).await;
        }
    }
    assert!(waited);
    assert!(owner.modes().is_empty());
}
