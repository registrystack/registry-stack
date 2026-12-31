// SPDX-License-Identifier: Apache-2.0
//! An owner that gives no answer to the check before a call. Each test
//! requires its own empty disposable PostgreSQL ledger.
use super::not_dispatched::{attempts, goes_on, known, timed_review, write_once};
use super::scripted::{disposition, work, Scripted};
use super::*;
use std::time::Instant;
use uuid::Uuid;

mod review_rounds;

const WRITE: &str = "question";

pub(super) fn accepted(seconds: i64) -> Option<Observation> {
    let now = Utc::now();
    Some(Observation::Accepted(Acceptance {
        binding: json!({"id":"task"}),
        created_at: now,
        due_at: None,
        available_until: now + Duration::seconds(seconds),
    }))
}

pub(super) fn answered() -> Option<Observation> {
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
pub(super) async fn until_called(flow: &Flow, run: Uuid, owner: &Scripted, calls: usize) -> i64 {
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

/// The office has not answered, nothing holds the run, and nobody has to act.
async fn waits_for_the_office(flow: &Flow, caller: &Principal, run: Uuid) {
    let status = flow.status(caller, run).await.unwrap();
    assert_eq!(
        (
            status.state.as_str(),
            status.reason.as_deref(),
            status.waiting_for.as_deref()
        ),
        ("waiting", None, Some("office"))
    );
}

/// Take turns until the run has nothing to do for now.
async fn until_waiting(flow: &Flow, run: Uuid, at: &mut i64) {
    for _ in 0..20 {
        *at += 1;
        if let Turn::Wait(_) = step(flow, run, *at - 1, false).await {
            return;
        }
    }
    panic!("the run never waits")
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
async fn a_change_waits_for_a_token_and_is_then_sent_once() {
    let owner = register([known()]);
    *owner.signed_out.lock().unwrap() = true;
    owner.absent(WRITE, usize::MAX);
    // The sign-in service is away for longer than the recovery time.
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 2).await;
    let mut at = 1;
    let started = Instant::now();
    while started.elapsed() < std::time::Duration::from_secs(4) {
        until_waiting(&flow, run, &mut at).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "waiting");
    assert_eq!(status.reason.as_deref(), Some("token-unavailable"));
    assert_eq!(status.next_action.as_deref(), Some("await-owner"));
    let db = flow.db.protected_session().await.unwrap();
    let untouched: bool = db
        .query_one(
            "SELECT attempts=0 AND first_handed_at IS NULL FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert!(untouched);
    assert!(owner.modes().is_empty());
    assert_eq!(owner.preparations(), 0);
    owner.absent(WRITE, 0);
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(attempts(&flow, run).await, 1);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_change_waits_for_an_owner_that_does_not_fit_and_then_goes_once() {
    let owner = register([known()]);
    owner.unfit(&[Mode::Dispatch]);
    // The owner does not fit for longer than the recovery time.
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 2).await;
    let mut at = 1;
    let started = Instant::now();
    while started.elapsed() < std::time::Duration::from_secs(4) {
        until_waiting(&flow, run, &mut at).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "waiting");
    assert_eq!(status.reason.as_deref(), Some("owner-incompatible"));
    assert_eq!(status.next_action.as_deref(), Some("await-owner"));
    let viewer = Principal {
        subject: "synthetic-supervisor".into(),
        role: "operator".into(),
        permissions: vec![Permission::ReadAll],
    };
    let status = flow.status(&viewer, run).await.unwrap();
    let unanswered = status.occurrences.unwrap().unanswered;
    assert_eq!(unanswered.keys().collect::<Vec<_>>(), ["office"]);
    assert!(owner.modes().is_empty());
    assert_eq!(owner.preparations(), 0);
    assert_eq!(attempts(&flow, run).await, 0);
    // It fits again, and nobody reconciles.
    owner.unfit(&[]);
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(attempts(&flow, run).await, 1);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_change_that_waits_for_an_owner_that_does_not_fit_can_be_cancelled() {
    // No answer is scripted, so any call that leaves fails the test.
    let owner = register([]);
    owner.unfit(&[Mode::Dispatch, Mode::Lookup, Mode::Close]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let mut at = 1;
    until_waiting(&flow, run, &mut at).await;
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(flow.status(&caller, run).await.unwrap().state, "cancelled");
    assert!(owner.modes().is_empty());
}

#[tokio::test]
async fn an_open_question_is_read_while_nothing_new_may_go_to_its_office() {
    let owner = Scripted::new([accepted(7200), answered()]);
    let (flow, _, run, _dir) = write_once(owner.clone(), Kind::Review, 60).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    owner.unfit(&[Mode::Dispatch]);
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_sent_change_waits_until_its_owner_may_be_asked() {
    let owner = register([Some(Observation::Unknown), known()]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    *owner.address.lock().unwrap() = "second";
    owner.unfit(&[Mode::Dispatch, Mode::Lookup, Mode::Close]);
    let started = Instant::now();
    while started.elapsed() < std::time::Duration::from_secs(3) {
        until_waiting(&flow, run, &mut at).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "waiting");
    assert_eq!(status.reason.as_deref(), Some("owner-incompatible"));
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    owner.unfit(&[]);
    work(&flow, run, &mut at).await;
    // Asked once, sent once, and it still names where it was sent.
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    assert_eq!(owner.routes(), ["first"]);
    assert_eq!(attempts(&flow, run).await, 1);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_stopped_change_is_closed_once_its_owner_may_be_asked() {
    let closed = Some(Observation::Closed {
        evidence: json!({"prevented":true}),
    });
    let owner = register([Some(Observation::Unknown), closed]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    owner.unfit(&[Mode::Dispatch, Mode::Lookup, Mode::Close]);
    command(&flow, &caller, run, Action::Cancel).await;
    until_waiting(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_ne!(flow.status(&caller, run).await.unwrap().state, "cancelled");
    owner.unfit(&[]);
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    let db = flow.db.protected_session().await.unwrap();
    let row = db
        .query_one(
            "SELECT phase,disposition,evidence,operation_key FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, &str>("phase"), "closed");
    assert_eq!(row.get::<_, &str>("disposition"), "prevented");
    assert_eq!(
        row.get::<_, Value>("evidence"),
        json!({"prevented":true,"key":row.get::<_, &str>("operation_key")})
    );
}

#[tokio::test]
async fn a_request_that_never_left_goes_to_the_present_address() {
    let owner = register([Some(Observation::NotDispatched), known()]);
    let (flow, _, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    *owner.address.lock().unwrap() = "second";
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch; 2]);
    assert_eq!(owner.routes(), ["first", "second"]);
    assert_eq!(owner.preparations(), 1);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_request_prepared_again_drops_its_first_route() {
    // Another account signs in before anything left.
    let owner = register([Some(Observation::OtherAccount), known()]);
    let (flow, _, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    let db = flow.db.protected_session().await.unwrap();
    let dropped: bool = db
        .query_one(
            "SELECT request #> '{protected,route}' IS NULL FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert!(dropped);
    *owner.address.lock().unwrap() = "second";
    work(&flow, run, &mut at).await;
    assert_eq!(owner.routes(), ["first", "second"]);
    assert_eq!(owner.preparations(), 2);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_caller_cannot_choose_the_route_of_a_request() {
    let owner = register([]);
    let (flow, caller, _, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let input = json!({"finding":"clear","record":"fixture:record-2","route":"elsewhere"});
    let refused = flow.admit(&caller, "accept", "second", input, None).await;
    assert!(matches!(refused, Err(Error::Invalid)));
}

#[tokio::test]
async fn many_runs_outlast_a_long_absence_and_nobody_releases_them() {
    const RUNS: usize = 12;
    let owner = register((0..RUNS).map(|_| known()));
    owner.absent(WRITE, usize::MAX);
    let (flow, caller, first, _dir) = write_once(owner.clone(), Kind::Exclusive, 2).await;
    let mut runs = vec![(first, 1)];
    for n in 2..=RUNS {
        let input = json!({"finding":"clear","record":format!("fixture:record-{n}")});
        let run = flow
            .admit(&caller, "accept", &format!("root-{n}"), input, None)
            .await
            .unwrap()
            .run;
        runs.push((run, 1));
    }
    // The register stays away for more than twice the recovery time.
    let started = Instant::now();
    while started.elapsed() < std::time::Duration::from_secs(5) {
        for (run, at) in &mut runs {
            until_waiting(&flow, *run, at).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(owner.modes().is_empty());
    let viewer = Principal {
        subject: "synthetic-supervisor".into(),
        role: "operator".into(),
        permissions: vec![Permission::ReadAll],
    };
    for (run, at) in &mut runs {
        until_waiting(&flow, *run, at).await;
        let status = flow.status(&viewer, *run).await.unwrap();
        assert_eq!(status.state, "waiting");
        assert_eq!(status.reason.as_deref(), Some("owner-unavailable"));
        // The connection as the project calls it, and since when.
        let unanswered = status.occurrences.unwrap().unanswered;
        assert_eq!(unanswered.keys().collect::<Vec<_>>(), ["office"]);
        assert!(Utc::now() - unanswered["office"] >= Duration::seconds(3));
    }
    let status = flow.status(&caller, first).await.unwrap();
    assert!(status.occurrences.is_none());
    owner.absent(WRITE, 0);
    // Take turns with every run, because a turn that comes much too late
    // counts as an interrupted execution. The pause has grown with the absence.
    let returned = Instant::now();
    loop {
        let mut open = 0;
        for (run, at) in &mut runs {
            if attempts(&flow, *run).await == 0 {
                until_waiting(&flow, *run, at).await;
                open += 1;
            }
        }
        if open == 0 {
            break;
        }
        assert!(
            returned.elapsed() < std::time::Duration::from_secs(60),
            "{open} of {RUNS} runs still wait for the register that is back"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    for (run, _) in &runs {
        assert_eq!(attempts(&flow, *run).await, 1);
        assert_eq!(disposition(&flow, *run).await, "committed");
    }
    assert_eq!(owner.modes(), [Mode::Dispatch; RUNS]);
}

#[tokio::test]
async fn the_recovery_time_begins_when_something_may_have_left() {
    let owner = register([Some(Observation::Unknown)]);
    owner.absent(WRITE, 2);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 2).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    owner.absent(WRITE, usize::MAX);
    // The send window ends while the owner is away. Only lookups remain.
    work(&flow, run, &mut at).await;
    assert_eq!(flow.status(&caller, run).await.unwrap().state, "waiting");
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    let db = flow.db.protected_session().await.unwrap();
    assert_eq!(
        db.execute(
            "UPDATE flow_effects SET first_handed_at=first_handed_at-interval '2 hours',
         recovery_until=recovery_until-interval '2 hours',next_check=clock_timestamp()
         WHERE run_id=$1 AND next_check>clock_timestamp() AND recovery_until<clock_timestamp()",
            &[&run],
        )
        .await
        .unwrap(),
        1
    );
    // The owner no longer promises a receipt. A person decides.
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "blocked");
    assert_eq!(status.reason.as_deref(), Some("recovery-expired"));
    assert_eq!(status.next_action.as_deref(), Some("operator-reconcile"));
    let counted: bool = db
        .query_one(
            "SELECT recovery_until-first_handed_at BETWEEN interval '1.5 seconds'
                AND interval '2.5 seconds' FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert!(counted);
}

#[tokio::test]
async fn an_operator_can_cancel_while_flow_looks_for_a_receipt() {
    let owner = register([Some(Observation::Unknown), known()]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 2).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    let away = Utc::now().timestamp();
    owner.absent(WRITE, usize::MAX);
    // The two seconds for sending have passed. The next lookup is minutes away.
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    let operator = super::holds::operator();
    let status = flow.status(&operator, run).await.unwrap();
    assert_eq!(status.state, "waiting");
    assert_eq!(status.reason.as_deref(), Some("owner-unavailable"));
    let next = status.check_expected_at.unwrap();
    assert!(next > Utc::now() + Duration::minutes(1));
    let unanswered = status.occurrences.unwrap().unanswered;
    assert_eq!(unanswered.keys().collect::<Vec<_>>(), ["office"]);
    assert!((away..=Utc::now().timestamp()).contains(&unanswered["office"].timestamp()));
    assert!(flow
        .status(&caller, run)
        .await
        .unwrap()
        .occurrences
        .is_none());
    assert_eq!(owner.modes(), [Mode::Dispatch]);

    command(&flow, &operator, run, Action::Cancel).await;
    owner.absent(WRITE, 0);
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert!(Utc::now() < next);
    assert_eq!(
        flow.status(&operator, run).await.unwrap().state,
        "cancelled"
    );
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
}

#[tokio::test]
async fn an_answer_given_while_the_host_was_stopped_is_still_found() {
    let owner = Scripted::new([]);
    let (flow, _, run, _dir) = write_once(owner.clone(), Kind::Review, 2).await;
    owner.then([accepted(2), answered()]);
    let mut at = until_called(&flow, run, &owner, 1).await;
    // Nobody works on the run until all of its time is over.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    assert_eq!(disposition(&flow, run).await, "committed");
    assert!(flow.db.inspect().await.unwrap().blocked.is_empty());
}

#[tokio::test]
async fn accepted_work_is_asked_about_until_its_answer_comes() {
    let owner = Scripted::new([]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Review, 2).await;
    owner.then([
        accepted(2),
        Some(Observation::Pending),
        Some(Observation::Pending),
        answered(),
    ]);
    let mut at = until_called(&flow, run, &owner, 1).await;
    // A lost receipt could no longer be found. The review is still open.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    until_waiting(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    waits_for_the_office(&flow, &caller, run).await;
    work(&flow, run, &mut at).await;
    goes_on(&flow, &caller, run).await;
    let mut asked = vec![Mode::Dispatch];
    asked.extend([Mode::Lookup; 3]);
    assert_eq!(owner.modes(), asked);
}

/// The office has 60 days for its answer, and it keeps receipts for less.
#[tokio::test]
async fn an_office_can_have_more_time_than_it_keeps_receipts() {
    let owner = Scripted::new([]);
    let (flow, caller, run, _dir) = timed_review(owner.clone(), 60).await;
    let now = Utc::now();
    let receipt = Acceptance {
        binding: json!({"id":"task"}),
        created_at: now,
        due_at: Some(now + Duration::days(60)),
        available_until: now + Duration::seconds(5),
    };
    owner.then([
        Some(Observation::Accepted(receipt)),
        Some(Observation::Pending),
        answered(),
    ]);
    let mut at = until_called(&flow, run, &owner, 1).await;
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    until_waiting(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    waits_for_the_office(&flow, &caller, run).await;
    work(&flow, run, &mut at).await;
    goes_on(&flow, &caller, run).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
}

#[tokio::test]
async fn a_review_whose_receipt_is_found_late_still_waits_for_its_answer() {
    let owner = Scripted::new([]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Review, 2).await;
    owner.then([
        Some(Observation::Unknown),
        accepted(3600),
        Some(Observation::Pending),
        Some(Observation::Pending),
        answered(),
    ]);
    let mut at = until_called(&flow, run, &owner, 1).await;
    // The sends are over before anybody finds the receipt.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    work(&flow, run, &mut at).await;
    goes_on(&flow, &caller, run).await;
    let mut asked = vec![Mode::Dispatch];
    asked.extend([Mode::Lookup; 4]);
    assert_eq!(owner.modes(), asked);
}

#[tokio::test]
async fn a_wake_after_an_absence_advances_the_accepted_question() {
    let owner = Scripted::new([accepted(7200), answered()]);
    let (flow, mut caller, run, _dir) = write_once(owner.clone(), Kind::Review, 60).await;
    caller.permissions.push(Permission::Wake);
    let mut at = until_called(&flow, run, &owner, 1).await;
    let db = flow.db.protected_session().await.unwrap();
    assert_eq!(
        db.execute(
            "UPDATE flow_effects SET reason='repeating:owner-unavailable:1',
        next_check=clock_timestamp()+interval '5 minutes'
        WHERE run_id=$1 AND phase='accepted'",
            &[&run],
        )
        .await
        .unwrap(),
        1
    );
    flow.wake(&caller, run, "office-returned").await.unwrap();
    assert!(db
        .query_one(
            "SELECT next_check<=clock_timestamp() FROM flow_effects WHERE run_id=$1",
            &[&run]
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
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
async fn a_question_outlasts_an_absence_of_its_office() {
    let owner = Scripted::new([]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Review, 60).await;
    owner.then([accepted(2), answered()]);
    let mut at = until_called(&flow, run, &owner, 1).await;
    owner.absent(WRITE, usize::MAX);
    // The office is away until a lost receipt could no longer be found.
    let away = Instant::now();
    while away.elapsed() < std::time::Duration::from_secs(4) {
        until_waiting(&flow, run, &mut at).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "waiting");
    assert_eq!(status.reason.as_deref(), Some("owner-unavailable"));
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    // It is back, and nobody gives a command.
    owner.absent(WRITE, 0);
    work(&flow, run, &mut at).await;
    goes_on(&flow, &caller, run).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
}

#[tokio::test]
async fn a_stopped_question_that_may_have_been_taken_asks_its_office() {
    let closed = Some(Observation::Closed {
        evidence: json!({"request":"task"}),
    });
    let owner = Scripted::new([Some(Observation::Unknown), closed]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Review, 60).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "closed");
}

/// Forty days after the question left, a person cancels the run. For a while the
/// office may not even be asked, if `refused`. Then it gives these answers.
async fn cancelled_after_weeks(refused: bool, answers: Vec<Option<Observation>>) {
    let owner = Scripted::new([]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Review, 60).await;
    let mut asked = vec![Mode::Dispatch];
    asked.extend(vec![Mode::Close; answers.len()]);
    owner.then([accepted(7200)].into_iter().chain(answers));
    let mut at = until_called(&flow, run, &owner, 1).await;
    let db = flow.db.protected_session().await.unwrap();
    let moved = db
        .execute(
            "UPDATE flow_effects SET first_handed_at=first_handed_at-interval '40 days'
             WHERE run_id=$1 AND phase='accepted'",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(moved, 1);
    command(&flow, &caller, run, Action::Cancel).await;
    if refused {
        owner.unfit(&[Mode::Close]);
        let began = Instant::now();
        while began.elapsed() < std::time::Duration::from_secs(3) {
            until_waiting(&flow, run, &mut at).await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let status = flow.status(&caller, run).await.unwrap();
        assert_eq!(status.state, "waiting", "{:?}", status.reason);
        assert_eq!(owner.modes(), [Mode::Dispatch]);
        owner.unfit(&[]);
    }
    let turn = work(&flow, run, &mut at).await;
    let status = flow.status(&caller, run).await.unwrap();
    assert!(matches!(turn, Turn::Done(_)), "{:?}", status.reason);
    assert_eq!(status.state, "cancelled");
    assert_eq!(owner.modes(), asked);
    assert_eq!(disposition(&flow, run).await, "closed");
}

/// The office ended the task of its officer.
fn ended_by_the_office() -> Option<Observation> {
    Some(Observation::Closed {
        evidence: json!({"request":"task"}),
    })
}

#[tokio::test]
async fn a_cancel_after_weeks_waits_until_the_office_may_be_asked() {
    cancelled_after_weeks(true, vec![ended_by_the_office()]).await;
}

#[tokio::test]
async fn a_cancel_after_weeks_repeats_a_close_without_an_answer() {
    let answers = vec![Some(Observation::Unknown), ended_by_the_office()];
    cancelled_after_weeks(false, answers).await;
}

#[tokio::test]
async fn a_stopped_run_asks_an_absent_owner_again_without_spinning() {
    let owner = register([
        Some(Observation::Unknown),
        Some(Observation::Unknown),
        Some(Observation::Unknown),
        known(),
    ]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    command(&flow, &caller, run, Action::Cancel).await;
    let started = Instant::now();
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert!(started.elapsed() >= std::time::Duration::from_secs(1));
    assert!(at < 20, "{at} turns");
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Close, Mode::Close, Mode::Close]
    );
    assert_eq!(flow.status(&caller, run).await.unwrap().state, "cancelled");
}

/// Put the end of the run into the past, as if it had waited until then.
async fn pass_the_deadline(flow: &Flow, run: Uuid) {
    let db = flow.db.protected_session().await.unwrap();
    let mut state: Value = db
        .query_one("SELECT state FROM flow_execution WHERE run_id=$1", &[&run])
        .await
        .unwrap()
        .get(0);
    let past = (Utc::now() - Duration::seconds(1)).timestamp_millis();
    state["deadline"] = json!(past);
    let deadline = chrono::DateTime::from_timestamp_millis(past).unwrap();
    db.execute(
        "UPDATE flow_execution SET state=$2,state_digest=$3,deadline=$4 WHERE run_id=$1",
        &[&run, &state, &digest(&state).unwrap(), &deadline],
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a_call_that_never_left_stays_here_after_its_run_ends() {
    // No answer is scripted, so any call that leaves fails the test.
    let owner = register([]);
    owner.absent(WRITE, usize::MAX);
    let (flow, caller, first, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let mut runs = vec![(first, 1)];
    for n in 2..=4 {
        let input = json!({"finding":"clear","record":format!("fixture:record-{n}")});
        let run = flow
            .admit(&caller, "accept", &format!("root-{n}"), input, None)
            .await
            .unwrap()
            .run;
        runs.push((run, 1));
    }
    for (run, at) in &mut runs {
        until_waiting(&flow, *run, at).await;
    }
    // Every repeat is due and the register is back when the runs end.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    command(&flow, &caller, runs[0].0, Action::Cancel).await;
    command(&flow, &caller, runs[1].0, Action::Withdraw).await;
    let (due, at) = &mut runs[2];
    let mut db = flow.db.protected_session().await.unwrap();
    let tx = db.transaction().await.unwrap();
    crate::worker::quiet(&tx, *due, false).await.unwrap();
    tx.commit().await.unwrap();
    pass_the_deadline(&flow, *due).await;
    step(&flow, *due, *at, false).await;
    *at += 1;
    // The deadline changes what the person decides. The quiet range ends.
    assert!(db
        .query_one(
            "SELECT stopping='cancel' AND revision>quiet_to FROM flow_runs WHERE run_id=$1",
            &[&*due],
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
    owner.absent(WRITE, 0);
    for (run, at) in &mut runs[..3] {
        assert!(matches!(work(&flow, *run, at).await, Turn::Done(_)));
    }
    // The last run is stopped while the register answers its check.
    *owner.pause.lock().unwrap() = true;
    let (run, at) = &mut runs[3];
    let stop = async {
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            owner.checking.notified(),
        )
        .await
        .unwrap();
        command(&flow, &caller, *run, Action::Cancel).await;
        owner.go.notify_one();
    };
    let (turn, ()) = tokio::join!(work(&flow, *run, at), stop);
    assert!(matches!(turn, Turn::Done(_)));
    for (run, _) in &runs {
        assert_eq!(flow.status(&caller, *run).await.unwrap().state, "cancelled");
        assert_eq!(attempts(&flow, *run).await, 0);
    }
    assert!(owner.modes().is_empty());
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
    let owner = register([known()]);
    let (flow, _, run, dir) = write_once(owner.clone(), Kind::Exclusive, 2).await;
    std::fs::rename(dir.path().join("journal"), dir.path().join("moved")).unwrap();
    let started = Instant::now();
    let mut at = 1;
    while started.elapsed() < std::time::Duration::from_secs(4) {
        until_waiting(&flow, run, &mut at).await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    until_waiting(&flow, run, &mut at).await;
    assert!(owner.modes().is_empty());
    // Without the journal nobody can ask for the status either.
    let session = flow.db.protected_session().await.unwrap();
    let row = session
        .query_one(
            "SELECT state,reason FROM flow_runs WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, &str>(0), "waiting");
    assert_eq!(row.get::<_, &str>(1), "audit-unavailable");
    // The host starts again with a journal that takes entries.
    let (db, plan) = (flow.db.clone(), flow.plans[&flow.active].clone());
    drop(flow);
    let journal = AuditWriter::open(
        AuditDestination::File(FileDestination::new(dir.path().join("journal")).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let keys = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![8; 32]))
        .unwrap()
        .key_hasher();
    let flow = Flow::open(db, "fixture", plan, vec![], owner.clone(), journal, keys)
        .await
        .unwrap();
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "committed");
}
