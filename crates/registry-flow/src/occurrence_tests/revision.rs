// SPDX-License-Identifier: Apache-2.0
//! A person reads the status, thinks, and then gives an order, while Flow goes
//! on asking the owners. Each test requires its own empty disposable ledger.
use super::absent_owner::{accepted, answered};
use super::delivery::{called, filed, office, prevented};
use super::fair_lookup::parallel;
use super::scripted::{disposition, work, Scripted};
use super::*;
use crate::{worker::quiet, OccurrenceState, OccurrenceStatus, OfficerReport, ReportedDisposition};
use uuid::Uuid;

fn operator() -> Principal {
    Principal {
        subject: "synthetic-supervisor".into(),
        role: "operator".into(),
        permissions: vec![
            Permission::ReadAll,
            Permission::Reconcile,
            Permission::Cancel,
        ],
    }
}

async fn seen(flow: &Flow, run: Uuid) -> i64 {
    flow.status(&operator(), run).await.unwrap().revision
}

async fn only(flow: &Flow, run: Uuid) -> (String, OccurrenceStatus) {
    let status = flow.status(&operator(), run).await.unwrap();
    let mut details = status.occurrences.unwrap().details.into_iter();
    details.next().unwrap()
}

/// An order of somebody who has read this revision.
fn after(revision: i64, action: Action) -> Command {
    Command {
        action,
        command_id: Uuid::new_v4(),
        expected_revision: revision,
        reason_code: "requested".into(),
        report: None,
        send_again: false,
        even_if_changed: false,
    }
}

async fn given_up(flow: &Flow, run: Uuid, revision: i64) -> Command {
    let (occurrence, _) = only(flow, run).await;
    let mut order = after(revision, Action::CloseUnverified);
    order.report = Some(OfficerReport {
        occurrence: occurrence.parse().unwrap(),
        evidence_digest: digest(&json!("report")).unwrap().parse().unwrap(),
        reported_disposition: ReportedDisposition::Unknown,
    });
    order
}

/// The next checks are due now.
async fn due(flow: &Flow, run: Uuid) {
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET next_check=clock_timestamp()
         WHERE run_id=$1 AND next_check IS NOT NULL",
        &[&run],
    )
    .await
    .unwrap();
}

/// The next check is due now, and Flow makes it and waits again.
async fn checked(flow: &Flow, run: Uuid, at: &mut i64, owner: &Scripted) {
    due(flow, run).await;
    let calls = owner.modes().len();
    for _ in 0..10 {
        let turn = step(flow, run, *at, false).await;
        *at += 1;
        if matches!(turn, Turn::Wait(_)) {
            assert_eq!(owner.modes().len(), calls + 1);
            return;
        }
    }
    panic!("the check does not end in a wait")
}

/// Checks of other steps of this run.
async fn others(flow: &Flow, run: Uuid, checks: usize, sent: bool) {
    let mut db = flow.db.protected_session().await.unwrap();
    let tx = db.transaction().await.unwrap();
    for _ in 0..checks {
        quiet(&tx, run, sent).await.unwrap();
    }
    tx.commit().await.unwrap();
}

/// A message whose sending gave no answer, and what its owner says next.
async fn lost(
    flow: &Flow,
    caller: &Principal,
    owner: &Scripted,
    number: usize,
    then: impl IntoIterator<Item = Option<Observation>>,
) -> (Uuid, i64) {
    owner.then([Some(Observation::Unknown)].into_iter().chain(then));
    let run = filed(flow, caller, false, number).await;
    let mut at = 1;
    called(flow, run, &mut at, owner, 1).await;
    while !matches!(step(flow, run, at, false).await, Turn::Wait(_)) {
        at += 1;
        assert!(at < 20);
    }
    (run, at + 1)
}

/// The owner answers that it does not know the message, and the run waits for
/// a person who may send it again.
async fn offered(flow: &Flow, caller: &Principal, owner: &Scripted, number: usize) -> (Uuid, i64) {
    let (run, mut at) = lost(flow, caller, owner, number, [Some(Observation::NoReceipt)]).await;
    command(flow, caller, run, Action::Reconcile).await;
    assert!(!matches!(work(flow, run, &mut at).await, Turn::Done(_)));
    assert!(only(flow, run).await.1.send_again.is_some());
    (run, at)
}

/// A cancelled message whose owner cannot close the key.
async fn unsettled(flow: &Flow, caller: &Principal, owner: &Scripted, number: usize) -> Uuid {
    let (run, mut at) = lost(flow, caller, owner, number, [Some(Observation::NoReceipt)]).await;
    command(flow, caller, run, Action::Cancel).await;
    called(flow, run, &mut at, owner, 2).await;
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET recovery_until=clock_timestamp()-interval '1 second',
         first_handed_at=first_handed_at-interval '1 day' WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    run
}

#[tokio::test]
async fn a_stop_counts_after_checks_without_news_and_nothing_is_sent_after_it() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    for (number, action) in [Action::Cancel, Action::Withdraw].into_iter().enumerate() {
        let unknown = std::iter::repeat_with(|| Some(Observation::Unknown)).take(3);
        let (run, mut at) =
            lost(&flow, &caller, &owner, number, unknown.chain([prevented()])).await;
        let read = seen(&flow, run).await;
        for _ in 0..3 {
            checked(&flow, run, &mut at, &owner).await;
        }
        assert!(seen(&flow, run).await > read);
        flow.command(&caller, run, &after(read, action))
            .await
            .unwrap();
        assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
        let mut calls = vec![Mode::Dispatch];
        calls.extend([Mode::Lookup; 3]);
        calls.push(Mode::Close);
        assert_eq!(owner.modes(), calls);
        assert_eq!(disposition(&flow, run).await, "prevented");
    }
}

#[tokio::test]
async fn a_person_decides_about_open_requests_after_checks_without_news() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    let who = operator();
    // An order to ask counts while Flow asks by itself.
    let unknown = std::iter::repeat_with(|| Some(Observation::Unknown)).take(3);
    let (run, mut at) = lost(&flow, &caller, &owner, 1, unknown).await;
    let read = seen(&flow, run).await;
    for _ in 0..3 {
        checked(&flow, run, &mut at, &owner).await;
    }
    flow.command(&who, run, &after(read, Action::Reconcile))
        .await
        .unwrap();

    let (run, _) = offered(&flow, &caller, &owner, 2).await;
    let read = seen(&flow, run).await;
    others(&flow, run, 3, false).await;
    let mut again = after(read, Action::Reconcile);
    again.send_again = true;
    flow.command(&who, run, &again).await.unwrap();

    let run = unsettled(&flow, &caller, &owner, 3).await;
    let read = seen(&flow, run).await;
    others(&flow, run, 3, false).await;
    let order = given_up(&flow, run, read).await;
    flow.command(&who, run, &order).await.unwrap();
    assert_eq!(disposition(&flow, run).await, "unverified");
}

/// Who gives up an open request, or sends it again, has read a list of them.
/// A first send adds one to that list. A stop closes it.
#[tokio::test]
async fn a_first_send_after_the_status_refuses_every_order_but_a_stop() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    let who = operator();
    let stops = [
        (&who, Action::Cancel),
        (&caller, Action::Cancel),
        (&caller, Action::Withdraw),
    ];
    for (number, (person, action)) in stops.into_iter().enumerate() {
        owner.then([
            Some(Observation::Unknown),
            Some(Observation::Unknown),
            prevented(),
        ]);
        let run = filed(&flow, &caller, false, number).await;
        owner.absent("question", 1);
        let mut at = 1;
        while !matches!(step(&flow, run, at, false).await, Turn::Wait(_)) {
            at += 1;
            assert!(at < 20);
        }
        at += 1;
        let read = seen(&flow, run).await;
        assert!(owner.modes().is_empty());
        checked(&flow, run, &mut at, &owner).await;
        assert_eq!(owner.modes(), [Mode::Dispatch]);
        let late = flow
            .command(&who, run, &after(read, Action::Reconcile))
            .await;
        assert!(matches!(late, Err(Error::Changed)));
        checked(&flow, run, &mut at, &owner).await;
        // The person has read that nothing was sent. The answer says more, and
        // names the step to whoever may see the steps of a run.
        let stop = after(read, action);
        for _ in 0..2 {
            let answer = flow.command(person, run, &stop).await.unwrap();
            let open = answer.may_have_arrived.unwrap();
            assert_eq!(open.requests, 1);
            let named = person.require(Permission::ReadAll).is_ok();
            let steps: &[&str] = if named { &["question"] } else { &[] };
            assert_eq!(open.steps, steps);
        }
        // So does the status.
        let (_, view) = only(&flow, run).await;
        assert!(matches!(view.state, OccurrenceState::Unknown));
        assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
        assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Close]);
        assert_eq!(disposition(&flow, run).await, "prevented");
    }

    let (run, _) = offered(&flow, &caller, &owner, 4).await;
    let mut again = after(seen(&flow, run).await, Action::Reconcile);
    again.send_again = true;
    others(&flow, run, 1, true).await;
    others(&flow, run, 3, false).await;
    let refused = flow.command(&who, run, &again).await;
    assert!(matches!(refused, Err(Error::Changed)));
    // Who has read the longer list can decide.
    again.expected_revision = seen(&flow, run).await;
    others(&flow, run, 3, false).await;
    flow.command(&who, run, &again).await.unwrap();

    let run = unsettled(&flow, &caller, &owner, 5).await;
    let order = given_up(&flow, run, seen(&flow, run).await).await;
    others(&flow, run, 1, true).await;
    others(&flow, run, 3, false).await;
    let refused = flow.command(&who, run, &order).await;
    assert!(matches!(refused, Err(Error::Changed)));
    assert!(only(&flow, run).await.1.disposition.is_none());
}

/// The orders of somebody who has not seen that a request left.
async fn refused(flow: &Flow, run: Uuid, read: i64) {
    let mut again = after(read, Action::Reconcile);
    again.send_again = true;
    let ask = after(read, Action::Reconcile);
    for order in [ask, again, given_up(flow, run, read).await] {
        let answer = flow.command(&operator(), run, &order).await;
        assert!(matches!(answer, Err(Error::Changed)));
    }
}

#[tokio::test]
async fn a_repeated_send_after_the_status_refuses_every_order_but_a_stop() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 3).await;
    let then = [
        Some(Observation::NoReceipt),
        Some(Observation::Unknown),
        Some(Observation::Unknown),
        prevented(),
    ];
    let (run, mut at) = lost(&flow, &caller, &owner, 1, then).await;
    checked(&flow, run, &mut at, &owner).await;
    let read = seen(&flow, run).await;
    checked(&flow, run, &mut at, &owner).await;
    let calls = [Mode::Dispatch, Mode::Lookup, Mode::Dispatch];
    assert_eq!(owner.modes(), calls);
    checked(&flow, run, &mut at, &owner).await;
    refused(&flow, run, read).await;
    flow.command(&caller, run, &after(read, Action::Cancel))
        .await
        .unwrap();
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(owner.modes()[3..], [Mode::Lookup, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "prevented");
}

/// One person orders another send. The other one reads the status before the
/// request leaves, and finds nothing at the owner.
#[tokio::test]
async fn a_send_that_somebody_else_ordered_refuses_an_order_from_before_it() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    let (run, mut at) = offered(&flow, &caller, &owner, 1).await;
    owner.then([Some(Observation::NoReceipt), Some(Observation::Unknown)]);
    let mut again = after(seen(&flow, run).await, Action::Reconcile);
    again.send_again = true;
    flow.command(&operator(), run, &again).await.unwrap();
    let read = seen(&flow, run).await;
    called(&flow, run, &mut at, &owner, 2).await;
    assert_eq!(owner.modes(), [Mode::Lookup, Mode::Dispatch]);
    refused(&flow, run, read).await;
}

/// An office that takes the question, looks at it, and decides.
#[tokio::test]
async fn an_answer_after_the_status_refuses_every_order_also_after_quiet_checks() {
    let (mut flow, caller, run, _dir) = customer_run(Arc::new(Controlled {
        review: true,
        ..Controlled::default()
    }))
    .await;
    let owner = Scripted::new([
        Some(Observation::Unknown),
        accepted(3600),
        Some(Observation::Pending),
        Some(Observation::Pending),
        Some(Observation::Pending),
        answered(),
    ]);
    flow.owner = owner.clone();
    let mut at = 2;
    checked(&flow, run, &mut at, &owner).await;
    let before = seen(&flow, run).await;
    due(&flow, run).await;
    // Flow asks once more as soon as the office has the question.
    assert!(matches!(step(&flow, run, at, false).await, Turn::Continue));
    at += 1;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    assert!(matches!(
        only(&flow, run).await.1.state,
        OccurrenceState::Accepted
    ));
    assert!(seen(&flow, run).await > before);
    called(&flow, run, &mut at, &owner, 3).await;
    while !matches!(step(&flow, run, at, false).await, Turn::Wait(_)) {
        at += 1;
    }
    at += 1;
    for quiet in 0..=2 {
        for action in [Action::Cancel, Action::Withdraw, Action::Reconcile] {
            let refused = flow.command(&caller, run, &after(before, action)).await;
            assert!(matches!(refused, Err(Error::Changed)), "{quiet}");
        }
        if quiet < 2 {
            checked(&flow, run, &mut at, &owner).await;
        }
    }
    let read = seen(&flow, run).await;
    due(&flow, run).await;
    called(&flow, run, &mut at, &owner, 6).await;
    let modes = owner.modes();
    assert_eq!(modes[0], Mode::Dispatch);
    assert_eq!(modes[1..], [Mode::Lookup; 5]);
    assert_eq!(disposition(&flow, run).await, "committed");
    let refused = flow
        .command(&caller, run, &after(read, Action::Cancel))
        .await;
    assert!(matches!(refused, Err(Error::Changed)));
}

#[tokio::test]
async fn a_hold_after_the_status_refuses_an_order() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    let (run, mut at) = lost(&flow, &caller, &owner, 1, [Some(Observation::Denied)]).await;
    let read = seen(&flow, run).await;
    checked(&flow, run, &mut at, &owner).await;
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("authority-denied"));
    others(&flow, run, 3, false).await;
    let refused = flow
        .command(&caller, run, &after(read, Action::Cancel))
        .await;
    assert!(matches!(refused, Err(Error::Changed)));
}

/// The worker is gone while it asks. The next one goes on in the same range.
#[tokio::test]
async fn a_stop_counts_after_a_restart_between_two_checks() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    let then = [None, Some(Observation::Unknown), prevented()];
    let (run, mut at) = lost(&flow, &caller, &owner, 1, then).await;
    let read = seen(&flow, run).await;
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET next_check=clock_timestamp() WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    tokio::select! {
        () = owner.left.notified() => {}
        _ = work(&flow, run, &mut at) => panic!("the owner gives no answer"),
    }
    at += 10;
    db.execute(
        "UPDATE flow_effects SET leased_until=clock_timestamp() WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    checked(&flow, run, &mut at, &owner).await;
    flow.command(&caller, run, &after(read, Action::Cancel))
        .await
        .unwrap();
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    let calls = [Mode::Dispatch, Mode::Lookup, Mode::Lookup, Mode::Close];
    assert_eq!(owner.modes(), calls);
}

#[tokio::test]
async fn a_stop_in_the_same_moment_as_a_first_send_leaves_nothing_to_send() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    let run = filed(&flow, &caller, false, 1).await;
    assert!(matches!(step(&flow, run, 1, false).await, Turn::Continue));
    let read = seen(&flow, run).await;
    *owner.pause.lock().unwrap() = true;
    let stop = async {
        owner.checking.notified().await;
        let order = after(read, Action::Cancel);
        let answer = flow.command(&caller, run, &order).await.unwrap();
        assert!(answer.may_have_arrived.is_none());
        owner.go.notify_one();
    };
    tokio::join!(step(&flow, run, 2, false), stop);
    assert!(matches!(work(&flow, run, &mut 3).await, Turn::Done(_)));
    assert!(owner.modes().is_empty());
    assert_eq!(disposition(&flow, run).await, "suppressed");
}

#[tokio::test]
async fn of_two_people_in_the_same_moment_one_counts_and_a_repeat_counts_once() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    let (run, mut at) = lost(&flow, &caller, &owner, 1, [prevented()]).await;
    let read = seen(&flow, run).await;
    others(&flow, run, 3, false).await;
    let who = operator();
    let (first, second) = (after(read, Action::Cancel), after(read, Action::Cancel));
    let (one, other) = tokio::join!(
        flow.command(&caller, run, &first),
        flow.command(&who, run, &second),
    );
    let (winner, order, answer) = match (one, other) {
        (Ok(answer), Err(Error::Changed)) => (&caller, &first, answer),
        (Err(Error::Changed), Ok(answer)) => (&who, &second, answer),
        _ => panic!("exactly one person stops the run"),
    };
    let repeated = flow.command(winner, run, order).await.unwrap();
    assert_eq!(repeated.revision, answer.revision);
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    let db = flow.db.protected_session().await.unwrap();
    let stops: i64 = db
        .query_one(
            "SELECT count(*) FROM flow_commands WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(stops, 1);
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
}

/// How many parallel questions this office gets, and how many it answers.
const ASKED: usize = 50;
const ANSWERED: usize = 45;

/// An office that has all its questions first, and then answers one after the
/// other.
#[derive(Default)]
struct Busy(std::sync::Mutex<Vec<Mode>>);

impl Busy {
    fn count(&self, mode: Mode) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|m| **m == mode)
            .count()
    }
}

#[async_trait]
impl Owner for Busy {
    async fn permits(&self, _: &Invocation) -> bool {
        true
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        _: Option<&Acceptance>,
    ) -> Observation {
        // Flow asks once as soon as the office has a question.
        let answered = self.count(Mode::Lookup).checked_sub(ASKED);
        self.0.lock().unwrap().push(mode);
        let now = Utc::now();
        match mode {
            Mode::Dispatch => Observation::Accepted(Acceptance {
                binding: json!({"id":request.protected["workId"]}),
                created_at: now,
                due_at: None,
                available_until: now + Duration::hours(2),
            }),
            Mode::Lookup if answered.is_some_and(|n| n < ANSWERED) => Observation::Confirmed {
                output: json!({"status":"known"}),
                evidence: json!({"key":request.operation_key}),
                completed_at: Some(now),
            },
            Mode::Lookup => Observation::Pending,
            Mode::Close => Observation::Closed {
                evidence: json!({"id":request.protected["workId"],"result":"cancelled"}),
            },
            Mode::ResumeUpload => panic!("a question has no upload"),
        }
    }
}

/// Every answer is news, so nobody can read, decide and cancel in between.
#[tokio::test]
async fn a_cancel_that_covers_changes_counts_at_the_first_try_while_fifty_questions_are_answered() {
    stopped_while_answers_come(Action::Cancel).await;
}

/// The person who applied learns only what the status shows them.
#[tokio::test]
async fn a_withdrawal_that_covers_changes_counts_at_the_first_try_in_a_busy_run() {
    stopped_while_answers_come(Action::Withdraw).await;
}

async fn stopped_while_answers_come(action: Action) {
    let owner = Arc::new(Busy::default());
    let names: Vec<_> = (0..ASKED).map(|n| format!("item{n}")).collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let (flow, caller, _dir) = customer_fixture(owner.clone(), true, parallel(true, &names)).await;
    let input = json!({"finding":"clear"});
    let run = flow
        .admit(&caller, "accept", "many", input, None)
        .await
        .unwrap()
        .run;
    let worker = async {
        let db = flow.db.protected_session().await.unwrap();
        let mut finalize = false;
        for at in 1..5000 {
            match step(&flow, run, at, finalize).await {
                Turn::Done(_) => return,
                Turn::Finalize => finalize = true,
                Turn::Wait(_) | Turn::Until(_) => {
                    db.execute(
                        "UPDATE flow_effects SET next_check=clock_timestamp()
                         WHERE run_id=$1 AND next_check IS NOT NULL",
                        &[&run],
                    )
                    .await
                    .unwrap();
                }
                Turn::Continue => {}
                Turn::Blocked | Turn::Fenced => panic!("nothing stops this run"),
            }
        }
        panic!("the run does not end")
    };
    let withdraws = action == Action::Withdraw;
    let who = if withdraws {
        caller.clone()
    } else {
        operator()
    };
    let name = if withdraws { "withdraw" } else { "cancel" };
    let person = async {
        let answers = |least: usize| {
            let owner = &owner;
            async move {
                while owner.count(Mode::Lookup) < least {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            }
        };
        answers(ASKED + 2).await;
        let read = seen(&flow, run).await;
        answers(owner.count(Mode::Lookup) + 10).await;
        let late = flow.command(&who, run, &after(read, action)).await;
        assert!(matches!(late, Err(Error::Changed)));
        // The office has already given its next answers.
        let mut stop = after(read, action);
        stop.even_if_changed = true;
        assert_eq!(owner.count(Mode::Dispatch), ASKED);
        assert!(owner.count(Mode::Lookup) < ASKED + ANSWERED);
        let answer = flow.command(&who, run, &stop).await.unwrap();
        assert_eq!(answer.stopping.as_deref(), Some(name));
        let changed = answer.changed_since.unwrap();
        let open = answer.may_have_arrived.unwrap();
        assert!(open.requests >= (ASKED - ANSWERED) as u32, "{open:?}");
        if withdraws {
            assert!(open.steps.is_empty());
            assert_eq!(json!(changed), json!({"state":changed.state}));
            let again = flow.command(&who, run, &stop).await.unwrap();
            assert_eq!(json!(again.changed_since), json!(changed));
        } else {
            let settled = changed.settled.unwrap();
            assert!(settled >= 5, "{changed:?}");
            assert_eq!(changed.steps.len(), settled as usize);
            assert!(changed.steps.iter().all(|step| !open.steps.contains(step)));
            assert!(changed.commands.is_empty());
        }
        read
    };
    let ((), read) = tokio::join!(worker, person);
    assert_eq!(owner.count(Mode::Dispatch), ASKED);
    assert!(owner.count(Mode::Close) >= ASKED - ANSWERED);
    let status = flow.status(&who, run).await.unwrap();
    assert_eq!(status.state, "cancelled");
    let outcome = if withdraws { "withdrawn" } else { "cancelled" };
    assert_eq!(status.outcome.as_deref(), Some(outcome));
    let db = flow.db.protected_session().await.unwrap();
    let detail: Value = db
        .query_one(
            "SELECT detail FROM flow_audit_intents WHERE run_id=$1 AND action=$2",
            &[&run, &name],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(detail["expectedRevision"], read);
    assert_eq!(detail["evenIfChanged"], true);
    assert!(detail["foundRevision"].as_i64().unwrap() > read);
}

#[tokio::test]
async fn only_a_stop_of_somebody_who_has_read_the_run_covers_changes() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    let who = operator();
    let (run, mut at) = lost(&flow, &caller, &owner, 1, [prevented()]).await;
    let read = seen(&flow, run).await;
    let mut order = after(read, Action::Reconcile);
    order.even_if_changed = true;
    let refused = flow.command(&who, run, &order).await;
    assert!(matches!(refused, Err(Error::Invalid)));
    let mut order = given_up(&flow, run, read).await;
    order.even_if_changed = true;
    let refused = flow.command(&who, run, &order).await;
    assert!(matches!(refused, Err(Error::Invalid)));
    for invented in [-1, 0, read + 1] {
        let mut stop = after(invented, Action::Cancel);
        stop.even_if_changed = true;
        let refused = flow.command(&who, run, &stop).await;
        assert!(matches!(refused, Err(Error::Changed)));
    }

    // Somebody else has ordered a check since.
    command(&flow, &who, run, Action::Reconcile).await;
    let mut stop = after(read, Action::Cancel);
    let refused = flow.command(&who, run, &stop).await;
    assert!(matches!(refused, Err(Error::Changed)));
    stop.even_if_changed = true;
    for _ in 0..2 {
        let answer = flow.command(&who, run, &stop).await.unwrap();
        let changed = answer.changed_since.unwrap();
        assert_eq!(changed.commands, ["reconcile"]);
        assert_eq!(changed.settled, Some(0));
        assert_eq!(answer.may_have_arrived.unwrap().requests, 1);
    }
    // The applicant comes after the operator. That changes nothing.
    let mut late = after(read, Action::Withdraw);
    late.even_if_changed = true;
    let answer = flow.command(&caller, run, &late).await.unwrap();
    assert_eq!(answer.stopping.as_deref(), Some("cancel"));
    let changed = answer.changed_since.unwrap();
    assert_eq!(json!(changed), json!({"state":changed.state}));
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(disposition(&flow, run).await, "prevented");
}

/// The flow has decided before the order comes. The person learns that it is
/// too late, whichever status they had read.
#[tokio::test]
async fn a_withdrawal_after_the_end_of_the_flow_is_refused_and_says_so() {
    let sent = Some(Observation::Confirmed {
        output: json!({"status":"accepted","message":"fixture:message-1"}),
        evidence: json!({"kept":true}),
        completed_at: None,
    });
    let owner = Scripted::new([sent]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    let run = filed(&flow, &caller, false, 1).await;
    let read = seen(&flow, run).await;
    let mut at = 1;
    while !matches!(step(&flow, run, at, false).await, Turn::Finalize) {
        at += 1;
        assert!(at < 20);
    }
    let current = seen(&flow, run).await;
    let order = |revision, even_if_changed| {
        let mut order = after(revision, Action::Withdraw);
        order.even_if_changed = even_if_changed;
        order
    };
    for order in [
        order(read, true),
        order(current, true),
        order(current, false),
    ] {
        let refused = flow.command(&caller, run, &order).await;
        assert!(matches!(refused, Err(Error::EndReached)));
    }
    assert!(matches!(
        step(&flow, run, at + 1, true).await,
        Turn::Done(_)
    ));
    // After the end the answer is the outcome, and nothing was withdrawn.
    let answer = flow
        .command(&caller, run, &order(read, true))
        .await
        .unwrap();
    assert_eq!(answer.state, "completed");
    assert!(answer.stopping.is_none() && answer.receipt.is_some());
    assert_eq!(disposition(&flow, run).await, "committed");
    assert_eq!(owner.modes(), [Mode::Dispatch]);
}

/// A run that an upgrade holds first needs its earlier installation back.
#[tokio::test]
async fn a_withdrawal_that_covers_changes_does_not_pass_the_hold_of_an_upgrade() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    let (run, _) = lost(&flow, &caller, &owner, 1, []).await;
    let read = seen(&flow, run).await;
    let db = flow.db.protected_session().await.unwrap();
    for hold in [
        "UPDATE flow_runs SET interrupted=true,state='blocked',reason='stopped-by-version',
         revision=revision+1 WHERE run_id=$1",
        "INSERT INTO flow_notices(run_id,reason) VALUES ($1,'stopped-by-version')",
    ] {
        db.execute(hold, &[&run]).await.unwrap();
    }
    let mut order = after(read, Action::Withdraw);
    order.even_if_changed = true;
    let refused = flow.command(&caller, run, &order).await;
    assert!(matches!(refused, Err(Error::Incompatible)));
    let status = flow.status(&caller, run).await.unwrap();
    assert!(status.stopping.is_none());
    assert_eq!(status.reason.as_deref(), Some("stopped-by-version"));
}
