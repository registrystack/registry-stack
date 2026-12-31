// SPDX-License-Identifier: Apache-2.0
//! Every held step has a way out. Each test requires its own empty disposable
//! ledger.
use super::delivery::{called, filed, limited, office, prevented, stopped};
use super::external::{admit_booking, booking_fixture};
use super::scripted::{disposition, work, Scripted};
use super::*;
use crate::{
    worker::execution::HOLDS, OccurrenceAction, OccurrenceStatus, OfficerReport,
    ReportedDisposition,
};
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

/// Hold the only step for this reason, as an earlier turn would have left it.
async fn held(flow: &Flow, run: Uuid, reason: &str) {
    let db = flow.db.protected_session().await.unwrap();
    let row = db
        .query_one("SELECT state FROM flow_execution WHERE run_id=$1", &[&run])
        .await
        .unwrap();
    let mut state: registry_flow_core::Execution = serde_json::from_value(row.get(0)).unwrap();
    let step: String = db
        .query_one("SELECT step FROM flow_effects WHERE run_id=$1", &[&run])
        .await
        .unwrap()
        .get(0);
    state.holds = [(step, [reason.to_owned()].into())].into();
    let stored = json!(state);
    db.execute(
        "UPDATE flow_execution SET state=$2,state_digest=$3 WHERE run_id=$1",
        &[&run, &stored, &digest(&stored).unwrap()],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE flow_effects SET reason=$2,next_check=NULL,leased_until=NULL,phase='unknown'
         WHERE run_id=$1 AND disposition IS NULL",
        &[&run, &reason],
    )
    .await
    .unwrap();
    if reason == "evidence-conflict" {
        // A conflict has a recorded second answer even if the first
        // answer already settled this step.
        let other = json!({"prevented":true});
        db.execute(
            "INSERT INTO flow_effect_conflicts(run_id,step,evidence_digest,evidence)
             SELECT run_id,step,$2,$3 FROM flow_effects WHERE run_id=$1",
            &[&run, &digest(&other).unwrap(), &other],
        )
        .await
        .unwrap();
    }
    db.execute(
        "UPDATE flow_runs SET state='blocked',reason=$2,revision=revision+1,
         check_expected_at=NULL,wait_revision=NULL WHERE run_id=$1",
        &[&run, &reason],
    )
    .await
    .unwrap();
}

/// The time in which the owner promised to know the key is over.
async fn late(flow: &Flow, run: Uuid) {
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET recovery_until=clock_timestamp()-interval '1 second',
         first_handed_at=first_handed_at-interval '1 day' WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
}

async fn only(flow: &Flow, run: Uuid) -> (String, OccurrenceStatus) {
    let status = flow.status(&operator(), run).await.unwrap();
    let mut details = status.occurrences.unwrap().details.into_iter();
    details.next().unwrap()
}

async fn close_unverified(flow: &Flow, run: Uuid) -> Result<Status> {
    let who = operator();
    let revision = flow.status(&who, run).await?.revision;
    let (occurrence, _) = only(flow, run).await;
    flow.command(
        &who,
        run,
        &Command {
            action: Action::CloseUnverified,
            command_id: Uuid::new_v4(),
            expected_revision: revision,
            reason_code: "incident".into(),
            report: Some(OfficerReport {
                occurrence: occurrence.parse().unwrap(),
                evidence_digest: digest(&json!("report")).unwrap().parse().unwrap(),
                reported_disposition: ReportedDisposition::Unknown,
            }),
            send_again: false,
            even_if_changed: false,
        },
    )
    .await
}

async fn modes_after_a_cancel(reason: &str, owner: &Scripted, flow: &Flow, run: Uuid) {
    let caller = operator();
    held(flow, run, reason).await;
    late(flow, run).await;
    command(flow, &caller, run, Action::Cancel).await;
    let mut at = 100;
    let turn = work(flow, run, &mut at).await;
    let status = flow.status(&caller, run).await.unwrap();
    assert!(
        matches!(turn, Turn::Done(_)),
        "{reason}: {:?}",
        status.reason
    );
    assert_eq!(status.state, "cancelled", "{reason}");
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close], "{reason}");
    assert_eq!(disposition(flow, run).await, "prevented", "{reason}");
}

/// The content of an ended run goes when its time is over.
async fn erased(flow: &Flow, run: Uuid) -> bool {
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "INSERT INTO flow_retention SELECT activation_id,60,60,60,60 FROM flow_runs
         WHERE run_id=$1 ON CONFLICT DO NOTHING",
        &[&run],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE flow_runs SET ended_at=ended_at-interval '10 years',
         checked_at=checked_at-interval '10 years' WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    flow.db.expire_payloads().await.unwrap();
    db.query_one(
        "SELECT r.payload_erased_at IS NOT NULL AND r.input='{}'
            AND NOT EXISTS (SELECT 1 FROM flow_execution x WHERE x.run_id=r.run_id)
            AND NOT EXISTS (SELECT 1 FROM flow_effects e
                WHERE e.run_id=r.run_id AND e.request<>'{}')
            AND NOT EXISTS (SELECT 1 FROM flow_effect_conflicts c
                WHERE c.run_id=r.run_id AND c.evidence IS NOT NULL)
         FROM flow_runs r WHERE r.run_id=$1",
        &[&run],
    )
    .await
    .unwrap()
    .get(0)
}

/// Do what the status names, until the run has ended.
async fn follow(flow: &Flow, run: Uuid, case: &str) {
    let who = operator();
    let mut at = 100;
    let mut seen = Vec::new();
    while seen.len() < 6 {
        let status = flow.status(&who, run).await.unwrap();
        let (_, view) = only(flow, run).await;
        let action = view.next_action;
        seen.push(format!("{action:?}"));
        let asked = seen.iter().filter(|a| a.contains("Reconcile")).count();
        let word = match action {
            // One more question changes nothing here. The person gives up.
            Some(OccurrenceAction::Reconcile) if asked > 1 => {
                late(flow, run).await;
                command(flow, &who, run, Action::Cancel).await;
                "operator-reconcile"
            }
            Some(OccurrenceAction::Reconcile) => {
                command(flow, &who, run, Action::Reconcile).await;
                "operator-reconcile"
            }
            Some(OccurrenceAction::Cancel) => {
                late(flow, run).await;
                command(flow, &who, run, Action::Cancel).await;
                "operator-cancel"
            }
            Some(OccurrenceAction::CloseUnverified) => {
                if view.action_from.is_some_and(|from| from > Utc::now()) {
                    let early = close_unverified(flow, run).await;
                    assert!(matches!(early, Err(Error::Conflict)), "{case}: {seen:?}");
                    late(flow, run).await;
                }
                let closed = close_unverified(flow, run).await;
                assert!(closed.is_ok(), "{case}: {seen:?} {:?}", closed.err());
                "operator-close-unverified"
            }
            other => panic!("{case}: {seen:?} names no command: {other:?}"),
        };
        // An access that ended has its own word, and a cancel helps as well.
        let access = status.next_action.as_deref() == Some("operator-review-access");
        if status.state == "blocked" && !access {
            assert_eq!(status.next_action.as_deref(), Some(word), "{case}");
        }
        if matches!(work(flow, run, &mut at).await, Turn::Done(_)) {
            return;
        }
    }
    panic!("{case}: {seen:?} did not end the run");
}

/// Hold a step of this kind for each reason, and follow the status to the end.
async fn every_hold(kind: &str) {
    let owner = Scripted::new([]);
    let letter = kind == "letter";
    let (flow, caller, _dir) = match kind {
        "partner" => booking_fixture(owner.clone(), true).await,
        "question" => customer_fixture(owner.clone(), false, recovery::project(false)).await,
        _ => office(owner.clone(), letter, 1).await,
    };
    for (number, reason) in HOLDS.into_iter().enumerate() {
        // The owner never gives an answer that Flow can use.
        owner.then(std::iter::repeat_with(|| Some(Observation::Unknown)).take(40));
        let run = match kind {
            "partner" => admit_booking(&flow, &caller, &format!("case-{number}")).await,
            "question" => {
                let input = json!({"finding":"blocked"});
                flow.admit(&caller, "accept", &format!("case-{number}"), input, None)
                    .await
                    .unwrap()
                    .run
            }
            _ => filed(&flow, &caller, letter, number).await,
        };
        let case = format!("{kind} {reason}");
        called(&flow, run, &mut 1, &owner, 1).await;
        held(&flow, run, reason).await;
        follow(&flow, run, &case).await;
        let sent = owner.modes().into_iter().filter(|m| *m == Mode::Dispatch);
        if matches!(kind, "message" | "partner") {
            assert_eq!(sent.count(), 1, "{case}");
        }
        assert_ne!(disposition(&flow, run).await, "committed", "{case}");
        assert!(erased(&flow, run).await, "{case}");
    }
}

#[tokio::test]
async fn every_held_message_can_be_ended_and_is_erased() {
    every_hold("message").await;
}

#[tokio::test]
async fn every_held_letter_can_be_ended_and_is_erased() {
    every_hold("letter").await;
}

#[tokio::test]
async fn every_held_write_at_a_partner_can_be_ended_and_is_erased() {
    every_hold("partner").await;
}

#[tokio::test]
async fn every_held_question_can_be_ended_and_is_erased() {
    every_hold("question").await;
}

/// The saved state no longer fits together, so no turn can go on with it.
#[tokio::test]
async fn a_damaged_run_can_be_ended_and_is_erased() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    for (number, left) in [true, false].into_iter().enumerate() {
        let first = if left {
            Observation::Unknown
        } else {
            Observation::Refused
        };
        owner.then([Some(first)]);
        let run = filed(&flow, &caller, false, number).await;
        let mut at = 1;
        called(&flow, run, &mut at, &owner, 1).await;
        let db = flow.db.protected_session().await.unwrap();
        db.execute(
            "UPDATE flow_execution SET state_digest='sha256:' || repeat('0',64) WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
        assert!(matches!(work(&flow, run, &mut at).await, Turn::Blocked));
        let status = flow.status(&operator(), run).await.unwrap();
        assert_eq!(status.next_action.as_deref(), Some("operator-cancel"));
        let (_, view) = only(&flow, run).await;
        assert!(matches!(view.next_action, Some(OccurrenceAction::Cancel)));
        follow(&flow, run, &format!("damaged {left}")).await;
        let end = if left { "unverified" } else { "suppressed" };
        assert_eq!(disposition(&flow, run).await, end);
        assert!(erased(&flow, run).await);
    }
}

/// The owner answered for the settled step, and later said something else.
/// The step keeps its first answer.
async fn contradicted(flow: &Flow, run: Uuid) {
    held(flow, run, "evidence-conflict").await;
}

/// Nothing decides between two answers of one owner. A person ends the run
/// with a report, before or after a cancel, and both answers are erased.
#[tokio::test]
async fn two_answers_that_contradict_each_other_can_be_ended_and_are_erased() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    for (number, stop) in [false, true].into_iter().enumerate() {
        owner.then([Some(Observation::Confirmed {
            output: json!({"status":"accepted","message":"fixture:message-1"}),
            evidence: json!({"kept":true}),
            completed_at: None,
        })]);
        let run = filed(&flow, &caller, false, number).await;
        called(&flow, run, &mut 1, &owner, 1).await;
        assert_eq!(disposition(&flow, run).await, "committed");
        if stop {
            command(&flow, &caller, run, Action::Cancel).await;
        }
        contradicted(&flow, run).await;
        // Neither a turn nor a reconcile chooses one of the answers.
        assert!(!matches!(work(&flow, run, &mut 30).await, Turn::Done(_)));
        let answer = order(&flow, &caller, run, Action::Reconcile, false).await;
        assert!(matches!(answer, Err(Error::NothingToAsk)), "{stop}");
        follow(&flow, run, &format!("contradicted {stop}")).await;
        assert_eq!(disposition(&flow, run).await, "unverified");
        let kept = flow.db.protected_session().await.unwrap();
        let report: Value = kept
            .query_one("SELECT evidence FROM flow_effects WHERE run_id=$1", &[&run])
            .await
            .unwrap()
            .get(0);
        assert_eq!(report["disposition"], "committed", "{stop}");
        assert_eq!(report["evidence"], json!({"kept":true}), "{stop}");
        assert!(erased(&flow, run).await, "{stop}");
        assert_eq!(owner.modes(), [Mode::Dispatch], "{stop}");
    }
}

#[tokio::test]
async fn a_cancel_closes_the_key_whatever_held_the_step() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    // Two answers that contradict each other need a person.
    let reasons = HOLDS.into_iter().filter(|r| *r != "evidence-conflict");
    for (number, reason) in reasons.enumerate() {
        owner.then([Some(Observation::Unknown), prevented()]);
        let run = filed(&flow, &caller, false, number).await;
        called(&flow, run, &mut 1, &owner, 1).await;
        modes_after_a_cancel(reason, &owner, &flow, run).await;
    }
}

async fn operation_key(flow: &Flow, run: Uuid) -> String {
    let db = flow.db.protected_session().await.unwrap();
    db.query_one(
        "SELECT operation_key FROM flow_effects
         WHERE run_id=$1 AND first_handed_at IS NOT NULL AND operation_key<>''",
        &[&run],
    )
    .await
    .unwrap()
    .get(0)
}

async fn end_without_a_receipt(
    flow: &Flow,
    caller: &Principal,
    owner: &Scripted,
    run: Uuid,
    reason: &str,
) {
    owner.then([Some(Observation::Unknown), Some(Observation::NoReceipt)]);
    let mut at = 1;
    called(flow, run, &mut at, owner, 1).await;
    let original = operation_key(flow, run).await;
    held(flow, run, reason).await;
    // The case still runs, so its owner is asked first.
    assert!(
        matches!(close_unverified(flow, run).await, Err(Error::Conflict)),
        "{reason}"
    );
    command(flow, caller, run, Action::Cancel).await;
    if reason != "evidence-conflict" {
        called(flow, run, &mut at, owner, 2).await;
    }
    // The owner may still promise to know the key.
    assert!(
        matches!(close_unverified(flow, run).await, Err(Error::Conflict)),
        "{reason}"
    );
    late(flow, run).await;
    let (_, view) = only(flow, run).await;
    assert!(
        matches!(view.next_action, Some(OccurrenceAction::CloseUnverified)),
        "{reason}"
    );
    close_unverified(flow, run).await.unwrap();
    let mut end = 200;
    assert!(
        matches!(work(flow, run, &mut end).await, Turn::Done(_)),
        "{reason}"
    );
    assert_eq!(disposition(flow, run).await, "unverified", "{reason}");
    assert_eq!(operation_key(flow, run).await, original, "{reason}");
    assert_eq!(
        owner
            .modes()
            .into_iter()
            .filter(|m| *m == Mode::Dispatch)
            .count(),
        1,
        "{reason}"
    );
}

#[tokio::test]
async fn a_person_can_end_every_step_that_its_owner_cannot_close() {
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 1).await;
    for (number, reason) in HOLDS.into_iter().enumerate() {
        let run = filed(&flow, &caller, false, number).await;
        end_without_a_receipt(&flow, &caller, &owner, run, reason).await;
    }
}

/// A register action also reserves a record across runs.
#[tokio::test]
async fn unverified_register_actions_keep_their_exclusive_keys() {
    let owner = Scripted::prepared(Some(json!({"command":"frozen"})), []);
    let (flow, caller, first, _dir) =
        super::not_dispatched::write_once(owner.clone(), Kind::Exclusive, 60).await;
    for (number, reason) in HOLDS.into_iter().enumerate() {
        let record = format!("fixture:record-{}", number + 1);
        let expected = digest(&json!(record)).unwrap();
        let run = if number == 0 {
            first
        } else {
            let input = json!({"finding":"clear","record":record});
            flow.admit(
                &caller,
                "accept",
                &format!("register-{number}"),
                input,
                None,
            )
            .await
            .unwrap()
            .run
        };
        end_without_a_receipt(&flow, &caller, &owner, run, reason).await;
        let db = flow.db.protected_session().await.unwrap();
        let claim = db
            .query_one(
                "SELECT count(*),min(key_digest) FROM flow_business_identities WHERE run_id=$1",
                &[&run],
            )
            .await
            .unwrap();
        let kept: i64 = claim.get(0);
        assert_eq!(kept, 1, "{reason}");
        assert_eq!(claim.get::<_, String>(1), expected, "{reason}");
    }
}

#[tokio::test]
async fn a_close_waits_for_an_owner_that_is_away() {
    let owner = Scripted::new([
        Some(Observation::Unknown),
        Some(Observation::Unknown),
        Some(Observation::Busy {
            retry_after_seconds: Some(1),
            limit: None,
        }),
        prevented(),
    ]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 1).await;
    // The time for sends is over. The owner is still asked to close the key.
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET recovery_until=clock_timestamp()-interval '1 second'
         WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Close, Mode::Close, Mode::Close]
    );
}

#[tokio::test]
async fn a_refusal_of_the_owner_is_named_and_nothing_goes_again() {
    let owner = Scripted::new([
        Some(Observation::Rejected {
            code: Some("change.not-allowed".into()),
        }),
        Some(Observation::Rejected {
            code: Some("change.not-allowed".into()),
        }),
        prevented(),
    ]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 3).await;
    let mut at = 1;
    let named = "owner-refused:change.not-allowed";
    stopped(&flow, &caller, run, &mut at, named).await;
    command(&flow, &caller, run, Action::Reconcile).await;
    stopped(&flow, &caller, run, &mut at, named).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "prevented");
}

#[tokio::test]
async fn a_check_that_asks_nobody_says_so() {
    let owner = Scripted::new([Some(Observation::Unknown)]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    called(&flow, run, &mut 1, &owner, 1).await;
    held(&flow, run, "evidence-conflict").await;
    let answer = order(&flow, &caller, run, Action::Reconcile, false).await;
    assert!(matches!(answer, Err(Error::NothingToAsk)));
    assert_eq!(owner.modes(), [Mode::Dispatch]);
}

/// The run asks a register one question, and both approved tries are used up.
async fn asked(
    answers: impl IntoIterator<Item = Option<Observation>>,
) -> (Arc<Scripted>, Flow, Principal, Uuid, i64, tempfile::TempDir) {
    let owner = Scripted::new(answers);
    let (flow, caller, dir) =
        customer_fixture(owner.clone(), false, recovery::project(false)).await;
    let run = flow
        .admit(
            &caller,
            "accept",
            "question",
            json!({"finding":"blocked"}),
            None,
        )
        .await
        .unwrap()
        .run;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 2).await;
    (owner, flow, caller, run, at, dir)
}

fn answered() -> Option<Observation> {
    Some(Observation::Confirmed {
        output: json!({"status":"known"}),
        evidence: json!({"kept":true}),
        completed_at: None,
    })
}

#[tokio::test]
async fn an_answer_with_an_unknown_signing_key_can_be_asked_for_again() {
    let (owner, flow, caller, run, mut at, _dir) = asked([
        Some(Observation::Unknown),
        Some(Observation::UntrustedKey),
        Some(Observation::UntrustedKey),
        answered(),
    ])
    .await;
    stopped(&flow, &caller, run, &mut at, "untrusted-key").await;
    let (_, view) = only(&flow, run).await;
    assert!(matches!(
        view.next_action,
        Some(OccurrenceAction::Reconcile)
    ));
    // The key is still unknown, so the case stops again.
    command(&flow, &caller, run, Action::Reconcile).await;
    called(&flow, run, &mut at, &owner, 3).await;
    stopped(&flow, &caller, run, &mut at, "untrusted-key").await;
    command(&flow, &caller, run, Action::Reconcile).await;
    called(&flow, run, &mut at, &owner, 4).await;
    assert_eq!(owner.modes(), [Mode::Dispatch; 4]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn an_answer_that_is_wrong_stays_refused() {
    let (owner, flow, caller, run, mut at, _dir) = asked([
        Some(Observation::Unknown),
        Some(Observation::Invalid),
        Some(Observation::Invalid),
    ])
    .await;
    stopped(&flow, &caller, run, &mut at, "invalid-evidence").await;
    command(&flow, &caller, run, Action::Reconcile).await;
    called(&flow, run, &mut at, &owner, 3).await;
    stopped(&flow, &caller, run, &mut at, "invalid-evidence").await;
    assert_eq!(owner.modes(), [Mode::Dispatch; 3]);
}

async fn read_again(expired: bool) {
    let (owner, flow, caller, run, mut at, _dir) = asked([
        Some(Observation::Unknown),
        Some(Observation::Unknown),
        // The source is still away at the first try after the order.
        Some(Observation::Unknown),
        answered(),
    ])
    .await;
    stopped(&flow, &caller, run, &mut at, "attempt-budget").await;
    if expired {
        late(&flow, run).await;
    }
    command(&flow, &caller, run, Action::Reconcile).await;
    called(&flow, run, &mut at, &owner, 4).await;
    assert_eq!(owner.modes(), [Mode::Dispatch; 4]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_read_gets_its_attempts_again_when_a_person_asks() {
    read_again(false).await;
}

#[tokio::test]
async fn a_read_gets_its_time_again_when_a_person_asks() {
    read_again(true).await;
}

#[tokio::test]
async fn a_read_that_was_denied_goes_again_after_its_time() {
    let (owner, flow, caller, run, mut at, _dir) = asked([
        Some(Observation::Unknown),
        Some(Observation::Denied),
        answered(),
    ])
    .await;
    stopped(&flow, &caller, run, &mut at, "authority-denied").await;
    late(&flow, run).await;
    command(&flow, &caller, run, Action::Reconcile).await;
    called(&flow, run, &mut at, &owner, 3).await;
    assert_eq!(owner.modes(), [Mode::Dispatch; 3]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn two_lost_questions_do_not_stop_each_other() {
    use Mode::{Dispatch, Lookup};
    let owner = Scripted::new([
        None,
        None,
        Some(Observation::NoReceipt),
        Some(Observation::NoReceipt),
        Some(Observation::Unknown),
        // The first retry needs a receipt before its sibling may go again.
        absent_owner::accepted(7200),
        Some(Observation::Pending),
        Some(Observation::Unknown),
    ]);
    let files = fair_lookup::parallel(true, &["a", "b"]);
    let (flow, caller, _dir) = customer_fixture(owner.clone(), true, files).await;
    let run = flow
        .admit(&caller, "accept", "two", json!({"finding":"blocked"}), None)
        .await
        .unwrap()
        .run;
    assert!(matches!(step(&flow, run, 1, false).await, Turn::Continue));
    // Both requests left before either worker could record an answer.
    for at in [2, 3] {
        tokio::select! {
            _ = owner.left.notified() => {}
            _ = step(&flow, run, at, false) => panic!("expected an interrupted dispatch"),
        }
    }
    assert_eq!(owner.modes(), [Dispatch, Dispatch]);
    let db = flow.db.protected_session().await.unwrap();
    let questions = db
        .query(
            "UPDATE flow_effects SET leased_until=clock_timestamp(),next_check=clock_timestamp()
             WHERE run_id=$1 AND phase='reserved' AND attempts=1
               AND first_handed_at IS NOT NULL AND leased_until IS NOT NULL
             RETURNING step,operation_key,request_digest",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(questions.len(), 2);
    assert_ne!(
        questions[0].get::<_, &str>(1),
        questions[1].get::<_, &str>(1)
    );
    let mut at = 4;
    called(&flow, run, &mut at, &owner, 8).await;
    let modes = owner.modes();
    let sent = modes.iter().filter(|mode| **mode == Mode::Dispatch).count();
    assert_eq!(sent, 4, "{modes:?}");
    assert_eq!(
        modes,
        [Dispatch, Dispatch, Lookup, Lookup, Dispatch, Lookup, Lookup, Dispatch]
    );
    for question in questions {
        let field = |i: usize| question.get::<_, &str>(i);
        let row = db
            .query_one(
                "SELECT attempts FROM flow_effects WHERE run_id=$1 AND step=$2
                   AND operation_key=$3 AND request_digest=$4 AND disposition IS NULL",
                &[&run, &field(0), &field(1), &field(2)],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i16>(0), 2);
    }
}
