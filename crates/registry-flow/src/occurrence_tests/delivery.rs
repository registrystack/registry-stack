// SPDX-License-Identifier: Apache-2.0
//! How a letter and an email recover after a lost answer, a refusal and a
//! cancellation. Each test requires its own empty disposable ledger.
use super::scripted::{disposition, work, Scripted};
use super::*;
use uuid::Uuid;

fn prevented() -> Option<Observation> {
    Some(Observation::Closed {
        evidence: json!({"prevented":true}),
    })
}

async fn started(owner: Arc<Scripted>, letter: bool) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    limited(owner, letter, 3).await
}

async fn limited(
    owner: Arc<Scripted>,
    letter: bool,
    attempts: i16,
) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    let mut files = recovery::project(false);
    let mut source: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    let (reserved, kind) = if letter {
        ("issuedAt", "instant")
    } else {
        ("application", "reference")
    };
    let field = json!({"type":kind,"basis":"confirmed"});
    source["requests"]["submit"]["fields"][reserved] = field.clone();
    let op = &mut source["operations"]["check"][0];
    op["inputs"][reserved] = field;
    op["origins"][reserved] = json!({"start":true,"group":"filing","field":reserved});
    let object = op.as_object_mut().unwrap();
    object.remove("outputs");
    let settings = if letter {
        object["activity"] = json!("render-document");
        json!({"documentType":"letter","version":"1","locale":"en"})
    } else {
        object["activity"] = json!("send-message");
        json!({"sender":"office","template":"ready","version":"1","locale":"en",
            "selector":"licensing-office","evidence":"accepted"})
    };
    let mut recovery = json!({"method":"lookup","protection":"business-key","maximumAttempts":attempts,
        "retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":300});
    if !letter {
        recovery["settlement"] = json!("by-key");
    }
    object.insert("recovery".into(), recovery);
    object.insert("settings".into(), settings.clone());
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&source).unwrap(),
    );
    let written: String = settings
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| format!(" {k}=\"{}\"", v.as_str().unwrap()))
        .collect();
    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    *xml = std::str::from_utf8(xml)
        .unwrap()
        .replace(
            r#"ref="office.check">"#,
            &format!(
                r#"ref="office.check"{written}><flow:input name="{reserved}" from="start.{reserved}"/>"#
            ),
        )
        .into_bytes();
    let (flow, caller, dir) = worker_fixture(
        owner,
        files,
        "intake",
        "office.check",
        Binding {
            destination: "messages".into(),
            audience: "desk".into(),
            role: "worker".into(),
            kind: if letter {
                Kind::Other
            } else {
                Kind::Notification
            },
            owner_expiry: false,
            maximum_attempts: attempts,
            retry_delay_seconds: 1,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 60,
            receipt_seconds: 300,
            business_uniqueness: true,
        },
    )
    .await;
    let value = if letter {
        json!("2027-01-03T08:00:00Z")
    } else {
        json!("fixture:application-1")
    };
    let run = flow
        .admit(
            &caller,
            "accept",
            "delivery",
            json!({"finding":"blocked",reserved:value}),
            None,
        )
        .await
        .unwrap()
        .run;
    (flow, caller, run, dir)
}

/// The run waits for an operator. Its deadline can still schedule a turn.
async fn stopped(flow: &Flow, caller: &Principal, run: Uuid, at: &mut i64, reason: &str) {
    assert!(!matches!(work(flow, run, at).await, Turn::Done(_)));
    let status = flow.status(caller, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some(reason));
}

async fn ended(flow: &Flow, caller: &Principal, run: Uuid, at: &mut i64) {
    let turn = work(flow, run, at).await;
    let status = flow.status(caller, run).await.unwrap();
    assert!(matches!(turn, Turn::Done(_)), "{:?}", status.reason);
}

#[tokio::test]
async fn a_first_refusal_was_not_sent_and_cancelling_asks_nobody() {
    let owner = Scripted::new([Some(Observation::Refused)]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    stopped(&flow, &caller, run, &mut at, "not-sent").await;
    command(&flow, &caller, run, Action::Cancel).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "suppressed");
}

#[tokio::test]
async fn the_deadline_of_the_process_ends_a_run_that_waits_after_a_refusal() {
    let owner = Scripted::new([Some(Observation::Refused)]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    stopped(&flow, &caller, run, &mut at, "not-sent").await;
    // Move the deadline of this disposable run into the past.
    let db = flow.db.protected_session().await.unwrap();
    let stored: Value = db
        .query_one("SELECT state FROM flow_execution WHERE run_id=$1", &[&run])
        .await
        .unwrap()
        .get(0);
    let mut state: registry_flow_core::Execution = serde_json::from_value(stored).unwrap();
    state.deadline = state.logical_time;
    let deadline = chrono::DateTime::from_timestamp_millis(state.deadline).unwrap();
    let stored = json!(state);
    db.execute(
        "UPDATE flow_execution SET state=$2,state_digest=$3,deadline=$4 WHERE run_id=$1",
        &[&run, &stored, &digest(&stored).unwrap(), &deadline],
    )
    .await
    .unwrap();
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "suppressed");
}

#[tokio::test]
async fn a_refused_first_try_can_be_sent_after_its_cause_was_corrected() {
    let owner = Scripted::new([
        Some(Observation::Refused),
        Some(Observation::Confirmed {
            output: json!({"status":"accepted","message":"fixture:message-1"}),
            evidence: json!({"kept":true}),
            completed_at: None,
        }),
    ]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    stopped(&flow, &caller, run, &mut at, "not-sent").await;
    command(&flow, &caller, run, Action::Reconcile).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_refused_first_try_can_be_sent_after_its_recovery_time() {
    let owner = Scripted::new([
        Some(Observation::Refused),
        Some(Observation::Confirmed {
            output: json!({"status":"accepted","message":"fixture:message-1"}),
            evidence: json!({"kept":true}),
            completed_at: None,
        }),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    stopped(&flow, &caller, run, &mut at, "not-sent").await;
    // The office needs longer than the recovery time to correct the cause.
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET recovery_until=clock_timestamp() WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    command(&flow, &caller, run, Action::Reconcile).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_message_that_never_left_goes_with_its_only_attempt() {
    let owner = Scripted::new([
        Some(Observation::NotDispatched),
        Some(Observation::NotDispatched),
        Some(Observation::Unknown),
        // Without a further attempt the owner alone can say what happened.
        Some(Observation::Confirmed {
            output: json!({"status":"accepted","message":"fixture:message-1"}),
            evidence: json!({"kept":true}),
            completed_at: None,
        }),
    ]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Dispatch, Mode::Dispatch, Mode::Lookup]
    );
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_busy_receiver_gets_the_same_message_after_the_wait_it_asked_for() {
    let owner = Scripted::new([
        Some(Observation::Busy {
            retry_after_seconds: Some(3),
        }),
        Some(Observation::Confirmed {
            output: json!({"status":"accepted","message":"fixture:message-1"}),
            evidence: json!({"kept":true}),
            completed_at: None,
        }),
    ]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let started = std::time::Instant::now();
    let mut at = 1;
    ended(&flow, &caller, run, &mut at).await;
    // The usual delay is one second.
    assert!(started.elapsed() >= std::time::Duration::from_millis(2900));
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

fn accepted() -> Option<Observation> {
    Some(Observation::Confirmed {
        output: json!({"status":"accepted","message":"fixture:message-1"}),
        evidence: json!({"kept":true}),
        completed_at: None,
    })
}

/// Let the given time pass for the only operation of this disposable run.
async fn pass(flow: &Flow, run: Uuid, hours: i32) {
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET
            first_handed_at=first_handed_at-make_interval(hours=>$2),
            next_check=next_check-make_interval(hours=>$2),
            recovery_until=recovery_until-make_interval(hours=>$2) WHERE run_id=$1",
        &[&run, &hours],
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a_message_waits_a_whole_day_for_a_receiver_that_asked_for_it() {
    let owner = Scripted::new([
        Some(Observation::Busy {
            retry_after_seconds: Some(86_400),
        }),
        accepted(),
    ]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "waiting");
    assert_eq!(status.reason.as_deref(), Some("owner-busy"));
    let next = status.check_expected_at.unwrap() - Utc::now();
    assert!(next > Duration::hours(23), "{next}");
    // The recovery time of this message is one minute.
    pass(&flow, run, 25).await;
    at += 1;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_wait_that_the_receiver_asked_for_is_not_taken_from_the_recovery_time() {
    let owner = Scripted::new([
        Some(Observation::Unknown),
        Some(Observation::NoReceipt),
        Some(Observation::Busy {
            retry_after_seconds: Some(120),
        }),
        accepted(),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    let db = flow.db.protected_session().await.unwrap();
    let kept: bool = db
        .query_one(
            "SELECT next_check>=clock_timestamp()+interval '110 seconds'
                AND recovery_until>next_check AND first_handed_at IS NOT NULL
             FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert!(kept);
    db.execute(
        "UPDATE flow_effects SET next_check=clock_timestamp() WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    at += 1;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_message_outlasts_a_receiver_that_is_away_for_three_hours() {
    let owner = Scripted::new([accepted()]);
    owner.absent("question", usize::MAX);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    for _ in 0..4 {
        step(&flow, run, at, false).await;
        at += 1;
    }
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("owner-unavailable"));
    pass(&flow, run, 3).await;
    owner.absent("question", 0);
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_refusal_after_a_busy_answer_was_not_sent_either() {
    let owner = Scripted::new([
        Some(Observation::Busy {
            retry_after_seconds: None,
        }),
        Some(Observation::Refused),
        prevented(),
    ]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    stopped(&flow, &caller, run, &mut at, "not-sent").await;
    command(&flow, &caller, run, Action::Cancel).await;
    command(&flow, &caller, run, Action::Reconcile).await;
    ended(&flow, &caller, run, &mut at).await;
    // The receiver was busy once, so it is asked to close the key.
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "prevented");
}

#[tokio::test]
async fn cancelling_after_a_busy_receiver_closes_the_key() {
    let owner = Scripted::new([
        Some(Observation::Busy {
            retry_after_seconds: Some(20),
        }),
        prevented(),
    ]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    // It waits as long as the receiver asked.
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    command(&flow, &caller, run, Action::Cancel).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "prevented");
}

/// One step at a time, until the owner has seen this many calls.
async fn called(flow: &Flow, run: Uuid, at: &mut i64, owner: &Scripted, calls: usize) {
    while owner.modes().len() < calls {
        assert!(*at < 10);
        step(flow, run, *at, false).await;
        *at += 1;
    }
}

async fn outcome(flow: &Flow, caller: &Principal, run: Uuid) -> String {
    flow.status(caller, run).await.unwrap().state
}

/// The receiver is back after the stop. The scripted owner fails the test at
/// any call beyond these.
async fn stopped_after(first: Observation, calls: &[Mode], end: &str) {
    let owner = Scripted::new([Some(first), prevented()]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 1).await;
    command(&flow, &caller, run, Action::Cancel).await;
    command(&flow, &caller, run, Action::Reconcile).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), calls);
    assert_eq!(disposition(&flow, run).await, end);
    assert_eq!(outcome(&flow, &caller, run).await, "cancelled");
}

#[tokio::test]
async fn a_stopped_message_that_never_left_is_never_sent() {
    stopped_after(Observation::NotDispatched, &[Mode::Dispatch], "suppressed").await;
}

#[tokio::test]
async fn a_stopped_message_to_a_busy_receiver_is_never_sent_again() {
    let busy = Observation::Busy {
        retry_after_seconds: None,
    };
    stopped_after(busy, &[Mode::Dispatch, Mode::Close], "prevented").await;
}

#[tokio::test]
async fn a_stopped_message_that_may_have_been_taken_asks_its_owner() {
    let calls = [Mode::Dispatch, Mode::Close];
    stopped_after(Observation::Unknown, &calls, "prevented").await;
}

#[tokio::test]
async fn a_stopped_document_that_may_have_been_taken_asks_its_owner() {
    let owner = Scripted::new([Some(Observation::Unknown), prevented()]);
    let (flow, caller, run, _dir) = started(owner.clone(), true).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 1).await;
    command(&flow, &caller, run, Action::Cancel).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "prevented");
}

#[tokio::test]
async fn a_stop_records_a_message_that_was_accepted_before_it() {
    let owner = Scripted::new([
        Some(Observation::Unknown),
        Some(Observation::Confirmed {
            output: json!({"status":"accepted","message":"fixture:message-1"}),
            evidence: json!({"kept":true}),
            completed_at: None,
        }),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 1).await;
    command(&flow, &caller, run, Action::Cancel).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "committed");
    assert_eq!(outcome(&flow, &caller, run).await, "cancelled");
}

#[tokio::test]
async fn a_message_that_nobody_took_can_be_stopped_after_its_recovery_time() {
    let owner = Scripted::new([
        Some(Observation::Busy {
            retry_after_seconds: Some(20),
        }),
        prevented(),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 1).await;
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET recovery_until=clock_timestamp(),next_check=clock_timestamp()
        WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    stopped(&flow, &caller, run, &mut at, "recovery-expired").await;
    command(&flow, &caller, run, Action::Cancel).await;
    command(&flow, &caller, run, Action::Reconcile).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "prevented");
}

#[tokio::test]
async fn a_later_refusal_leaves_the_first_try_open_and_cancelling_closes_the_key() {
    let owner = Scripted::new([
        Some(Observation::Unknown),
        Some(Observation::NoReceipt),
        Some(Observation::Refused),
        prevented(),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    stopped(&flow, &caller, run, &mut at, "unknown").await;
    command(&flow, &caller, run, Action::Cancel).await;
    // Held work asks its owner only when an operator orders the check.
    command(&flow, &caller, run, Action::Reconcile).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Dispatch, Mode::Close]
    );
    assert_eq!(disposition(&flow, run).await, "prevented");
}

#[tokio::test]
async fn a_try_that_a_dead_worker_handed_over_stays_the_first_one() {
    let owner = Scripted::new([
        None,
        Some(Observation::NoReceipt),
        Some(Observation::Refused),
        prevented(),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    tokio::select! {
        _ = owner.left.notified() => {}
        _ = work(&flow, run, &mut at) => panic!("expected an interrupted worker"),
    }
    // Another worker takes over without the wait for the lease.
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET leased_until=clock_timestamp(),next_check=clock_timestamp()
        WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    at += 1;
    stopped(&flow, &caller, run, &mut at, "unknown").await;
    command(&flow, &caller, run, Action::Cancel).await;
    // Held work asks its owner only when an operator orders the check.
    command(&flow, &caller, run, Action::Reconcile).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes().last(), Some(&Mode::Close));
}

#[tokio::test]
async fn cancelling_a_letter_closes_its_key_although_its_owner_has_none() {
    let owner = Scripted::new([None, prevented()]);
    let (flow, caller, run, _dir) = started(owner.clone(), true).await;
    let mut at = 1;
    tokio::select! {
        _ = owner.left.notified() => {}
        _ = work(&flow, run, &mut at) => panic!("expected an interrupted worker"),
    }
    command(&flow, &caller, run, Action::Cancel).await;
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET leased_until=clock_timestamp(),next_check=clock_timestamp()
        WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    at += 1;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "prevented");
}

#[tokio::test]
async fn only_an_answer_without_a_receipt_permits_the_same_letter_again() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let owner = Scripted::new([
        Some(Observation::Unknown),
        // A timeout of the lookup proves nothing, so the next call looks again.
        Some(Observation::Unknown),
        Some(Observation::NoReceipt),
        Some(Observation::Confirmed {
            output: json!({"status":"rendered","content":"fixture:letter","digest":digest,
                "length":12,"mediaType":"pdf"}),
            evidence: json!({"kept":true}),
            completed_at: None,
        }),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), true).await;
    let mut at = 1;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Lookup, Mode::Dispatch]
    );
    assert_eq!(disposition(&flow, run).await, "committed");
}

/// An owner whose preparation names an account, as every real one does.
fn known(answers: impl IntoIterator<Item = Option<Observation>>) -> Arc<Scripted> {
    Scripted::prepared(Some(json!({"caller":"first"})), answers)
}

/// The run waits by itself and names the cause.
async fn waits_for_the_account(flow: &Flow, caller: &Principal, run: Uuid, at: &mut i64) {
    assert!(matches!(step(flow, run, *at, false).await, Turn::Wait(_)));
    *at += 1;
    let status = flow.status(caller, run).await.unwrap();
    assert_eq!(status.state, "waiting");
    assert_eq!(status.reason.as_deref(), Some("account-changed"));
}

#[tokio::test]
async fn a_lost_answer_waits_for_the_account_that_sent_the_message() {
    let owner = known([
        Some(Observation::Unknown),
        Some(Observation::OtherAccount),
        Some(Observation::OtherAccount),
        accepted(),
    ]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 2).await;
    waits_for_the_account(&flow, &caller, run, &mut at).await;
    // The account is back, and nobody has to order the check.
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Lookup, Mode::Lookup]
    );
    assert_eq!(owner.preparations(), 1);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_stopped_message_waits_for_the_account_that_sent_it() {
    let owner = known([
        Some(Observation::Unknown),
        Some(Observation::OtherAccount),
        accepted(),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 1).await;
    command(&flow, &caller, run, Action::Cancel).await;
    called(&flow, run, &mut at, &owner, 2).await;
    waits_for_the_account(&flow, &caller, run, &mut at).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "committed");
    assert_eq!(outcome(&flow, &caller, run).await, "cancelled");
}

#[tokio::test]
async fn an_account_changed_before_the_first_send_does_the_work_itself() {
    let owner = known([Some(Observation::OtherAccount), accepted()]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch]);
    assert_eq!(owner.preparations(), 2);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_message_that_no_account_sent_can_be_stopped_without_asking() {
    stopped_after(Observation::OtherAccount, &[Mode::Dispatch], "suppressed").await;
}

#[tokio::test]
async fn an_account_changed_before_a_repeat_sends_nothing() {
    let owner = known([
        Some(Observation::Unknown),
        Some(Observation::NoReceipt),
        Some(Observation::OtherAccount),
        Some(Observation::OtherAccount),
        accepted(),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(
        owner.modes(),
        [
            Mode::Dispatch,
            Mode::Lookup,
            Mode::Dispatch,
            Mode::Lookup,
            Mode::Lookup
        ]
    );
    assert_eq!(owner.preparations(), 1);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_first_refusal_leaves_the_work_to_the_present_account() {
    let owner = known([
        Some(Observation::Refused),
        Some(Observation::OtherAccount),
        accepted(),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    stopped(&flow, &caller, run, &mut at, "not-sent").await;
    command(&flow, &caller, run, Action::Reconcile).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch; 3]);
    assert_eq!(owner.preparations(), 2);
    assert_eq!(disposition(&flow, run).await, "committed");
}

/// The first request may have arrived. No refusal of a later call changes that.
async fn refused_later(answers: Vec<Observation>, reason: &str, calls: &[Mode]) {
    let count = answers.len() + 1;
    let end = [Some(Observation::OtherAccount), accepted()];
    let owner = known(answers.into_iter().map(Some).chain(end));
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    stopped(&flow, &caller, run, &mut at, reason).await;
    command(&flow, &caller, run, Action::Reconcile).await;
    called(&flow, run, &mut at, &owner, count).await;
    waits_for_the_account(&flow, &caller, run, &mut at).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), calls);
    assert_eq!(owner.preparations(), 1);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_refused_lookup_does_not_hand_the_message_to_another_account() {
    refused_later(
        vec![Observation::Unknown, Observation::Denied],
        "authority-denied",
        &[Mode::Dispatch, Mode::Lookup, Mode::Lookup, Mode::Lookup],
    )
    .await;
}

#[tokio::test]
async fn a_refused_repeat_does_not_hand_the_message_to_another_account() {
    refused_later(
        vec![
            Observation::Unknown,
            Observation::NoReceipt,
            Observation::Refused,
        ],
        "unknown",
        &[
            Mode::Dispatch,
            Mode::Lookup,
            Mode::Dispatch,
            Mode::Lookup,
            Mode::Lookup,
        ],
    )
    .await;
}

#[tokio::test]
async fn a_message_whose_time_ends_under_another_account_says_so() {
    let owner = known([
        Some(Observation::Unknown),
        Some(Observation::OtherAccount),
        accepted(),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 2).await;
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET recovery_until=clock_timestamp(),next_check=clock_timestamp()
        WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    stopped(&flow, &caller, run, &mut at, "account-changed").await;
    command(&flow, &caller, run, Action::Reconcile).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
    assert_eq!(disposition(&flow, run).await, "committed");
}
