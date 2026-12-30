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

/// What the step of the run sends.
#[derive(Clone, Copy, PartialEq)]
enum Sends {
    Letter,
    Message,
    /// A message that a stored document can be opened.
    Notice,
}

async fn started(owner: Arc<Scripted>, letter: bool) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    limited(owner, letter, 3).await
}

async fn limited(
    owner: Arc<Scripted>,
    letter: bool,
    attempts: i16,
) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    let sends = if letter {
        Sends::Letter
    } else {
        Sends::Message
    };
    sending(owner, sends, attempts).await
}

async fn sending(
    owner: Arc<Scripted>,
    sends: Sends,
    attempts: i16,
) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    let letter = sends == Sends::Letter;
    let mut files = recovery::project(false);
    let mut source: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    let reserved: &[(&str, &str, &str)] = match sends {
        Sends::Letter => &[("issuedAt", "instant", "2027-01-03T08:00:00Z")],
        Sends::Message => &[("application", "reference", "fixture:application-1")],
        Sends::Notice => &[
            ("application", "reference", "fixture:application-1"),
            ("document", "reference", "fixture:document-1"),
        ],
    };
    for (name, kind, _) in reserved {
        let field = json!({"type":kind,"basis":"confirmed"});
        source["requests"]["submit"]["fields"][name] = field.clone();
        let op = &mut source["operations"]["check"][0];
        op["inputs"][name] = field;
        op["origins"][name] = json!({"start":true,"group":"filing","field":name});
    }
    let op = &mut source["operations"]["check"][0];
    let object = op.as_object_mut().unwrap();
    object.remove("outputs");
    let settings = if letter {
        object["activity"] = json!("render-document");
        json!({"documentType":"letter","version":"1","locale":"en"})
    } else {
        object["activity"] = json!("send-message");
        let evidence = if sends == Sends::Notice {
            "delivered"
        } else {
            "accepted"
        };
        json!({"sender":"office","template":"ready","version":"1","locale":"en",
            "selector":"licensing-office","evidence":evidence})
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
    let values: String = reserved
        .iter()
        .map(|(name, ..)| format!(r#"<flow:input name="{name}" from="start.{name}"/>"#))
        .collect();
    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    *xml = std::str::from_utf8(xml)
        .unwrap()
        .replace(
            r#"ref="office.check">"#,
            &format!(r#"ref="office.check"{written}>{values}"#),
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
    let mut input = json!({"finding":"blocked"});
    for (name, _, value) in reserved {
        input[name] = json!(value);
    }
    let run = flow
        .admit(&caller, "accept", "delivery", input, None)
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

/// Move the deadline of this disposable run into the past.
async fn past_deadline(flow: &Flow, run: Uuid) {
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
}

#[tokio::test]
async fn the_deadline_of_the_process_ends_a_run_that_waits_after_a_refusal() {
    let owner = Scripted::new([Some(Observation::Refused)]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    stopped(&flow, &caller, run, &mut at, "not-sent").await;
    past_deadline(&flow, run).await;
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

const SENT: &str = "2027-01-03T08:00:00Z";
const ENDED: &str = "2027-01-03T08:00:05Z";
const REPORTED: &str = "2027-01-03T08:00:09Z";

/// The report of a delivery, and what became of the access that it announced.
fn delivered(access: &str) -> Option<Observation> {
    let mut announced = json!({"state":access,"grant":"fixture:grant-1","sentAt":SENT});
    if access == "ended" {
        announced["endedAt"] = json!(ENDED);
    }
    Some(Observation::Confirmed {
        output: json!({"status":"delivered","message":"fixture:message-1"}),
        evidence: json!({"trace":{"step":"send"},"receipt":{"status":"delivered",
            "receipt":"private-receipt","reportedAt":REPORTED},"announcedAccess":announced}),
        completed_at: None,
    })
}

/// The access had ended before the message left, so its key was closed.
fn access_ended() -> Option<Observation> {
    Some(Observation::Confirmed {
        output: json!({"status":"access-ended"}),
        evidence: json!({"trace":{"step":"send"},
            "receipt":{"prevented":true,"messageKey":"fixture:key-1","requestDigest":"fixture:digest-1"},
            "announcedAccess":{"state":"ended","grant":"fixture:grant-1"}}),
        completed_at: None,
    })
}

/// What an operator sees of the announced access. The caller does not see it.
async fn announced(flow: &Flow, caller: &Principal, run: Uuid) -> Value {
    let own = json!(flow.status(caller, run).await.unwrap());
    assert!(!own.to_string().contains("announcedAccess"));
    let mut viewer = caller.clone();
    viewer.permissions = vec![Permission::ReadAll];
    let status = json!(flow.status(&viewer, run).await.unwrap());
    let details = status["occurrences"]["details"].as_object().unwrap();
    assert_eq!(details.len(), 1);
    details.values().next().unwrap()["announcedAccess"].clone()
}

/// The run keeps the delivery as its proof, until its content is erased like
/// that of any other run.
async fn proven_then_erased(flow: &Flow, run: Uuid) {
    assert_eq!(disposition(flow, run).await, "committed");
    let db = flow.db.protected_session().await.unwrap();
    let evidence = || async {
        db.query_one("SELECT evidence FROM flow_effects WHERE run_id=$1", &[&run])
            .await
            .unwrap()
            .get::<_, Value>(0)
    };
    let kept = evidence().await;
    assert_eq!(kept["announcedAccess"]["grant"], "fixture:grant-1");
    assert_eq!(kept["receipt"]["receipt"], "private-receipt");
    // Move the end of this disposable run past its retention.
    db.execute(
        "UPDATE flow_runs SET admitted_at=clock_timestamp()-interval '3 hours',
         checked_at=clock_timestamp()-interval '2 hours',
         ended_at=clock_timestamp()-interval '2 hours' WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    flow.db.expire_payloads().await.unwrap();
    let left: String = db
        .query_one(
            "SELECT row_to_json(r)::text||row_to_json(e)::text FROM flow_runs r
             JOIN flow_effects e USING(run_id)
             WHERE run_id=$1 AND r.payload_erased_at IS NOT NULL",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        !left.contains("private-receipt") && !left.contains("fixture:application-1"),
        "{left}"
    );
    assert!(evidence().await["digest"].is_string());
}

/// The person got the message. Whether they still can open the document is a
/// fact for the record, and holds nothing.
async fn arrived(access: &str) {
    let owner = Scripted::new([delivered(access)]);
    let (flow, caller, run, _dir) = sending(owner.clone(), Sends::Notice, 3).await;
    let mut at = 1;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(outcome(&flow, &caller, run).await, "completed");
    let mut seen = json!({"state":access,"sentAt":SENT,"reportedAt":REPORTED});
    if access == "ended" {
        // The operator sees that it had ended before the message arrived.
        seen["endedAt"] = json!(ENDED);
    }
    assert_eq!(announced(&flow, &caller, run).await, seen);
    proven_then_erased(&flow, run).await;
}

#[tokio::test]
async fn a_message_that_arrived_after_its_access_ended_goes_on_to_the_end() {
    arrived("ended").await;
}

#[tokio::test]
async fn a_message_whose_access_nobody_could_check_goes_on_to_the_end() {
    arrived("not-confirmed").await;
}

#[tokio::test]
async fn a_message_whose_access_ended_before_it_left_has_its_own_outcome() {
    let owner = Scripted::new([access_ended()]);
    let (flow, caller, run, _dir) = sending(owner.clone(), Sends::Notice, 3).await;
    let mut at = 1;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(outcome(&flow, &caller, run).await, "completed");
    assert_eq!(
        announced(&flow, &caller, run).await,
        json!({"state":"ended"})
    );
}

/// A worker finds the access ended, closes the key and answers slowly. The run
/// is cancelled, and another worker closes the same key. Both answers are true,
/// so the run ends, whichever is recorded first.
async fn one_key_closed_twice(cancel_first: bool, end: &str) {
    let closed = Some(Observation::Closed {
        evidence: json!({"prevented":true,"messageKey":"fixture:key-1","requestDigest":"fixture:digest-1"}),
    });
    let owner = Scripted::new([access_ended(), closed]);
    let (flow, caller, run, _dir) = sending(owner.clone(), Sends::Notice, 3).await;
    *owner.late.lock().unwrap() = true;
    let mut early = 1;
    let slow = called(&flow, run, &mut early, &owner, 1);
    tokio::pin!(slow);
    tokio::select! {
        _ = owner.left.notified() => {}
        _ = &mut slow => panic!("expected a slow answer"),
    }
    command(&flow, &caller, run, Action::Cancel).await;
    // Another worker takes over without the wait for the lease.
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET leased_until=clock_timestamp(),next_check=clock_timestamp()
        WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    let mut at = 11;
    if cancel_first {
        step(&flow, run, at, false).await;
        owner.go.notify_one();
        slow.await;
    } else {
        *owner.late.lock().unwrap() = true;
        let closing = step(&flow, run, at, false);
        tokio::pin!(closing);
        tokio::select! {
            _ = owner.left.notified() => {}
            _ = &mut closing => panic!("expected a slow close"),
        }
        // The first one that waits goes on first.
        owner.go.notify_one();
        slow.await;
        owner.go.notify_one();
        closing.await;
    }
    at += 1;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, end);
    assert_eq!(outcome(&flow, &caller, run).await, "cancelled");
}

#[tokio::test]
async fn a_slow_answer_about_a_key_that_a_cancel_closed_too_ends_the_run() {
    one_key_closed_twice(true, "prevented").await;
}

#[tokio::test]
async fn a_cancel_closes_a_key_that_an_ended_access_closed_and_the_run_ends() {
    one_key_closed_twice(false, "committed").await;
}

/// The message had an unclear answer. After the cancel, its owner says that it
/// was delivered.
#[tokio::test]
async fn a_cancel_that_learns_of_a_delivery_after_the_access_ended_ends_the_run() {
    let owner = Scripted::new([Some(Observation::Unknown), delivered("ended")]);
    let (flow, caller, run, _dir) = sending(owner.clone(), Sends::Notice, 3).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 1).await;
    command(&flow, &caller, run, Action::Cancel).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    assert_eq!(outcome(&flow, &caller, run).await, "cancelled");
    assert_eq!(announced(&flow, &caller, run).await["state"], "ended");
    proven_then_erased(&flow, run).await;
}

/// The same when nobody cancels and the time of the process is over.
#[tokio::test]
async fn a_deadline_that_learns_of_a_delivery_after_the_access_ended_ends_the_run() {
    let owner = Scripted::new([Some(Observation::Unknown), delivered("ended")]);
    let (flow, caller, run, _dir) = sending(owner.clone(), Sends::Notice, 3).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 1).await;
    past_deadline(&flow, run).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    assert_eq!(announced(&flow, &caller, run).await["state"], "ended");
    proven_then_erased(&flow, run).await;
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
