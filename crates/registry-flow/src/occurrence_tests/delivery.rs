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
    drawn(owner, letter, attempts, None).await
}

/// `refused` is the outcome for which the author drew a path.
async fn drawn(
    owner: Arc<Scripted>,
    letter: bool,
    attempts: i16,
    refused: Option<&str>,
) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    let mut files = recovery::project(false);
    let mut source: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    let (reserved, kind) = if letter {
        ("issuedAt", "instant")
    } else {
        ("to", "string")
    };
    let mut field = json!({"type":kind,"basis":"confirmed"});
    if !letter {
        field["maximumLength"] = json!(254);
    }
    source["requests"]["submit"]["fields"][reserved] = field.clone();
    let op = &mut source["operations"]["check"][0];
    op["inputs"][reserved] = field;
    op["origins"][reserved] = json!({"start":true,"group":"filing","field":reserved});
    let object = op.as_object_mut().unwrap();
    object.remove("outputs");
    if let Some(refused) = refused {
        let made = if letter { "rendered" } else { "accepted" };
        let codes = json!({"status":{"type":"code","basis":"confirmed","codes":[made,refused]}});
        object.insert("outputs".into(), codes);
    }
    let settings = if letter {
        object["activity"] = json!("render-document");
        json!({"documentType":"letter","version":"1","locale":"en"})
    } else {
        object["activity"] = json!("send-message");
        json!({"sender":"office","template":"ready","version":"1","locale":"en",
            "evidence":"accepted"})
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
        json!("person@example.test")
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

#[tokio::test]
async fn a_first_refusal_was_not_sent_and_cancelling_asks_nobody() {
    let owner = Scripted::new([Some(Observation::Refused)]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Blocked));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("not-sent"));
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "suppressed");
}

async fn takes_the_path_of_a_refusal(letter: bool, refused: &str) {
    let owner = Scripted::new([Some(Observation::Refused)]);
    let (flow, _caller, run, _dir) = drawn(owner.clone(), letter, 3, Some(refused)).await;
    assert!(matches!(work(&flow, run, &mut 1).await, Turn::Done(_)));
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_refused_message_takes_the_path_that_the_author_drew_for_it() {
    takes_the_path_of_a_refusal(false, "refused").await;
}

#[tokio::test]
async fn a_failed_letter_takes_the_path_that_the_author_drew_for_it() {
    takes_the_path_of_a_refusal(true, "failed").await;
}

#[tokio::test]
async fn an_unclear_answer_never_takes_the_path_of_a_refusal() {
    let owner = Scripted::new([
        Some(Observation::Unknown),
        Some(Observation::NoReceipt),
        Some(Observation::Refused),
        prevented(),
    ]);
    let (flow, caller, run, _dir) = drawn(owner.clone(), false, 3, Some("refused")).await;
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Blocked));
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(owner.modes().last(), Some(&Mode::Close));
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
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Blocked));
    command(&flow, &caller, run, Action::Reconcile).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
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
    let (flow, _caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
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
    let (flow, _caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let started = std::time::Instant::now();
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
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
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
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
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Blocked));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("unknown"));
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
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
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Blocked));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("unknown"));
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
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
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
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
    let (flow, _caller, run, _dir) = started(owner.clone(), true).await;
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Lookup, Mode::Dispatch]
    );
    assert_eq!(disposition(&flow, run).await, "committed");
}
