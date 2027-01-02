// SPDX-License-Identifier: Apache-2.0
//! How a letter and an email recover after a lost answer, a refusal and a
//! cancellation. Each test requires its own empty disposable ledger.
use super::absent_owner::{accepted as taken, answered};
use super::not_dispatched::{attempts, goes_on, write_once};
use super::scripted::{disposition, work, Scripted};
use super::*;
use uuid::Uuid;

pub(super) fn prevented() -> Option<Observation> {
    Some(Observation::Closed {
        evidence: json!({"prevented":true}),
    })
}

async fn started(owner: Arc<Scripted>, letter: bool) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    limited(owner, letter, 3).await
}

pub(super) async fn limited(
    owner: Arc<Scripted>,
    letter: bool,
    attempts: i16,
) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    let (flow, caller, dir) = office(owner, letter, attempts).await;
    let run = filed(&flow, &caller, letter, 1).await;
    (flow, caller, run, dir)
}

pub(super) async fn office(
    owner: Arc<Scripted>,
    letter: bool,
    attempts: i16,
) -> (Flow, Principal, tempfile::TempDir) {
    recovering(owner, letter, Some(attempts)).await
}

async fn recovering(
    owner: Arc<Scripted>,
    letter: bool,
    attempts: Option<i16>,
) -> (Flow, Principal, tempfile::TempDir) {
    drawn(owner, letter, attempts, None).await
}

/// Without `attempts` the contract leaves `recovery` out. `refused` is the
/// outcome for which the author drew a path.
async fn drawn(
    owner: Arc<Scripted>,
    letter: bool,
    attempts: Option<i16>,
    refused: Option<&str>,
) -> (Flow, Principal, tempfile::TempDir) {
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
    let made = if letter { "rendered" } else { "accepted" };
    if let Some(refused) = refused {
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
    if let Some(attempts) = attempts {
        let mut recovery = json!({"method":"lookup","protection":"business-key","maximumAttempts":attempts,
            "retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":300});
        if !letter {
            recovery["settlement"] = json!("by-key");
        }
        object.insert("recovery".into(), recovery);
    } else {
        object.remove("recovery");
    }
    object.insert("settings".into(), settings.clone());
    object.insert("decision".into(), json!("none"));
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
    let mut process = std::str::from_utf8(xml).unwrap().replace(
        r#"ref="office.check">"#,
        &format!(
            r#"ref="office.check"{written}><flow:input name="{reserved}" from="start.{reserved}"/>"#
        ),
    );
    if !letter || refused.is_some() {
        let mut routes = format!(
            r#"<exclusiveGateway id="report"/>
            <sequenceFlow id="done" sourceRef="question" targetRef="report"/>
            <sequenceFlow id="made" sourceRef="report" targetRef="assess">
              <conditionExpression xsi:type="bpmn:tFormalExpression">question.status = "{made}"</conditionExpression>
            </sequenceFlow>"#
        );
        for code in refused
            .into_iter()
            .chain((!letter).then_some("no-recipient"))
        {
            routes += &format!(
                r#"<endEvent id="{code}"/>
                <sequenceFlow id="to_{code}" sourceRef="report" targetRef="{code}">
                  <conditionExpression xsi:type="bpmn:tFormalExpression">question.status = "{code}"</conditionExpression>
                </sequenceFlow>"#
            );
        }
        process = process.replace(
            r#"<sequenceFlow id="done" sourceRef="question" targetRef="assess"/>"#,
            &routes,
        );
    }
    *xml = process.into_bytes();
    worker_fixture(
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
            maximum_attempts: attempts.unwrap_or(10),
            retry_delay_seconds: if attempts.is_some() { 1 } else { 120 },
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: if attempts.is_some() { 60 } else { 3600 },
            receipt_seconds: if attempts.is_some() { 300 } else { 86_400 },
            business_uniqueness: true,
        },
    )
    .await
}

/// The runs of one test share its ledger.
pub(super) async fn filed(flow: &Flow, caller: &Principal, letter: bool, number: usize) -> Uuid {
    let input = if letter {
        json!({"finding":"blocked","issuedAt":"2027-01-03T08:00:00Z"})
    } else {
        json!({"finding":"blocked","to":format!("person@example{number}.test")})
    };
    flow.admit(caller, "accept", &format!("delivery-{number}"), input, None)
        .await
        .unwrap()
        .run
}

/// The run waits for an operator. Its deadline can still schedule a turn.
pub(super) async fn stopped(
    flow: &Flow,
    caller: &Principal,
    run: Uuid,
    at: &mut i64,
    reason: &str,
) {
    assert!(!matches!(work(flow, run, at).await, Turn::Done(_)));
    let status = flow.status(caller, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some(reason));
}

async fn ended(flow: &Flow, caller: &Principal, run: Uuid, at: &mut i64) {
    let turn = work(flow, run, at).await;
    let status = flow.status(caller, run).await.unwrap();
    assert!(matches!(turn, Turn::Done(_)), "{:?}", status.reason);
}

/// The tests of a refusal start with an owner that has said so. The host shows
/// which answers of a product mean it.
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

/// The log of this test alone. Every worker of a test runs on its thread.
#[derive(Clone, Default)]
struct Log(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// Log to this value until the guard is dropped.
    fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        let log = Self::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish();
        (log, tracing::subscriber::set_default(subscriber))
    }

    /// The fields of each line with this message. No line has a value of the
    /// run.
    fn lines(&self, message: &str) -> Vec<Value> {
        let written = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        for private in ["person@example1.test", "person", "blocked"] {
            assert!(!written.contains(private), "{written}");
        }
        written
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap()["fields"].take())
            .filter(|fields| fields["message"] == message)
            .collect()
    }
}

/// The step as its author named it.
async fn authored(flow: &Flow, run: Uuid) -> String {
    let db = flow.db.protected_session().await.unwrap();
    db.query_one(
        "SELECT request #>> '{protected,step}' FROM flow_effects WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap()
    .get(0)
}

#[tokio::test]
async fn a_held_message_writes_one_line_without_its_address_or_a_value() {
    let (log, _guard) = Log::start();
    let owner = Scripted::new([Some(Observation::Refused)]);
    let (flow, caller, run, _dir) = started(owner, false).await;
    stopped(&flow, &caller, run, &mut 1, "not-sent").await;
    let message = "a step is held for an operator";
    assert_eq!(
        log.lines(message),
        [
            json!({"run":run.to_string(),"step":authored(&flow, run).await,
            "reason":"not-sent","message":message})
        ]
    );
}

/// Move the deadline of this disposable run into the past.
pub(super) async fn expire(flow: &Flow, run: Uuid) {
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
    expire(&flow, run).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "suppressed");
}

async fn takes_the_path_of_a_refusal(letter: bool, refused: &str) {
    let owner = Scripted::new([Some(Observation::Refused)]);
    let (flow, caller, _dir) = drawn(owner.clone(), letter, Some(3), Some(refused)).await;
    let run = filed(&flow, &caller, letter, 1).await;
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
    let (flow, caller, _dir) = drawn(owner.clone(), false, Some(3), Some("refused")).await;
    let run = filed(&flow, &caller, false, 1).await;
    let mut at = 1;
    // The process deadline still wakes the worker while the send is held.
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "blocked");
    assert_eq!(status.reason.as_deref(), Some("unknown"));
    assert!(status.outcome.is_none());
    assert!(status.receipt.is_none());
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Dispatch]
    );
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Dispatch, Mode::Close]
    );
    assert_eq!(disposition(&flow, run).await, "prevented");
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
            limit: None,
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

pub(super) fn accepted() -> Option<Observation> {
    Some(Observation::Confirmed {
        output: json!({"status":"accepted","message":"fixture:message-1"}),
        evidence: json!({"kept":true}),
        completed_at: None,
    })
}

/// Let the given time pass for the only operation of this disposable run.
async fn pass(flow: &Flow, run: Uuid, hours: i32) {
    pass_minutes(flow, run, hours * 60).await;
}

async fn pass_minutes(flow: &Flow, run: Uuid, minutes: i32) {
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET
            first_handed_at=first_handed_at-make_interval(mins=>$2),
            next_check=next_check-make_interval(mins=>$2),
            recovery_until=recovery_until-make_interval(mins=>$2) WHERE run_id=$1",
        &[&run, &minutes],
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a_message_waits_a_whole_day_for_a_receiver_that_asked_for_it() {
    let owner = Scripted::new([
        Some(Observation::Busy {
            retry_after_seconds: Some(86_400),
            limit: None,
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

fn full(limit: Limit, seconds: Option<u64>) -> Option<Observation> {
    Some(Observation::Busy {
        retry_after_seconds: seconds,
        limit: Some(limit),
    })
}

#[tokio::test]
async fn a_message_names_the_limit_that_it_waits_for_and_logs_a_long_wait_once() {
    let (log, _guard) = Log::start();
    let owner = Scripted::new([full(Limit::Recipient, Some(86_400)), accepted()]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("owner-busy"));
    let until = status.check_expected_at.unwrap();
    let limit = detail(&flow, run).await.limit.unwrap();
    assert_eq!((limit.name, limit.until), (Limit::Recipient, until));
    let message = "a step waits for its owner for more than an hour";
    let mut lines = log.lines(message);
    let logged: chrono::DateTime<Utc> =
        serde_json::from_value(lines[0]["next_check"].take()).unwrap();
    assert!((logged - until).abs() < Duration::milliseconds(1));
    assert_eq!(
        lines,
        [
            json!({"run":run.to_string(),"step":authored(&flow, run).await,
            "next_check":null,"message":message})
        ]
    );
    pass(&flow, run, 25).await;
    at += 1;
    ended(&flow, &caller, run, &mut at).await;
    assert!(detail(&flow, run).await.limit.is_none());
    assert_eq!(log.lines(message).len(), 1);
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch]);
}

#[tokio::test]
async fn the_status_names_only_the_limit_that_still_holds_the_message() {
    let (log, _guard) = Log::start();
    // The second limit does not begin the wait again.
    let owner = Scripted::new([
        full(Limit::Rate, Some(3)),
        full(Limit::Daily, Some(20)),
        prevented(),
    ]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    assert_eq!(detail(&flow, run).await.limit.unwrap().name, Limit::Daily);
    let db = flow.db.protected_session().await.unwrap();
    let kept: bool = db
        .query_one(
            "SELECT split_part(reason,':',3)::bigint<extract(epoch FROM first_handed_at)+1
             FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert!(kept);
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(detail(&flow, run).await.limit.is_none());
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch, Mode::Close]);
    let message = "a step waits for its owner for more than an hour";
    assert!(log.lines(message).is_empty());
}

#[tokio::test]
async fn a_wait_that_the_receiver_asked_for_is_not_taken_from_the_recovery_time() {
    let owner = Scripted::new([
        Some(Observation::Unknown),
        Some(Observation::NoReceipt),
        Some(Observation::Busy {
            retry_after_seconds: Some(120),
            limit: None,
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
            limit: None,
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
            limit: None,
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
pub(super) async fn called(flow: &Flow, run: Uuid, at: &mut i64, owner: &Scripted, calls: usize) {
    while owner.modes().len() < calls {
        assert!(*at < 20);
        let turn = step(flow, run, *at, false).await;
        *at += 1;
        if let Turn::Wait(ms @ ..10_000) = turn {
            tokio::time::sleep(std::time::Duration::from_millis(ms + 20)).await;
        }
    }
}

/// The report arrives when the person can no longer open the document.
fn access_ended() -> Option<Observation> {
    Some(Observation::DeliveredAccessInactive {
        evidence: json!({"trace":{"step":"send"},"receipt":{"status":"delivered",
            "receipt":"private-receipt"},"grant":"fixture:grant-1"}),
    })
}

/// What an operator sees of the run.
async fn inspected(flow: &Flow, caller: &Principal, run: Uuid) -> Status {
    let mut viewer = caller.clone();
    viewer.permissions = vec![Permission::ReadAll];
    flow.status(&viewer, run).await.unwrap()
}

/// The cancelled run keeps the delivery as its proof, until its content is
/// erased like that of any other run.
async fn proven_then_erased(flow: &Flow, caller: &Principal, run: Uuid) {
    assert_eq!(disposition(flow, run).await, "closed");
    let status = inspected(flow, caller, run).await;
    assert_eq!(status.state, "cancelled");
    assert_eq!(status.reason.as_deref(), Some("delivered-access-inactive"));
    assert_eq!(status.outcome.as_deref(), Some("cancelled"));
    let db = flow.db.protected_session().await.unwrap();
    let evidence = || async {
        db.query_one("SELECT evidence FROM flow_effects WHERE run_id=$1", &[&run])
            .await
            .unwrap()
            .get::<_, Value>(0)
    };
    let kept = evidence().await;
    assert_eq!(kept["condition"], "delivered-access-inactive");
    assert_eq!(kept["receipt"]["receipt"]["receipt"], "private-receipt");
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
        !left.contains("private-receipt") && !left.contains("person@example"),
        "{left}"
    );
    assert!(evidence().await["digest"].is_string());
}

#[tokio::test]
async fn a_message_that_arrived_after_its_access_ended_waits_for_a_cancel() {
    let owner = Scripted::new([access_ended()]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    assert!(!matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    let status = inspected(&flow, &caller, run).await;
    assert_eq!(status.state, "blocked");
    assert_eq!(status.reason.as_deref(), Some("delivered-access-inactive"));
    assert_eq!(
        status.next_action.as_deref(),
        Some("operator-review-access")
    );
    assert!(flow.db.inspect().await.unwrap().blocked.is_empty());
    // There is nothing left to ask or to send.
    let again = Command {
        action: Action::Reconcile,
        command_id: Uuid::new_v4(),
        expected_revision: status.revision,
        reason_code: "requested".into(),
        report: None,
        send_again: false,
        even_if_changed: false,
    };
    // Only a caller who may see the steps learns that the notice arrived.
    for (who, reason) in [
        (&super::holds::operator(), "delivered-access-inactive"),
        (&caller, "authority-denied"),
    ] {
        let Err(Error::NothingToAsk(left)) = flow.command(who, run, &again).await else {
            panic!("a check of a notice that arrived does nothing");
        };
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].reason, reason);
    }
    command(&flow, &caller, run, Action::Cancel).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    proven_then_erased(&flow, &caller, run).await;
}

#[tokio::test]
async fn a_cancel_that_learns_of_a_delivery_after_the_access_ended_ends_the_run() {
    let owner = Scripted::new([Some(Observation::Unknown), access_ended()]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 1).await;
    command(&flow, &caller, run, Action::Cancel).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    proven_then_erased(&flow, &caller, run).await;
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
    // Only an owner that may have the message can be asked about it.
    match order(&flow, &caller, run, Action::Reconcile, false).await {
        Ok(status) => {
            assert_eq!(status.reconciled.unwrap().asked, 1);
            assert_ne!(calls, [Mode::Dispatch]);
        }
        Err(Error::NothingToAsk(left)) => {
            assert!(left.is_empty());
            assert_eq!(calls, [Mode::Dispatch]);
        }
        Err(other) => panic!("{other:?}"),
    }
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
        limit: None,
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
            limit: None,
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

#[tokio::test]
async fn an_order_during_an_ordinary_retry_does_not_stop_it() {
    let owner = Scripted::new([
        Some(Observation::Unknown),
        Some(Observation::NoReceipt),
        accepted(),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    for calls in 1..=2 {
        called(&flow, run, &mut at, &owner, calls).await;
        command(&flow, &caller, run, Action::Reconcile).await;
    }
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Dispatch]
    );
    assert_eq!(attempts(&flow, run).await, 2);
    assert_eq!(disposition(&flow, run).await, "committed");
}

/// What a supervisor reads about the only operation of the run.
async fn detail(flow: &Flow, run: Uuid) -> OccurrenceStatus {
    let viewer = Principal {
        subject: "synthetic-supervisor".into(),
        role: "operator".into(),
        permissions: vec![Permission::ReadAll],
    };
    let status = flow.status(&viewer, run).await.unwrap();
    let mut details = status.occurrences.unwrap().details.into_values();
    details.next().unwrap()
}

async fn offer(flow: &Flow, run: Uuid) -> Option<SendAgain> {
    detail(flow, run).await.send_again
}

/// A message that may have arrived, that has no attempt left, and that its
/// owner does not know. `then` follows the first ordered check.
async fn unknown_to_its_owner(
    then: impl IntoIterator<Item = Option<Observation>>,
) -> (Arc<Scripted>, Flow, Principal, Uuid, i64, tempfile::TempDir) {
    let known = [Observation::Unknown, Observation::NoReceipt];
    let owner = Scripted::new(known.into_iter().map(Some).chain(then));
    let (flow, caller, run, dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 1).await;
    assert!(offer(&flow, run).await.is_none());
    // Nobody can order a send before the owner was asked.
    let early = order(&flow, &caller, run, Action::Reconcile, true).await;
    assert!(matches!(early, Err(Error::Conflict)));
    command(&flow, &caller, run, Action::Reconcile).await;
    stopped(&flow, &caller, run, &mut at, "unknown").await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    let offer = offer(&flow, run).await.unwrap();
    assert_eq!(offer.risk, SendRisk::MayHaveArrived);
    assert_eq!(offer.connection, "office");
    assert!(offer.first_sent_at.is_some());
    (owner, flow, caller, run, at, dir)
}

#[tokio::test]
async fn a_message_that_may_have_arrived_goes_again_only_after_a_person_said_so() {
    let (owner, flow, caller, run, mut at, _dir) = unknown_to_its_owner([
        Some(Observation::NoReceipt),
        Some(Observation::NoReceipt),
        accepted(),
    ])
    .await;
    command(&flow, &caller, run, Action::Reconcile).await;
    stopped(&flow, &caller, run, &mut at, "unknown").await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
    order(&flow, &caller, run, Action::Reconcile, true)
        .await
        .unwrap();
    ended(&flow, &caller, run, &mut at).await;
    // The owner is asked once more, and then gets exactly one request.
    assert_eq!(owner.modes()[3..], [Mode::Lookup, Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "committed");
    let db = flow.db.protected_session().await.unwrap();
    let entries = db
        .query(
            "SELECT s.detail,s.actor_key=c.actor_key FROM flow_audit_intents s
             JOIN flow_audit_intents c ON c.run_id=s.run_id AND c.action='reconcile'
                AND c.detail->'sendAgain'='true'
             WHERE s.run_id=$1 AND s.action='send-again'",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].get::<_, bool>(1));
    let detail: Value = entries[0].get(0);
    assert_eq!(detail["order"], 1);
    assert_eq!(detail["ownerAnswer"], "no-receipt");
}

#[tokio::test]
async fn an_order_to_send_again_ends_with_the_answer_of_an_owner_that_knows_the_message() {
    let (owner, flow, caller, run, mut at, _dir) = unknown_to_its_owner([accepted()]).await;
    order(&flow, &caller, run, Action::Reconcile, true)
        .await
        .unwrap();
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn an_order_to_send_again_is_not_kept_for_an_owner_that_gives_no_answer() {
    let (owner, flow, caller, run, mut at, _dir) =
        unknown_to_its_owner([Some(Observation::Unknown), Some(Observation::NoReceipt)]).await;
    order(&flow, &caller, run, Action::Reconcile, true)
        .await
        .unwrap();
    stopped(&flow, &caller, run, &mut at, "owner-unavailable").await;
    assert!(offer(&flow, run).await.is_none());
    let repeated = order(&flow, &caller, run, Action::Reconcile, true).await;
    assert!(matches!(repeated, Err(Error::Conflict)));
    command(&flow, &caller, run, Action::Reconcile).await;
    stopped(&flow, &caller, run, &mut at, "unknown").await;
    assert_eq!(
        owner.modes()[1..],
        [Mode::Lookup, Mode::Lookup, Mode::Lookup]
    );
}

/// The time to send is over. Nobody answers the check that a person orders, so
/// Flow looks again by itself, and that look is due now.
pub(super) async fn an_order_that_nobody_answers(
    flow: &Flow,
    caller: &Principal,
    run: Uuid,
    at: &mut i64,
) {
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET recovery_until=clock_timestamp()-interval '1 second'
         WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    command(flow, caller, run, Action::Reconcile).await;
    assert!(matches!(work(flow, run, at).await, Turn::Wait(_)));
    let status = flow.status(caller, run).await.unwrap();
    assert_eq!(status.state, "waiting");
    let due = db
        .execute(
            "UPDATE flow_effects SET next_check=clock_timestamp()
             WHERE run_id=$1 AND next_check IS NOT NULL",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(due, 1);
}

/// The answer to the first request could not be used. `later` is the answer to
/// the look that Flow takes by itself.
async fn looked_at_again(
    later: Option<Observation>,
) -> (Arc<Scripted>, Flow, Principal, Uuid, i64, tempfile::TempDir) {
    let owner = Scripted::new([
        Some(Observation::Invalid),
        Some(Observation::Unknown),
        later,
    ]);
    let (flow, caller, run, dir) = started(owner.clone(), false).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 1).await;
    an_order_that_nobody_answers(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    (owner, flow, caller, run, at, dir)
}

#[tokio::test]
async fn a_good_answer_to_a_later_look_resolves_the_one_that_flow_could_not_use() {
    let (owner, flow, caller, run, mut at, _dir) = looked_at_again(accepted()).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

/// The first answer proves that the owner had the message, whatever it says now.
#[tokio::test]
async fn a_later_look_that_finds_nothing_offers_no_second_message() {
    let (owner, flow, caller, run, mut at, _dir) =
        looked_at_again(Some(Observation::NoReceipt)).await;
    stopped(&flow, &caller, run, &mut at, "invalid-evidence").await;
    assert!(offer(&flow, run).await.is_none());
    let again = order(&flow, &caller, run, Action::Reconcile, true).await;
    assert!(matches!(again, Err(Error::Conflict)));
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
}

#[tokio::test]
async fn a_cancel_after_the_order_to_send_again_wins() {
    let (owner, flow, caller, run, mut at, _dir) = unknown_to_its_owner([prevented()]).await;
    order(&flow, &caller, run, Action::Reconcile, true)
        .await
        .unwrap();
    command(&flow, &caller, run, Action::Cancel).await;
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.stopping.as_deref(), Some("cancel"));
    assert!(offer(&flow, run).await.is_none());
    let late = order(&flow, &caller, run, Action::Reconcile, true).await;
    assert!(matches!(late, Err(Error::NothingToSend)));
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "prevented");
}

#[tokio::test]
async fn nothing_is_sent_again_after_the_deadline_of_the_run() {
    let (owner, flow, caller, run, mut at, _dir) = unknown_to_its_owner([prevented()]).await;
    order(&flow, &caller, run, Action::Reconcile, true)
        .await
        .unwrap();
    expire(&flow, run).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "prevented");
}

#[tokio::test]
async fn the_offer_to_send_again_ends_with_the_deadline_of_the_run() {
    let (owner, flow, caller, run, mut at, _dir) = unknown_to_its_owner([prevented()]).await;
    assert!(offer(&flow, run).await.is_some());
    expire(&flow, run).await;
    assert!(offer(&flow, run).await.is_none());
    let late = order(&flow, &caller, run, Action::Reconcile, true).await;
    assert!(matches!(late, Err(Error::NothingToSend)));
    // A plain question is still allowed, and the owner closes the key.
    command(&flow, &caller, run, Action::Reconcile).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "prevented");
}

#[tokio::test]
async fn the_status_warns_when_the_owner_may_have_forgotten_the_key() {
    let (owner, flow, caller, run, mut at, _dir) =
        unknown_to_its_owner([Some(Observation::NoReceipt)]).await;
    // The contract states five minutes for the receipt.
    pass(&flow, run, 1).await;
    let risk = offer(&flow, run).await.unwrap().risk;
    assert_eq!(risk, SendRisk::KeyMayBeForgotten);
    command(&flow, &caller, run, Action::Reconcile).await;
    assert!(!matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
}

#[tokio::test]
async fn a_message_that_was_only_refused_goes_again_without_a_statement() {
    let owner = Scripted::new([
        Some(Observation::Busy {
            retry_after_seconds: None,
            limit: None,
        }),
        Some(Observation::Refused),
        Some(Observation::NoReceipt),
        accepted(),
    ]);
    let (flow, caller, run, _dir) = limited(owner.clone(), false, 1).await;
    let mut at = 1;
    stopped(&flow, &caller, run, &mut at, "not-sent").await;
    assert_eq!(offer(&flow, run).await.unwrap().risk, SendRisk::None);
    command(&flow, &caller, run, Action::Reconcile).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Dispatch, Mode::Lookup, Mode::Dispatch]
    );
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_denied_answer_is_no_proof_that_nothing_arrived() {
    let owner = Scripted::new([Some(Observation::Denied), Some(Observation::NoReceipt)]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    stopped(&flow, &caller, run, &mut at, "authority-denied").await;
    command(&flow, &caller, run, Action::Reconcile).await;
    stopped(&flow, &caller, run, &mut at, "unknown").await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
}

#[tokio::test]
async fn a_later_try_that_never_left_does_not_hide_the_first_one() {
    let owner = Scripted::new([
        Some(Observation::Unknown),
        Some(Observation::NoReceipt),
        Some(Observation::NotDispatched),
        prevented(),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone(), false).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 3).await;
    command(&flow, &caller, run, Action::Cancel).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes().last(), Some(&Mode::Close));
    assert_eq!(disposition(&flow, run).await, "prevented");
}

#[tokio::test]
async fn the_owner_is_asked_again_after_a_later_try_that_it_did_not_take() {
    // The first request can arrive while a later one is refused a connection
    // or told to wait.
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 3).await;
    for (number, later) in [
        Observation::NotDispatched,
        Observation::Busy {
            retry_after_seconds: None,
            limit: None,
        },
    ]
    .into_iter()
    .enumerate()
    {
        owner.then([
            Some(Observation::Unknown),
            Some(Observation::NoReceipt),
            Some(later),
            accepted(),
        ]);
        let run = filed(&flow, &caller, false, number).await;
        let mut at = 1;
        ended(&flow, &caller, run, &mut at).await;
        assert_eq!(
            owner.modes(),
            [Mode::Dispatch, Mode::Lookup, Mode::Dispatch, Mode::Lookup]
        );
        assert_eq!(disposition(&flow, run).await, "committed");
    }
}

#[tokio::test]
async fn only_a_dispatch_that_took_nothing_gives_its_attempt_back() {
    let now = Utc::now();
    let evidence = || json!({"id":"message"});
    let answers = [
        (Some(Observation::NotDispatched), 0),
        (Some(Observation::Refused), 0),
        (Some(Observation::OtherAccount), 0),
        (
            Some(Observation::Busy {
                retry_after_seconds: Some(3600),
                limit: None,
            }),
            0,
        ),
        // The answer was lost or cannot be read.
        (None, 1),
        (Some(Observation::Unknown), 1),
        (Some(Observation::Invalid), 1),
        (Some(Observation::Denied), 1),
        (Some(Observation::ConditionRefused), 1),
        (Some(Observation::ReturnUnavailable), 0),
        (Some(Observation::NoReceipt), 1),
        (Some(Observation::UploadRequired), 1),
        (Some(Observation::Pending), 1),
        (accepted(), 1),
        (
            Some(Observation::Confirmed {
                output: json!({"status":"delivered"}),
                evidence: evidence(),
                completed_at: None,
            }),
            1,
        ),
        (
            Some(Observation::DeliveredAccessInactive {
                evidence: evidence(),
            }),
            1,
        ),
        (
            Some(Observation::Expired {
                evidence: evidence(),
                expired_at: now,
            }),
            1,
        ),
        (
            Some(Observation::Closed {
                evidence: evidence(),
            }),
            1,
        ),
    ];
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), false, 3).await;
    for (row, (answer, counted)) in answers.into_iter().enumerate() {
        if let Some(answer) = &answer {
            assert_eq!(answer.took_nothing(), counted == 0, "row {row}");
        }
        owner.then([answer]);
        let run = filed(&flow, &caller, false, row).await;
        called(&flow, run, &mut 1, &owner, 1).await;
        assert_eq!(attempts(&flow, run).await, counted, "row {row}");
    }
}

#[tokio::test]
async fn a_document_is_made_again_without_a_statement() {
    // Whatever answered these requests, a second document changes nothing
    // outside Flow.
    let owner = Scripted::new([]);
    let (flow, caller, _dir) = office(owner.clone(), true, 1).await;
    // Only after a clear refusal is there nothing to look for first.
    for (number, (first, looked)) in [
        (Observation::Refused, false),
        (Observation::Denied, true),
        (Observation::Invalid, true),
        (Observation::Unknown, true),
    ]
    .into_iter()
    .enumerate()
    {
        let made = Observation::Confirmed {
            output: json!({"status":"rendered","content":"fixture:letter-1"}),
            evidence: json!({"kept":true}),
            completed_at: None,
        };
        let absent = looked.then_some(Some(Observation::NoReceipt));
        let answers = [Some(Some(first)), absent, Some(Some(made))];
        owner.then(answers.into_iter().flatten());
        let calls: Vec<Mode> = [
            Some(Mode::Dispatch),
            looked.then_some(Mode::Lookup),
            Some(Mode::Dispatch),
        ]
        .into_iter()
        .flatten()
        .collect();
        let run = filed(&flow, &caller, true, number).await;
        let mut at = 1;
        called(&flow, run, &mut at, &owner, 1).await;
        command(&flow, &caller, run, Action::Reconcile).await;
        called(&flow, run, &mut at, &owner, calls.len()).await;
        assert_eq!(owner.modes(), calls, "row {number}");
    }
}

/// The columns that keep the address, over the whole database.
async fn kept_address(flow: &Flow) -> Vec<String> {
    let db = flow.db.protected_session().await.unwrap();
    let columns = db
        .query(
            "SELECT c.table_name::text,c.column_name::text FROM information_schema.columns c
             JOIN information_schema.tables t USING(table_schema,table_name)
             WHERE c.table_schema=current_schema() AND t.table_type='BASE TABLE' ORDER BY 1,2",
            &[],
        )
        .await
        .unwrap();
    assert!(columns.len() > 50);
    let mut found = Vec::new();
    for row in columns {
        let (table, column): (String, String) = (row.get(0), row.get(1));
        let query = format!(
            "SELECT EXISTS(SELECT 1 FROM \"{table}\" WHERE \"{column}\"::text LIKE '%person@example%')"
        );
        if db.query_one(&query, &[]).await.unwrap().get(0) {
            found.push(format!("{table}.{column}"));
        }
    }
    found
}

/// Only the protected input, state and request of the run keep the address.
/// Audit, results, evidence, commands and the status never do.
async fn keeps_the_address_private(answers: Vec<Option<Observation>>, stop: bool) {
    let owner = Scripted::new(answers);
    let (flow, mut caller, run, _dir) = started(owner.clone(), false).await;
    caller.permissions.push(Permission::ReadAll);
    let mut at = 1;
    if stop {
        called(&flow, run, &mut at, &owner, 1).await;
        command(&flow, &caller, run, Action::Cancel).await;
        ended(&flow, &caller, run, &mut at).await;
    } else {
        work(&flow, run, &mut at).await;
    }
    for place in kept_address(&flow).await {
        assert!(
            matches!(
                place.as_str(),
                "flow_runs.input" | "flow_execution.state" | "flow_effects.request"
            ),
            "{place}"
        );
    }
    let status = flow.status(&caller, run).await.unwrap();
    assert!(!json!(status).to_string().contains("person@example"));
}

#[tokio::test]
async fn the_address_of_an_accepted_message_stays_private() {
    keeps_the_address_private(vec![Some(Observation::Unknown), accepted()], false).await;
}

#[tokio::test]
async fn the_address_of_a_refused_message_stays_private() {
    keeps_the_address_private(vec![Some(Observation::Refused)], false).await;
}

#[tokio::test]
async fn the_address_of_a_cancelled_message_stays_private() {
    keeps_the_address_private(vec![Some(Observation::Unknown), prevented()], true).await;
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
    // The account stays different until the owner's receipt period ends.
    pass(&flow, run, 1).await;
    stopped(&flow, &caller, run, &mut at, "account-changed").await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    command(&flow, &caller, run, Action::Reconcile).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

/// A message whose contract leaves out `recovery`, and whose answer got lost.
async fn lost_answer(
    then: impl IntoIterator<Item = Option<Observation>>,
) -> (Arc<Scripted>, Flow, Principal, Uuid, i64, tempfile::TempDir) {
    let owner = Scripted::new(std::iter::once(Some(Observation::Unknown)).chain(then));
    let (flow, caller, dir) = recovering(owner.clone(), false, None).await;
    let run = filed(&flow, &caller, false, 1).await;
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    (owner, flow, caller, run, at, dir)
}

/// The next question is this many minutes away, and up to one minute more.
async fn asks_in(flow: &Flow, caller: &Principal, run: Uuid, minutes: i64) {
    let status = flow.status(caller, run).await.unwrap();
    assert_eq!(status.state, "waiting", "{:?}", status.reason);
    let next = status.check_expected_at.unwrap() - Utc::now();
    let expected = Duration::minutes(minutes);
    assert!(
        next > expected - Duration::seconds(20) && next < expected + Duration::seconds(80),
        "{next}"
    );
}

#[tokio::test]
async fn a_receipt_is_found_after_five_hours_without_a_person() {
    let (owner, flow, caller, run, mut at, _dir) =
        lost_answer([Some(Observation::Unknown), accepted()]).await;
    pass(&flow, run, 4).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    asks_in(&flow, &caller, run, 12).await;
    pass(&flow, run, 1).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
    assert_eq!(attempts(&flow, run).await, 1);
    assert_eq!(disposition(&flow, run).await, "committed");
    let db = flow.db.protected_session().await.unwrap();
    let held: i64 = db
        .query_one(
            "SELECT count(*) FROM flow_audit_intents WHERE run_id=$1 AND action='held'",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(held, 0);
}

#[tokio::test]
async fn a_key_that_is_unknown_after_five_hours_asks_a_person_once() {
    let (owner, flow, caller, run, mut at, _dir) = lost_answer([
        Some(Observation::NoReceipt),
        Some(Observation::NoReceipt),
        accepted(),
    ])
    .await;
    pass(&flow, run, 5).await;
    stopped(&flow, &caller, run, &mut at, "unknown").await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    // The owner was asked already, so the order to send can come at once.
    let offer = offer(&flow, run).await.unwrap();
    assert_eq!(offer.risk, SendRisk::MayHaveArrived);
    order(&flow, &caller, run, Action::Reconcile, true)
        .await
        .unwrap();
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes()[2..], [Mode::Lookup, Mode::Dispatch]);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_cancel_works_at_once_in_a_long_pause() {
    let (owner, flow, caller, run, mut at, _dir) =
        lost_answer([Some(Observation::Unknown), prevented()]).await;
    pass(&flow, run, 20).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    asks_in(&flow, &caller, run, 60).await;
    command(&flow, &caller, run, Action::Cancel).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "prevented");
}

#[tokio::test]
async fn an_order_to_check_does_not_end_the_search_for_a_receipt() {
    let (owner, flow, caller, run, mut at, _dir) = lost_answer([
        Some(Observation::Unknown),
        Some(Observation::Unknown),
        accepted(),
    ])
    .await;
    pass(&flow, run, 4).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    command(&flow, &caller, run, Action::Reconcile).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    asks_in(&flow, &caller, run, 12).await;
    // An owner that is away for one check does not end it either.
    owner.absent("question", 1);
    pass(&flow, run, 1).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    asks_in(&flow, &caller, run, 15).await;
    pass(&flow, run, 1).await;
    ended(&flow, &caller, run, &mut at).await;
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Lookup, Mode::Lookup]
    );
    assert_eq!(attempts(&flow, run).await, 1);
}

#[tokio::test]
async fn the_search_for_a_receipt_ends_with_the_time_that_the_owner_keeps_it() {
    let (owner, flow, caller, run, mut at, _dir) = lost_answer([Some(Observation::Unknown)]).await;
    pass(&flow, run, 23).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    pass(&flow, run, 2).await;
    stopped(&flow, &caller, run, &mut at, "recovery-expired").await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.next_action.as_deref(), Some("operator-reconcile"));
}

/// A message that its receiver took, and whose delivery report is missing.
async fn missing_report(
    then: impl IntoIterator<Item = Option<Observation>>,
) -> (Arc<Scripted>, Flow, Principal, Uuid, i64, tempfile::TempDir) {
    let taken = [taken(600), Some(Observation::Pending)];
    let owner = Scripted::new(taken.into_iter().chain(then));
    let (flow, caller, dir) = recovering(owner.clone(), false, None).await;
    let run = filed(&flow, &caller, false, 1).await;
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    (owner, flow, caller, run, at, dir)
}

#[tokio::test]
async fn a_report_that_comes_after_five_hours_needs_no_person() {
    let (owner, flow, caller, run, mut at, _dir) =
        missing_report([Some(Observation::Pending), accepted()]).await;
    // The phone is off, and the time to send the message ends.
    pass(&flow, run, 5).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    asks_in(&flow, &caller, run, 15).await;
    pass(&flow, run, 1).await;
    ended(&flow, &caller, run, &mut at).await;
    let mut asked = vec![Mode::Dispatch];
    asked.extend([Mode::Lookup; 3]);
    assert_eq!(owner.modes(), asked);
    assert_eq!(attempts(&flow, run).await, 1);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_message_whose_receipt_is_found_late_still_waits_for_its_report() {
    let (owner, flow, caller, run, mut at, _dir) =
        lost_answer([taken(600), Some(Observation::Pending), accepted()]).await;
    pass(&flow, run, 5).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    asks_in(&flow, &caller, run, 15).await;
    pass(&flow, run, 1).await;
    ended(&flow, &caller, run, &mut at).await;
    let mut asked = vec![Mode::Dispatch];
    asked.extend([Mode::Lookup; 3]);
    assert_eq!(owner.modes(), asked);
    assert_eq!(attempts(&flow, run).await, 1);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_report_that_never_comes_asks_a_person_after_one_day() {
    let (owner, flow, caller, run, mut at, _dir) =
        missing_report([Some(Observation::Pending), Some(Observation::Pending)]).await;
    pass(&flow, run, 23).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "waiting", "{:?}", status.reason);
    pass(&flow, run, 2).await;
    stopped(&flow, &caller, run, &mut at, "recovery-expired").await;
    // The day is over, and one last question found no report either.
    let mut asked = vec![Mode::Dispatch];
    asked.extend([Mode::Lookup; 3]);
    assert_eq!(owner.modes(), asked);
    assert_eq!(attempts(&flow, run).await, 1);
}

#[tokio::test]
async fn a_receiver_that_forgot_a_message_it_took_stops_the_run() {
    let (owner, flow, caller, run, mut at, _dir) =
        missing_report([Some(Observation::NoReceipt)]).await;
    pass(&flow, run, 5).await;
    stopped(&flow, &caller, run, &mut at, "invalid-evidence").await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
    assert_eq!(attempts(&flow, run).await, 1);
    // Flow offers no second message, because the first one was taken.
    assert!(offer(&flow, run).await.is_none());
}

/// The contract gives one minute to send and two hours for the answer. A
/// holder may answer in the last second of that minute, and Flow hears it later.
#[tokio::test]
async fn work_that_any_owner_took_has_the_time_that_the_contract_gives_the_answer() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [
            taken(3600),
            Some(Observation::Pending),
            Some(Observation::Pending),
            answered(),
        ],
    );
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let mut at = 1;
    called(&flow, run, &mut at, &owner, 2).await;
    pass_minutes(&flow, run, 40).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    asks_in(&flow, &caller, run, 2).await;
    pass_minutes(&flow, run, 40).await;
    work(&flow, run, &mut at).await;
    goes_on(&flow, &caller, run).await;
    let mut asked = vec![Mode::Dispatch];
    asked.extend([Mode::Lookup; 3]);
    assert_eq!(owner.modes(), asked);
    assert_eq!(attempts(&flow, run).await, 1);
}

#[tokio::test]
async fn a_close_without_an_answer_asks_for_one_day_and_then_a_person_ends_it() {
    let (owner, flow, caller, run, mut at, _dir) =
        lost_answer([Some(Observation::Unknown), Some(Observation::Unknown)]).await;
    command(&flow, &caller, run, Action::Cancel).await;
    // The first pauses are short, because the owner may be back soon.
    called(&flow, run, &mut at, &owner, 2).await;
    pass(&flow, run, 25).await;
    stopped(&flow, &caller, run, &mut at, "recovery-expired").await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close, Mode::Close]);
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(
        status.next_action.as_deref(),
        Some("operator-close-unverified")
    );
}
