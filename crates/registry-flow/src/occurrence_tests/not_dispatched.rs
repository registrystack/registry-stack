// SPDX-License-Identifier: Apache-2.0
//! A call that certainly never left costs no attempt. Each test requires its
//! own empty disposable PostgreSQL ledger.
use super::absent_owner::{accepted, until_called};
use super::scripted::{disposition, work, Scripted};
use super::*;
use uuid::Uuid;

pub(super) fn known() -> Option<Observation> {
    Some(Observation::Confirmed {
        output: json!({"status":"known"}),
        evidence: json!({"kept":true}),
        completed_at: None,
    })
}

fn unsent() -> Option<Observation> {
    Some(Observation::NotDispatched)
}

/// One write to an owner that takes a single attempt.
pub(super) async fn write_once(
    owner: Arc<Scripted>,
    kind: Kind,
    window: i64,
) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    write(owner, kind, window, 1).await
}

/// One review that its office has to answer within so many days.
pub(super) async fn timed_review(
    owner: Arc<Scripted>,
    days: u32,
) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    write_within(owner, Kind::Review, 60, 1, Some(days), |_| {}).await
}

async fn write(
    owner: Arc<Scripted>,
    kind: Kind,
    window: i64,
    attempts: i16,
) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    write_within(owner, kind, window, attempts, None, |_| {}).await
}

/// One register action with a single attempt, in a process drawn by the test.
pub(super) async fn register_action(
    owner: Arc<Scripted>,
    draw: impl FnOnce(&mut registry_flow_core::Index<Vec<u8>>),
) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    write_within(owner, Kind::Exclusive, 60, 1, None, draw).await
}

async fn write_within(
    owner: Arc<Scripted>,
    kind: Kind,
    window: i64,
    attempts: i16,
    days: Option<u32>,
    draw: impl FnOnce(&mut registry_flow_core::Index<Vec<u8>>),
) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    let office = kind == Kind::Review;
    let mut files = recovery::project(office);
    let mut source: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    let op = &mut source["operations"]["check"][0];
    op["recovery"]["maximumAttempts"] = json!(attempts);
    op["recovery"]["retryDelaySeconds"] = json!(1);
    op["recovery"]["windowSeconds"] = json!(window);
    let mut input = json!({"finding":"clear"});
    if office {
        op["recovery"]["reconciliationIntervalSeconds"] = json!(1);
    } else {
        // A register action spends the record for its business key.
        op["activity"] = json!("run-registry-action");
        op["settings"] = json!({"action":"renew"});
        op["exclusiveKey"] = json!("record");
        op["recovery"]["method"] = json!("lookup");
        op["recovery"]["protection"] = json!("business-key");
        op["recovery"]["settlement"] = json!("by-key");
        let field = json!({"type":"reference","basis":"confirmed"});
        op["inputs"]["record"] = field.clone();
        op["origins"]["record"] = json!({"start":true,"group":"filing","field":"record"});
        source["requests"]["submit"]["fields"]["record"] = field;
        input["record"] = json!("fixture:record-1");
        let xml = files.get_mut("processes/accept.bpmn").unwrap();
        *xml = std::str::from_utf8(xml)
            .unwrap()
            .replace(
                r#"ref="office.check">"#,
                r#"ref="office.check" action="renew"><flow:input name="record" from="start.record"/>"#,
            )
            .into_bytes();
    }
    if let Some(days) = days {
        source["operations"]["check"][0]["enforcesExpiry"] = json!(true);
        let xml = files.get_mut("processes/accept.bpmn").unwrap();
        *xml = std::str::from_utf8(xml)
            .unwrap()
            .replace(
                "</process>",
                &format!(
                    r#"<boundaryEvent id="limit" attachedToRef="question" cancelActivity="true">
      <timerEventDefinition><timeDuration>P{days}D</timeDuration></timerEventDefinition>
    </boundaryEvent>
    <endEvent id="unanswered"/>
    <sequenceFlow id="over" sourceRef="limit" targetRef="unanswered"/>
  </process>"#
                ),
            )
            .into_bytes();
    }
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&source).unwrap(),
    );
    draw(&mut files);
    let mut binding = customer_binding(true);
    binding.owner_expiry = days.is_some();
    binding.kind = kind;
    binding.maximum_attempts = attempts;
    binding.retry_delay_seconds = 1;
    binding.attempt_timeout_milliseconds = 1000;
    binding.recovery_seconds = window;
    let (flow, caller, dir) = worker_fixture(owner, files, "intake", "office.check", binding).await;
    let run = flow
        .admit(&caller, "accept", "root", input, None)
        .await
        .unwrap()
        .run;
    (flow, caller, run, dir)
}

/// The answer of the owner counts, nothing holds the run, and it waits for the
/// timer of 14 days that follows this step in its process.
pub(super) async fn goes_on(flow: &Flow, caller: &Principal, run: Uuid) {
    let status = flow.status(caller, run).await.unwrap();
    assert_eq!(
        (
            status.state.as_str(),
            status.reason.as_deref(),
            status.waiting_for.as_deref()
        ),
        ("waiting", None, Some("timer"))
    );
    assert_eq!(disposition(flow, run).await, "committed");
}

pub(super) async fn attempts(flow: &Flow, run: Uuid) -> i16 {
    let db = flow.db.protected_session().await.unwrap();
    db.query_one("SELECT attempts FROM flow_effects WHERE run_id=$1", &[&run])
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn a_register_action_that_never_left_is_tried_again_with_its_only_attempt() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [unsent(), unsent(), unsent(), known()],
    );
    let (flow, _, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let started = std::time::Instant::now();
    let mut at = 1;
    work(&flow, run, &mut at).await;
    // Three waits of the usual delay, and no tight loop.
    assert!(started.elapsed() >= std::time::Duration::from_secs(2));
    assert_eq!(owner.modes(), [Mode::Dispatch; 4]);
    assert_eq!(attempts(&flow, run).await, 1);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn an_office_question_that_never_left_is_asked_again_with_its_only_attempt() {
    let now = Utc::now();
    let owner = Scripted::new([
        unsent(),
        unsent(),
        Some(Observation::Accepted(Acceptance {
            binding: json!({"id":"task"}),
            created_at: now,
            due_at: None,
            available_until: now + Duration::hours(2),
        })),
        Some(Observation::Confirmed {
            output: json!({"status":"known"}),
            evidence: json!({"kept":true}),
            completed_at: Some(now + Duration::seconds(1)),
        }),
    ]);
    let (flow, _, run, _dir) = write_once(owner.clone(), Kind::Review, 60).await;
    let mut at = 1;
    while owner.modes().len() < 3 {
        if let Turn::Wait(ms) = step(&flow, run, at, false).await {
            tokio::time::sleep(std::time::Duration::from_millis(ms.min(2000) + 20)).await;
        }
        at += 1;
    }
    assert_eq!(owner.modes(), [Mode::Dispatch; 3]);
    assert_eq!(attempts(&flow, run).await, 1);
    assert!(flow.db.inspect().await.unwrap().blocked.is_empty());
}

/// An answer that never came, and an office that then looks for the request.
fn lost_and_unknown() -> [Option<Observation>; 2] {
    [Some(Observation::Unknown), Some(Observation::NoReceipt)]
}

#[tokio::test]
async fn an_office_question_that_its_office_does_not_know_is_sent_again() {
    let owner = Scripted::new([
        Some(Observation::Unknown),
        // The office is still away. That says nothing about the request.
        Some(Observation::Unknown),
        Some(Observation::NoReceipt),
        accepted(7200),
    ]);
    let (flow, _, run, _dir) = write(owner.clone(), Kind::Review, 60, 3).await;
    until_called(&flow, run, &owner, 4).await;
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Lookup, Mode::Dispatch]
    );
    assert_eq!(attempts(&flow, run).await, 2);
    assert!(flow.db.inspect().await.unwrap().blocked.is_empty());
}

#[tokio::test]
async fn an_order_to_check_again_still_leads_to_the_next_send() {
    let owner = Scripted::new([
        Some(Observation::Unknown),
        Some(Observation::NoReceipt),
        accepted(7200),
    ]);
    let (flow, caller, run, _dir) = write(owner.clone(), Kind::Review, 60, 3).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    command(&flow, &caller, run, Action::Reconcile).await;
    while owner.modes().len() < 3 {
        assert!(at < 60, "the question is never sent again");
        if let Turn::Wait(ms) = step(&flow, run, at, false).await {
            tokio::time::sleep(std::time::Duration::from_millis(ms.min(2000) + 20)).await;
        }
        at += 1;
    }
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Dispatch]
    );
    assert_eq!(attempts(&flow, run).await, 2);
    assert!(flow.db.inspect().await.unwrap().blocked.is_empty());
}

#[tokio::test]
async fn an_answer_that_is_not_the_office_never_sends_a_question_again() {
    // Each of these may hide a request that its office already has.
    let owner = Scripted::new(
        std::iter::repeat_with(|| Some(Observation::Unknown))
            .take(3)
            .chain([accepted(7200)]),
    );
    let (flow, _, run, _dir) = write(owner.clone(), Kind::Review, 60, 3).await;
    until_called(&flow, run, &owner, 4).await;
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Lookup, Mode::Lookup]
    );
    assert_eq!(attempts(&flow, run).await, 1);
}

#[tokio::test]
async fn an_office_question_leaves_only_as_often_as_its_contract_allows() {
    let owner = Scripted::new(
        lost_and_unknown()
            .into_iter()
            .chain(lost_and_unknown())
            .chain(std::iter::repeat_with(|| Some(Observation::NoReceipt)).take(20)),
    );
    let (flow, caller, run, _dir) = write(owner.clone(), Kind::Review, 8, 2).await;
    work(&flow, run, &mut 1).await;
    let sent = owner
        .modes()
        .iter()
        .filter(|m| **m == Mode::Dispatch)
        .count();
    assert_eq!((sent, attempts(&flow, run).await), (2, 2));
    // The office still does not know it, so a person has to look.
    assert_eq!(flow.status(&caller, run).await.unwrap().state, "blocked");
}

#[tokio::test]
async fn a_lost_answer_after_a_call_that_never_left_sends_nothing_twice() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [
            unsent(),
            Some(Observation::Unknown),
            Some(Observation::NoReceipt),
            known(),
        ],
    );
    let (flow, _, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let mut at = 1;
    work(&flow, run, &mut at).await;
    assert_eq!(disposition(&flow, run).await, "committed");
    // The one attempt is spent by the request that may have left.
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Dispatch, Mode::Lookup, Mode::Lookup]
    );
    assert_eq!(attempts(&flow, run).await, 1);
}

/// A lost answer is followed by a confirmed absence and a second attempt
/// that stayed on the host. A late lookup can settle only the original key.
#[tokio::test]
async fn a_lost_answer_before_an_unsent_attempt_still_needs_a_lookup() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [
            Some(Observation::Unknown),
            Some(Observation::NoReceipt),
            unsent(),
            Some(Observation::NoReceipt),
        ],
    );
    let (flow, caller, run, _dir) = write(owner.clone(), Kind::Exclusive, 60, 2).await;
    let mut at = until_called(&flow, run, &owner, 3).await;
    assert_eq!(attempts(&flow, run).await, 1);
    assert_eq!(owner.preparations(), 1);
    late_lookup(&flow, run).await;
    work(&flow, run, &mut at).await;
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Dispatch, Mode::Lookup]
    );
    assert_eq!(attempts(&flow, run).await, 1);
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "blocked");
    assert_eq!(status.reason.as_deref(), Some("unknown"));
}

/// The send window ended during the stop. The owner still keeps the key.
async fn late_lookup(flow: &Flow, run: Uuid) {
    let db = flow.db.protected_session().await.unwrap();
    assert_eq!(
        db.execute(
            "UPDATE flow_effects SET first_handed_at=clock_timestamp()-interval '61 minutes',
        recovery_until=clock_timestamp()-interval '60 minutes',next_check=clock_timestamp()
        WHERE run_id=$1 AND first_handed_at IS NOT NULL",
            &[&run],
        )
        .await
        .unwrap(),
        1
    );
}

#[tokio::test]
async fn a_late_lookup_waits_from_now_and_recovers_the_original_answer() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [
            Some(Observation::Unknown),
            Some(Observation::Unknown),
            known(),
        ],
    );
    let (flow, caller, run, _dir) = write(owner.clone(), Kind::Exclusive, 60, 2).await;
    let mut at = until_called(&flow, run, &owner, 1).await;
    late_lookup(&flow, run).await;
    step(&flow, run, at, false).await;
    at += 1;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    let db = flow.db.protected_session().await.unwrap();
    assert!(db
        .query_one(
            "SELECT recovery_until<clock_timestamp() AND next_check>clock_timestamp()
        AND next_check<=first_handed_at+interval '2 hours'
        FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
    assert_ne!(flow.status(&caller, run).await.unwrap().state, "blocked");
    db.execute(
        "UPDATE flow_effects SET next_check=clock_timestamp() WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup, Mode::Lookup]);
    assert_eq!(attempts(&flow, run).await, 1);
    assert_eq!(disposition(&flow, run).await, "committed");
}

#[tokio::test]
async fn a_call_that_never_leaves_outlasts_its_recovery_time() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        std::iter::repeat_with(unsent).take(9),
    );
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 3).await;
    let started = std::time::Instant::now();
    let mut at = 1;
    while started.elapsed() < std::time::Duration::from_secs(5) {
        if let Turn::Wait(ms) = step(&flow, run, at, false).await {
            tokio::time::sleep(std::time::Duration::from_millis(ms.min(2000) + 20)).await;
        }
        at += 1;
    }
    let status = flow.status(&caller, run).await.unwrap();
    assert_ne!(status.state, "blocked");
    assert_eq!(attempts(&flow, run).await, 0);
    // The pause grows with the absence, so few calls were tried.
    assert!((3..=5).contains(&owner.modes().len()));
    // Nothing left, so stopping has nobody to ask.
    command(&flow, &caller, run, Action::Cancel).await;
    let asked = owner.modes().len();
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(owner.modes().len(), asked);
}

#[tokio::test]
async fn a_procedure_of_the_first_interpreter_keeps_its_attempts_too() {
    let answers = std::iter::repeat_with(unsent)
        .take(5)
        .chain([Some(Observation::Confirmed {
            output: json!({"status":"superseded"}),
            evidence: json!({"revision":2}),
            completed_at: None,
        })]);
    let owner = Scripted::new(answers);
    let db = Database::local(&std::env::var("FLOW_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap()
        .with_retention(
            serde_json::from_value(json!({
                "payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400
            }))
            .unwrap(),
        );
    db.migrate_with(&[]).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let journal = AuditWriter::open(
        AuditDestination::File(FileDestination::new(dir.path().join("audit.jsonl")).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let keys = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![9; 32]))
        .unwrap()
        .key_hasher();
    let plan = Arc::new(
        test_support::permit("1", "event_permits", "permit_issue", "register", false).unwrap(),
    );
    let revision = plan.package().binding_revision().unwrap();
    db.activate(plan.package(), &revision, "fixture", None, "operator")
        .await
        .unwrap();
    let flow = Flow::open(db, "fixture", plan, vec![], owner.clone(), journal, keys)
        .await
        .unwrap();
    let user = Principal {
        subject: "synthetic-clerk".into(),
        role: "source:test-source".into(),
        permissions: vec![Permission::Start, Permission::ReadOwn],
    };
    let input = json!({"recordId":"scope","revision":2});
    let run = flow
        .admit(&user, "permit_issue", "unsent", input, None)
        .await
        .unwrap()
        .run;
    let mut finalize = false;
    for invocation in 1..40 {
        let ticket = Ticket {
            run,
            generation: 1,
            invocation,
        };
        match flow
            .tick(ticket, finalize, 5000, INTERPRETER_VERSION)
            .await
            .unwrap()
        {
            Turn::Wait(ms) => tokio::time::sleep(std::time::Duration::from_millis(ms + 20)).await,
            Turn::Finalize => finalize = true,
            Turn::Continue => {}
            Turn::Done(_) => break,
            Turn::Blocked => panic!("{:?}", flow.status(&user, run).await.unwrap().reason),
            _ => panic!("unexpected turn"),
        }
    }
    assert_eq!(owner.modes(), [Mode::Dispatch; 6]);
    assert_eq!(attempts(&flow, run).await, 1);
}

#[tokio::test]
async fn an_office_question_that_may_have_arrived_goes_again_only_after_a_person_said_so() {
    let now = Utc::now();
    let owner = Scripted::new([
        Some(Observation::Unknown),
        Some(Observation::NoReceipt),
        Some(Observation::NoReceipt),
        Some(Observation::Accepted(Acceptance {
            binding: json!({"id":"task"}),
            created_at: now,
            due_at: None,
            available_until: now + Duration::hours(2),
        })),
    ]);
    let (flow, caller, run, _dir) = write_once(owner.clone(), Kind::Review, 60).await;
    let mut at = 1;
    while owner.modes().is_empty() {
        step(&flow, run, at, false).await;
        at += 1;
    }
    command(&flow, &caller, run, Action::Reconcile).await;
    work(&flow, run, &mut at).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
    order(&flow, &caller, run, Action::Reconcile, true)
        .await
        .unwrap();
    while owner.modes().len() < 4 {
        step(&flow, run, at, false).await;
        at += 1;
        assert!(at < 30);
    }
    assert_eq!(owner.modes()[2..], [Mode::Lookup, Mode::Dispatch]);
    // An order renews the attempt budget, never the first preparation.
    assert_eq!(owner.preparations(), 1);
}
