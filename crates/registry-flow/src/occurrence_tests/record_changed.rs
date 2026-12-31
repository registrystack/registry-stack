// SPDX-License-Identifier: Apache-2.0
//! A register action that wrote nothing, because its record had changed or the
//! register refused it, and the business key that it reserved. Each test
//! requires its own empty disposable PostgreSQL ledger.
use super::delivery::prevented;
use super::holds::operator;
use super::not_dispatched::{register_action, write_once};
use super::scripted::{disposition, work, Scripted};
use super::*;
use uuid::Uuid;

mod rounds;

const FIRST: &str = "question";
const PROCESS: &str = "processes/accept.bpmn";
const COMMITTED: &str = "committed";

fn register(answers: impl IntoIterator<Item = Option<Observation>>) -> Arc<Scripted> {
    let owner = Scripted::prepared(Some(json!({"command":"frozen"})), answers);
    *owner.changed.lock().unwrap() = Some(FIRST);
    owner
}

/// Draw a path for one more status of the register action.
fn with_path(files: &mut registry_flow_core::Index<Vec<u8>>, code: &str, path: &str) {
    let mut contract: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    contract["operations"]["check"][0]["outputs"]["status"]["codes"] = json!([COMMITTED, code]);
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&contract).unwrap(),
    );
    let process = String::from_utf8(files.remove(PROCESS).unwrap()).unwrap();
    let written = r#"<sequenceFlow id="done" sourceRef="question" targetRef="assess"/>"#;
    assert!(process.contains(written));
    let drawn = [
        r#"<exclusiveGateway id="taken"/>
        <sequenceFlow id="done" sourceRef="question" targetRef="taken"/>"#,
        &on("fits", "taken", "assess", FIRST, COMMITTED),
        path,
    ]
    .concat();
    files.insert(
        PROCESS.into(),
        process.replace(written, &drawn).into_bytes(),
    );
}

fn on(id: &str, from: &str, to: &str, step: &str, code: &str) -> String {
    format!(
        r#"<sequenceFlow id="{id}" sourceRef="{from}" targetRef="{to}"><conditionExpression xsi:type="bpmn:tFormalExpression">{step}.status = "{code}"</conditionExpression></sequenceFlow>"#
    )
}

/// After a conflict the author does the same action once more for the same
/// record. A second conflict ends the run.
fn another_round(files: &mut registry_flow_core::Index<Vec<u8>>) {
    let path = [
        r#"<serviceTask id="again"><extensionElements><flow:call ref="office.check" action="renew">
            <flow:input name="record" from="start.record"/><flow:input name="finding" from="start.finding"/>
        </flow:call></extensionElements></serviceTask>
        <exclusiveGateway id="settled"/>
        <endEvent id="corrected"/>
        <endEvent id="changed_again"/>
        <sequenceFlow id="repeated" sourceRef="again" targetRef="settled"/>"#,
        &on("moved", "taken", "again", FIRST, "conflict"),
        &on("saved", "settled", "corrected", "again", COMMITTED),
        &on("moved_again", "settled", "changed_again", "again", "conflict"),
    ]
    .concat();
    with_path(files, "conflict", &path);
}

/// A refusal ends the run, and the person files again.
fn declined(files: &mut registry_flow_core::Index<Vec<u8>>) {
    let path = [
        r#"<endEvent id="declined"/>"#,
        &on("refusal", "taken", "declined", FIRST, "refused"),
    ]
    .concat();
    with_path(files, "refused", &path);
}

fn saved() -> Option<Observation> {
    Some(Observation::Confirmed {
        output: json!({"status":COMMITTED}),
        evidence: json!({"kept":true}),
        completed_at: None,
    })
}

/// The register did not do it. Its confirmation says that it never will.
fn not_saved(status: &str, confirmed: bool) -> Option<Observation> {
    Some(Observation::Confirmed {
        output: json!({"status":status}),
        evidence: json!({"prevented":confirmed}),
        completed_at: None,
    })
}

/// Another filing for the record of the first one.
async fn filed_again(flow: &Flow, caller: &Principal, name: &str) -> Uuid {
    let input = json!({"finding":"blocked","record":"fixture:record-1"});
    flow.admit(caller, "accept", name, input, None)
        .await
        .unwrap()
        .run
}

/// The run waits for an operator. Only its own deadline would wake it, and a
/// wake before that changes nothing and calls nobody.
async fn stopped(flow: &Flow, run: Uuid, at: &mut i64, reason: &str) -> Status {
    let mut status = None;
    for _ in 0..2 {
        assert!(matches!(work(flow, run, at).await, Turn::Wait(_)));
        let now = flow.status(&operator(), run).await.unwrap();
        assert_eq!(now.state, "blocked");
        assert_eq!(now.reason.as_deref(), Some(reason));
        status = Some(now);
    }
    status.unwrap()
}

/// The next invocation of this run.
async fn finds_the_key_taken(flow: &Flow, run: Uuid) -> i64 {
    let mut at = 1;
    assert!(matches!(work(flow, run, &mut at).await, Turn::Blocked));
    let status = flow.status(&operator(), run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("duplicate-business-key"));
    assert!(claimed_by(flow, run).await.is_empty());
    at
}

/// The step that holds the business key of the record, if any does.
async fn claimed_by(flow: &Flow, run: Uuid) -> Vec<String> {
    let db = flow.db.protected_session().await.unwrap();
    db.query(
        "SELECT e.request->'protected'->>'step' FROM flow_business_identities b
         JOIN flow_effects e USING (run_id,step) WHERE b.run_id=$1",
        &[&run],
    )
    .await
    .unwrap()
    .iter()
    .map(|row| row.get(0))
    .collect()
}

#[tokio::test]
async fn a_changed_record_takes_the_drawn_path_and_can_be_written_in_another_round() {
    let owner = register([saved()]);
    let (flow, caller, run, _dir) = register_action(owner.clone(), another_round).await;
    assert!(matches!(work(&flow, run, &mut 1).await, Turn::Done(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.outcome.as_deref(), Some("corrected"));
    // The register got the action of the second round and nothing else.
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(owner.preparations(), 2);
    let db = flow.db.protected_session().await.unwrap();
    let first = db
        .query_one(
            "SELECT disposition,output,evidence,attempts,first_handed_at IS NULL AS unsent,
                request->'protected' ? 'prepared' AS prepared
             FROM flow_effects WHERE run_id=$1 AND request->'protected'->>'step'=$2",
            &[&run, &FIRST],
        )
        .await
        .unwrap();
    assert_eq!(first.get::<_, &str>("disposition"), COMMITTED);
    assert_eq!(
        first.get::<_, Value>("output"),
        json!({"status":"conflict"})
    );
    assert_eq!(
        first.get::<_, Value>("evidence"),
        json!({"notDispatched":true,"condition":"record-changed"})
    );
    assert_eq!(first.get::<_, i16>("attempts"), 0);
    assert!(first.get::<_, bool>("unsent"));
    assert!(!first.get::<_, bool>("prepared"));
    assert_eq!(claimed_by(&flow, run).await, ["again"]);
}

#[tokio::test]
async fn a_changed_record_without_a_drawn_path_stops_the_run_and_says_why() {
    let owner = register([]);
    let (flow, _, run, _dir) = write_once(owner.clone(), Kind::Exclusive, 60).await;
    let mut at = 1;
    let status = stopped(&flow, run, &mut at, "record-changed").await;
    // The earlier revision never comes back, so another try cannot help.
    assert_eq!(status.next_action.as_deref(), Some("operator-cancel"));
    let again = order(&flow, &operator(), run, Action::Reconcile, false).await;
    assert!(matches!(again, Err(Error::NothingToAsk(left)) if left[0].reason == "record-changed"));
    assert_eq!(claimed_by(&flow, run).await, [FIRST]);
    command(&flow, &operator(), run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert!(owner.modes().is_empty());
    assert_eq!(disposition(&flow, run).await, "suppressed");
    assert!(claimed_by(&flow, run).await.is_empty());
}

#[tokio::test]
async fn a_confirmed_conflict_leaves_the_record_free_for_another_round() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [not_saved("conflict", true), saved()],
    );
    let (flow, caller, run, _dir) = register_action(owner.clone(), another_round).await;
    assert!(matches!(work(&flow, run, &mut 1).await, Turn::Done(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.outcome.as_deref(), Some("corrected"));
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch]);
    assert_eq!(claimed_by(&flow, run).await, ["again"]);
}

#[tokio::test]
async fn a_confirmed_refusal_leaves_the_record_free_for_a_corrected_filing() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [not_saved("refused", true), saved()],
    );
    let (flow, caller, run, _dir) = register_action(owner.clone(), declined).await;
    assert!(matches!(work(&flow, run, &mut 1).await, Turn::Done(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.outcome.as_deref(), Some("declined"));
    assert!(claimed_by(&flow, run).await.is_empty());
    let corrected = filed_again(&flow, &caller, "corrected").await;
    work(&flow, corrected, &mut 1).await;
    assert_eq!(disposition(&flow, corrected).await, COMMITTED);
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch]);
    assert_eq!(claimed_by(&flow, corrected).await, [FIRST]);
}

#[tokio::test]
async fn a_write_found_after_a_lost_reply_keeps_the_business_key() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [Some(Observation::Unknown), saved()],
    );
    let (flow, caller, run, _dir) = register_action(owner.clone(), declined).await;
    work(&flow, run, &mut 1).await;
    assert_eq!(disposition(&flow, run).await, COMMITTED);
    assert_eq!(claimed_by(&flow, run).await, [FIRST]);
    let second = filed_again(&flow, &caller, "second").await;
    finds_the_key_taken(&flow, second).await;
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Lookup]);
}

#[tokio::test]
async fn a_refusal_without_a_confirmation_keeps_the_business_key() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [not_saved("refused", false)],
    );
    let (flow, caller, run, _dir) = register_action(owner.clone(), declined).await;
    assert!(matches!(work(&flow, run, &mut 1).await, Turn::Done(_)));
    assert_eq!(claimed_by(&flow, run).await, [FIRST]);
    let second = filed_again(&flow, &caller, "second").await;
    finds_the_key_taken(&flow, second).await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
}

#[tokio::test]
async fn a_stop_gives_the_business_key_back_once_the_register_closed_the_request() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [Some(Observation::Rejected { code: None }), prevented()],
    );
    let (flow, caller, run, _dir) = register_action(owner.clone(), declined).await;
    let mut at = 1;
    stopped(&flow, run, &mut at, "owner-refused").await;
    assert_eq!(owner.modes(), [Mode::Dispatch]);
    assert_eq!(claimed_by(&flow, run).await, [FIRST]);
    let second = filed_again(&flow, &caller, "second").await;
    let mut next = finds_the_key_taken(&flow, second).await;
    command(&flow, &operator(), run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(disposition(&flow, run).await, "prevented");
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close]);
    // The second filing goes on after the order that the guide names.
    owner.then([saved()]);
    command(&flow, &operator(), second, Action::Reconcile).await;
    work(&flow, second, &mut next).await;
    assert_eq!(disposition(&flow, second).await, COMMITTED);
    assert_eq!(claimed_by(&flow, second).await, [FIRST]);
}
