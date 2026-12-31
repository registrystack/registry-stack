// SPDX-License-Identifier: Apache-2.0
use super::{
    load_sources,
    replay::{reply, resume},
    Index,
};
use registry_flow_core::{Change, Plan, Stimulus};
use serde_json::{json, Value};

const DRAWING: &str = include_str!("../fixtures/repair-desk/processes/assign.bpmn");
const PROCESS: &str = "processes/assign.bpmn";
const OFFICE: &str = "contracts/providers/casework.repairs.json";
const REGISTER: &str = "contracts/providers/breg.repairs.json";

fn desk(xml: &str) -> Index<Vec<u8>> {
    let mut files = registry_flow_core::load("tests/fixtures/repair-desk")
        .unwrap()
        .sources()
        .clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    files.insert(PROCESS.into(), xml.as_bytes().to_vec());
    files
}

fn start(plan: &Plan) -> Change {
    let state = plan
        .begin("run", "assign", &json!({"recordId":"pump","revision":4}), 0)
        .unwrap();
    resume(plan, &state, 1, Stimulus::Wake)
}

fn answer(plan: &Plan, turn: &Change, path: &str, output: Value) -> Change {
    let [intent] = turn.intents.as_slice() else {
        panic!("expected {path}")
    };
    assert_eq!(intent.occurrence.example_path(), path);
    let key = intent.occurrence.key().unwrap();
    resume(
        plan,
        &turn.state,
        turn.state.logical_time + 1,
        reply(&key, output),
    )
}

fn read(status: &str, place: &str) -> Value {
    json!({"status":status,"recordId":"pump","revision":4,"workshop":place,"initiator":"manager"})
}

fn once() -> String {
    DRAWING.replace(
        r#"sourceRef="result" targetRef="again"/>"#,
        r#"sourceRef="result" targetRef="failed"/><endEvent id="failed"/>"#,
    )
}

fn until_approved() -> String {
    once()
        .replace(r#"targetRef="declined""#, r#"targetRef="again""#)
        .replace(r#"<endEvent id="declined"/>"#, "")
}

fn check_approval(files: Index<Vec<u8>>, first: &str) {
    let plan = load_sources(files).unwrap().plan;
    let review = answer(&plan, &start(&plan), "read", read("open", "north"));
    let old = review.intents[0].occurrence.key().unwrap();
    let next = answer(&plan, &review, "again[1]/review", json!({"status":first}));
    let current = next.intents[0].occurrence.key().unwrap();
    let write = answer(
        &plan,
        &next,
        "again[2]/review",
        json!({"status":"approved","receipt":"current"}),
    );
    let intent = &write.intents[0];
    assert_eq!(intent.call.values["approval"], "current");
    assert_eq!(intent.roles["approval"], [current]);
    assert!(!intent.producers.contains(&old));
    let done = answer(&plan, &write, "write", json!({"status":"committed"}));
    assert_eq!(done.state.progress.end.as_deref(), Some("booked"));
}

#[test]
fn the_approved_exit_after_rejection_carries_only_the_current_receipt() {
    check_approval(desk(&until_approved()), "rejected");
}

#[test]
fn expiry_can_ask_again_and_the_answer_can_leave_the_round() {
    let mut files = desk(&once().replace(
        "</process>",
        r#"
        <boundaryEvent id="late" attachedToRef="review" cancelActivity="true">
          <timerEventDefinition><timeDuration>PT60S</timeDuration></timerEventDefinition>
        </boundaryEvent>
        <sequenceFlow id="retry" sourceRef="late" targetRef="again"/>
        </process>"#,
    ));
    let mut office: Value = serde_json::from_slice(&files[OFFICE]).unwrap();
    office["operations"]["review"][0]["enforcesExpiry"] = json!(true);
    files.insert(OFFICE.into(), serde_json::to_vec(&office).unwrap());
    check_approval(files, "expired");
}

#[test]
fn a_read_until_open_supplies_the_filing_for_review_and_write() {
    let mut files = desk(&once()
        .replace(r#"<flow:input name="previousReason" from="again.previousReason"/>"#, "")
        .replace(r#"sourceRef="start" targetRef="read""#,r#"sourceRef="start" targetRef="again""#)
        .replace(r#"sourceRef="read" targetRef="again"/>"#,r#"sourceRef="read" targetRef="ready"/>
        <exclusiveGateway id="ready" default="retry"/>
        <sequenceFlow id="retry" sourceRef="ready" targetRef="again"/>
        <sequenceFlow id="available" sourceRef="ready" targetRef="review">
          <conditionExpression xsi:type="bpmn:tFormalExpression">read.status = "open"</conditionExpression>
        </sequenceFlow>"#)
        .replace(r#"sourceRef="again" targetRef="review""#,r#"sourceRef="again" targetRef="read""#));
    let mut register: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    register["operations"]["read"][0]["outputs"]["status"]["codes"] = json!(["open", "closed"]);
    files.insert(REGISTER.into(), serde_json::to_vec(&register).unwrap());
    let plan = load_sources(files).unwrap().plan;
    let next = answer(
        &plan,
        &start(&plan),
        "again[1]/read",
        read("closed", "north"),
    );
    let review = answer(&plan, &next, "again[2]/read", read("open", "south"));
    assert_eq!(review.intents[0].call.values["workshop"], "south");
    let write = answer(
        &plan,
        &review,
        "review",
        json!({"status":"approved","receipt":"current"}),
    );
    assert_eq!(write.intents[0].call.values["workshop"], "south");
    let done = answer(&plan, &write, "write", json!({"status":"committed"}));
    assert_eq!(done.state.progress.end.as_deref(), Some("booked"));
}

#[test]
fn an_outer_return_retires_the_inner_approval_even_after_an_ordinary_exit() {
    let xml = until_approved()
        .replace(
            r#"sourceRef="read" targetRef="again"/>"#,
            r#"sourceRef="read" targetRef="outer"/>
        <exclusiveGateway id="outer" flow:maximumRounds="2" flow:exhausted="finish"/>
        <sequenceFlow id="enter" sourceRef="outer" targetRef="again"/>
        <sequenceFlow id="finish" sourceRef="outer" targetRef="failed"/>"#,
        )
        .replace(
            r#"sourceRef="result" targetRef="failed""#,
            r#"sourceRef="result" targetRef="outer""#,
        );
    let plan = load_sources(desk(&xml)).unwrap().plan;
    let first = answer(&plan, &start(&plan), "read", read("open", "north"));
    let old = first.intents[0].occurrence.key().unwrap();
    let write = answer(
        &plan,
        &first,
        "outer[1]/again[1]/review",
        json!({"status":"approved","receipt":"old"}),
    );
    assert_eq!(
        write.intents[0].roles["approval"],
        std::slice::from_ref(&old)
    );
    let next = answer(&plan, &write, "outer[1]/write", json!({"status":"refused"}));
    let third = answer(
        &plan,
        &next,
        "outer[2]/again[1]/review",
        json!({"status":"rejected"}),
    );
    let key = third.intents[0].occurrence.key().unwrap();
    let write = answer(
        &plan,
        &third,
        "outer[2]/again[2]/review",
        json!({"status":"approved","receipt":"fresh"}),
    );
    assert_eq!(write.intents[0].roles["approval"], [key]);
    assert!(!write.intents[0].producers.contains(&old));
    assert_eq!(write.intents[0].call.values["approval"], "fresh");
    let done = answer(
        &plan,
        &write,
        "outer[2]/write",
        json!({"status":"committed"}),
    );
    assert_eq!(done.state.progress.end.as_deref(), Some("booked"));
}

#[test]
fn the_exhausted_path_cannot_lend_a_receipt_to_the_approved_exit() {
    let xml = until_approved()
        .replace(r#"targetRef="escalated""#, r#"targetRef="leave""#)
        .replace(r#"targetRef="write""#, r#"targetRef="leave""#)
        .replace(
            r#"<endEvent id="escalated" name="Refer to the maintenance supervisor"/>"#,
            r#"
          <exclusiveGateway id="leave"/>
          <sequenceFlow id="continue" sourceRef="leave" targetRef="write"/>"#,
        );
    assert_eq!(
        load_sources(desk(&xml)).unwrap_err()[0].field,
        "write.approval"
    );
}

#[test]
fn exhaustion_can_show_the_last_refusal_to_an_officer() {
    let review = DRAWING
        .split_once("<userTask")
        .unwrap()
        .1
        .split_once("<serviceTask")
        .unwrap()
        .0;
    let xml = DRAWING.replace(r#"targetRef="escalated"/>"#, &format!(r#"targetRef="last"/>
        <userTask{}
        <endEvent id="closed"/>
        <sequenceFlow id="asked" sourceRef="last" targetRef="answer_route"/>
        <sequenceFlow id="ok" sourceRef="answer_route" targetRef="escalated">
          <conditionExpression xsi:type="bpmn:tFormalExpression">last.status = "approved"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="no" sourceRef="answer_route" targetRef="closed">
          <conditionExpression xsi:type="bpmn:tFormalExpression">last.status = "rejected"</conditionExpression>
        </sequenceFlow>"#, review.replace(r#"id="review""#,r#"id="last""#).replace(r#"id="decision""#,r#"id="answer_route""#)));
    let plan = load_sources(desk(&xml)).unwrap().plan;
    let mut turn = answer(&plan, &start(&plan), "read", read("open", "north"));
    for n in 1..=3 {
        turn = answer(
            &plan,
            &turn,
            &format!("again[{n}]/review"),
            json!({"status":"approved","receipt":format!("r{n}")}),
        );
        turn = answer(
            &plan,
            &turn,
            &format!("again[{n}]/write"),
            json!({"status":if n==3 {"conflict"} else {"refused"}}),
        );
    }
    assert_eq!(turn.intents[0].call.values["previousReason"], "conflict");
    assert_eq!(turn.intents[0].producers.len(), 1);
    let done = answer(&plan, &turn, "last", json!({"status":"rejected"}));
    assert_eq!(done.state.progress.end.as_deref(), Some("closed"));
    let (before, last) = xml.split_once(r#"<userTask id="last""#).unwrap();
    let bad = format!(
        r#"{before}<userTask id="last"{}"#,
        last.replacen("read.workshop", "again.previousReason", 1)
    );
    assert_eq!(
        load_sources(desk(&bad)).unwrap_err()[0].code,
        "flow.round.information"
    );
}

#[test]
fn an_approval_leaving_a_round_cannot_authorize_two_changes() {
    let task = &DRAWING[DRAWING.find(r#"<serviceTask id="write""#).unwrap()
        ..DRAWING.find(r#"<exclusiveGateway id="result""#).unwrap()];
    let xml = until_approved()
        .replace(r#"targetRef="booked""#, r#"targetRef="another""#)
        .replace(
            "</process>",
            &format!(
                r#"{}
        <sequenceFlow id="updated" sourceRef="another" targetRef="booked"/>
        </process>"#,
                task.replace("assign_workshop", "assign_crew")
                    .replace(r#"id="write""#, r#"id="another""#)
            ),
        );
    let mut files = desk(&xml);
    let mut register: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    let mut second = register["operations"]["action"][0].clone();
    second["settings"]["action"] = json!("assign_crew");
    second["outputs"]["status"]["codes"] = json!(["committed"]);
    register["operations"]["action"]
        .as_array_mut()
        .unwrap()
        .push(second);
    files.insert(REGISTER.into(), serde_json::to_vec(&register).unwrap());
    let Err(errors) = load_sources(files) else {
        panic!("spent the approval twice")
    };
    assert_eq!(errors[0].code, "flow.round.approval", "{errors:?}");
}
