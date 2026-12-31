// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, load_sources, Index};
use serde_json::{json, Value};

const PROCESS: &str = "processes/assign.bpmn";
const OFFICE: &str = "contracts/providers/casework.repairs.json";
const DRAWING: &str = include_str!("fixtures/repair-desk/processes/assign.bpmn");

fn desk(filed: bool, target: &str) -> Index<Vec<u8>> {
    let mut files = load("tests/fixtures/repair-desk")
        .unwrap()
        .sources()
        .clone();
    let mut contract: Value = serde_json::from_slice(&files[OFFICE]).unwrap();
    let review = &mut contract["operations"]["review"][0];
    review["outputs"]["status"]["codes"] = json!(["approved", "rejected", "changes-requested"]);
    if !filed {
        review.as_object_mut().unwrap().remove("initiator");
    }
    files.insert(OFFICE.into(), serde_json::to_vec(&contract).unwrap());
    let drawing = DRAWING.replace(
        "</process>",
        &format!(r#"
    <sequenceFlow id="returned" sourceRef="decision" targetRef="{target}">
      <conditionExpression xsi:type="bpmn:tFormalExpression">review.status = "changes-requested"</conditionExpression>
    </sequenceFlow>
    </process>"#),
    );
    files.insert(PROCESS.into(), drawing.into_bytes());
    files
}

fn refuses(files: Index<Vec<u8>>, at: &str) {
    let Err(errors) = load_sources(files) else {
        panic!("accepted a formal return in a round at {at}");
    };
    assert!(
        errors.iter().any(|d| d.code == "flow.round.formal-return"
            && d.file == PROCESS
            && d.field == at
            && d.message.contains("review")
            && d.suggested_action.contains("End the run")
            && d.suggested_action.contains("new run")),
        "{errors:?}"
    );
}

#[test]
fn a_formal_return_cannot_ask_again_in_the_same_run() {
    refuses(desk(true, "again"), "review");
}

#[test]
fn even_a_refused_write_cannot_repeat_a_formal_review() {
    let mut files = desk(true, "correction");
    let drawing = std::str::from_utf8(&files[PROCESS])
        .unwrap()
        .replace("</process>", r#"<endEvent id="correction"/></process>"#);
    files.insert(PROCESS.into(), drawing.into_bytes());
    refuses(files, "review");
}

#[test]
fn a_case_of_the_run_can_ask_again_after_changes_requested() {
    load_sources(desk(false, "again")).unwrap();
}

#[test]
fn a_procedure_can_review_a_filing_once_but_not_in_a_callers_round() {
    let mut files = desk(true, "correction");
    let manifest = std::str::from_utf8(&files["flow.yaml"]).unwrap().replace(
        "connections:",
        r#"  assess:
    file: processes/assess.bpmn
    callable:
      inputs:
        recordId: {type: reference, basis: confirmed}
        revision: {type: integer, minimum: 1, maximum: 9007199254740991, basis: confirmed}
      returns: {approved: {}, correction: {}, declined: {}}
connections:"#,
    );
    files.insert("flow.yaml".into(), manifest.into_bytes());
    let (header, body) = DRAWING.split_once("    <serviceTask id=\"read\"").unwrap();
    let read = body.split_once("<exclusiveGateway").unwrap().0;
    let question = body
        .split_once("<userTask")
        .unwrap()
        .1
        .split_once("<serviceTask")
        .unwrap()
        .0;
    let child = format!(r#"{}
  <process id="assess" isExecutable="true">
    <startEvent id="begin"/>
    <serviceTask id="read"{read}
    <userTask{question}
    <endEvent id="approved"/><endEvent id="correction"/><endEvent id="declined"/>
    <sequenceFlow id="open" sourceRef="begin" targetRef="read"/>
    <sequenceFlow id="ask" sourceRef="read" targetRef="review"/>
    <sequenceFlow id="answer" sourceRef="review" targetRef="decision"/>
    <sequenceFlow id="accept" sourceRef="decision" targetRef="approved">
      <conditionExpression xsi:type="bpmn:tFormalExpression">review.status = "approved"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="return" sourceRef="decision" targetRef="correction">
      <conditionExpression xsi:type="bpmn:tFormalExpression">review.status = "changes-requested"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="decline" sourceRef="decision" targetRef="declined">
      <conditionExpression xsi:type="bpmn:tFormalExpression">review.status = "rejected"</conditionExpression>
    </sequenceFlow>
  </process></definitions>"#, header.split_once("<message").unwrap().0)
    .replace(r#"<flow:input name="previousReason" from="again.previousReason"/>"#, "");
    files.insert("processes/assess.bpmn".into(), child.into_bytes());
    let call = r#"<callActivity id="ask" calledElement="assess"><extensionElements>
      <flow:input name="recordId" from="start.recordId"/>
      <flow:input name="revision" from="start.revision"/>
    </extensionElements></callActivity>"#;
    let once = format!(
        r#"{header}{call}
    <endEvent id="done"/>
    <sequenceFlow id="entry" sourceRef="start" targetRef="ask"/>
    <sequenceFlow id="finish" sourceRef="ask" targetRef="done"/>
  </process></definitions>"#
    );
    files.insert(PROCESS.into(), once.into_bytes());
    load_sources(files.clone()).unwrap();

    let repeated = format!(
        r#"{header}{call}
    <exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
    <exclusiveGateway id="result" default="finish"/>
    <endEvent id="done"/><endEvent id="limit"/>
    <sequenceFlow id="entry" sourceRef="start" targetRef="again"/>
    <sequenceFlow id="enter" sourceRef="again" targetRef="ask"/>
    <sequenceFlow id="last" sourceRef="again" targetRef="limit"/>
    <sequenceFlow id="answer" sourceRef="ask" targetRef="result"/>
    <sequenceFlow id="back" sourceRef="result" targetRef="again">
      <conditionExpression xsi:type="bpmn:tFormalExpression">ask.outcome = "correction"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="finish" sourceRef="result" targetRef="done"/>
  </process></definitions>"#
    );
    files.insert(PROCESS.into(), repeated.into_bytes());
    refuses(files, "ask");
}
