// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, load_sources, Index};
use serde_json::{json, Value};

fn revise(files: &mut Index<Vec<u8>>, name: &str, old: &str, new: &str) {
    let source = std::str::from_utf8(&files[name]).unwrap();
    assert!(source.contains(old));
    files.insert(name.into(), source.replace(old, new).into_bytes());
}

// This test checks a plan, without simulating effects. An unshared authority
// or a summary that counts one copy per definition would fail here.
#[test]
fn shared_recipient_is_counted_at_every_call_site() {
    let office = load("../../products/flow/examples/waiting-room").unwrap();
    let mut files = office.sources().clone();
    revise(
        &mut files,
        "flow.yaml",
        "    callers:",
        "    asService: {role: caseworker, products: [office]}\n    callers:",
    );
    let file = "contracts/providers/desk.incoming.json";
    let mut provider: Value = serde_json::from_slice(&files[file]).unwrap();
    provider["operations"] = json!({"read":[{
        "activity":"read-record","recipient":"supplies","purpose":"read-current","inputs":{},
        "outputs":{"status":{"type":"code","codes":["known"],"basis":"confirmed"}},"origins":{},
        "recovery":{"method":"read","protection":"none","maximumAttempts":3,"retryDelaySeconds":5,
                    "windowSeconds":3600,"evidenceSeconds":86400}
    }]});
    files.insert(file.into(), serde_json::to_vec(&provider).unwrap());
    revise(
        &mut files,
        "processes/accept.bpmn",
        r#"sourceRef="start" targetRef="assess""#,
        r#"sourceRef="start" targetRef="first""#,
    );
    revise(
        &mut files,
        "processes/accept.bpmn",
        r#"<callActivity id="assess""#,
        r#"<callActivity id="first" calledElement="classify">
        <extensionElements><flow:input name="finding" from="start.finding"/></extensionElements>
      </callActivity>
      <sequenceFlow id="first_done" sourceRef="first" targetRef="assess"/>
      <callActivity id="assess""#,
    );
    revise(
        &mut files,
        "processes/classify.bpmn",
        r#"<sequenceFlow id="enter" sourceRef="begin""#,
        r#"<serviceTask id="view">
        <extensionElements><flow:call ref="office.read"/></extensionElements>
      </serviceTask>
      <sequenceFlow id="read_now" sourceRef="begin" targetRef="view"/>
      <sequenceFlow id="enter" sourceRef="view""#,
    );
    let revised = load_sources(files).unwrap();
    let review = revised.plan.owner_summary(Some(&office.plan));
    assert_eq!(review.procedures["classify"].roles, Vec::<String>::new());
    assert_eq!(review.procedures["classify"].recipients["supplies"], 1);
    let root = &review.services["accept"];
    assert_eq!(root.recipients["supplies"], 2);
    assert_eq!((root.maximum_requests, root.maximum_attempts), (2, 6));
    let statements = root.statements.join("\n");
    for term in [
        "caseworker",
        "accept.assess",
        "accept.first",
        "classify.view",
        "desk.incoming.read",
        "supplies",
    ] {
        assert!(statements.contains(term), "{term} in {statements}");
    }
    let changes = review.changes.unwrap().join("\n");
    assert!(changes.contains("supplies") && changes.contains("classify"));
}
