// SPDX-License-Identifier: Apache-2.0
//! Which decision, if any, can authorize the next change of a register?
use super::{load_sources, Index};
use serde_json::{json, Value};

type Files = Index<Vec<u8>>;
const REGISTER: &str = "contracts/providers/breg.repairs.json";
const OFFICE: &str = "contracts/providers/casework.repairs.json";
const PROCESS: &str = "processes/assign.bpmn";
const DRAWING: &str = include_str!("../fixtures/repair-desk/processes/assign.bpmn");

fn edit(files: &mut Files, file: &str, change: impl FnOnce(&mut Value)) {
    let mut provider = serde_json::from_slice(&files[file]).unwrap();
    change(&mut provider);
    files.insert(file.into(), serde_json::to_vec(&provider).unwrap());
}

fn replace(files: &mut Files, file: &str, old: &str, new: &str) {
    let text = std::str::from_utf8(&files[file]).unwrap();
    assert!(text.contains(old), "{old}");
    files.insert(file.into(), text.replace(old, new).into_bytes());
}

// One decision before the merge. With a single outcome no split reveals
// where the approval came from. Only the data or proof can do that.
fn approved(back: &str) -> Files {
    let mut files = registry_flow_core::load("tests/fixtures/repair-desk")
        .unwrap()
        .sources()
        .clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    let (before, _) = DRAWING.split_once(r#"<sequenceFlow id="entry""#).unwrap();
    let mut xml = before
        .replace(
            r#"<flow:input name="previousReason" from="again.previousReason"/>"#,
            "",
        )
        .replace(r#"<exclusiveGateway id="decision"/>"#, "")
        .replace(r#"id="open""#, r#"id="begin""#);
    xml.push_str(
        r#"
        <sequenceFlow id="question" sourceRef="read" targetRef="review"/>
        <sequenceFlow id="enter" sourceRef="review" targetRef="again"/>
        <sequenceFlow id="ask" sourceRef="again" targetRef="write"/>
        <sequenceFlow id="limit" sourceRef="again" targetRef="escalated"/>
        <sequenceFlow id="check" sourceRef="write" targetRef="result"/>
        <sequenceFlow id="back" sourceRef="result" targetRef="again"/>"#,
    );
    for (status, end) in ["committed", "refused", "conflict"]
        .into_iter()
        .filter(|s| *s != back)
        .zip(["booked", "declined"])
    {
        xml.push_str(&format!(r#"
          <sequenceFlow id="on_{status}" sourceRef="result" targetRef="{end}">
            <conditionExpression xsi:type="bpmn:tFormalExpression">write.status = "{status}"</conditionExpression>
          </sequenceFlow>"#));
    }
    xml.push_str("</process></definitions>");
    files.insert(PROCESS.into(), xml.into_bytes());
    edit(&mut files, OFFICE, |office| {
        office["operations"]["review"][0]["outputs"]["status"]["codes"] = json!(["approved"]);
    });
    files
}

fn substitute(files: &mut Files, step: &str) {
    let xml = std::str::from_utf8(&files[PROCESS]).unwrap();
    let old = &xml[xml.find(r#"<serviceTask id="write""#).unwrap()
        ..xml.find(r#"<exclusiveGateway id="result""#).unwrap()];
    files.insert(PROCESS.into(), xml.replace(old, step).into_bytes());
}

fn proposal(back: &str, proof: &str) -> Files {
    let mut files = approved(back);
    edit(&mut files, REGISTER, |contract| {
        let ops = &mut contract["operations"];
        let approval = ops["action"][0]["origins"]["approval"].clone();
        let recovery = json!({"method":"lookup","settlement":"by-key","protection":"none",
            "maximumAttempts":1,"retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":3600});
        let settings = json!({"action":"amend","version":"R2"});
        let handle = json!({
            "proposalId":{"type":"reference","basis":"confirmed","resource":{"kind":"proposal","source":"breg.repairs","name":"amend"}},
            "revision":{"type":"integer","minimum":1,"maximum":9007199254740991i64,"basis":"confirmed"},
            "submissionVersion":{"type":"integer","minimum":1,"maximum":4294967295u32,"basis":"confirmed"}
        });
        let mut outputs = handle.clone();
        let mut origins = json!({});
        for name in handle.as_object().unwrap().keys() {
            outputs[name]["on"] = json!(["committed"]);
            origins[name] = json!({"provider":"breg.repairs","operation":"open","settings":settings,"group":"handle","field":name});
        }
        outputs["status"] = ops["action"][0]["outputs"]["status"].clone();
        ops["open"] = json!([{"activity":"proposal-operation","recipient":"repairs","purpose":"filing","settings":settings,
            "inputs":{"place":ops["action"][0]["inputs"]["workshop"]},
            "origins":{"place":ops["action"][0]["origins"]["workshop"]},
            "proposal":{"command":"start","inputs":{"workshop":"place"}},"outputs":outputs,"recovery":recovery}]);
        ops["apply"] = json!([{"activity":"proposal-operation","recipient":"repairs","purpose":"filing","settings":settings,
            "inputs":handle,"origins":origins,"proposal":{"command":"apply"},"outputs":outputs,"recovery":recovery}]);
        match proof {
            "input" => {
                ops["open"][0]["inputs"]["approval"] =
                    ops["action"][0]["inputs"]["approval"].clone();
                ops["open"][0]["origins"]["approval"] = approval;
                ops["open"][0]["proposal"]["inputs"]["approvalRef"] = json!("approval");
            }
            "requires" => ops["open"][0]["requires"] = json!([approval]),
            "apply" => ops["apply"][0]["requires"] = json!([approval]),
            "none" => (),
            _ => unreachable!(),
        }
    });
    let extra = if proof == "input" {
        r#"<flow:input name="approval" from="review.receipt"/>"#
    } else {
        ""
    };
    let open = format!(
        r#"<serviceTask id="write"><extensionElements>
        <flow:call ref="register.open" action="amend" version="R2">
          <flow:input name="place" from="read.workshop"/>{extra}
        </flow:call></extensionElements></serviceTask>"#
    );
    if matches!(proof, "requires" | "input") {
        substitute(&mut files, &open);
    } else {
        let read = &DRAWING
            [DRAWING.find("<serviceTask").unwrap()..DRAWING.find("<exclusiveGateway").unwrap()];
        let body = format!(
            r#"
        {}{}
        <sequenceFlow id="read_again" sourceRef="fresh" targetRef="open"/>
        <exclusiveGateway id="opened" default="failed"/>
        <sequenceFlow id="checked" sourceRef="open" targetRef="opened"/>
        <sequenceFlow id="failed" sourceRef="opened" targetRef="unavailable"/>
        <endEvent id="unavailable"/>
        <sequenceFlow id="apply" sourceRef="opened" targetRef="write">
          <conditionExpression xsi:type="bpmn:tFormalExpression">open.status = "committed"</conditionExpression>
        </sequenceFlow>
        <serviceTask id="write"><extensionElements>
          <flow:call ref="register.apply" action="amend" version="R2">
            <flow:input name="proposalId" from="open.proposalId"/>
            <flow:input name="revision" from="open.revision"/>
            <flow:input name="submissionVersion" from="open.submissionVersion"/>
          </flow:call>
        </extensionElements></serviceTask>"#,
            read.replace(r#"id="read""#, r#"id="fresh""#),
            open.replace(r#"id="write""#, r#"id="open""#)
                .replace("read.workshop", "fresh.workshop")
        );
        substitute(&mut files, &body);
        replace(
            &mut files,
            PROCESS,
            r#"sourceRef="again" targetRef="write""#,
            r#"sourceRef="again" targetRef="fresh""#,
        );
    }
    files
}

#[test]
fn owner_counts_both_proposal_commands_in_every_round() {
    let checked = load_sources(proposal("committed", "none")).unwrap();
    let summary = checked.plan.owner_summary(None);
    let view = &summary.services["assign"];
    assert_eq!(view.maximum_writes, Some(6));
    assert!(view.statements.join(" ").contains("6 registry writes"));
}

#[test]
fn the_owner_sees_a_proposal_in_the_simulated_round() {
    let mut files = proposal("committed", "none");
    let mut example: Value =
        serde_json::from_str(include_str!("../fixtures/repair-desk/examples/booked.json")).unwrap();
    let events = example["events"].as_array_mut().unwrap();
    events.truncate(2);
    events[1]["step"] = json!("review");
    events.push(json!({"step":"again[1]/fresh","response":events[0]["response"]}));
    events.push(json!({"step":"again[1]/open","response":{"status":"committed","proposalId":"p1","revision":1,"submissionVersion":1}}));
    events.push(json!({"step":"again[1]/write","response":{"status":"refused"}}));
    let calls = example["expect"]["calls"].as_array_mut().unwrap();
    calls.truncate(2);
    calls[1]["step"] = json!("review");
    calls.push(
        json!({"step":"again[1]/fresh","operation":"register.read","values":calls[0]["values"]}),
    );
    calls.push(json!({"step":"again[1]/open","operation":"register.open","values":{"place":"North depot"}}));
    calls.push(json!({"step":"again[1]/write","operation":"register.apply",
        "values":{"proposalId":"p1","revision":1,"submissionVersion":1}}));
    files.insert(
        "examples/propose.json".into(),
        serde_json::to_vec(&example).unwrap(),
    );
    let project = load_sources(files).unwrap();
    let report = registry_flow_core::owner_review::proposal(&project, None).unwrap();
    let run = &report.examples["examples/propose.json"];
    assert!(run.matched, "{:?}", project.test().diagnostics);
    assert_eq!(run.record_update_requested, Some(true));
}

#[test]
fn a_proposal_refusal_can_explain_why_the_office_stopped() {
    let mut files = proposal("refused", "none");
    let question = DRAWING
        .split_once("<userTask")
        .unwrap()
        .1
        .split_once("</userTask>")
        .unwrap()
        .0;
    replace(
        &mut files,
        PROCESS,
        r#"targetRef="escalated"/>"#,
        &format!(
            r#"targetRef="last"/>
        <userTask{}</userTask>
        <sequenceFlow id="referred" sourceRef="last" targetRef="escalated"/>"#,
            question.replace(r#"id="review""#, r#"id="last""#)
        ),
    );
    let plan = load_sources(files).unwrap().plan;
    let mut state = plan
        .begin("run", "assign", &json!({"recordId":"pump","revision":4}), 0)
        .unwrap();
    let mut event = registry_flow_core::Stimulus::Wake;
    for n in 1..=12 {
        let turn = super::replay::resume(&plan, &state, n, event);
        let intent = &turn.intents[0];
        let output = match intent.call.step.as_str() {
            "read" | "fresh" => {
                json!({"status":"open","recordId":"pump","revision":4,"workshop":"north","initiator":"manager"})
            }
            "review" => json!({"status":"approved","receipt":"current"}),
            "open" => {
                json!({"status":"committed","proposalId":format!("p{n}"),"revision":1,"submissionVersion":1})
            }
            "write" => json!({"status":"refused"}),
            "last" => {
                assert_eq!(intent.call.values["previousReason"], "refused");
                return;
            }
            _ => panic!("unexpected step"),
        };
        state = turn.state;
        event = super::replay::reply(&intent.occurrence.key().unwrap(), output);
    }
    panic!("did not reach the last exit")
}
