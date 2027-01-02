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

fn refuses(files: Files) {
    let Err(errors) = load_sources(files) else {
        panic!("a prior decision was accepted for another change")
    };
    assert_eq!(errors[0].code, "flow.round.approval", "{errors:?}");
    assert!(errors[0].suggested_action.contains("new decision"));
    assert!(errors[0].suggested_action.contains("required proof"));
}

fn substitute(files: &mut Files, step: &str) {
    let xml = std::str::from_utf8(&files[PROCESS]).unwrap();
    let old = &xml[xml.find(r#"<serviceTask id="write""#).unwrap()
        ..xml.find(r#"<exclusiveGateway id="result""#).unwrap()];
    files.insert(PROCESS.into(), xml.replace(old, step).into_bytes());
}

fn assignment_source(files: &mut Files, source: &str) {
    let xml = std::str::from_utf8(&files[PROCESS]).unwrap();
    let (begin, write) = xml.split_once("assign_workshop").unwrap();
    files.insert(
        PROCESS.into(),
        format!(
            "{begin}assign_workshop{}",
            write.replace("read.workshop", source)
        )
        .into_bytes(),
    );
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
        ops["open"] = json!([{"activity":"proposal-operation","recipient":"repairs","purpose":"filing","decision":"none","settings":settings,
            "inputs":{"place":ops["action"][0]["inputs"]["workshop"]},
            "origins":{"place":ops["action"][0]["origins"]["workshop"]},
            "proposal":{"command":"start","inputs":{"workshop":"place"}},"outputs":outputs,"recovery":recovery}]);
        ops["apply"] = json!([{"activity":"proposal-operation","recipient":"repairs","purpose":"filing","decision":"none","settings":settings,
            "inputs":handle,"origins":origins,"proposal":{"command":"apply"},"outputs":outputs,"recovery":recovery}]);
        match proof {
            "input" => {
                ops["open"][0]["inputs"]["approval"] =
                    ops["action"][0]["inputs"]["approval"].clone();
                ops["open"][0]["origins"]["approval"] = approval;
                ops["open"][0]["decision"] = json!("required");
                ops["open"][0]["proposal"]["inputs"]["approvalRef"] = json!("approval");
            }
            "requires" => {
                ops["open"][0]["requires"] = json!([approval]);
                ops["open"][0]["decision"] = json!("required");
            }
            "apply" => {
                ops["apply"][0]["requires"] = json!([approval]);
                ops["apply"][0]["decision"] = json!("required");
                ops["apply"][0]["notShown"] =
                    json!(["proposalId", "revision", "submissionVersion"]);
            }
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
fn applying_a_new_proposal_cannot_reuse_a_hidden_approval() {
    refuses(proposal("committed", "apply"));
}

#[test]
fn opening_a_proposal_cannot_reuse_a_proof_after_commit() {
    refuses(proposal("committed", "requires"));
}

#[test]
fn opening_a_proposal_cannot_reuse_an_input_after_commit() {
    refuses(proposal("committed", "input"));
}

#[test]
fn opening_a_proposal_cannot_reuse_a_proof_after_conflict() {
    refuses(proposal("conflict", "requires"));
}

#[test]
fn opening_a_proposal_cannot_reuse_an_input_after_conflict() {
    refuses(proposal("conflict", "input"));
}

#[test]
fn owner_counts_both_proposal_commands_in_every_round() {
    let checked = load_sources(proposal("committed", "none")).unwrap();
    let summary = checked.plan.owner_summary(None);
    let view = &summary.services["assign"];
    assert_eq!(view.maximum_writes, Some(6));
    assert!(view.statements.join(" ").contains("6 registry writes"));
}

fn without_receipt(files: &mut Files) {
    remove_receipt(files, PROCESS);
}

fn remove_receipt(files: &mut Files, process: &str) {
    replace(
        files,
        process,
        r#"<flow:input name="approval" from="review.receipt"/>"#,
        "",
    );
    edit(files, REGISTER, |contract| {
        let action = &mut contract["operations"]["action"][0];
        for section in ["inputs", "origins"] {
            action[section].as_object_mut().unwrap().remove("approval");
        }
        action["decision"] = json!("none");
    });
}

fn table(back: &str, before: bool) -> Files {
    let mut files = approved(back);
    let mut register: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    let mut approval = register["operations"]["action"][0]["origins"]["approval"].clone();
    approval["field"] = json!("status");
    approval["code"] = json!("approved");
    let read = &mut register["operations"]["read"][0];
    read["outputs"]["class"] = json!({"type":"code","codes":["light","heavy"],"basis":"confirmed"});
    read["native"]["outputs"]["class"] = json!("class");
    let action = &mut register["operations"]["action"][0];
    action["inputs"]["workshop"] =
        json!({"type":"code","codes":["north","south"],"basis":"derived"});
    action["origins"]["workshop"] =
        json!({"decision":"pick","group":"rule","field":"place","inputs":{"verdict":approval}});
    files.insert(REGISTER.into(), serde_json::to_vec(&register).unwrap());
    without_receipt(&mut files);
    replace(
        &mut files,
        "flow.yaml",
        "connections:",
        "decisions: [decisions/pick.dmn]\nconnections:",
    );
    files.insert("decisions/pick.dmn".into(), br#"
    <definitions xmlns="https://www.omg.org/spec/DMN/20191111/MODEL/" id="rules" name="rules" namespace="urn:example:repair">
      <decision id="pick" name="pick"><decisionTable id="table" hitPolicy="UNIQUE">
        <input id="i1"><inputExpression id="e1" typeRef="string"><text>verdict</text></inputExpression></input>
        <input id="i2"><inputExpression id="e2" typeRef="string"><text>class</text></inputExpression></input>
        <output id="out" name="place" typeRef="string"><outputValues><text>"north","south"</text></outputValues></output>
        <rule id="a"><inputEntry><text>"approved"</text></inputEntry><inputEntry><text>"light"</text></inputEntry><outputEntry><text>"north"</text></outputEntry></rule>
        <rule id="b"><inputEntry><text>"approved"</text></inputEntry><inputEntry><text>"heavy"</text></inputEntry><outputEntry><text>"south"</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>"#.to_vec());
    let task = r#"<businessRuleTask id="choose"><extensionElements><flow:decision ref="pick">
      <flow:input name="verdict" from="review.status"/>
      <flow:input name="class" from="read.class"/>
    </flow:decision></extensionElements></businessRuleTask>"#;
    if before {
        replace(
            &mut files,
            PROCESS,
            r#"sourceRef="review" targetRef="again"/>"#,
            &format!(
                r#"sourceRef="review" targetRef="choose"/>{task}<sequenceFlow id="chosen" sourceRef="choose" targetRef="again"/>"#
            ),
        );
    } else {
        let read = &DRAWING
            [DRAWING.find("<serviceTask").unwrap()..DRAWING.find("<exclusiveGateway").unwrap()];
        replace(
            &mut files,
            PROCESS,
            r#"sourceRef="again" targetRef="write"/>"#,
            &format!(
                r#"sourceRef="again" targetRef="fresh"/>{}{}
            <sequenceFlow id="latest" sourceRef="fresh" targetRef="choose"/>
            <sequenceFlow id="chosen" sourceRef="choose" targetRef="write"/>"#,
                read.replace(r#"id="read""#, r#"id="fresh""#),
                task.replace("read.class", "fresh.class")
            ),
        );
    }
    assignment_source(&mut files, "choose.place");
    files
}

#[test]
fn a_table_before_the_merge_still_depends_on_the_decision() {
    refuses(table("conflict", true));
}

#[test]
fn a_table_combining_the_decision_with_a_new_read_cannot_retry_after_conflict() {
    refuses(table("conflict", false));
}

#[test]
fn a_table_combining_the_decision_with_a_new_read_cannot_repeat_after_commit() {
    refuses(table("committed", false));
}

#[test]
fn a_changed_table_input_is_not_the_same_filing_even_on_refusal() {
    refuses(table("refused", false));
}

#[test]
fn a_decision_can_control_the_write_without_being_an_action_input() {
    let mut files = approved("conflict");
    without_receipt(&mut files);
    edit(&mut files, OFFICE, |office| {
        office["operations"]["review"][0]["outputs"]["status"]["codes"] =
            json!(["approved", "rejected"]);
    });
    replace(
        &mut files,
        PROCESS,
        r#"sourceRef="review" targetRef="again"/>"#,
        r#"sourceRef="review" targetRef="verdict"/>
        <exclusiveGateway id="verdict" default="reject"/>
        <sequenceFlow id="reject" sourceRef="verdict" targetRef="rejected"/>
        <endEvent id="rejected"/>
        <sequenceFlow id="approve" sourceRef="verdict" targetRef="again">
          <conditionExpression xsi:type="bpmn:tFormalExpression">review.status = "approved"</conditionExpression>
        </sequenceFlow>"#,
    );
    refuses(files);
}

#[test]
fn a_decision_on_the_return_arrow_controls_the_next_change() {
    let mut files = table("conflict", true);
    let original: Value = serde_json::from_slice(&approved("conflict")[REGISTER]).unwrap();
    edit(&mut files, REGISTER, |contract| {
        let action = &mut contract["operations"]["action"][0];
        for section in ["inputs", "origins"] {
            action[section]["workshop"] =
                original["operations"]["action"][0][section]["workshop"].clone();
        }
    });
    replace(&mut files, PROCESS, "choose.place", "read.workshop");
    replace(
        &mut files,
        PROCESS,
        r#"sourceRef="result" targetRef="again"/>"#,
        r#"sourceRef="result" targetRef="retry"/>
        <exclusiveGateway id="retry" default="stop"/>
        <sequenceFlow id="stop" sourceRef="retry" targetRef="stopped"/>
        <endEvent id="stopped"/>
        <sequenceFlow id="yes" sourceRef="retry" targetRef="again">
          <conditionExpression xsi:type="bpmn:tFormalExpression">choose.place = "north"</conditionExpression>
        </sequenceFlow>"#,
    );
    refuses(files);
}

fn script(source: &str) -> Files {
    let mut files = approved("committed");
    without_receipt(&mut files);
    edit(&mut files, REGISTER, |contract| {
        let action = &mut contract["operations"]["action"][0];
        action["origins"]
            .as_object_mut()
            .unwrap()
            .remove("workshop");
        action["inputs"]["workshop"]["basis"] = json!("derived");
    });
    replace(
        &mut files,
        "flow.yaml",
        "connections:",
        &format!(
            r#"scripts:
  suggest:
    runtime: rhai
    file: scripts/suggest.rhai
    inputs:
      verdict: {{type: code, codes: [{}], basis: confirmed}}
    outputs:
      place: {{type: string, maximumLength: 32}}
connections:"#,
            if source == "review" {
                "approved"
            } else {
                "open"
            }
        ),
    );
    files.insert(
        "scripts/suggest.rhai".into(),
        br#"fn transform(input) {
      #{place: if input.verdict == "approved" { "north" } else { "south" }}
    }"#
        .to_vec(),
    );
    replace(
        &mut files,
        PROCESS,
        r#"sourceRef="again" targetRef="write"/>"#,
        &format!(
            r#"sourceRef="again" targetRef="suggest"/>
        <scriptTask id="suggest" scriptFormat="rhai"><extensionElements><flow:script ref="suggest">
          <flow:input name="verdict" from="{source}.status"/>
        </flow:script></extensionElements></scriptTask>
        <sequenceFlow id="suggested" sourceRef="suggest" targetRef="write"/>"#
        ),
    );
    assignment_source(&mut files, "suggest.place");
    files
}

#[test]
fn script_outputs_depend_on_their_inputs_even_without_an_origin_pin() {
    load_sources(script("read")).unwrap();
    refuses(script("review"));
}

#[test]
fn a_called_procedure_cannot_open_another_proposal_on_the_same_receipt() {
    let mut files = proposal("committed", "input");
    replace(
        &mut files,
        "flow.yaml",
        "connections:",
        r#"  propose:
    file: processes/propose.bpmn
    callable:
      inputs:
        workshop: {type: string, maximumLength: 32, basis: confirmed}
        receipt: {type: reference, basis: confirmed}
      returns: {saved: {}, failed: {}}
connections:"#,
    );
    let xml = std::str::from_utf8(&files[PROCESS]).unwrap();
    let (head, _) = xml.split_once("<message").unwrap();
    let (start, _) = xml.split_once(r#"<exclusiveGateway id="result""#).unwrap();
    let open = &start[start.find(r#"<serviceTask id="write""#).unwrap()..];
    let child = format!(
        r#"{head}<process id="propose" isExecutable="true">
        <startEvent id="begin"/>{}
        <sequenceFlow id="enter" sourceRef="begin" targetRef="write"/>
        <sequenceFlow id="check" sourceRef="write" targetRef="result"/>
        <exclusiveGateway id="result" default="no"/>
        <sequenceFlow id="ok" sourceRef="result" targetRef="saved">
          <conditionExpression xsi:type="bpmn:tFormalExpression">write.status = "committed"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="no" sourceRef="result" targetRef="failed"/>
        <endEvent id="saved"/><endEvent id="failed"/>
        </process></definitions>"#,
        open.replace("review.receipt", "start.receipt")
            .replace("read.workshop", "start.workshop")
    );
    let parent = format!(
        r#"{}
        <callActivity id="propose" calledElement="propose"><extensionElements>
          <flow:input name="workshop" from="read.workshop"/>
          <flow:input name="receipt" from="review.receipt"/>
        </extensionElements></callActivity>
        <exclusiveGateway id="result" default="no"/>
        <endEvent id="failed"/><endEvent id="exhausted"/>
        <sequenceFlow id="begin" sourceRef="start" targetRef="read"/>
        <sequenceFlow id="question" sourceRef="read" targetRef="review"/>
        <sequenceFlow id="enter" sourceRef="review" targetRef="again"/>
        <sequenceFlow id="ask" sourceRef="again" targetRef="propose"/>
        <sequenceFlow id="limit" sourceRef="again" targetRef="exhausted"/>
        <sequenceFlow id="check" sourceRef="propose" targetRef="result"/>
        <sequenceFlow id="back" sourceRef="result" targetRef="again">
          <conditionExpression xsi:type="bpmn:tFormalExpression">propose.outcome = "saved"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="no" sourceRef="result" targetRef="failed"/>
        </process></definitions>"#,
        start.split_once(r#"<serviceTask id="write""#).unwrap().0
    );
    files.insert("processes/propose.bpmn".into(), child.into_bytes());
    files.insert(PROCESS.into(), parent.into_bytes());
    refuses(files);
}

#[test]
fn a_procedure_with_its_own_round_checks_the_required_receipt_even_before_a_call() {
    let mut files = proposal("conflict", "input");
    let xml = std::str::from_utf8(&files[PROCESS]).unwrap();
    let (head, _) = xml.split_once("<message").unwrap();
    let (_, body) = xml.split_once(r#"<serviceTask id="write""#).unwrap();
    let (_, routes) = body.split_once(r#"<sequenceFlow id="ask""#).unwrap();
    let tasks = body.split_once(r#"<sequenceFlow id="begin""#).unwrap().0;
    let child = format!(
        r#"{head}<process id="propose" isExecutable="true">
        <startEvent id="begin"/>
        <sequenceFlow id="enter" sourceRef="begin" targetRef="again"/>
        <exclusiveGateway id="again" flow:maximumRounds="3" flow:exhausted="limit"/>
        <serviceTask id="write"{tasks}<sequenceFlow id="ask"{routes}"#
    )
    .replace("read.workshop", "start.workshop")
    .replace("review.receipt", "start.receipt");
    files.insert("processes/propose.bpmn".into(), child.into_bytes());
    files.insert(PROCESS.into(), DRAWING.as_bytes().to_vec());
    edit(&mut files, OFFICE, |office| {
        office["operations"]["review"][0]["outputs"]["status"]["codes"] =
            json!(["approved", "rejected"]);
    });
    replace(
        &mut files,
        "flow.yaml",
        "connections:",
        r#"  propose:
    file: processes/propose.bpmn
    callable:
      inputs:
        workshop: {type: string, maximumLength: 32, basis: confirmed}
        receipt: {type: reference, basis: confirmed}
      returns: {booked: {}, declined: {}, escalated: {}}
connections:"#,
    );
    refuses(files);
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

fn call_save(files: &mut Files, inputs: &str, body: &str, to_call: &str, arguments: &str) {
    replace(
        files,
        "flow.yaml",
        "connections:",
        &format!(
            r#"  save:
    file: processes/save.bpmn
    callable:
      inputs:
        recordId: {{type: reference, basis: confirmed}}
        revision: {{type: integer, minimum: 1, maximum: 9007199254740991, basis: confirmed}}
{inputs}
      returns: {{done: {{}}}}
connections:"#
        ),
    );
    let (header, _) = DRAWING.split_once("<message").unwrap();
    let child = format!(
        r#"{header}<process id="save" isExecutable="true">
        <startEvent id="begin"/>{body}<endEvent id="done"/></process></definitions>"#
    );
    files.insert("processes/save.bpmn".into(), child.into_bytes());
    let (start, _) = DRAWING.split_once("<exclusiveGateway").unwrap();
    let review = DRAWING
        .split_once("<userTask")
        .unwrap()
        .1
        .split_once("</userTask>")
        .unwrap()
        .0;
    let xml = format!(r#"{start}<sequenceFlow id="entry" sourceRef="start" targetRef="read"/>
        <userTask{review}</userTask>{to_call}
        <callActivity id="save" calledElement="save"><extensionElements>{arguments}</extensionElements></callActivity>
        <sequenceFlow id="saved" sourceRef="save" targetRef="finished"/>
        <endEvent id="finished"/></process></definitions>"#)
        .replace(r#"<flow:input name="previousReason" from="again.previousReason"/>"#, "");
    files.insert(PROCESS.into(), xml.into_bytes());
}

fn task(action: &str, value: &str) -> String {
    format!(
        r#"<serviceTask id="{action}"><extensionElements>
        <flow:call ref="register.action" action="{action}">
            <flow:input name="recordId" from="start.recordId"/>
            <flow:input name="revision" from="start.revision"/>
            <flow:input name="workshop" from="start.{value}"/>
        </flow:call></extensionElements></serviceTask>"#
    )
}

#[test]
fn two_arguments_of_one_call_cannot_spend_the_same_exiting_decision() {
    let mut files = approved("conflict");
    without_receipt(&mut files);
    edit(&mut files, OFFICE, |office| {
        office["operations"]["review"][0]["enforcesExpiry"] = json!(true)
    });
    edit(&mut files, REGISTER, |contract| {
        let actions = &mut contract["operations"]["action"];
        actions[0]["inputs"]["workshop"] =
            json!({"type":"code","codes":["approved","open"],"basis":"confirmed"});
        actions[0]["origins"]
            .as_object_mut()
            .unwrap()
            .remove("workshop");
        actions[0]["outputs"]["status"]["codes"] = json!(["committed"]);
        let mut second = actions[0].clone();
        second["settings"]["action"] = json!("assign_crew");
        actions.as_array_mut().unwrap().push(second);
    });
    call_save(
        &mut files,
        r#"        left: {type: code, codes: [approved, open], basis: confirmed}
        right: {type: code, codes: [approved, open], basis: confirmed}"#,
        &format!(
            r#"{}{}
        <sequenceFlow id="first" sourceRef="begin" targetRef="assign_workshop"/>
        <sequenceFlow id="second" sourceRef="assign_workshop" targetRef="assign_crew"/>
        <sequenceFlow id="end" sourceRef="assign_crew" targetRef="done"/>"#,
            task("assign_workshop", "left"),
            task("assign_crew", "right")
        ),
        r#"<exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
        <boundaryEvent id="late" attachedToRef="review" cancelActivity="true">
          <timerEventDefinition><timeDuration>PT60S</timeDuration></timerEventDefinition>
        </boundaryEvent>
        <sequenceFlow id="start_review" sourceRef="read" targetRef="again"/>
        <sequenceFlow id="ask" sourceRef="again" targetRef="review"/>
        <sequenceFlow id="last" sourceRef="again" targetRef="stop"/><endEvent id="stop"/>
        <sequenceFlow id="retry" sourceRef="late" targetRef="again"/>
        <sequenceFlow id="go" sourceRef="review" targetRef="save"/>"#,
        r#"<flow:input name="recordId" from="read.recordId"/>
        <flow:input name="revision" from="read.revision"/>
        <flow:input name="left" from="review.status"/>
        <flow:input name="right" from="read.status"/>"#,
    );
    load_sources(files.clone()).unwrap();
    replace(
        &mut files,
        PROCESS,
        r#"name="right" from="read.status""#,
        r#"name="right" from="review.status""#,
    );
    refuses(files);
}

#[test]
fn a_refused_child_change_must_retry_the_filing_the_caller_reviewed() {
    let mut files = approved("refused");
    without_receipt(&mut files);
    edit(&mut files, OFFICE, |office| {
        office["operations"]["review"][0]["outputs"]["status"]["codes"] =
            json!(["approved", "rejected"])
    });
    edit(&mut files, REGISTER, |register| {
        register["operations"]["action"][0]["outputs"]["status"]["codes"] =
            json!(["committed", "refused"]);
    });
    call_save(
        &mut files,
        "        workshop: {type: string, maximumLength: 32, basis: confirmed}",
        &format!(
            r#"{}
        <exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
        <exclusiveGateway id="saved" default="back"/><exclusiveGateway id="leave"/>
        <sequenceFlow id="first" sourceRef="begin" targetRef="again"/>
        <sequenceFlow id="try" sourceRef="again" targetRef="assign_workshop"/>
        <sequenceFlow id="check" sourceRef="assign_workshop" targetRef="saved"/>
        <sequenceFlow id="yes" sourceRef="saved" targetRef="leave">
          <conditionExpression xsi:type="bpmn:tFormalExpression">assign_workshop.status = "committed"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="last" sourceRef="again" targetRef="leave"/>
        <sequenceFlow id="back" sourceRef="saved" targetRef="again"/>
        <sequenceFlow id="end" sourceRef="leave" targetRef="done"/>"#,
            task("assign_workshop", "workshop")
        ),
        r#"<exclusiveGateway id="approved" default="no"/>
        <sequenceFlow id="ask" sourceRef="read" targetRef="review"/>
        <sequenceFlow id="answer" sourceRef="review" targetRef="approved"/>
        <sequenceFlow id="no" sourceRef="approved" targetRef="stop"/><endEvent id="stop"/>
        <sequenceFlow id="go" sourceRef="approved" targetRef="save">
          <conditionExpression xsi:type="bpmn:tFormalExpression">review.status = "approved"</conditionExpression>
        </sequenceFlow>"#,
        r#"<flow:input name="recordId" from="read.recordId"/>
        <flow:input name="revision" from="read.revision"/>
        <flow:input name="workshop" from="read.workshop"/>"#,
    );
    load_sources(files.clone()).unwrap();
    let read =
        &DRAWING[DRAWING.find("<serviceTask").unwrap()..DRAWING.find("<exclusiveGateway").unwrap()];
    let xml = std::str::from_utf8(&files[PROCESS]).unwrap();
    let (start, call) = xml.split_once("<callActivity").unwrap();
    let changed = format!(
        r#"{}{}<sequenceFlow id="change" sourceRef="fresh" targetRef="save"/>
        <callActivity{}"#,
        start.replace(r#"targetRef="save""#, r#"targetRef="fresh""#),
        read.replace(r#"id="read""#, r#"id="fresh""#),
        call.replace("read.", "fresh.")
    );
    files.insert(PROCESS.into(), changed.into_bytes());
    refuses(files);
}

#[path = "approvals/fresh.rs"]
mod fresh;
