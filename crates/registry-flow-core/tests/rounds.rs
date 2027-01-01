// SPDX-License-Identifier: Apache-2.0
//! Bounded rounds in an ordinary BPMN process.
use registry_flow_core::{load_sources, Index};
use serde_json::json;

fn drawing(body: &str) -> Index<Vec<u8>> {
    let manifest = json!({
        "apiVersion":"id.registrystack.org/formats/flow/project/v1alpha2",
        "kind":"FlowProject","project":{"id":"rounds","version":"1"},
        "processes":{"desk":{"file":"processes/desk.bpmn","callable":{
            "inputs":{"outcome":{"type":"code","codes":["done","again"],"basis":"confirmed"}},
            "returns":{"done":{},"limit":{}}}}}
    });
    let text = format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" targetNamespace="urn:example:rounds" expressionLanguage="urn:registry:flow:condition:1"><process id="desk" isExecutable="true">{body}</process></definitions>"#
    );
    Index::from([
        (
            "flow.yaml".into(),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        ),
        ("processes/desk.bpmn".into(), text.into_bytes()),
    ])
}

const BODY: &str = r#"
<startEvent id="begin"/>
<exclusiveGateway id="retry" flow:maximumRounds="3" flow:exhausted="last"/>
<intermediateCatchEvent id="pause"><timerEventDefinition><timeDuration>PT1S</timeDuration></timerEventDefinition></intermediateCatchEvent>
<exclusiveGateway id="result" default="back"/>
<endEvent id="done"/><endEvent id="limit"/>
<sequenceFlow id="entry" sourceRef="begin" targetRef="retry"/>
<sequenceFlow id="enter" sourceRef="retry" targetRef="pause"/>
<sequenceFlow id="last" sourceRef="retry" targetRef="limit"/>
<sequenceFlow id="waiting" sourceRef="pause" targetRef="result"/>
<sequenceFlow id="ok" sourceRef="result" targetRef="done"><conditionExpression xsi:type="tFormalExpression">start.outcome = "done"</conditionExpression></sequenceFlow>
<sequenceFlow id="back" sourceRef="result" targetRef="retry"/>"#;

#[test]
fn the_merge_counts_rounds_and_names_the_last_exit() {
    let checked = load_sources(drawing(BODY)).unwrap();
    let plan = serde_json::to_value(&checked.plan).unwrap();
    let rule = &plan["processes"]["desk"]["rounds"]["retry"];
    assert_eq!(rule["maximumRounds"], 3);
    assert_eq!(rule["exhausted"], "last");
}

fn refuses(body: &str, step: &str, hint: &str) {
    let found = load_sources(drawing(body)).unwrap_err();
    assert!(
        found
            .iter()
            .any(|d| d.message.contains(step) && d.suggested_action.contains(hint)),
        "{found:?}"
    );
}

#[test]
fn the_drawing_needs_a_bound_a_real_exit_and_a_single_entry() {
    for number in ["0", "1", "10001", "two", "-2"] {
        refuses(
            &BODY.replace(
                "maximumRounds=\"3\"",
                &format!("maximumRounds=\"{number}\""),
            ),
            "retry",
            "maximumRounds",
        );
    }
    refuses(
        &BODY.replace("flow:maximumRounds=\"3\"", ""),
        "retry",
        "maximumRounds",
    );
    refuses(
        &BODY.replace("flow:exhausted=\"last\"", ""),
        "retry",
        "exhausted",
    );
    refuses(
        &BODY.replace("flow:exhausted=\"last\"", "flow:exhausted=\"gone\""),
        "retry",
        "exhausted",
    );
    refuses(
        &BODY.replace(
            r#"<sequenceFlow id="last" sourceRef="retry" targetRef="limit"/>"#,
            "",
        ),
        "retry",
        "exhausted",
    );
    let endless = BODY
        .replace(r#"<exclusiveGateway id="result" default="back"/>"#, "")
        .replace("targetRef=\"result\"", "targetRef=\"retry\"")
        .lines()
        .filter(|l| !l.contains("sourceRef=\"result\""))
        .collect::<Vec<_>>()
        .join("\n");
    refuses(&endless, "retry", "another way out");
    let bypass = BODY
        .replace(r#"<startEvent id="begin"/>"#,r#"<startEvent id="begin"/>
        <exclusiveGateway id="choice" default="entry"/>
        <sequenceFlow id="choose" sourceRef="begin" targetRef="choice"/>
        <sequenceFlow id="side" sourceRef="choice" targetRef="inside"><conditionExpression xsi:type="tFormalExpression">start.outcome = "done"</conditionExpression></sequenceFlow>
        <exclusiveGateway id="inside"/><sequenceFlow id="through" sourceRef="inside" targetRef="pause"/>"#)
        .replace("sourceRef=\"begin\" targetRef=\"retry\"", "sourceRef=\"choice\" targetRef=\"retry\"")
        .replace("sourceRef=\"retry\" targetRef=\"pause\"", "sourceRef=\"retry\" targetRef=\"inside\"");
    refuses(&bypass, "retry", "every entry");
}

// Test idea from nano-bpm (Apache-2.0), engine/tests/step_budget.rs, wait_free_cycle.
#[test]
fn each_return_path_must_do_work_outside_the_interpreter() {
    let instant = BODY
        .lines()
        .filter(|l| !l.contains("intermediateCatchEvent") && !l.contains("id=\"waiting\""))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("targetRef=\"pause\"", "targetRef=\"result\"");
    refuses(&instant, "retry", "request or wait");
}

const SERVICE: &str = "processes/service.bpmn";
const REGISTER: &str = "contracts/providers/breg.licensing.json";

fn renewal(enter: &str) -> Index<Vec<u8>> {
    let source = registry_flow_core::load("../../products/flow/examples/renewal-sites").unwrap();
    let mut files = source.sources().clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    let mut register: serde_json::Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    let result = &mut register["operations"]["action"][0]["outputs"];
    result["status"]["codes"] = json!(["committed", "refused"]);
    for key in ["licence", "revision"] {
        result[key]["on"] = json!(["committed"]);
    }
    files.insert(
        REGISTER.into(),
        serde_json::to_vec_pretty(&register).unwrap(),
    );
    let xml = String::from_utf8(files[SERVICE].clone()).unwrap()
        .replace(&format!("targetRef=\"{enter}\""), "targetRef=\"again\"")
        .replace(r#"<sequenceFlow id="path8" sourceRef="renew" targetRef="done"/>"#,
            &format!(r#"
            <exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
            <sequenceFlow id="body" sourceRef="again" targetRef="{enter}"/>
            <sequenceFlow id="last" sourceRef="again" targetRef="not_saved"/>
            <endEvent id="not_saved"/>
            <sequenceFlow id="path8" sourceRef="renew" targetRef="saved"/>
            <exclusiveGateway id="saved" default="back"/>
            <sequenceFlow id="success" sourceRef="saved" targetRef="done"><conditionExpression xsi:type="bpmn:tFormalExpression">renew.status = "committed"</conditionExpression></sequenceFlow>
            <sequenceFlow id="back" sourceRef="saved" targetRef="again"/>"#));
    files.insert(SERVICE.into(), xml.into_bytes());
    files
}

fn change(files: &mut Index<Vec<u8>>, old: &str, new: &str) {
    let xml = String::from_utf8(files[SERVICE].clone()).unwrap();
    assert!(xml.contains(old));
    files.insert(SERVICE.into(), xml.replacen(old, new, 1).into_bytes());
}

#[test]
fn fresh_question_and_an_unchanged_refused_action_are_both_checkable() {
    for enter in ["decide", "renew", "members"] {
        let p = load_sources(renewal(enter)).unwrap();
        let process = &p.plan.processes["renewal"];
        assert_eq!(process.steps["renew"].roles["approval"], "decide.receipt");
        assert_eq!(
            process.rounds["again"].members.contains("decide"),
            enter != "renew"
        );
    }
}

#[test]
fn a_new_filing_or_a_possible_commit_needs_a_new_decision() {
    let mut files = renewal("renew");
    change(
        &mut files,
        r#"renew.status = "committed""#,
        r#"renew.status = "refused""#,
    );
    let errors = load_sources(files).unwrap_err();
    assert_eq!(errors[0].code, "flow.round.approval");
    assert!(errors[0].message.contains("decide"));

    let mut files = renewal("renew");
    let mut register: serde_json::Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    register["operations"]["action"][0]["outputs"]["status"]["codes"] =
        json!(["committed", "conflict"]);
    files.insert(REGISTER.into(), serde_json::to_vec(&register).unwrap());
    assert_eq!(
        load_sources(files).unwrap_err()[0].code,
        "flow.round.approval"
    );
}

#[test]
fn a_receipt_missing_on_one_way_into_the_write_is_unavailable() {
    let mut files = renewal("decide");
    change(
        &mut files,
        r#"targetRef="review_rejected""#,
        r#"targetRef="choose_write""#,
    );
    change(
        &mut files,
        r#"<endEvent id="review_rejected"/>"#,
        r#"<exclusiveGateway id="choose_write"/><sequenceFlow id="after" sourceRef="choose_write" targetRef="renew"/>"#,
    );
    change(
        &mut files,
        r#"sourceRef="review_route" targetRef="renew""#,
        r#"sourceRef="review_route" targetRef="choose_write""#,
    );
    let errors = load_sources(files).unwrap_err();
    assert_eq!(errors[0].field, "renew.approval");
}

#[test]
fn previous_reason_cannot_supply_a_key_a_receipt_or_an_action_field() {
    for (field, source) in [
        ("licence", "read.licence"),
        ("approval", "decide.receipt"),
        ("newExpiry", "read.proposedExpiry"),
    ] {
        let mut files = renewal("decide");
        let s = String::from_utf8(files[SERVICE].clone()).unwrap();
        let (before, after) = s.split_once("<serviceTask id=\"renew\"").unwrap();
        files.insert(
            SERVICE.into(),
            format!(
                "{before}<serviceTask id=\"renew\"{}",
                after.replacen(source, "again.previousReason", 1)
            )
            .into_bytes(),
        );
        let errors = load_sources(files).unwrap_err();
        assert_eq!(errors[0].field, format!("renew.{field}"));
        assert_eq!(errors[0].code, "flow.round.information");
    }
}

#[test]
fn a_bad_limit_and_an_unrelated_bad_condition_have_separate_positions() {
    let bad = BODY
        .replace("maximumRounds=\"3\"", "maximumRounds=\"0\"")
        .replace("start.outcome = \"done\"", "start.outcome = \"unknown\"");
    let errors = load_sources(drawing(&bad)).unwrap_err();
    assert_eq!(
        errors
            .iter()
            .map(|d| d.object_id.as_str())
            .collect::<Vec<_>>(),
        ["retry", "result"]
    );
    assert!(errors
        .iter()
        .all(|d| d.source.as_ref().unwrap().line.is_some()));
}

#[test]
fn a_return_cannot_cross_the_boundary_of_a_parallel_arm() {
    let mut files = renewal("decide");
    change(
        &mut files,
        r#"sourceRef="route" targetRef="again""#,
        r#"sourceRef="route" targetRef="decide""#,
    );
    change(
        &mut files,
        r#"sourceRef="checks" targetRef="file""#,
        r#"sourceRef="checks" targetRef="again""#,
    );
    change(
        &mut files,
        r#"sourceRef="again" targetRef="decide""#,
        r#"sourceRef="again" targetRef="file""#,
    );
    let errors = load_sources(files).unwrap_err();
    assert!(errors[0].message.contains("again"));
}

#[path = "support/recovery.rs"]
mod recovery;

fn optional_read() -> Index<Vec<u8>> {
    let mut files = recovery::project(false);
    let mut contract: serde_json::Value =
        serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    contract["operations"]["check"][0]["outputs"]["level"] =
        json!({"type":"integer","minimum":1,"maximum":6,"basis":"confirmed","optional":true});
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&contract).unwrap(),
    );
    let xml = "processes/accept.bpmn";
    let original = String::from_utf8(files[xml].clone()).unwrap();
    files.insert(xml.into(), original.replace(r#"<sequenceFlow id="entered" sourceRef="start" targetRef="question"/>
        <sequenceFlow id="done" sourceRef="question" targetRef="assess"/>"#, r#"
        <exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
        <endEvent id="unresolved"/>
        <sequenceFlow id="entered" sourceRef="start" targetRef="again"/>
        <sequenceFlow id="last" sourceRef="again" targetRef="unresolved"/>
        <sequenceFlow id="ask" sourceRef="again" targetRef="question"/>
        <sequenceFlow id="answered" sourceRef="question" targetRef="empty"/>
        <exclusiveGateway id="empty" default="back"/>
        <sequenceFlow id="back" sourceRef="empty" targetRef="again"/>
        <sequenceFlow id="missing" sourceRef="empty" targetRef="assess">
          <conditionExpression xsi:type="bpmn:tFormalExpression">question.level = null</conditionExpression>
        </sequenceFlow>"#).into_bytes());
    files
}

#[test]
fn an_ordinary_drawing_still_requires_a_quoted_code() {
    let mut files = optional_read();
    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    *xml = std::str::from_utf8(xml)
        .unwrap()
        .replace(
            r#"<exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>"#,
            "",
        )
        .replace(
            r#"<sequenceFlow id="last" sourceRef="again" targetRef="unresolved"/>"#,
            "",
        )
        .replace(
            r#"<sequenceFlow id="ask" sourceRef="again" targetRef="question"/>"#,
            "",
        )
        .replace(
            r#"sourceRef="start" targetRef="again""#,
            r#"sourceRef="start" targetRef="question""#,
        )
        .replace(
            r#"sourceRef="empty" targetRef="again""#,
            r#"sourceRef="empty" targetRef="unresolved""#,
        )
        .into_bytes();
    let Err(errors) = load_sources(files) else {
        panic!("a plain drawing accepted an unquoted null")
    };
    assert_eq!(errors[0].code, "flow.xml.unsupported");
    assert_eq!(errors[0].object_id, "missing");
}

#[test]
fn an_optional_field_can_be_tested_for_absence_but_a_required_one_cannot() {
    let mut files = optional_read();
    load_sources(files.clone()).unwrap();
    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    *xml = std::str::from_utf8(xml)
        .unwrap()
        .replace("question.level = null", "question.status = null")
        .into_bytes();
    assert_eq!(load_sources(files).unwrap_err()[0].object_id, "empty");
}

#[test]
fn the_approved_filing_cannot_be_substituted_one_field_at_a_time() {
    for name in ["licence", "revision", "newExpiry"] {
        let mut files = renewal("renew");
        let mut provider: serde_json::Value = serde_json::from_slice(&files[REGISTER]).unwrap();
        let revision = provider["events"]["renewal_filed"]["fields"]["revision"].clone();
        let read = provider["operations"]["read"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|operation| operation["settings"]["projection"] == "renewal")
            .unwrap();
        let output = if name == "newExpiry" {
            "proposedExpiry"
        } else {
            name
        };
        read["outputs"]["revision"] = revision;
        let field = read["outputs"][output].clone();
        let action = &mut provider["operations"]["action"][0];
        if name == "revision" {
            action["inputs"][name] = field;
            action["notShown"] = json!(["licence", "revision"]);
            action["origins"][name] = json!({"group":"filing","provider":"breg.licensing","operation":"read",
                "settings":{"projection":"renewal"},"field":"revision"});
            change(
                &mut files,
                r#"<flow:input name="approval""#,
                r#"<flow:input name="revision" from="read.revision"/><flow:input name="approval""#,
            );
        }
        files.insert(REGISTER.into(), serde_json::to_vec(&provider).unwrap());
        let xml = String::from_utf8(files[SERVICE].clone()).unwrap();
        let read = &xml[xml.find("<serviceTask id=\"read\"").unwrap()
            ..xml.find("</serviceTask>").unwrap() + "</serviceTask>".len()];
        change(
            &mut files,
            r#"sourceRef="start" targetRef="read"/>"#,
            &format!(
                r#"sourceRef="start" targetRef="other"/>{}<sequenceFlow id="also" sourceRef="other" targetRef="read"/>"#,
                read.replace("id=\"read\"", "id=\"other\"")
            ),
        );
        load_sources(files.clone()).unwrap();
        let xml = String::from_utf8(files[SERVICE].clone()).unwrap();
        let (before, after) = xml.split_once("<serviceTask id=\"renew\"").unwrap();
        files.insert(
            SERVICE.into(),
            format!(
                "{before}<serviceTask id=\"renew\"{}",
                after.replacen(&format!("read.{output}"), &format!("other.{output}"), 1)
            )
            .into_bytes(),
        );
        assert_eq!(
            load_sources(files.clone()).unwrap_err()[0].code,
            "flow.mapping.origin",
            "{name}"
        );
        // Even a contract which checks each read separately cannot prove
        // a second write is still about the filing shown to the office.
        if name == "newExpiry" {
            // A proposed field also needs an independent confirmed input.
            continue;
        }
        provider["operations"]["action"][0]["origins"][name]["group"] = json!("independent");
        files.insert(REGISTER.into(), serde_json::to_vec(&provider).unwrap());
        assert_eq!(
            load_sources(files).unwrap_err()[0].code,
            "flow.round.approval",
            "{name}"
        );
    }
}

#[path = "rounds/replay.rs"]
mod replay;

#[test]
fn a_callable_cannot_shadow_its_inputs_with_a_round_member() {
    refuses(&BODY.replace("pause", "start"), "start", "rename");
}

#[path = "rounds/branches.rs"]
mod branches;

#[test]
fn an_unbounded_return_does_not_hide_a_bad_condition() {
    let bad = BODY
        .replace(r#" flow:maximumRounds="3" flow:exhausted="last""#, "")
        .replace(r#"start.outcome = "done""#, r#"start.outcome = "unknown""#);
    for xml in [
        bad.clone(),
        bad.replace(
            r#"<sequenceFlow id="last" sourceRef="retry" targetRef="limit"/>"#,
            "",
        )
        .replace(r#"<endEvent id="limit"/>"#, ""),
    ] {
        let errors = load_sources(drawing(&xml)).unwrap_err();
        assert!(
            errors.iter().any(
                |d| d.message.contains("retry") && d.suggested_action.contains("maximumRounds")
            ),
            "{errors:?}"
        );
        assert!(errors.iter().any(|d| d.object_id == "result"), "{errors:?}");
    }
}

#[test]
fn a_repeat_cannot_carry_a_private_answer_out_of_a_closed_round() {
    let mut files = renewal("members");
    let child = files.get_mut("processes/visit.bpmn").unwrap();
    *child = std::str::from_utf8(child)
        .unwrap()
        .replace(
            r#"sourceRef="begin" targetRef="ask"/>"#,
            r#"sourceRef="begin" targetRef="again"/>
        <exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
        <sequenceFlow id="body" sourceRef="again" targetRef="ask"/>
        <sequenceFlow id="last" sourceRef="again" targetRef="revisit"/>"#,
        )
        .replace(
            r#"sourceRef="result" targetRef="revisit""#,
            r#"sourceRef="result" targetRef="again""#,
        )
        .into_bytes();
    assert_eq!(
        load_sources(files).unwrap_err()[0].code,
        "flow.repeat.answer"
    );
}

#[test]
fn an_approved_status_is_also_a_decision_when_the_return_can_follow_a_write() {
    let mut files = renewal("renew");
    change(
        &mut files,
        r#"renew.status = "committed""#,
        r#"renew.status = "refused""#,
    );
    change(&mut files, "decide.receipt", "decide.status");
    let mut provider: serde_json::Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    let action = &mut provider["operations"]["action"][0];
    action["inputs"]["approval"] = json!({"type":"code","codes":["approved"],"basis":"confirmed"});
    action["origins"]["approval"]["field"] = json!("status");
    action["origins"]["approval"]["code"] = json!("approved");
    files.insert(REGISTER.into(), serde_json::to_vec(&provider).unwrap());
    assert_eq!(
        load_sources(files).unwrap_err()[0].code,
        "flow.round.approval"
    );
}

#[path = "rounds/messages.rs"]
mod messages;

#[path = "rounds/bounds.rs"]
mod bounds;

#[path = "rounds/examples.rs"]
mod examples;
#[path = "rounds/owner.rs"]
mod owner;

#[test]
fn another_confirmed_value_from_the_same_read_is_not_the_approved_value() {
    let mut files = renewal("renew");
    let mut contract: serde_json::Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    let read = contract["operations"]["read"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|o| o["settings"]["projection"] == "renewal")
        .unwrap();
    read["outputs"]["otherExpiry"] = read["outputs"]["currentExpiry"].clone();
    read["native"]["outputs"]["otherExpiry"] = json!("otherExpiry");
    let action = &mut contract["operations"]["action"][0];
    action["inputs"]["newExpiry"]["basis"] = json!("confirmed");
    action["notShown"] = json!(["licence", "newExpiry"]);
    let origin = &mut action["origins"]["newExpiry"];
    origin.as_object_mut().unwrap().remove("basis");
    origin["field"] = json!("otherExpiry");
    files.insert(REGISTER.into(), serde_json::to_vec(&contract).unwrap());
    change(
        &mut files,
        r#"<flow:input name="approval" from="decide.receipt"/>
          <flow:input name="newExpiry" from="read.proposedExpiry"/>"#,
        r#"<flow:input name="approval" from="decide.receipt"/>
          <flow:input name="newExpiry" from="read.otherExpiry"/>"#,
    );
    assert_eq!(
        load_sources(files).unwrap_err()[0].code,
        "flow.round.approval"
    );
}

#[path = "rounds/exits.rs"]
mod exits;

#[path = "rounds/approvals.rs"]
mod approvals;
