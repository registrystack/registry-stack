// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_flow_core::{Change, Execution, Plan, Stimulus};
use serde_json::Value;

pub(super) fn resume(plan: &Plan, state: &Execution, now: i64, event: Stimulus) -> Change {
    let recovered = serde_json::from_slice(&serde_json::to_vec(state).unwrap()).unwrap();
    plan.decide(&recovered, now, event).unwrap()
}

pub(super) fn reply(key: &str, output: Value) -> Stimulus {
    Stimulus::Verified {
        key: key.into(),
        output,
        receipt: format!("receipt-{key}"),
    }
}

#[test]
fn the_second_round_forgets_the_optional_value_in_a_condition_and_a_table() {
    let mut files = optional_read();
    files.insert(
        "decisions/levels.dmn".into(),
        include_bytes!("../fixtures/rules/levels.dmn").to_vec(),
    );
    files
        .get_mut("flow.yaml")
        .unwrap()
        .extend(b"\ndecisions: [decisions/levels.dmn]\n");
    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    *xml = std::str::from_utf8(xml).unwrap().replace(r#"targetRef="empty"/>"#,r#"targetRef="fee"/>
        <businessRuleTask id="fee"><extensionElements><flow:decision ref="classify">
        <flow:input name="level" from="question.level"/></flow:decision></extensionElements></businessRuleTask>
        <sequenceFlow id="check" sourceRef="fee" targetRef="empty"/>"#).into_bytes();
    let plan = load_sources(files).unwrap().plan;
    let start = plan
        .begin("example", "accept", &json!({"finding":"blocked"}), 0)
        .unwrap();
    let first = resume(&plan, &start, 1, Stimulus::Wake);
    let key = first.intents[0].occurrence.key().unwrap();
    let again = || reply(&key, json!({"status":"known","level":2}));
    let second = resume(&plan, &first.state, 2, again());
    let other = &second.intents[0].occurrence;
    assert_eq!(other.example_path(), "again[2]/question");
    assert_ne!(other.key().unwrap(), key);
    assert_eq!(
        resume(&plan, &first.state, 2, again()).intents[0].occurrence,
        *other
    );
    let duplicate = resume(&plan, &second.state, 3, again());
    assert!(duplicate.intents.is_empty() && duplicate.state.holds.is_empty());
    let done = resume(
        &plan,
        &duplicate.state,
        4,
        reply(&other.key().unwrap(), json!({"status":"known"})),
    );
    assert_eq!(done.state.progress.end.as_deref(), Some("referred"));
    assert_eq!(done.state.progress.values["again[1]/fee.band"], "lower");
    assert_eq!(done.state.progress.values["again[2]/fee.band"], "missing");
}

#[test]
fn inner_exhaustion_can_return_to_the_outer_merge_and_resets_the_inner_count() {
    let nested = BODY
        .replacen(
            r#"sourceRef="begin" targetRef="retry"/>"#,
            r#"sourceRef="begin" targetRef="outer"/>
        <exclusiveGateway id="outer" flow:maximumRounds="2" flow:exhausted="finish"/>
        <sequenceFlow id="inner" sourceRef="outer" targetRef="retry"/>
        <sequenceFlow id="finish" sourceRef="outer" targetRef="limit"/>"#,
            1,
        )
        .replace(
            "sourceRef=\"retry\" targetRef=\"limit\"",
            "sourceRef=\"retry\" targetRef=\"outer\"",
        );
    let plan = load_sources(drawing(&nested)).unwrap().plan;
    let mut state = plan
        .begin("x", "desk", &json!({"outcome":"again"}), 0)
        .unwrap();
    for at in 0..=6 {
        let turn = resume(&plan, &state, at * 1000, Stimulus::Wake);
        if at < 6 {
            assert_eq!(turn.due, Some((at + 1) * 1000));
            assert_eq!(
                turn.state.progress.route.last().unwrap(),
                &format!("outer[{}]/retry[{}]/pause", at / 3 + 1, at % 3 + 1)
            );
        }
        state = turn.state;
    }
    assert_eq!(state.progress.end.as_deref(), Some("limit"));
    assert_eq!(state.completed.len(), 22);
}

#[test]
fn multiple_returns_share_a_count_and_do_not_create_an_extra_wait() {
    let xml = BODY
        .replace("<exclusiveGateway id=\"result\"",r#"<sequenceFlow id="also" sourceRef="result" targetRef="retry"><conditionExpression xsi:type="tFormalExpression">start.outcome = "also"</conditionExpression></sequenceFlow><exclusiveGateway id="result""#);
    let mut files = drawing(&xml);
    let mut yaml: Value = serde_json::from_slice(&files["flow.yaml"]).unwrap();
    yaml["processes"]["desk"]["callable"]["inputs"]["outcome"]["codes"] =
        json!(["again", "also", "done"]);
    files.insert("flow.yaml".into(), serde_json::to_vec(&yaml).unwrap());
    let plan = load_sources(files).unwrap().plan;
    for code in ["also", "again"] {
        let mut state = plan
            .begin("x", "desk", &json!({"outcome":code}), 0)
            .unwrap();
        for at in 0..=3 {
            state = resume(&plan, &state, at * 1000, Stimulus::Wake).state;
        }
        assert_eq!(state.progress.end.as_deref(), Some("limit"));
        assert_eq!(state.progress.route.len(), 11);
        assert!(state.pending.is_empty());
    }
}

#[test]
fn a_checkpoint_on_either_side_of_the_return_counts_the_visit_once() {
    // Align the end of one interpreter quantum with each transition. The
    // arrow and the new visit number are committed together.
    for (count, last) in [
        (32, "again[1]/fee32"),
        (31, "again[1]/empty"),
        (30, "again[2]/again"),
    ] {
        let mut files = optional_read();
        files.insert(
            "decisions/levels.dmn".into(),
            include_bytes!("../fixtures/rules/levels.dmn").to_vec(),
        );
        files
            .get_mut("flow.yaml")
            .unwrap()
            .extend(b"\ndecisions: [decisions/levels.dmn]\n");
        let mut steps = String::new();
        for n in 1..=count {
            let next = if n == count {
                "empty".to_owned()
            } else {
                format!("fee{}", n + 1)
            };
            steps.push_str(&format!(r#"
            <businessRuleTask id="fee{n}"><extensionElements><flow:decision ref="classify">
            <flow:input name="level" from="question.level"/></flow:decision></extensionElements></businessRuleTask>
            <sequenceFlow id="check{n}" sourceRef="fee{n}" targetRef="{next}"/>"#));
        }
        let xml = files.get_mut("processes/accept.bpmn").unwrap();
        *xml = std::str::from_utf8(xml)
            .unwrap()
            .replace(
                r#"targetRef="empty"/>"#,
                &format!(r#"targetRef="fee1"/>{steps}"#),
            )
            .into_bytes();
        let plan = load_sources(files).unwrap().plan;
        let start = plan
            .begin("example", "accept", &json!({"finding":"blocked"}), 0)
            .unwrap();
        let asked = resume(&plan, &start, 1, Stimulus::Wake);
        let key = asked.intents[0].occurrence.key().unwrap();
        let at = resume(
            &plan,
            &asked.state,
            2,
            reply(&key, json!({"status":"known","level":2})),
        );
        assert!(at.more && at.intents.is_empty());
        assert_eq!(at.state.progress.route.last().unwrap(), last);
        let next = resume(&plan, &at.state, 3, Stimulus::Wake);
        assert_eq!(next.intents.len(), 1);
        assert_eq!(
            next.intents[0].occurrence.example_path(),
            "again[2]/question"
        );
        assert_eq!(
            next.intents[0].occurrence,
            resume(&plan, &at.state, 4, Stimulus::Wake).intents[0].occurrence
        );
    }
}

#[test]
fn successive_merges_inside_a_call_keep_independent_counts() {
    let child = BODY.replace(r#"sourceRef="retry" targetRef="limit"/>"#,r#"sourceRef="retry" targetRef="second"/>
        <exclusiveGateway id="second" flow:maximumRounds="2" flow:exhausted="finish"/>
        <intermediateCatchEvent id="later"><timerEventDefinition><timeDuration>PT1S</timeDuration></timerEventDefinition></intermediateCatchEvent>
        <exclusiveGateway id="ready" default="return"/>
        <endEvent id="closed"/>
        <sequenceFlow id="check" sourceRef="second" targetRef="later"/>
        <sequenceFlow id="finish" sourceRef="second" targetRef="limit"/>
        <sequenceFlow id="time" sourceRef="later" targetRef="ready"/>
        <sequenceFlow id="yes" sourceRef="ready" targetRef="closed"><conditionExpression xsi:type="tFormalExpression">start.outcome = "done"</conditionExpression></sequenceFlow>
        <sequenceFlow id="return" sourceRef="ready" targetRef="second"/>"#);
    let mut files = drawing(&child);
    let mut manifest: Value = serde_json::from_slice(&files["flow.yaml"]).unwrap();
    let caller = drawing(
        r#"
        <startEvent id="begin"/>
        <callActivity id="check" calledElement="desk">
        <extensionElements><flow:input name="outcome" from="start.outcome"/></extensionElements>
        </callActivity>
        <endEvent id="finished"/>
        <sequenceFlow id="entry" sourceRef="begin" targetRef="check"/>
        <sequenceFlow id="leave" sourceRef="check" targetRef="finished"/>"#,
    );
    let sources = &mut manifest["processes"];
    sources["desk"]["callable"]["returns"]["closed"] = json!({});
    sources["parent"] = json!({"file":"processes/parent.bpmn","callable":{
        "inputs":sources["desk"]["callable"]["inputs"],"returns":{"finished":{}}}});
    files.insert("flow.yaml".into(), serde_json::to_vec(&manifest).unwrap());
    files.insert(
        "processes/parent.bpmn".into(),
        std::str::from_utf8(&caller["processes/desk.bpmn"])
            .unwrap()
            .replace("process id=\"desk\"", "process id=\"parent\"")
            .into_bytes(),
    );
    let plan = load_sources(files).unwrap().plan;
    let mut state = plan
        .begin("x", "parent", &json!({"outcome":"again"}), 0)
        .unwrap();
    for (n, path) in [
        "check/retry[1]/pause",
        "check/retry[2]/pause",
        "check/retry[3]/pause",
        "check/second[1]/later",
        "check/second[2]/later",
    ]
    .iter()
    .enumerate()
    {
        state = resume(&plan, &state, n as i64 * 1000, Stimulus::Wake).state;
        assert_eq!(state.progress.route.last().unwrap(), path);
    }
    let end = resume(&plan, &state, 5000, Stimulus::Wake);
    assert_eq!(end.state.progress.end.as_deref(), Some("finished"));
}
