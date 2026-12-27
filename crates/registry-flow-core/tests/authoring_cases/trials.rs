// SPDX-License-Identifier: Apache-2.0
use super::{replace, revise, Sources, BPMN};
use registry_flow_core::authoring::analyze_sources;
use serde_json::{json, Value};

const LIMIT: usize = 16_384;
const CONTRACT: &str = "contracts/providers/desk.records.json";
const FROM: &str = r#"from="start.flag000""#;
const BAD: &str = r#"from="start.date000""#;

// Vary compatible fields independently of the trial count. One boolean
// and 127 dates still require 128 attempts per input, including rejections.
fn project(width: usize, booleans: usize) -> Sources {
    let mut fields = json!({});
    for n in 0..booleans {
        fields[format!("flag{n:03}")] = json!({"type":"boolean","basis":"confirmed"});
    }
    for n in 0..128 - booleans {
        fields[format!("date{n:03}")] = json!({"type":"date","basis":"confirmed"});
    }
    let mut inputs = json!({});
    let mut mapping = String::new();
    for n in 0..width {
        let name = format!("value{n:03}");
        inputs[&name] = json!({"type":"boolean"});
        mapping.push_str(&format!(r#"<flow:input name="{name}" {FROM}/>"#));
    }
    let read = |inputs: Value| {
        json!({
            "activity":"read-record","recipient":"supplies","purpose":"check",
            "inputs":inputs,"origins":{},
            "outputs":{"status":{"type":"code","codes":["known"],"basis":"confirmed"}},
            "recovery":{"method":"read","protection":"none","maximumAttempts":1,
                "retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":7200}
        })
    };
    let (single_type, single_from) = if booleans == 0 {
        ("date", BAD)
    } else {
        ("boolean", FROM)
    };
    let provider = json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"desk.records","version":"1",
        "requests":{"submit":{"version":"1","fields":fields}},
        "operations":{"batch":[read(inputs)],"single":[read(json!({"flag":{"type":single_type}}))]}
    });
    let root = br#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {id: supply, version: "1"}
connections: {office: desk.records}
processes:
  supply:
    file: processes/service.bpmn
    callers: {machine: {roles: [vendor]}}
    asService: {role: worker, products: [office]}
"#;
    let service = format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:supply">
  <process id="supply" isExecutable="true">
    <startEvent id="start"><extensionElements><flow:request ref="office.submit"/></extensionElements></startEvent>
    <serviceTask id="batch"><extensionElements><flow:call ref="office.batch">
       {mapping}
    </flow:call></extensionElements></serviceTask>
    <serviceTask id="single"><extensionElements><flow:call ref="office.single">
       <flow:input name="flag" {single_from}/>
    </flow:call></extensionElements></serviceTask>
    <endEvent id="z_end"/>
    <sequenceFlow id="entry" sourceRef="start" targetRef="batch"/>
    <sequenceFlow id="more" sourceRef="batch" targetRef="single"/>
    <sequenceFlow id="done" sourceRef="single" targetRef="z_end"/>
  </process>
</definitions>"#
    );
    Sources::from([
        ("flow.yaml".into(), root.to_vec()),
        (BPMN.into(), service.into_bytes()),
        (CONTRACT.into(), serde_json::to_vec(&provider).unwrap()),
    ])
}

#[test]
fn trials_include_rejected_sources_and_stop_when_the_last_site_is_complete() {
    let result = analyze_sources(project(1, 1), Some(("supply", "batch")), None);
    assert!(result.project.is_ok());
    let facts = result.authoring;
    assert!(facts.complete && !facts.partial && facts.blocker.is_none());
    assert_eq!(facts.trials["supply"], 128 + 129 + 130);
    assert_eq!(
        facts.at.unwrap().eligible_inputs["value000"],
        ["start.flag000"]
    );
}

#[test]
fn an_exhausted_query_does_not_change_the_checked_plan_or_package_digest() {
    // At batch there are 128 x 128 trials. The other call needs 129
    // and the end event another 130. Priority belongs to the selected node.
    let files = project(128, 1);
    let mut baseline = None;
    for target in [None, Some("single"), Some("batch"), Some("more")] {
        let result = analyze_sources(files.clone(), target.map(|id| ("supply", id)), None);
        let checked = result.project.unwrap();
        assert!(result.findings.is_empty());
        let facts = result.authoring;
        assert_eq!(facts.trials["supply"], LIMIT);
        assert!(!facts.complete && !facts.partial);
        assert!(facts.blocker.as_deref().is_some_and(|s| s.contains("--at")));
        let identity = (checked.digest().unwrap(), json!(checked.plan));
        if let Some(first) = &baseline {
            assert_eq!(first, &identity);
        } else {
            baseline = Some(identity);
        }
        let Some(at) = facts.at else {
            assert!(target.is_none());
            continue;
        };
        assert_eq!(Some(at.id.as_str()), target);
        assert!(at.complete);
        match at.id.as_str() {
            "batch" => {
                assert_eq!(at.eligible_inputs.len(), 128);
                assert!(at
                    .eligible_inputs
                    .values()
                    .all(|v| v.as_slice() == ["start.flag000"]));
            }
            "single" => assert_eq!(at.eligible_inputs["flag"], ["start.flag000"]),
            "more" => assert!(at.edge && at.references.contains_key("batch.status")),
            _ => unreachable!(),
        }
    }
}

#[test]
fn a_truncated_point_never_presents_a_definitive_choice() {
    let mut files = project(128, 1);
    // Reverse the order of the two calls so the wide call has 129 possible
    // sources including the extra result status. The selected point alone
    // exceeds its budget and must report that its visible prefix is incomplete.
    replace(
        &mut files,
        r#"sourceRef="start" targetRef="batch""#,
        r#"sourceRef="start" targetRef="single""#,
    );
    replace(
        &mut files,
        r#"sourceRef="batch" targetRef="single""#,
        r#"sourceRef="single" targetRef="batch""#,
    );
    replace(
        &mut files,
        r#"sourceRef="single" targetRef="z_end""#,
        r#"sourceRef="batch" targetRef="z_end""#,
    );
    let first = analyze_sources(files.clone(), Some(("supply", "batch")), None);
    let digest = first.project.unwrap().digest().unwrap();
    let at = first.authoring.at.unwrap();
    assert!(!at.complete && at.blocker.is_some());
    assert_eq!(at.references.len(), 129);
    assert_eq!(first.authoring.trials["supply"], LIMIT);
    assert!(at.eligible_inputs.len() < 128);
    let narrow = analyze_sources(files.clone(), Some(("supply", "single")), None);
    assert_eq!(narrow.project.unwrap().digest().unwrap(), digest);
    assert!(narrow.authoring.at.unwrap().complete);
    replace(&mut files, FROM, BAD);
    let failure = analyze_sources(files, Some(("supply", "batch")), None);
    let errors = failure.project.unwrap_err();
    assert_eq!(failure.authoring.trials["supply"], LIMIT);
    let mapping = errors[0].mapping.as_ref().unwrap();
    assert!(!mapping.complete);
    assert!(!mapping.reason.contains("<flow:input"));
    assert!(mapping.reason.contains("limit"));
}

#[test]
fn zero_one_or_several_verified_replacements_are_distinguished() {
    for count in [0, 1, 3] {
        let mut files = project(1, count);
        replace(&mut files, FROM, BAD);
        let failure = analyze_sources(files.clone(), Some(("supply", "batch")), None);
        let errors = failure.project.unwrap_err();
        assert_eq!(errors.len(), 1);
        let advice = errors[0].mapping.as_ref().unwrap();
        assert!(advice.complete);
        assert_eq!(advice.input, "value000");
        assert_eq!(advice.from.as_deref(), Some("start.date000"));
        assert_eq!(advice.eligible_inputs.len(), count);
        assert_eq!(advice.reason.contains("<flow:input"), count == 1);
        assert_eq!(failure.authoring.trials["supply"], 128);
        for (i, key) in advice.eligible_inputs.iter().enumerate() {
            assert_eq!(key, &format!("start.flag{i:03}"));
            let mut repaired = files.clone();
            replace(&mut repaired, BAD, &format!(r#"from="{key}""#));
            assert!(analyze_sources(repaired, None, None).project.is_ok());
        }
    }
}

#[test]
fn invalid_v2_recovery_invalidates_the_entire_owner_catalogue() {
    let mut files = project(1, 1);
    let valid = analyze_sources(files.clone(), None, Some("office.batch"));
    assert!(valid.project.is_ok() && valid.findings.is_empty());
    assert!(valid
        .authoring
        .starts
        .iter()
        .any(|c| c.reference == "office.submit"));
    revise(&mut files, CONTRACT, |p| {
        p["operations"]["single"][0]["recovery"]["settlement"] = json!("by-key")
    });
    let bad = analyze_sources(files, None, Some("office.batch"));
    let errors = bad.project.unwrap_err();
    assert!(errors
        .iter()
        .any(|d| d.code == "flow.operation.settlement" && d.file == CONTRACT));
    assert!(bad.authoring.partial && !bad.authoring.complete);
    assert!(bad.authoring.starts.is_empty());
    assert!(bad
        .authoring
        .activities
        .iter()
        .all(|c| c.provider.is_none()));
    assert_eq!(bad.findings[0].code, "flow.inspect.reference");
}

#[test]
fn all_compatible_sources_fill_the_trial_limit() {
    let files = project(128, 128);
    let result = analyze_sources(files, Some(("supply", "batch")), None);
    assert!(result.project.is_ok());
    assert_eq!(result.authoring.trials["supply"], LIMIT);
    let at = result.authoring.at.unwrap();
    assert!(at.complete);
    assert_eq!(
        at.eligible_inputs.values().map(Vec::len).sum::<usize>(),
        LIMIT
    );
}

#[test]
fn draft_variants_share_the_selection_budget_even_when_the_earlier_trials_reject() {
    let mut files = project(128, 1);
    revise(&mut files, CONTRACT, |p| {
        let rows = p["operations"]["batch"].as_array_mut().unwrap();
        let mut extra = rows[0].clone();
        extra["settings"] = json!({"projection":"extended"});
        rows.push(extra);
    });
    for (id, first_complete) in [("batch", true), ("more", false)] {
        let result = analyze_sources(files.clone(), Some(("supply", id)), Some("office.batch"));
        assert!(result.project.is_ok());
        let facts = result.authoring;
        assert_eq!(facts.trials["supply"], LIMIT);
        assert!(facts.blocker.is_some() && !facts.complete && !facts.partial);
        assert_eq!(facts.wiring.len(), 2);
        assert_eq!(facts.wiring[0].complete, first_complete);
        assert_eq!(facts.wiring[0].combined, first_complete);
        let later = &facts.wiring[1];
        assert_eq!(later.settings["projection"], "extended");
        assert!(!later.complete && !later.combined);
        assert!(later.verified.is_empty() && later.potential.is_empty());
        assert!(later.blockers.iter().any(|b| b.contains("limit")));
    }
}

#[test]
fn earlier_draft_trials_remain_charged_when_a_later_call_fails() {
    let mut files = project(128, 1);
    replace(&mut files, FROM, BAD);
    let selected = analyze_sources(files, Some(("supply", "entry")), Some("office.single"));
    let errors = selected.project.unwrap_err();
    let facts = selected.authoring;
    assert_eq!(facts.trials["supply"], LIMIT);
    assert!(facts.partial && !facts.complete);
    assert!(facts.wiring[0].complete && facts.wiring[0].combined);
    let advice = errors[0].mapping.as_ref().unwrap();
    assert!(!advice.complete && advice.reason.contains("limit"));
    assert!(!advice.reason.contains("<flow:input"));
}
