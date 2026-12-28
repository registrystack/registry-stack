// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, load_sources, Diagnostic, Index};
use serde_json::{json, Value};

const PROCESS: &str = "processes/issue.bpmn";
const REGISTER: &str = "contracts/providers/breg.events.json";

fn permit() -> Index<Vec<u8>> {
    load("../../products/flow/examples/permit")
        .unwrap()
        .sources()
        .clone()
}

fn wrong_approval(mut files: Index<Vec<u8>>, replacement: &str) -> Diagnostic {
    let bpmn = std::str::from_utf8(&files[PROCESS]).unwrap();
    let changed = bpmn.replace(
        r#"name="approval" from="review.receipt""#,
        &format!(r#"name="approval" {replacement}"#),
    );
    files.insert(PROCESS.into(), changed.into_bytes());
    let mut errors = load_sources(files).unwrap_err();
    assert_eq!(errors.len(), 1);
    errors.remove(0)
}

#[test]
fn tutorial_repair_identifies_the_exact_input_and_approved_receipt() {
    let mut files = permit();
    let mut provider: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    // Same name and type, but the read cannot grant approval.
    provider["operations"]["read"][0]["outputs"]["receipt"] =
        json!({"type":"reference","basis":"confirmed"});
    files.insert(REGISTER.into(), serde_json::to_vec(&provider).unwrap());
    let error = wrong_approval(files.clone(), r#"from="read.application""#);
    assert_eq!(error.code, "flow.mapping.origin");
    assert_eq!(error.path, "/issue/approval");
    assert_eq!(error.field, "issue.approval");
    assert_eq!(error.file, PROCESS);
    let source = error.source.as_ref().unwrap();
    assert_eq!((source.line, source.column), (Some(45), Some(11)));
    let json = serde_json::to_value(&error).unwrap();
    let advice = json["suggestedAction"].as_str().unwrap();
    assert!(error.render_human().contains(advice));
    assert!(advice.contains("issue.approval"));
    assert!(advice.contains("review.receipt"));
    assert!(advice.contains("flow check"));
    assert!(!advice.contains("read.receipt"));
    assert!(!advice.contains("read.application"));
    load_sources(files).unwrap();
}

#[test]
fn replacing_a_rejected_literal_never_displays_its_value() {
    let error = wrong_approval(permit(), r#"value="private-input""#);
    assert_eq!(error.code, "flow.mapping.invalid");
    assert!(!serde_json::to_string(&error)
        .unwrap()
        .contains("private-input"));
    assert!(!error.render_human().contains("private-input"));
    assert!(error.suggested_action.contains("review.receipt"));
}

#[test]
fn no_substitution_is_offered_when_two_inputs_conflict() {
    let mut files = permit();
    let bpmn = std::str::from_utf8(&files[PROCESS]).unwrap();
    let changed = bpmn.replace(
        r#"name="application" from="read.application""#,
        r#"name="application" from="review.receipt""#,
    );
    files.insert(PROCESS.into(), changed.into_bytes());
    let bpmn = std::str::from_utf8(&files[PROCESS]).unwrap();
    let changed = bpmn.replace(
        r#"name="approval" from="review.receipt""#,
        r#"name="approval" from="read.application""#,
    );
    files.insert(PROCESS.into(), changed.into_bytes());
    let errors = load_sources(files).unwrap_err();
    assert_eq!(errors.len(), 2);
    for field in ["issue.application", "issue.approval"] {
        let error = errors.iter().find(|error| error.field == field).unwrap();
        assert_eq!(error.code, "flow.mapping.origin");
        assert!(error.suggested_action.contains(field));
        assert!(!error.suggested_action.contains("read.application"));
        assert!(!error.suggested_action.contains("review.receipt"));
        assert!(error.suggested_action.contains("flow check"));
        assert!(error.mapping.as_ref().unwrap().eligible_inputs.is_empty());
    }
}

#[test]
fn several_verified_sources_require_a_choice_and_mark_omitted_options() {
    let mut files = permit();
    let mut provider: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    provider["operations"]["action"][0]["inputs"]["contact"] = json!({"type":"reference"});
    for extra in [false, true] {
        if extra {
            provider["events"]["application_submitted"]["fields"]["other"] =
                json!({"type":"reference","basis":"confirmed"});
        }
        files.insert(REGISTER.into(), serde_json::to_vec(&provider).unwrap());
        let error = load_sources(files.clone()).unwrap_err().remove(0);
        assert_eq!(error.field, "issue.contact");
        let advice = &error.suggested_action;
        assert!(advice.contains("Choose"));
        assert!(advice.contains("issue.contact"));
        let mut sources = vec!["read.application", "read.initiator", "review.receipt"];
        sources.push(if extra {
            "start.other"
        } else {
            "start.recordId"
        });
        for pair in sources.windows(2) {
            assert!(advice.find(pair[0]).unwrap() < advice.find(pair[1]).unwrap());
        }
        assert_eq!(advice.contains("start.recordId"), !extra);
        assert_eq!(advice.contains("more"), extra);
        assert!(advice.contains("flow check"));
    }
}

#[test]
fn rejected_pairs_count_toward_the_advice_limit_only() {
    let mut files = permit();
    let mut provider: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    for i in 0..125 {
        provider["events"]["application_submitted"]["fields"][format!("extra{i}")] =
            json!({"type":"reference","basis":"confirmed"});
        provider["operations"]["action"][0]["inputs"][format!("flag{i}")] =
            json!({"type":"boolean","optional":true});
    }
    files.insert(REGISTER.into(), serde_json::to_vec(&provider).unwrap());
    load_sources(files.clone()).unwrap();
    let error = wrong_approval(files, r#"from="read.application""#);
    assert_eq!(error.code, "flow.mapping.origin");
    assert!(error.suggested_action.contains("incomplete"));
    assert!(error.suggested_action.contains("review.receipt"));
}
