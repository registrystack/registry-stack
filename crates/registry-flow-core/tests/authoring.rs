// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{authoring::analyze_sources, load};
use serde_json::json;
const PERMIT: &str = "../../products/flow/examples/permit";
#[test]
fn one_origin_substitution_and_scoped_edges() {
    let project = load(PERMIT).unwrap();
    let mut files = project.sources().clone();
    let bpmn = "processes/issue.bpmn";
    let p = &project.plan.processes["permit_issue"];
    let refusal = p
        .routes
        .values()
        .find(|r| r.condition.as_ref().is_some_and(|c| c.code == "rejected"))
        .unwrap();
    let good = analyze_sources(files.clone(), Some(("permit_issue", &refusal.id)), None);
    assert_eq!(
        good.project.unwrap().digest().unwrap(),
        project.digest().unwrap()
    );
    let at = good.authoring.at.unwrap();
    assert!(at.references.contains_key("review.publicReason"));
    assert!(!at.references.contains_key("review.receipt"));
    let old = std::str::from_utf8(&files[bpmn]).unwrap();
    files.insert(
        bpmn.into(),
        old.replace("review.receipt", "read.application")
            .into_bytes(),
    );
    let result = analyze_sources(files, Some(("permit_issue", "issue")), None);
    assert!(result.authoring.partial);
    let diagnostics = result.project.unwrap_err();
    let d = &diagnostics[0];
    assert_eq!(d.code, "flow.mapping.origin");
    assert_eq!(d.source.as_ref().unwrap().line, Some(45));
    let m = d.mapping.as_ref().unwrap();
    assert_eq!(m.eligible_inputs, ["review.receipt"]);
    assert_eq!(m.input, "approval");
    assert!(m.complete);
    assert_eq!(json!(m.expected)["type"], "reference");
    assert!(d.suggested_action.contains("review.receipt"));
}
#[test]
fn only_checked_named_exports_are_discoverable() {
    let mut files = load(PERMIT).unwrap().sources().clone();
    files.insert(
        "contracts/providers/breg.events.json".into(),
        b"{}".to_vec(),
    );
    let broken = analyze_sources(files, None, None);
    assert!(broken.project.is_err() && broken.authoring.partial);
    let v = json!(broken.authoring.activities);
    let choices = v.as_array().unwrap();
    assert!(choices.iter().any(|a| a["reference"] == "offices.review"));
    assert!(!choices.iter().any(|a| a["reference"] == "register.read"));
}
#[test]
fn nested_prerequisite_stays_anchored_at_the_consuming_input() {
    let mut files = load(PERMIT).unwrap().sources().clone();
    let name = "processes/issue.bpmn";
    let bpmn = std::str::from_utf8(&files[name]).unwrap();
    files.insert(
        name.into(),
        bpmn.replace("read.socialLevel", "start.revision")
            .into_bytes(),
    );
    let errors = analyze_sources(files, None, None).project.unwrap_err();
    let d = &errors[0];
    assert_eq!(d.source.as_ref().unwrap().line, Some(36));
    assert_eq!(d.mapping.as_ref().unwrap().input, "band");
    assert_eq!(d.related[0].line, Some(24));
    assert_eq!(d.related[0].path, "/fee/level");
}
