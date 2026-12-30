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
        .find(|r| {
            r.condition
                .as_ref()
                .is_some_and(|c| c.code_case().is_some_and(|(_, code)| code == "rejected"))
        })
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
/// A person sets the range of a question. The register sets its own, and the
/// author has to see both to repair the form.
#[test]
fn a_wider_range_names_both_ranges_and_the_field_to_limit() {
    let mut files = load("../../products/flow/examples/inventory")
        .unwrap()
        .sources()
        .clone();
    let request = "contracts/providers/service.inventory.json";
    let mut contract: serde_json::Value = serde_json::from_slice(&files[request]).unwrap();
    contract["requests"]["order"]["fields"]["fromQuantity"]["maximum"] = json!(40);
    files.insert(request.into(), contract.to_string().into_bytes());
    let diagnostics = analyze_sources(files, None, None).project.unwrap_err();
    let d = &diagnostics[0];
    assert_eq!(d.code, "flow.mapping.invalid");
    assert_eq!(d.field, "origin.quantity");
    assert!(
        d.message
            .contains("start.fromQuantity allows 0 to 40, and the step accepts only 0 to 1."),
        "{}",
        d.message
    );
    assert!(d
        .suggested_action
        .starts_with("Limit start.fromQuantity to a range within 0 to 1"));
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

#[test]
fn discovery_names_local_sources_and_makes_no_grant_claim() {
    for (name, kind, reference, element) in [
        ("blank", "request", "local.request", "startEvent"),
        ("quote", "decide", "fee_band", "businessRuleTask"),
        ("classify", "each-local", "each-local", "task"),
        (
            "permit-timed",
            "owner-expiry",
            "owner-expiry",
            "boundaryEvent",
        ),
        ("waiting-room", "call", "classify", "callActivity"),
    ] {
        let project = load(format!("../../products/flow/examples/{name}")).unwrap();
        let data = analyze_sources(project.sources().clone(), None, None);
        assert!(data.project.is_ok());
        let facts = data.authoring;
        let choice = facts
            .starts
            .iter()
            .chain(&facts.activities)
            .find(|c| c.kind == kind && c.reference == reference)
            .unwrap_or_else(|| panic!("no {kind} for {reference}"));
        assert!(choice.operation.is_none() && choice.provider.is_none());
        assert_eq!(choice.element, element);
        assert!(project.sources().contains_key(&choice.source));
        assert!(choice.syntax.contains('<') && !choice.description.is_empty());
    }
}

#[test]
fn discovered_provider_tuples_cover_the_actual_native_selections() {
    for name in [
        "permit",
        "renewal",
        "renewal-visits",
        "renewal-findings",
        "documents",
        "directory-check",
    ] {
        let project = load(format!("../../products/flow/examples/{name}")).unwrap();
        let facts = analyze_sources(project.sources().clone(), None, None).authoring;
        for process in project.plan.processes.values() {
            for step in process.steps.values().filter(|s| {
                matches!(
                    s.kind,
                    registry_flow_core::Kind::Service | registry_flow_core::Kind::User
                )
            }) {
                let op = project.plan.operation(step).unwrap();
                let mut selected = facts.activities.iter().filter(|c| {
                    c.reference == step.reference
                        && c.operation
                            .as_ref()
                            .is_some_and(|o| o.settings == step.settings)
                });
                let row = selected.next().unwrap();
                assert!(selected.next().is_none());
                assert_eq!(row.kind, op.activity.id());
                assert!(!row.description.is_empty());
                assert_eq!(json!(row.operation), json!(op));
            }
        }
        assert!(!facts
            .activities
            .iter()
            .any(|c| c.kind == "wait" || c.kind == "call"));
    }
}
