// SPDX-License-Identifier: Apache-2.0
use super::{revise, Sources};
use registry_flow_core::{authoring::analyze_sources, load, Settings};
use serde_json::json;

const BREG: &str = "contracts/providers/breg.events.json";
const CASEWORK: &str = "contracts/providers/casework.municipal.json";
const PERMIT: &str = "processes/issue.bpmn";

fn permit() -> Sources {
    load("../../products/flow/examples/permit")
        .unwrap()
        .sources()
        .clone()
}

fn edit(files: &mut Sources, path: &str, old: &str, new: &str) {
    let text = std::str::from_utf8(&files[path]).unwrap();
    assert!(text.contains(old));
    files.insert(path.into(), text.replacen(old, new, 1).into_bytes());
}

fn event_draft() -> Sources {
    let mut files = load("../../products/flow/examples/blank")
        .unwrap()
        .sources()
        .clone();
    files.insert(BREG.into(), permit()[BREG].clone());
    files.remove("contracts/requests/request.schema.json");
    edit(
        &mut files,
        "flow.yaml",
        "    callers: {machine: {roles: [intake]}}",
        "connections: {register: breg.events}",
    );
    let bpmn = "processes/request.bpmn";
    edit(
        &mut files,
        bpmn,
        "<process ",
        r#"<message id="submission" name="Application submitted"/><process "#,
    );
    edit(
        &mut files,
        bpmn,
        r#"<flow:request ref="local.request"/></extensionElements>"#,
        r#"<flow:event ref="register.application_submitted" version="1"/></extensionElements>
      <messageEventDefinition messageRef="submission"/>"#,
    );
    files.insert(
        "examples/received.json".into(),
        serde_json::to_vec(&json!({
            "apiVersion":"id.registrystack.org/formats/flow/example/v1alpha2",
            "kind":"FlowExample","process":"request",
            "input":{"recordId":"fixture:draft","revision":1},"events":[],
            "expect":{"calls":[],"end":"received","output":{}}
        }))
        .unwrap(),
    );
    files
}

fn variants() -> Sources {
    let mut files = permit();
    revise(&mut files, CASEWORK, |p| {
        let rows = p["operations"]["review"].as_array_mut().unwrap();
        let mut alternative = rows[0].clone();
        alternative["settings"]["policy"] = json!("civic_event");
        let mut incompatible = rows[0].clone();
        incompatible["settings"]["policy"] = json!("other_projection");
        incompatible["origins"]["subject"]["settings"]["projection"] = json!("other");
        rows.extend([incompatible, alternative]);
    });
    files
}

fn setting(name: &str, value: &str) -> Settings {
    let mut settings = Settings::from([(name.into(), value.into())]);
    if name == "policy" {
        settings.insert("office".into(), "permits".into());
        settings.insert("version".into(), "1".into());
    }
    settings
}

fn read() -> Settings {
    setting("projection", "permit_review")
}

#[test]
fn finish_edge_pairs_each_event_field_with_each_proposed_read_input() {
    let files = event_draft();
    let at = Some(("request", "finish"));
    let baseline = analyze_sources(files.clone(), at, None);
    let selected = analyze_sources(files, at, Some("register.read"));
    let expected = baseline.project.unwrap();
    assert!(expected.test().diagnostics.is_empty());
    assert_eq!(
        selected.project.unwrap().digest().unwrap(),
        expected.digest().unwrap()
    );
    assert_eq!(
        selected.authoring.trials["request"],
        baseline.authoring.trials["request"] + 4
    );
    let read = selected.authoring.wiring("register.read", &read()).unwrap();
    assert!(read.complete && !read.combined && read.verified.is_empty());
    assert_eq!(read.potential["recordId"], ["start.recordId"]);
    assert_eq!(read.potential["revision"], ["start.revision"]);
    assert!(read
        .blockers
        .iter()
        .any(|b| b.contains("asService") && b.contains("register")));
    assert!(json!(selected.authoring).get("wiring").is_none());
    assert!(!json!(selected.authoring)
        .to_string()
        .contains("fixture:draft"));
}

#[test]
fn alternate_settings_are_examined_once_and_the_selected_review_is_reused() {
    let files = variants();
    let at = Some(("permit_issue", "review"));
    let baseline = analyze_sources(files.clone(), at, None);
    let selected = analyze_sources(files, at, Some("offices.review"));
    assert!(baseline.project.is_ok() && selected.project.is_ok());
    let point = selected.authoring.at.as_ref().unwrap();
    let scope = point.references.len() + point.unavailable.len();
    assert_eq!(
        selected.authoring.trials["permit_issue"],
        baseline.authoring.trials["permit_issue"] + 2 * 4 * scope
    );
    let facts = selected.authoring;
    assert_eq!(
        facts
            .wiring
            .iter()
            .map(|w| w.settings["policy"].as_str())
            .collect::<Vec<_>>(),
        ["civic_event", "other_projection", "street_event"]
    );
    for policy in ["street_event", "civic_event"] {
        let w = facts
            .wiring("offices.review", &setting("policy", policy))
            .unwrap();
        assert!(w.complete && w.combined && w.blockers.is_empty());
        assert_eq!(w.verified["subject"], ["read.application"]);
        assert_eq!(w.verified["venue"], ["read.venue"]);
        assert_eq!(w.verified["day"], ["read.day"]);
        assert_eq!(w.verified["band"], ["fee.band"]);
    }
    let wrong = facts
        .wiring("offices.review", &setting("policy", "other_projection"))
        .unwrap();
    assert!(!wrong.combined && wrong.complete && !wrong.blockers.is_empty());
    assert!(wrong.verified.is_empty() && !wrong.potential.contains_key("subject"));
    assert!(facts.wiring("offices.review", &Settings::new()).is_none());
    assert!(facts
        .wiring("register.review", &setting("policy", "street_event"))
        .is_none());
}

#[test]
fn selected_edges_use_confirmed_route_conditions_and_preserve_the_plan() {
    let files = permit();
    let expected = analyze_sources(files.clone(), None, None)
        .project
        .unwrap()
        .digest()
        .unwrap();
    let query = |edge: &str, reference: &str| {
        let result = analyze_sources(files.clone(), Some(("permit_issue", edge)), Some(reference));
        assert!(result.findings.is_empty());
        assert_eq!(result.project.unwrap().digest().unwrap(), expected);
        result.authoring
    };
    let facts = query("s0", "register.read");
    let w = facts.wiring("register.read", &read()).unwrap();
    assert!(w.combined && w.complete);
    assert_eq!(w.verified["recordId"], ["start.recordId"]);
    assert_eq!(w.verified["revision"], ["start.revision"]);
    let facts = query("s7", "offices.review");
    let w = facts
        .wiring("offices.review", &setting("policy", "street_event"))
        .unwrap();
    assert!(w.combined && w.complete && w.verified.len() == 4);
    let action = setting("action", "issue_permit");
    let approved = query("s10", "register.action");
    let w = approved.wiring("register.action", &action).unwrap();
    assert!(w.combined && w.complete);
    assert_eq!(w.verified["approval"], ["review.receipt"]);
    for edge in ["s9", "s11", "withdrawn_while_waiting"] {
        let refusal = query(edge, "register.action");
        let w = refusal.wiring("register.action", &action).unwrap();
        assert!(!w.combined && !w.verified.contains_key("approval"));
        assert!(!w.potential.contains_key("approval"));
        assert!(w.blockers.iter().any(|b| b.contains("approval")));
    }
}

#[test]
fn ambiguous_sources_never_turn_into_a_first_match_or_a_role_grant() {
    let mut files = permit();
    revise(&mut files, BREG, |p| {
        let mut op = p["operations"]["read"][0].clone();
        op["settings"]["projection"] = json!("another");
        op["origins"].as_object_mut().unwrap().remove("recordId");
        p["operations"]["read"].as_array_mut().unwrap().push(op);
    });
    let result = analyze_sources(files, Some(("permit_issue", "s10")), Some("register.read"));
    assert!(result.project.is_ok());
    let w = result
        .authoring
        .wiring("register.read", &setting("projection", "another"))
        .unwrap();
    assert!(w.complete && !w.combined && !w.blockers.is_empty());
    assert!(w.potential["recordId"].len() > 1);
    assert!(w.verified.is_empty());
}

#[test]
fn a_missing_private_prerequisite_blocks_even_a_unique_source_for_every_port() {
    let mut files = permit();
    revise(&mut files, BREG, |p| {
        let mut op = p["operations"]["read"][0].clone();
        op["settings"]["projection"] = json!("after_approval");
        op["requires"] = json!([p["operations"]["action"][0]["origins"]["approval"]]);
        p["operations"]["read"].as_array_mut().unwrap().push(op);
    });
    let result = analyze_sources(files, Some(("permit_issue", "s0")), Some("register.read"));
    assert!(result.project.is_ok());
    let w = result
        .authoring
        .wiring("register.read", &setting("projection", "after_approval"))
        .unwrap();
    assert_eq!(w.potential.len(), 2);
    assert!(w.complete && !w.combined && w.verified.is_empty() && !w.blockers.is_empty());
}

#[test]
fn failed_selected_call_reuses_its_verified_repair_without_overwriting_explicit_inputs() {
    let mut files = permit();
    edit(&mut files, PERMIT, "review.receipt", "read.application");
    let at = Some(("permit_issue", "issue"));
    let baseline = analyze_sources(files.clone(), at, None);
    let selected = analyze_sources(files.clone(), at, Some("register.action"));
    assert_eq!(selected.project.unwrap_err()[0].code, "flow.mapping.origin");
    assert_eq!(baseline.authoring.trials, selected.authoring.trials);
    let w = selected
        .authoring
        .wiring("register.action", &setting("action", "issue_permit"))
        .unwrap();
    assert!(w.complete && !w.combined);
    assert_eq!(w.verified["approval"], ["review.receipt"]);
    let blocked = analyze_sources(
        files,
        Some(("permit_issue", "issued")),
        Some("register.read"),
    );
    assert!(blocked.project.is_err() && blocked.authoring.wiring.is_empty());
}

#[test]
fn templates_and_a_same_named_start_do_not_choose_a_call_or_change_node_kind() {
    let mut files = permit();
    revise(&mut files, BREG, |p| {
        p["events"]["read"] = p["events"]["application_submitted"].clone()
    });
    for at in [
        None,
        Some(("permit_issue", "start")),
        Some(("permit_issue", "review")),
    ] {
        let result = analyze_sources(files.clone(), at, Some("register.read"));
        assert!(result.project.is_ok() && result.findings.is_empty());
        assert!(result
            .authoring
            .starts
            .iter()
            .any(|c| c.reference == "register.read"));
        assert!(result
            .authoring
            .activities
            .iter()
            .any(|c| c.reference == "register.read"));
        assert!(result
            .authoring
            .wiring
            .iter()
            .all(|w| !w.combined && w.verified.is_empty()));
    }
}

#[test]
fn two_missing_inputs_can_be_drafted_together_but_are_not_single_field_repairs() {
    let mut files = permit();
    for (name, source) in [("subject", "read.application"), ("venue", "read.venue")] {
        edit(
            &mut files,
            PERMIT,
            &format!(r#"<flow:input name="{name}" from="{source}"/>"#),
            "",
        );
    }
    let at = Some(("permit_issue", "review"));
    let baseline = analyze_sources(files.clone(), at, None);
    let result = analyze_sources(files, at, Some("offices.review"));
    assert!(result.project.is_err() && result.authoring.partial);
    assert_eq!(baseline.authoring.trials, result.authoring.trials);
    assert!(result
        .authoring
        .at
        .as_ref()
        .unwrap()
        .eligible_inputs
        .is_empty());
    let w = result
        .authoring
        .wiring("offices.review", &setting("policy", "street_event"))
        .unwrap();
    assert!(w.combined && w.complete);
    assert_eq!(w.verified["subject"], ["read.application"]);
    assert_eq!(w.verified["venue"], ["read.venue"]);
    assert_eq!(w.verified["day"], ["read.day"]);
    assert_eq!(w.verified["band"], ["fee.band"]);
}

#[test]
fn a_combined_check_rejects_individually_unique_sources_from_conflicting_groups() {
    let mut files = permit();
    revise(&mut files, BREG, |p| {
        let rows = p["operations"]["action"].as_array_mut().unwrap();
        let mut alternative = rows[0].clone();
        alternative["settings"]["action"] = json!("shared_origin");
        alternative["origins"]["application"]["group"] = json!("decision");
        rows.push(alternative);
    });
    let result = analyze_sources(
        files,
        Some(("permit_issue", "s10")),
        Some("register.action"),
    );
    assert!(result.project.is_ok());
    let w = result
        .authoring
        .wiring("register.action", &setting("action", "shared_origin"))
        .unwrap();
    assert!(w.complete && !w.combined && !w.blockers.is_empty());
    assert_eq!(w.potential.len(), 4);
    assert!(w.potential.values().all(|v| v.len() == 1));
    assert!(w.verified.is_empty());
}

#[test]
fn edge_advice_survives_a_later_rejection_without_supplying_optional_data() {
    let mut files = permit();
    edit(&mut files, PERMIT, "review.receipt", "read.application");
    revise(&mut files, BREG, |p| {
        p["operations"]["read"][0]["inputs"]["extra"] = json!({"type":"reference","optional":true});
    });
    let result = analyze_sources(files, Some(("permit_issue", "s0")), Some("register.read"));
    assert_eq!(result.project.unwrap_err()[0].code, "flow.mapping.origin");
    assert!(result.authoring.partial && !result.authoring.complete);
    let w = result.authoring.wiring("register.read", &read()).unwrap();
    assert!(w.combined && w.complete);
    assert_eq!(w.potential["extra"], ["start.recordId"]);
    assert!(!w.verified.contains_key("extra"));
    assert_eq!(w.verified.len(), 2);
}

#[test]
fn a_missing_service_role_on_an_existing_call_is_still_a_failed_check() {
    let mut files = permit();
    edit(
        &mut files,
        "flow.yaml",
        "    asService: {role: permit-worker, products: [register, offices]}",
        "",
    );
    let result = analyze_sources(files, Some(("permit_issue", "read")), Some("register.read"));
    assert_eq!(
        result.project.unwrap_err()[0].code,
        "flow.operation.unavailable"
    );
    let w = result.authoring.wiring("register.read", &read()).unwrap();
    assert!(w.complete && !w.combined && w.verified.is_empty());
    assert_eq!(w.potential["recordId"], ["start.recordId"]);
    assert!(w.blockers.iter().any(|b| b.contains("asService")));
}
