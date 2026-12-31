// SPDX-License-Identifier: Apache-2.0
//! Test editor queries through the source reader. Only the mandatory checker
//! can establish whether a suggested replacement makes a complete call valid.
use registry_flow_core::{
    authoring::{analyze_sources, Analysis},
    load, Index,
};
use serde_json::{json, Value};

#[path = "authoring_cases/drafts.rs"]
mod drafts;
#[path = "authoring_cases/trials.rs"]
mod trials;

type Sources = Index<Vec<u8>>;

const BPMN: &str = "processes/service.bpmn";
const REGISTER: &str = "contracts/providers/breg.licensing.json";
const OFFICE: &str = "contracts/providers/casework.licensing.json";
const OLD: &str = r#"name="currentExpiry" from="read.currentExpiry""#;
const NEW: &str = r#"name="newExpiry" from="read.proposedExpiry""#;
const WRONG_OLD: &str = r#"name="currentExpiry" from="read.proposedExpiry""#;
const WRONG_NEW: &str = r#"name="newExpiry" from="read.currentExpiry""#;

fn renewal() -> Sources {
    load("../../products/flow/examples/renewal")
        .unwrap()
        .sources()
        .clone()
}

fn inspect(files: &Sources, id: &str) -> Analysis {
    analyze_sources(files.clone(), Some(("renewal", id)), None)
}

fn replace(files: &mut Sources, before: &str, after: &str) {
    let source = std::str::from_utf8(&files[BPMN]).unwrap();
    assert!(source.contains(before));
    files.insert(BPMN.into(), source.replacen(before, after, 1).into_bytes());
}

fn revise(files: &mut Sources, name: &str, update: impl FnOnce(&mut Value)) {
    let mut doc: Value = serde_json::from_slice(&files[name]).unwrap();
    update(&mut doc);
    files.insert(name.into(), serde_json::to_vec(&doc).unwrap());
}

fn repeat_read() -> Sources {
    let mut files = renewal();
    let xml = std::str::from_utf8(&files[BPMN]).unwrap();
    let block = &xml[xml.find("<serviceTask").unwrap()..xml.find("<userTask").unwrap()];
    let repeated = block.replacen(r#"id="read""#, r#"id="other""#, 1);
    replace(&mut files, "<userTask", &format!("{repeated}<userTask"));
    replace(
        &mut files,
        r#"sourceRef="read" targetRef="review"/>"#,
        r#"sourceRef="read" targetRef="other"/>
    <sequenceFlow id="again" sourceRef="other" targetRef="review"/>"#,
    );
    for file in ["examples/success.json", "examples/declined.json"] {
        revise(&mut files, file, |e| {
            let mut event = e["events"][0].clone();
            event["step"] = json!("other");
            e["events"].as_array_mut().unwrap().insert(1, event);
            let calls = e["expect"]["calls"].as_array_mut().unwrap();
            let mut other = calls[0].clone();
            other["step"] = json!("other");
            calls.insert(1, other);
        });
    }
    files
}

#[test]
fn same_shape_read_cannot_replace_one_of_the_fields_of_a_reviewed_filing() {
    let files = repeat_read();
    let selected = inspect(&files, "review");
    let project = selected.project.unwrap();
    let cases = project.test();
    assert!(cases.diagnostics.is_empty());
    assert_eq!(cases.examples.len(), 2);
    let at = selected.authoring.at.unwrap();
    assert!(at.complete);
    assert_eq!(at.eligible_inputs["currentExpiry"], ["read.currentExpiry"]);
    assert_eq!(at.eligible_inputs["newExpiry"], ["read.proposedExpiry"]);
    assert!(at.references.contains_key("other.proposedExpiry"));
    assert_eq!(at.current["registrationNumber"], "read.registrationNumber");
    let digest = project.digest().unwrap();
    let selected = inspect(&files, "renew");
    assert_eq!(selected.project.unwrap().digest().unwrap(), digest);
    let at = selected.authoring.at.unwrap();
    assert_eq!(at.eligible_inputs["newExpiry"], ["read.proposedExpiry"]);
    assert_eq!(at.eligible_inputs["approval"], ["review.receipt"]);

    let mut mixed = files.clone();
    replace(
        &mut mixed,
        NEW,
        r#"name="newExpiry" from="other.proposedExpiry""#,
    );
    let errors = inspect(&mixed, "review").project.unwrap_err();
    let issue = errors
        .iter()
        .find(|d| d.path == "/review/newExpiry")
        .unwrap();
    let advice = issue.mapping.as_ref().unwrap();
    assert_eq!(advice.eligible_inputs, ["read.proposedExpiry"]);
    assert!(advice
        .related_sources
        .iter()
        .any(|name| name == "review.currentExpiry"));
    assert!(issue
        .related
        .iter()
        .any(|note| note.line.is_some() && note.path == "/review/currentExpiry"));
    assert!(errors
        .iter()
        .all(|d| d.mapping.as_ref().is_some_and(|m| !m.complete)));
    assert!(!issue.suggested_action.contains("<flow:input"));
}

#[test]
fn swapped_dates_are_two_distinct_positioned_failures_not_a_guessed_edit() {
    let mut files = renewal();
    replace(&mut files, OLD, WRONG_OLD);
    replace(&mut files, NEW, WRONG_NEW);
    let analysis = inspect(&files, "review");
    assert!(analysis.authoring.partial && !analysis.authoring.complete);
    let errors = analysis.project.unwrap_err();
    assert_eq!(errors.len(), 2);
    let xml = std::str::from_utf8(&files[BPMN]).unwrap();
    for (name, expected, actual, tag) in [
        (
            "currentExpiry",
            "currentExpiry",
            "read.proposedExpiry",
            WRONG_OLD,
        ),
        (
            "newExpiry",
            "proposedExpiry",
            "read.currentExpiry",
            WRONG_NEW,
        ),
    ] {
        let d = errors
            .iter()
            .find(|d| d.path == format!("/review/{name}"))
            .unwrap();
        assert_eq!(d.code, "flow.mapping.origin");
        let advice = d.mapping.as_ref().unwrap();
        assert_eq!(advice.input, name);
        assert_eq!(advice.from.as_deref(), Some(actual));
        assert_eq!(advice.expected.origin.as_ref().unwrap().field, expected);
        assert!(advice.eligible_inputs.is_empty());
        assert!(!advice.complete);
        assert!(advice.reason.contains("Several inputs"));
        assert!(!advice.reason.contains("<flow:input"));
        let source = d.source.as_ref().unwrap();
        let line = xml.lines().nth(source.line.unwrap() - 1).unwrap();
        assert!(line.contains(tag));
        assert!(line[source.column.unwrap() - 1..].starts_with("<flow:input"));
        assert_eq!(source.file, BPMN);
    }
}

#[test]
fn unique_renewal_repair_restores_the_original_reviewed_examples() {
    let mut files = renewal();
    let original = inspect(&files, "review").project.unwrap().digest().unwrap();
    replace(&mut files, NEW, WRONG_NEW);
    let failure = inspect(&files, "review");
    let errors = failure.project.unwrap_err();
    assert_eq!(errors.len(), 1);
    let m = errors[0].mapping.as_ref().unwrap();
    assert!(m.complete);
    assert_eq!(m.eligible_inputs, ["read.proposedExpiry"]);
    assert!(m.reason.contains(&format!("<flow:input {NEW}/>")));
    replace(&mut files, WRONG_NEW, NEW);
    let checked = inspect(&files, "review").project.unwrap();
    assert_eq!(checked.digest().unwrap(), original);
    assert!(checked.test().diagnostics.is_empty());
}

#[test]
fn rejected_literal_is_absent_from_choices_and_repair_advice() {
    let mut files = renewal();
    let canary = "unreviewed-literal";
    replace(
        &mut files,
        NEW,
        &format!(r#"name="newExpiry" value="{canary}""#),
    );
    let result = inspect(&files, "review");
    let errors = result.project.unwrap_err();
    let advice = errors[0].mapping.as_ref().unwrap();
    assert!(advice.from.is_none());
    assert_eq!(advice.eligible_inputs, ["read.proposedExpiry"]);
    assert!(!json!(result.authoring).to_string().contains(canary));
    assert!(!json!(errors).to_string().contains(canary));
}

#[test]
fn blocked_downstream_point_never_invents_eligible_fields() {
    let mut files = renewal();
    replace(&mut files, NEW, WRONG_NEW);
    let downstream = inspect(&files, "renew");
    assert!(downstream.project.is_err());
    let partial = downstream.authoring;
    assert!(partial.partial && !partial.complete);
    assert!(partial.at.is_none());
    assert!(partial
        .blocker
        .as_deref()
        .is_some_and(|s| s.contains("did not reach")));
    assert!(partial
        .activities
        .iter()
        .any(|c| c.reference == "offices.review"));
    assert!(partial
        .activities
        .iter()
        .any(|c| c.reference == "register.action"));
}

#[test]
fn earlier_points_in_a_broken_process_cannot_claim_a_false_empty_result() {
    let valid = renewal();
    let mut broken = valid.clone();
    replace(&mut broken, "review.receipt", "read.licence");
    let mut misleading = Vec::new();
    for id in ["read", "review"] {
        let expected = inspect(&valid, id).authoring.at.unwrap();
        assert!(expected.complete && !expected.eligible_inputs.is_empty());
        let upstream = inspect(&broken, id);
        assert!(upstream.project.is_err());
        assert!(upstream.authoring.partial);
        let at = upstream.authoring.at.unwrap();
        assert_eq!(
            at.references.keys().collect::<Vec<_>>(),
            expected.references.keys().collect::<Vec<_>>()
        );
        if at.complete {
            if at.eligible_inputs != expected.eligible_inputs {
                misleading.push(id);
            }
        } else {
            assert!(at.blocker.is_some());
        }
    }
    assert!(
        misleading.is_empty(),
        "Incorrect complete results at {misleading:?}"
    );
}

#[test]
fn approval_receipt_is_offered_only_on_the_approved_edge() {
    let files = renewal();
    let approved = inspect(&files, "path7");
    let baseline = approved.project.unwrap().digest().unwrap();
    let accepted = approved.authoring.at.unwrap();
    assert!(accepted.edge);
    assert!(accepted.references.contains_key("review.receipt"));
    for edge in ["path4", "path5", "path6"] {
        let selected = inspect(&files, edge);
        assert_eq!(selected.project.unwrap().digest().unwrap(), baseline);
        let at = selected.authoring.at.unwrap();
        assert!(at.edge && at.complete);
        assert!(!at.references.contains_key("review.receipt"));
        assert!(at.unavailable.contains_key("review.receipt"));
    }
    let unknown = inspect(&files, "missing_point");
    assert_eq!(unknown.project.unwrap().digest().unwrap(), baseline);
    assert!(unknown.authoring.at.is_none());
    assert_eq!(unknown.findings[0].code, "flow.inspect.point");
}

#[test]
fn malformed_exports_contribute_neither_starts_nor_activity_choices() {
    for mode in ["identity", "shape", "truncated", "missing"] {
        let mut files = renewal();
        match mode {
            "identity" => revise(&mut files, REGISTER, |p| {
                p["provider"] = json!("other.owner")
            }),
            "shape" => revise(&mut files, REGISTER, |p| {
                p["operations"]["read"][0]["outputs"]["currentExpiry"]["type"] = json!("integer")
            }),
            "truncated" => {
                files.insert(REGISTER.into(), b"{".to_vec());
            }
            _ => {
                files.remove(REGISTER);
            }
        }
        let result = analyze_sources(files, None, Some("register.read"));
        let errors = result.project.unwrap_err();
        assert!(!errors.is_empty());
        assert!(result.authoring.partial && !result.authoring.complete);
        assert_eq!(result.findings[0].code, "flow.inspect.reference");
        let choices = &result.authoring;
        assert!(choices
            .activities
            .iter()
            .chain(&choices.starts)
            .all(|c| c.source != REGISTER && !c.reference.starts_with("register.")));
        assert!(choices
            .activities
            .iter()
            .any(|c| c.reference == "offices.review" && c.source == OFFICE && c.digest.is_some()));
    }
}

#[test]
fn owner_variants_keep_their_own_settings_and_trigger_declarations() {
    let valid = load("../../products/flow/examples/renewal-findings").unwrap();
    let result = analyze_sources(valid.sources().clone(), None, Some("offices.ask"));
    assert!(result.project.is_ok() && result.findings.is_empty());
    let rows: Vec<_> = result
        .authoring
        .activities
        .iter()
        .filter(|c| c.reference == "offices.ask")
        .collect();
    assert_eq!(rows.len(), 2);
    for (row, policy) in rows.iter().zip(["filing_check", "site_visit"]) {
        let operation = row.operation.as_ref().unwrap();
        assert_eq!(operation.settings["policy"], policy);
        assert!(row.syntax.contains(&format!(r#"policy="{policy}""#)));
        assert_eq!(row.element, "userTask");
        assert!(row.trigger.is_none());
        assert_eq!(
            row.digest.as_ref(),
            Some(&valid.plan.provider_digests["offices"])
        );
    }
    let event = result
        .authoring
        .starts
        .iter()
        .find(|c| c.reference == "register.renewal_filed")
        .unwrap();
    assert_eq!(event.kind, "event");
    assert!(event
        .trigger
        .as_ref()
        .unwrap()
        .fields
        .contains_key("revision"));
    assert!(event.operation.is_none());
    assert_eq!(
        event.digest.as_ref(),
        Some(&valid.plan.provider_digests["register"])
    );
}
