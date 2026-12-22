// SPDX-License-Identifier: Apache-2.0
//! Only the checked route and verdict of each fixture belong in an explanation.
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn example(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples")
        .join(name)
}

fn report(project: &Path, command: &str, flags: &[&str], ok: bool) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", command])
        .arg(project)
        .args(flags)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.success(), ok, "{report}");
    assert_eq!(report["ok"], ok);
    report
}

#[test]
fn explanation_lists_only_checked_paths_including_repeat_visits_and_refusals() {
    let project = example("revise-application");
    let explanation = report(&project, "check", &["--explain"], true);
    let cases = &explanation["procedureCases"];
    let tested = report(&project, "test", &[], true);
    let expected = tested["fixtures"].as_array().unwrap().iter().map(|case| {
        json!({"name":case["name"], "path":case["path"], "state":case["state"], "outcome":case["outcome"]})
    }).collect::<Vec<_>>();
    assert_eq!(cases, &json!(expected));
    let cases = cases.as_array().unwrap();
    let corrected = cases
        .iter()
        .find(|case| case["name"] == "correct-twice")
        .unwrap();
    assert_eq!(
        corrected["path"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|step| *step == "await-review")
            .count(),
        3
    );
    assert!(cases.contains(&json!({"name":"service-refuses-access","path":["read-application"],"state":"refused","outcome":null})));
    let cases = serde_json::to_string(cases).unwrap();
    for private in [
        "00000000-0000-4000-8000-000000000001",
        "clarify-site",
        "product-forbidden",
        "sha256:",
        ".yaml",
        "/",
    ] {
        assert!(!cases.contains(private));
    }
    let short = report(&project, "check", &[], true);
    assert_eq!(short["workflowRevision"], explanation["workflowRevision"]);
    for other in [short, tested, report(&project, "explain", &[], true)] {
        assert!(other.get("procedureCases").is_none());
    }
}

#[test]
fn a_notice_for_an_older_revision_fails_even_when_messaging_accepts_it() {
    let source = example("revise-application");
    let copy = tempfile::tempdir().unwrap();
    let project = copy.path();
    fs::create_dir(project.join("fixtures")).unwrap();
    for name in [
        "workflow.yaml",
        "procedure.bpmn",
        "fixtures/correct-twice.yaml",
    ] {
        fs::copy(source.join(name), project.join(name)).unwrap();
    }
    let original = fs::read_to_string(source.join("functions.rhai")).unwrap();
    let wrong = original.replace("args.result.subject.version", r#""1""#);
    assert_ne!(original, wrong);
    fs::write(project.join("functions.rhai"), wrong).unwrap();
    for failed in [
        report(project, "test", &[], false),
        report(project, "check", &["--explain"], false),
    ] {
        assert!(failed.get("procedureCases").is_none());
        let diagnostics = failed["diagnostics"].to_string();
        assert!(diagnostics.contains("/expect/messages/0"), "{diagnostics}");
        for private in [
            "permits@example.invalid",
            "reviewedRevision",
            "00000000-0000",
        ] {
            assert!(!diagnostics.contains(private));
        }
    }
    fs::write(project.join("functions.rhai"), original).unwrap();
    let repaired = report(project, "test", &[], true);
    assert_eq!(repaired["fixtures"][0]["outcome"], "approved");
}

#[test]
fn no_examples_or_a_failed_check_never_claims_partial_proof() {
    let source = example("approved-record-check");
    let project = tempfile::tempdir().unwrap();
    for name in ["workflow.yaml", "procedure.bpmn"] {
        fs::copy(source.join(name), project.path().join(name)).unwrap();
    }
    let check = |ok| report(project.path(), "check", &["--explain"], ok);
    assert!(check(true).get("procedureCases").is_none());
    let fixtures = project.path().join("fixtures");
    fs::create_dir(&fixtures).unwrap();
    let valid =
        fs::read_to_string(source.join("fixtures/expired-approval-refuses-the-read.yaml")).unwrap();
    fs::write(fixtures.join("first.yaml"), &valid).unwrap();
    assert_eq!(
        check(true)["procedureCases"][0]["name"],
        "expired-approval-refuses-the-read"
    );
    fs::write(
        fixtures.join("second.yaml"),
        valid
            .replace("expired-approval-refuses-the-read", "unexpected")
            .replace("state: refused", "state: completed"),
    )
    .unwrap();
    let failed = check(false);
    assert!(failed.get("procedureCases").is_none());
    assert!(failed["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["message"].as_str().unwrap().contains("unexpected")));
}

#[test]
fn oversized_summary_is_omitted_as_a_whole() {
    let source = example("approved-record-check");
    let project = tempfile::tempdir().unwrap();
    let fixtures = project.path().join("fixtures");
    fs::create_dir(&fixtures).unwrap();
    let workflow = fs::read_to_string(source.join("workflow.yaml")).unwrap();
    let procedure = fs::read_to_string(source.join("procedure.bpmn")).unwrap();
    let mut fixture =
        fs::read_to_string(source.join("fixtures/expired-approval-refuses-the-read.yaml")).unwrap();
    // Repeating the same due instant leaves elapsed time unchanged.
    let mut extra_bindings = String::new();
    let mut extra_nodes = String::new();
    let mut extra_flows = String::new();
    for index in 0..24 {
        let id = format!("another-declared-step-with-the-same-wait-instant-{index}");
        let incoming = if index == 0 {
            "Flow_2".to_string()
        } else {
            format!("Flow_extra_{index}")
        };
        let outgoing = format!("Flow_extra_{}", index + 1);
        let target = if index == 23 {
            "read".to_string()
        } else {
            format!(
                "another-declared-step-with-the-same-wait-instant-{}",
                index + 1
            )
        };
        extra_bindings.push_str(&format!(
            "    {id}:\n      type: wait-until\n      waitUntil: {{type: input, path: /notBefore}}\n"
        ));
        extra_nodes.push_str(&format!(
            "    <bpmn:intermediateCatchEvent id=\"{id}\">\n      <bpmn:incoming>{incoming}</bpmn:incoming>\n      <bpmn:outgoing>{outgoing}</bpmn:outgoing>\n      <bpmn:timerEventDefinition><bpmn:timeDate>waitUntil</bpmn:timeDate></bpmn:timerEventDefinition>\n    </bpmn:intermediateCatchEvent>\n"
        ));
        extra_flows.push_str(&format!(
            "    <bpmn:sequenceFlow id=\"{outgoing}\" sourceRef=\"{id}\" targetRef=\"{target}\"/>\n"
        ));
        fixture = fixture.replace("  - read", &format!("  - {id}\n  - read"));
    }
    let workflow = workflow.replace("    read:\n", &format!("{extra_bindings}    read:\n"));
    let procedure = format!(
        "{}</bpmn:definitions>\n",
        procedure
            .split("  <bpmndi:BPMNDiagram")
            .next()
            .expect("procedure.bpmn has a BPMNDiagram section")
    )
    .replace(
        "<bpmn:incoming>Flow_2</bpmn:incoming>\n      <bpmn:outgoing>Flow_3</bpmn:outgoing>",
        "<bpmn:incoming>Flow_extra_24</bpmn:incoming>\n      <bpmn:outgoing>Flow_3</bpmn:outgoing>",
    )
    .replace(
        "    <bpmn:serviceTask id=\"read\"",
        &format!("{extra_nodes}    <bpmn:serviceTask id=\"read\""),
    )
    .replace(
        "    <bpmn:sequenceFlow id=\"Flow_2\" sourceRef=\"due\" targetRef=\"read\"/>\n",
        &format!(
            "    <bpmn:sequenceFlow id=\"Flow_2\" sourceRef=\"due\" targetRef=\"another-declared-step-with-the-same-wait-instant-0\"/>\n{extra_flows}"
        ),
    );
    fs::write(project.path().join("workflow.yaml"), workflow).unwrap();
    fs::write(project.path().join("procedure.bpmn"), procedure).unwrap();
    for index in 0..64 {
        fs::write(
            fixtures.join(format!("{index}.yaml")),
            fixture.replace(
                "expired-approval-refuses-the-read",
                &format!("fixture-{index}"),
            ),
        )
        .unwrap();
    }
    let checked = report(project.path(), "check", &["--explain"], true);
    assert!(checked.get("procedureCases").is_none());
}
