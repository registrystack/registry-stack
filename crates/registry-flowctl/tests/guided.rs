// SPDX-License-Identifier: Apache-2.0
//! Independent home and no office or credentials.
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn report(root: &Path, args: &[&str], exit: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_flow"))
        .env_clear()
        .env("HOME", root)
        .current_dir(root)
        .args(args)
        .args(["--format", "json"])
        .output()
        .unwrap();
    let value: Value = serde_json::from_slice(&output.stdout).expect("one JSON document");
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{args:?} {:?}",
        value["diagnostics"]
    );
    assert_eq!(value["ok"], exit == 0);
    value
}
#[test]
fn explicit_test_without_examples_cannot_succeed() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    report(root, &["init", "desk"], 0);
    let received = root.join("desk/examples/received.json");
    if received.is_file() {
        fs::remove_file(received).unwrap();
    }
    let test = report(root, &["test", "desk"], 1);
    assert_eq!(test["diagnostics"][0]["code"], "flow.test.empty");
    for action in ["check", "inspect"] {
        let r = report(root, &[action, "desk"], 0);
        assert_eq!(r["simulated"], false);
        assert_eq!(r["simulation"]["run"], 0);
        assert_eq!(r["projectStatus"], "valid");
    }
}
#[test]
fn failed_call_returns_the_verified_receipt_substitution() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    report(root, &["init", "desk", "--template", "permit"], 0);
    let path = root.join("desk/processes/issue.bpmn");
    let source = fs::read_to_string(&path)
        .unwrap()
        .replace(r#"from="review.receipt""#, r#"from="read.application""#);
    fs::write(&path, &source).unwrap();
    let r = report(root, &["check", "desk"], 1);
    let d = &r["diagnostics"][0];
    assert_eq!(d["code"], "flow.mapping.origin");
    assert_eq!(d["mapping"]["eligibleInputs"], json!(["review.receipt"]));
    assert_eq!(d["mapping"]["complete"], true);
    assert_eq!(d["mapping"]["process"], "permit_issue");
    assert_eq!(d["mapping"]["input"], "approval");
    let expected = &d["mapping"]["expected"];
    assert_eq!(expected["type"], "reference");
    assert_eq!(expected["origin"]["field"], "receipt");
    assert_eq!(expected["origin"]["settings"]["policy"], "street_event");
    assert_eq!(expected["on"], json!(["approved"]));
    assert_eq!(d["source"]["line"], 45);
    assert_eq!(r["projectStatus"], "invalid");
    assert_eq!(r["simulation"]["run"], 0);
    assert_eq!(r["target"]["status"], "not-checked");
    let invalid = report(root, &["check", "desk", "--target", "absent.json"], 3);
    assert_eq!(invalid["target"]["status"], "unresolved");
    assert!(invalid["diagnostics"].as_array().unwrap().len() > 1);
    let partial = report(
        root,
        &["inspect", "desk", "--at", "permit_issue", "issue"],
        1,
    );
    assert_eq!(partial["authoring"]["partial"], true);
    assert!(partial["authoring"]["activities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["reference"] == "offices.review"));
    assert!(partial.get("digest").is_none() && partial.get("plan").is_none());
    assert_eq!(fs::read_to_string(path).unwrap(), source);
}
#[test]
fn inquiry_uses_edge_scope_without_affecting_the_package() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let init = report(root, &["init", "draft", "--template", "permit"], 0);
    let valid = report(
        root,
        &["inspect", "draft", "--at", "permit_issue", "issue"],
        0,
    );
    assert_eq!(valid["digest"], init["digest"]);
    assert_eq!(
        valid["apiVersion"],
        "id.registrystack.org/formats/flow/report/v1alpha2"
    );
    assert_eq!(
        valid["authoring"]["at"]["eligibleInputs"]["approval"],
        json!(["review.receipt"])
    );
    assert!(valid["authoring"]["at"]["references"]["review.publicReason"].is_null());
    assert_eq!(
        valid["authoring"]["at"]["references"]["review.receipt"]["type"],
        "reference"
    );
    let review = report(root, &["review", "draft"], 0);
    assert_eq!(review["review"]["digest"], init["digest"]);
    assert!(review["review"].get("summary").is_some());
    report(
        root,
        &["inspect", "draft", "--at", "permit_issue", "absent"],
        1,
    );
    report(root, &["inspect", "draft", "--at", "permit_issue"], 2);
    report(root, &["review", "draft", "--against", "absent"], 3);
}

#[test]
fn text_inspect_explains_the_selected_scope_and_the_owner_contract() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    report(root, &["init", "desk", "--template", "permit"], 0);
    let output = Command::new(env!("CARGO_BIN_EXE_flow"))
        .env_clear()
        .env("HOME", root)
        .current_dir(root)
        .args(["inspect", "desk", "--at", "permit_issue", "issue"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for detail in [
        "Current approval ← review.receipt",
        "Eligible for approval · review.receipt",
        "Unavailable here · review.publicReason · only when rejected",
        "permits-office · street-event",
        "Recovery by lookup · up to 1 attempt",
        "maximum 2000 characters",
        "flow inspect . --at permit_issue issue --scaffold register.action",
    ] {
        assert!(text.contains(detail), "missing {detail}");
    }
    assert!(output.stderr.is_empty());
}

#[test]
fn local_decisions_do_not_suggest_a_provider_draft() {
    let output = Command::new(env!("CARGO_BIN_EXE_flow"))
        .env_clear()
        .args([
            "inspect",
            "../../products/flow/examples/quote",
            "--at",
            "quote",
            "fee",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("fee_band"));
    assert!(!text.contains("--scaffold fee_band"));
}

#[test]
fn the_blank_project_has_one_synthetic_example_and_an_observed_end() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let init = report(root, &["init", "desk"], 0);
    assert_eq!(init["starter"]["ends"], json!(["received"]));
    for action in ["check", "inspect", "test"] {
        let r = report(root, &[action, "desk"], 0);
        let simulation = &r["simulation"];
        assert_eq!(simulation["mode"], "synthetic");
        assert_eq!(simulation["liveCalls"], 0);
        assert_eq!(simulation["passed"], 1);
        assert_eq!(simulation["run"], 1);
        assert_eq!(simulation["skipped"], 0);
        assert_eq!(simulation["results"][0]["mode"], "synthetic");
        assert_eq!(
            simulation["coverage"]["exercised"],
            json!([
                {"process":"request","node":"received","edge":null,"code":null}
            ])
        );
        assert_eq!(simulation["coverage"]["untested"], json!([]));
    }
    fs::write(root.join("desk/flow.yaml"), "kind: FlowProject\n").unwrap();
    let invalid = report(root, &["test", "desk"], 1);
    assert_eq!(invalid["simulated"], false);
    assert_eq!(invalid["simulation"]["run"], 0);
    for k in ["discovered", "skipped", "coverage"] {
        assert!(invalid["simulation"].get(k).is_some_and(Value::is_null));
    }
    assert!(invalid["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .all(|d| d["code"] != "flow.test.empty"));
}
