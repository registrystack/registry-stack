// SPDX-License-Identifier: Apache-2.0
//! Operator snapshots are optional inputs to a local check, outside the package.
use registry_flow_core::target;
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

const CHECK: &[&str] = &["check", "desk", "--target", "office.json"];

fn run(root: &Path, args: &[&str], exit: i32, json: bool) -> (String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_flow"));
    command
        .env_clear()
        .env("HOME", root)
        .current_dir(root)
        .args(args);
    if json {
        command.args(["--format", "json"]);
    }
    let output = command.output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stdout.contains("CANARY") && !stderr.contains("CANARY"));
    assert_eq!(output.status.code(), Some(exit), "{args:?}");
    (stdout, stderr)
}

fn report(root: &Path, args: &[&str], exit: i32) -> Value {
    let (stdout, stderr) = run(root, args, exit, true);
    assert!(stderr.is_empty());
    let body: Value = serde_json::from_str(&stdout).expect("one JSON document");
    assert_eq!(body["ok"], exit == 0);
    assert_eq!(
        body["status"],
        [
            "complete",
            "domain-refusal",
            "usage-error",
            "operational-failure"
        ][exit as usize]
    );
    body
}

fn quote(root: &Path) -> Value {
    report(root, &["init", "desk", "--template", "quote"], 0);
    let mut snapshot = target::example();
    let plan = registry_flow_core::load(root.join("desk")).unwrap().plan;
    snapshot["capabilities"] = target::capabilities(
        plan.capability_version,
        Some(registry_flow_core::Work::MAX),
        true,
    );
    fs::write(root.join("office.json"), snapshot.to_string()).unwrap();
    snapshot
}

// The published snapshot describes machine roles. Use its counter client
// when testing a match or a missing machine role.
fn desk(root: &Path) -> Value {
    let snapshot = quote(root);
    let path = root.join("desk/flow.yaml");
    let text = fs::read_to_string(&path).unwrap();
    fs::write(
        path,
        text.replace("{page: {}}", "{machine: {roles: [counter-intake]}}"),
    )
    .unwrap();
    snapshot
}

#[test]
fn a_machine_snapshot_cannot_confirm_access_to_the_quote_page() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    quote(root);
    let result = report(root, CHECK, 1);
    assert_eq!(result["projectStatus"], "valid");
    assert_eq!(result["target"]["status"], "unresolved");
    let findings = result["target"]["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["field"], "callers.page");
}

#[test]
fn published_example_round_trips_through_the_native_reader() {
    let bytes = include_bytes!("../../../products/flow/examples/target/quote.json");
    let doc = target::read(bytes).unwrap();
    assert_eq!(json!(doc), target::example());
}

#[test]
fn nested_demand_and_revision_findings_are_shared_and_explained() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    report(root, &["init", "desk", "--template", "waiting-room"], 0);
    let plan = registry_flow_core::load(root.join("desk")).unwrap().plan;
    let mut snapshot = target::example();
    snapshot["projectVersions"] = json!(["v1alpha2"]);
    snapshot["callerRoles"] = json!(["intake"]);
    snapshot["capabilities"] = target::capabilities(
        plan.capability_version,
        Some(registry_flow_core::Work::MAX),
        true,
    );
    snapshot["providers"]["office"] = json!({
        "provider":"desk.incoming", "expectedDigest":plan.provider_digests["office"], "operations":{}
    });
    fs::write(root.join("office.json"), snapshot.to_string()).unwrap();
    assert_eq!(report(root, CHECK, 0)["target"]["status"], "match");
    snapshot["capabilities"]["execution"]["maximumDepth"] = json!(1);
    let stale = format!("sha256:{}", "9".repeat(64));
    snapshot["providers"]["office"]["expectedDigest"] = json!(stale);
    let bytes = serde_json::to_vec(&snapshot).unwrap();
    fs::write(root.join("office.json"), &bytes).unwrap();
    let doc = target::read(&bytes).unwrap();
    let shared = target::compare(Some(&plan), Some(&doc), true);
    let result = report(root, CHECK, 1);
    assert_eq!(result["target"], json!(shared));
    let (text, _) = run(root, CHECK, 1, false);
    for label in [
        "maximumDepth",
        "required 2",
        "offered 1",
        &stale,
        &plan.provider_digests["office"],
    ] {
        assert!(text.contains(label), "missing {label}");
    }
}

#[test]
fn operator_filename_is_preserved_in_target_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut snapshot = desk(root);
    snapshot["build"] = json!("secret:env/CANARY");
    fs::write(root.join("office.json"), snapshot.to_string()).unwrap();
    let malformed = report(root, CHECK, 1);
    let error = &malformed["diagnostics"][0];
    assert_eq!(error["source"]["file"], "office.json");
    assert_eq!(error["artifact"], "FlowTarget");
    assert_eq!(error["path"], "/build");
    assert!(error["source"]["line"].is_number() && error["source"]["column"].is_number());
    assert!(run(root, CHECK, 1, false).1.contains("office.json"));
    fs::remove_file(root.join("office.json")).unwrap();
    assert_eq!(
        report(root, CHECK, 3)["diagnostics"][0]["source"]["file"],
        "office.json"
    );
}

#[test]
fn missing_project_cannot_hide_a_malformed_target() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("office.json"), "{}").unwrap();
    let report = report(root, CHECK, 3);
    assert_eq!(report["projectStatus"], "unknown");
    assert_eq!(report["target"]["status"], "unresolved");
    let errors = report["diagnostics"].as_array().unwrap();
    assert!(errors.iter().any(|d| d["code"] == "flow.io.read"));
    assert!(errors.iter().any(|d| d["source"]["file"] == "office.json"));
}

#[test]
fn only_bytes_over_the_bound_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut bytes = desk(root).to_string().into_bytes();
    bytes.resize(target::MAXIMUM_BYTES, b' ');
    fs::write(root.join("office.json"), &bytes).unwrap();
    assert_eq!(report(root, CHECK, 0)["target"]["status"], "match");
    bytes.push(b' ');
    fs::write(root.join("office.json"), &bytes).unwrap();
    assert_eq!(
        report(root, CHECK, 1)["diagnostics"][0]["code"],
        "yaml.too-large"
    );
}

#[test]
fn match_retains_live_checks_without_changing_the_project() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let snapshot = desk(root);
    let local = report(root, &["check", "desk"], 0);
    assert_eq!(local["target"]["status"], "not-checked");
    let checked = report(root, CHECK, 0);
    let target = &checked["target"];
    assert_eq!(target["status"], "match");
    assert_eq!(target["build"], snapshot["build"]);
    assert_eq!(
        target["installationRevision"],
        snapshot["installationRevision"]
    );
    assert_eq!(target["findings"], json!([]));
    assert!(!target["liveChecks"].as_array().unwrap().is_empty());
    for key in ["projectStatus", "digest", "plan", "simulation"] {
        assert_eq!(checked[key], local[key]);
    }
    assert!(run(root, CHECK, 0, false)
        .0
        .contains("Matches snapshot. Live access still needs checking."));
}

#[test]
fn invalid_sources_and_target_are_independent() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let valid = desk(root);
    fs::write(root.join("desk/processes/quote.bpmn"), "<invalid>").unwrap();
    let invalid = report(root, CHECK, 1);
    assert_eq!(invalid["projectStatus"], "invalid");
    assert_eq!(invalid["target"]["status"], "unresolved");
    assert_eq!(
        invalid["target"]["installationRevision"],
        valid["installationRevision"]
    );
    assert!(invalid["target"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["requirement"] == "plan"));
    fs::write(
        root.join("office.json"),
        br#"{"kind":"CANARY","apiVersion":"other"}"#,
    )
    .unwrap();
    let malformed = report(root, CHECK, 1);
    assert!(malformed["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == "config.wrong-kind"));
    fs::remove_file(root.join("office.json")).unwrap();
    let missing = report(root, CHECK, 3);
    assert_eq!(missing["projectStatus"], "invalid");
    assert_eq!(missing["target"]["status"], "unresolved");
    let errors = missing["diagnostics"].as_array().unwrap();
    assert!(errors.iter().any(|d| d["code"] == "flow.io.target"));
    assert!(errors.iter().any(|d| d["file"] == "processes/quote.bpmn"));
    run(root, CHECK, 3, false);
    report(root, &CHECK[..3], 2);
}

#[test]
fn unmet_role_outranks_a_static_gap_but_keeps_both_findings() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut snapshot = desk(root);
    snapshot["unresolved"] = json!([{"requirement":"owner-profile","scope":"installation"}]);
    fs::write(root.join("office.json"), snapshot.to_string()).unwrap();
    let partial = report(root, CHECK, 1);
    assert_eq!(partial["target"]["status"], "unresolved");
    snapshot["callerRoles"] = json!([]);
    fs::write(root.join("office.json"), snapshot.to_string()).unwrap();
    let incompatible = report(root, CHECK, 1);
    assert_eq!(incompatible["target"]["status"], "mismatch");
    assert_eq!(incompatible["projectStatus"], "valid");
    assert_eq!(incompatible["simulation"]["failed"], 0);
    let findings = incompatible["target"]["findings"].as_array().unwrap();
    assert!(findings
        .iter()
        .any(|d| d["status"] == "unresolved" && d["requirement"] == "owner-profile"));
    let denied = findings
        .iter()
        .find(|d| d["requirement"] == "caller-role")
        .unwrap();
    assert_eq!(denied["status"], "mismatch");
    assert_eq!(denied["process"], "quote");
    assert_eq!(
        denied["step"],
        incompatible["plan"]["processes"]["quote"]["start"]
    );
    let (text, _) = run(root, CHECK, 1, false);
    for finding in findings {
        for field in ["requirement", "field", "remedy"] {
            assert!(text.contains(finding[field].as_str().unwrap()));
        }
    }
}

#[test]
fn malformed_readable_snapshot_preserves_the_native_errors_and_privacy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut snapshot = desk(root);
    snapshot["endpoint"] = json!("https://CANARY.invalid");
    for input in [
        snapshot.to_string().into_bytes(),
        br#"{"secret:env/CANARY":"CANARY"}"#.to_vec(),
        b"not-json".to_vec(),
        vec![0xff],
        vec![b' '; target::MAXIMUM_BYTES + 1],
    ] {
        fs::write(root.join("office.json"), &input).unwrap();
        let body = report(root, CHECK, 1);
        assert_eq!(body["target"]["status"], "unresolved");
        assert_eq!(body["projectStatus"], "valid");
        let expected = target::read(&input).unwrap_err();
        let (_, text) = run(root, CHECK, 1, false);
        for d in expected {
            assert!(body["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["code"] == d.code));
            assert!(text.contains(&d.code));
        }
    }
    fs::remove_file(root.join("office.json")).unwrap();
    fs::create_dir(root.join("office.json")).unwrap();
    assert_eq!(report(root, CHECK, 3)["target"]["status"], "unresolved");
}

#[test]
fn a_simulation_failure_does_not_change_the_static_result() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    desk(root);
    let path = root.join("desk/examples/quote-ordinary.json");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(path, original.replace("\"quoted\"", "\"changed\"")).unwrap();
    let body = report(root, CHECK, 1);
    assert_eq!(body["projectStatus"], "valid");
    assert_eq!(body["simulation"]["failed"], 1);
    assert_eq!(body["target"]["status"], "match");
}
