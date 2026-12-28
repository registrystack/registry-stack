// SPDX-License-Identifier: Apache-2.0
use std::{path::Path, process::Command};

fn check(path: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_flow-runtime"));
    command
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("FLOW_PACKAGE_PATH")
        .args(["--posture", "development", "--runtime"])
        .arg(path)
        .arg("check");
    command
}

#[test]
fn runtime_check_reads_only_the_requested_file_and_locates_refusals() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory
        .path()
        .canonicalize()
        .unwrap()
        .join("runtime.yaml");
    let example = include_str!("../../../products/flow/examples/runtime/runtime.yaml");
    std::fs::write(&file, example).unwrap();
    let output = check(&file).args(["--format", "json"]).output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "complete");
    assert_eq!(report["kind"], "FlowReport");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert!(diagnostics
        .iter()
        .all(|d| d["severity"] == "warning" && d["code"].as_str().unwrap().contains(".posture.")));
    let strict = check(&file).arg("--deny-warnings").output().unwrap();
    assert_eq!(
        strict.status.code(),
        Some(i32::from(!diagnostics.is_empty()))
    );

    let substituted = check(&file)
        .args(["--format", "json", "--environment"])
        .output()
        .unwrap();
    assert_eq!(substituted.status.code(), Some(1));
    let refused: serde_json::Value = serde_json::from_slice(&substituted.stdout).unwrap();
    assert!(refused["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == "config.substitution" && d["path"] == "/package/root"));

    std::fs::write(&file, format!("{example}\nextraKey: PRIVATE_MARKER\n")).unwrap();
    let output = check(&file).args(["--format", "json"]).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "domain-refusal");
    assert!(!report.to_string().contains("PRIVATE_MARKER"));
    let errors = report["diagnostics"].as_array().unwrap();
    assert!(errors.iter().any(|d| d["code"] == "config.unknown-key"
        && d["path"] == "/extraKey"
        && d["source"]["file"] == file.to_str().unwrap()));
    let human = check(&file).output().unwrap();
    assert_eq!(human.status.code(), Some(1));
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(text.contains("error[config.unknown-key]"));
    assert!(text.contains("1 error, "));
    assert!(!text.contains("PRIVATE_MARKER"));
}
