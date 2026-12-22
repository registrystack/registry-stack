// SPDX-License-Identifier: Apache-2.0
//! A paired offline check identifies the configured workflow bindings without
//! resolving credentials or claiming anything about the live service.
use serde_json::{json, Value};
use std::{fs, path::PathBuf, process::Command};

fn project() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/lab-handover")
        .canonicalize()
        .unwrap()
}

fn check(config: Option<&str>, args: &[&str], exit: i32) -> Value {
    let scratch = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
    command
        .env("COORDINATOR_DISTRICT_PREVIEW", "http://127.0.0.1:9012/")
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--format", "json", "check"])
        .arg(project());
    if let Some(config) = config {
        let file = scratch.path().canonicalize().unwrap().join("runtime.yaml");
        fs::write(&file, config).unwrap();
        command.arg("--runtime-config").arg(file);
    }
    let result = command.args(args).output().unwrap();
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(result.stderr.is_empty());
    assert_eq!(
        result.status.code(),
        Some(exit),
        "{}",
        report["diagnostics"]
    );
    assert_eq!(report["ok"], exit == 0);
    for private in ["127.0.0.1", "secret:env/", "COORDINATOR_TEST_DATABASE_URL"] {
        assert!(!report.to_string().contains(private));
    }
    report
}

#[test]
fn only_a_paired_explanation_identifies_the_checked_bindings() {
    let runtime = fs::read_to_string(project().join("runtime.yaml")).unwrap();
    let approved = check(Some(&runtime), &["--explain"], 0);
    let digest = approved["target"]["bindingDigest"].as_str().unwrap();
    assert!(registry_platform_config::is_sha256_label(digest));
    assert_eq!(
        approved["target"],
        json!({
            "state": "configured", "posture": "production", "bindingDigest": digest,
            "recipient": "unverified", "grants": "unverified"
        })
    );
    let changed = runtime.replace(":9012/", ":9013/");
    let other = check(Some(&changed), &["--explain"], 0);
    assert_eq!(other["workflowRevision"], approved["workflowRevision"]);
    assert_ne!(other["target"]["bindingDigest"], digest);
    let development = check(
        Some(&runtime),
        &["--explain", "--posture", "development"],
        0,
    );
    assert_eq!(development["target"]["posture"], "development");
    assert!(check(None, &["--explain"], 0).get("target").is_none());

    let pin = ["--expected-binding-digest", digest];
    assert!(check(Some(&runtime), &pin, 0).get("target").is_none());
    let mismatch = check(Some(&changed), &pin, 1);
    assert_eq!(
        mismatch["diagnostics"][0]["code"],
        "coordinator.target.binding-mismatch"
    );
    assert!(mismatch["diagnostics"].to_string().contains("--explain"));
    check(None, &pin, 2);
    check(Some(&runtime), &["--expected-binding-digest", "invalid"], 2);
}

#[test]
fn a_deferred_connection_cannot_be_compared_to_an_approved_binding() {
    let literal = fs::read_to_string(project().join("runtime.yaml")).unwrap();
    let runtime = literal.replace("http://127.0.0.1:9012/", "${COORDINATOR_DISTRICT_PREVIEW}");
    let preview = check(Some(&runtime), &["--explain"], 0);
    assert_eq!(
        preview["target"],
        json!({
            "state": "unresolved", "posture": "production",
            "recipient": "unverified", "grants": "unverified"
        })
    );
    let approved = check(Some(&literal), &["--explain"], 0);
    let pin = approved["target"]["bindingDigest"].as_str().unwrap();
    let refused = check(Some(&runtime), &["--expected-binding-digest", pin], 1);
    assert!(refused["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == "coordinator.target.unresolved"
            && d.to_string().contains("--environment")));
    let resolved = check(
        Some(&runtime),
        &[
            "--environment",
            "--explain",
            "--expected-binding-digest",
            pin,
        ],
        0,
    );
    assert_eq!(resolved["target"], approved["target"]);
}
