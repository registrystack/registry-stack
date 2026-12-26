// SPDX-License-Identifier: Apache-2.0
use std::process::Command;

#[test]
fn create_and_check_without_service_or_database() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        vec!["init", "--template", "permit", "draft"],
        vec!["check", "draft"],
        vec!["test", "draft"],
        vec!["build", "draft", "--output", "bundle"],
    ] {
        let r = Command::new(env!("CARGO_BIN_EXE_flow"))
            .env_clear()
            .current_dir(dir.path())
            .args(&args)
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert!(r.status.success(), "{args:?} {r:?}");
        assert!(r.stderr.is_empty());
        let json: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["diagnostics"], serde_json::json!([]));
    }
}

#[test]
fn inspect_exposes_checked_sources_by_consuming_port() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let r = Command::new(env!("CARGO_BIN_EXE_flow"))
            .env_clear()
            .current_dir(dir.path())
            .args(args)
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert!(r.status.success(), "{args:?} {r:?}");
        assert!(r.stderr.is_empty());
        serde_json::from_slice::<serde_json::Value>(&r.stdout).unwrap()
    };
    run(&["init", "draft", "--template", "permit"]);
    let view = run(&["inspect", "draft"]);
    assert_eq!(view["command"], "inspect");
    let objects = &view["objects"];
    for (consumer, port, producer) in [
        ("review", "band", "fee.band"),
        ("issue", "approval", "review.receipt"),
        ("issue", "band", "fee.band"),
        ("review", "subject", "read.application"),
    ] {
        assert_eq!(
            objects[format!("permit_issue.{consumer}")]["eligibleInputs"][port],
            serde_json::json!([producer])
        );
    }
    assert_eq!(
        objects["permit_issue.start"]["outputs"]["revision"]["type"],
        "integer"
    );
    assert_eq!(
        objects["permit_issue.review"]["recipient"],
        "permits-office"
    );
    assert_eq!(
        objects["permit_issue.review"]["inputTypes"]["subject"]["type"],
        "reference"
    );
    assert_eq!(
        view["examples"]["examples/refused.json"]["disclosures"]["review"]["verifiedInitiator"],
        true
    );
    let digest = run(&["build", "draft", "--output", "bundle"]);
    assert_eq!(
        run(&[
            "verify",
            "bundle",
            "--digest",
            digest["digest"].as_str().unwrap()
        ])["digest"],
        view["digest"]
    );
}
