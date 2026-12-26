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
