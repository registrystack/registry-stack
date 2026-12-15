// SPDX-License-Identifier: Apache-2.0

//! The runtime rejects the retired PostgreSQL transport key during startup.
use std::{path::Path, process::Command};

#[test]
#[allow(
    clippy::disallowed_methods,
    reason = "the test edits a maintained fixture, not operator configuration"
)]
fn runtime_refuses_the_retired_plaintext_key() {
    let root = tempfile::tempdir_in(
        std::fs::canonicalize(std::env::temp_dir()).expect("canonical temporary root"),
    )
    .expect("temporary directory");
    let example = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/scheduling/examples/standalone-exact-time/runtime.example.yaml");
    let mut runtime: serde_json::Value =
        serde_norway::from_str(&std::fs::read_to_string(example).expect("runtime example"))
            .expect("the maintained example is YAML");
    let canary = "SYNTHETIC_PLAINTEXT_CANARY";
    runtime["database"]["testOnlyPlaintext"] = serde_json::json!(canary);
    runtime["secretProviders"]["file"]["root"] = serde_json::json!(root.path());
    runtime["package"]["root"] = serde_json::json!(root.path().join("unused-package"));
    let path = root.path().join("runtime.yaml");
    std::fs::write(
        &path,
        serde_json::to_vec(&runtime).expect("runtime serializes"),
    )
    .expect("runtime writes");

    let output = Command::new(env!("CARGO_BIN_EXE_scheduling"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("--runtime-config")
        .arg(&path)
        .arg("serve")
        .env_remove("RUST_LOG")
        .output()
        .expect("the default-feature runtime executes");
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stdout.contains(canary) && !stderr.contains(canary),
        "canary leaked"
    );
    assert!(
        stderr.contains("config.removed-key")
            && stderr.contains("/database/testOnlyPlaintext")
            && stderr.contains(&format!("{}:1:", path.display()))
            && stderr.contains("database.transport"),
        "missing config.removed-key, pointer, source location, or database.transport guidance in stderr"
    );
}
