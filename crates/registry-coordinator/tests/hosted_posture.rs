// SPDX-License-Identifier: Apache-2.0
use std::{fs, process::Command};

#[test]
fn production_refuses_hosted_development_start_before_writing() {
    let root = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["rstack-dev", "start"])
        .arg(root.path())
        .env("REGISTRY_STACK_POSTURE", "production")
        .env("RSTACK_DEV_STATE_DIR", root.path().join("state"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("platform.posture.conflict"), "{stderr}");
    assert!(output.stdout.is_empty());
    assert!(root.path().read_dir().unwrap().next().is_none());
}

#[test]
fn serve_defaults_to_production_and_refuses_a_test_issuer() {
    let root = tempfile::tempdir().unwrap();
    let runtime = root.path().join("runtime.yaml");
    let example = include_str!("../../../products/coordinator/examples/single-flow-runtime.yaml");
    let config = example.replace(
        "type: discovery",
        "type: test-issuer\n          documentRef: secret:file/jwks.json",
    );
    assert_ne!(config, example);
    fs::write(&runtime, config).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["serve", "--coordinator-bin"])
        .arg(env!("CARGO_BIN_EXE_coordinator"))
        .arg("--runtime-config")
        .arg(runtime)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("platform.posture.test-issuer"), "{stderr}");
}

#[test]
fn development_serve_logs_the_insecure_issuer_setting_before_opening_dependencies() {
    let root = tempfile::tempdir().unwrap();
    let runtime = root.path().join("runtime.yaml");
    let example = include_str!("../../../products/coordinator/examples/single-flow-runtime.yaml");
    let config = example.replace(
        "issuer: https://issuer.example.org",
        "issuer: http://10.0.0.5:8091\n        allowInsecureHttp: true",
    );
    assert_ne!(config, example);
    fs::write(&runtime, config).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_coordinator"))
        .arg("--runtime-config")
        .arg(&runtime)
        .args(["--posture", "development"])
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success(), "{stderr}");
    let logs: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    assert!(
        logs.iter().any(|log| log["level"] == "WARN"
            && log["fields"]["error_code"] == "platform.posture.insecure-issuer-http"
            && log["fields"]["pointer"]
                == "/deployment/authentication/issuers/main/allowInsecureHttp"
            && log["fields"]["message"]
                == "development-only setting in use; production refuses it"),
        "{stderr}"
    );
}
