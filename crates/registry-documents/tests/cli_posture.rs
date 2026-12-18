// SPDX-License-Identifier: Apache-2.0
use std::process::Command;

#[test]
fn repeated_posture_flags_are_refused_before_loading_configuration() {
    for args in [
        &[
            "--posture",
            "production",
            "serve",
            "--posture",
            "development",
        ][..],
        &["--posture=production", "serve", "--posture=development"],
        &["--posture=production", "serve", "--posture=production"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_documents"))
            .args(["--runtime-config", "/nonexistent/runtime.yaml"])
            .args(args)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(
            stderr.contains("platform.posture.conflict"),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn development_startup_logs_the_insecure_issuer_setting_before_opening_dependencies() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = directory.path().join("runtime.yaml");
    let starter = include_str!("../../../products/documents/examples/starter/runtime.example.yaml");
    let contents = starter.replace(
        "        issuer: https://identity.example.test/realms/registry\n",
        "        issuer: http://10.0.0.5:8091\n        allowInsecureHttp: true\n",
    );
    assert_ne!(contents, starter, "the starter names the issuer");
    std::fs::write(&runtime, contents).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_documents"))
        .arg("--runtime-config")
        .arg(&runtime)
        .args(["--posture", "development", "serve"])
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("DOCUMENTS_LOG")
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    let logs: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    assert!(
        logs.iter().any(|log| log["level"] == "WARN"
            && log["fields"]["error_code"] == "platform.posture.insecure-issuer-http"
            && log["fields"]["pointer"] == "/authentication/oidc/issuers/main/allowInsecureHttp"
            && log["fields"]["message"]
                == "development-only setting in use; production refuses it"),
        "{stderr}"
    );
}
