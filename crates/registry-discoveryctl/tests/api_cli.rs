use std::process::Command;

fn binary_version() -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_discoveryctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success(), "discoveryctl --version succeeded");
    assert!(
        output.stderr.is_empty(),
        "discoveryctl --version wrote no stderr"
    );
    let line = String::from_utf8(output.stdout).unwrap();
    let version = line
        .strip_prefix("discoveryctl ")
        .and_then(|rest| rest.strip_suffix('\n'))
        .expect("discoveryctl --version prints `discoveryctl <version>\\n`");
    assert!(!version.trim().is_empty());
    version.to_owned()
}

#[test]
fn api_and_saved_connections_are_available_without_a_runtime_config() {
    for arguments in [["api", "--help"], ["connection", "--help"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_discoveryctl"))
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains(if arguments[0] == "api" {
            "--connection"
        } else {
            "add"
        }));
    }
}

#[test]
fn connection_check_json_reports_binary_version() {
    let expected_version = binary_version();
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("connections.yaml");
    std::fs::write(
        &path,
        format!(
            "apiVersion: {}\nkind: {}\nconnections: []\n",
            registry_cli_api::CONNECTIONS_API_VERSION,
            registry_cli_api::CONNECTIONS_KIND
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_discoveryctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["connection", "check", "--file"])
        .arg(&path)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(
        output.stderr.is_empty(),
        "machine mode connection check must leave stderr empty"
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("connection check emits JSON");
    assert_eq!(report["ok"], true);
    assert_eq!(report["command"], "connection check");
    assert_eq!(report["status"], "complete");
    assert_eq!(
        report["apiVersion"],
        registry_cli_api::CONNECTION_CHECK_REPORT_API_VERSION
    );
    assert_eq!(
        report["kind"],
        registry_cli_api::CONNECTION_CHECK_REPORT_KIND
    );
    assert_eq!(
        report.get("version").and_then(serde_json::Value::as_str),
        Some(expected_version.as_str()),
        "CFG-DIAG-4 requires connection check JSON to report the binary version"
    );
    assert_eq!(report["filesChecked"], 1);
    assert_eq!(report["diagnostics"].as_array().map(Vec::len), Some(0));
}
