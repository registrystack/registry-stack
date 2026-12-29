// SPDX-License-Identifier: Apache-2.0

//! The runtime rejects the retired PostgreSQL transport key during startup and migration.
use std::{
    path::{Path, PathBuf},
    process::Command,
};

#[allow(
    clippy::disallowed_methods,
    reason = "the test edits a maintained fixture, not operator configuration"
)]
fn write_runtime_fixture(
    transport: Option<&str>,
    retired_value: Option<serde_json::Value>,
) -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir_in(
        std::fs::canonicalize(std::env::temp_dir()).expect("canonical temporary root"),
    )
    .expect("temporary directory");
    let example = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/notifications/examples/starter/runtime.example.yaml");
    let mut runtime: serde_json::Value =
        serde_norway::from_str(&std::fs::read_to_string(example).expect("runtime example"))
            .expect("the maintained example is YAML");
    if let Some(transport) = transport {
        runtime["database"]["transport"] = serde_json::json!(transport);
    }
    if let Some(value) = retired_value {
        runtime["database"]["testOnlyPlaintext"] = value;
    }
    runtime["secretProviders"]["file"]["root"] = serde_json::json!(root.path());
    runtime["package"]["root"] = serde_json::json!(root.path().join("unused-package"));
    let path = root.path().join("runtime.yaml");
    std::fs::write(
        &path,
        serde_json::to_vec(&runtime).expect("runtime serializes"),
    )
    .expect("runtime writes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("private runtime fixture permissions");
    }
    (root, path)
}

#[test]
fn runtime_refuses_the_retired_plaintext_key() {
    let canary = "SYNTHETIC_PLAINTEXT_CANARY";
    let (_root, path) =
        write_runtime_fixture(Some("loopback-plaintext"), Some(serde_json::json!(canary)));

    let output = Command::new(env!("CARGO_BIN_EXE_notifications"))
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

#[cfg(feature = "postgres-test")]
#[tokio::test]
async fn migrate_from_path_refuses_the_retired_plaintext_key() {
    use registry_notifications::config::{RuntimeConfig, RuntimeConfigError, DEFAULT_POSTURE};
    use registry_notifications::runtime::{migrate_from_path, RuntimeError};

    const CANARY: &str = "SYNTHETIC_MIGRATION_PLAINTEXT_CANARY";
    const SQL_TOKENS: [&str; 6] = [
        "CREATE TABLE",
        "CREATE ROLE",
        "CREATE DATABASE",
        "ALTER TABLE",
        "GRANT ",
        "INSERT INTO",
    ];

    for (label, transport, retired_value) in [
        (
            "loopback/canary",
            Some("loopback-plaintext"),
            serde_json::json!(CANARY),
        ),
        ("omitted/true", None, serde_json::json!(true)),
    ] {
        // Control: without the retired key, the fixture passes trusted
        // ownership, YAML decoding, posture, and every file-level rule,
        // stopping only at the intentionally absent package root.
        let (_control_root, control_path) = write_runtime_fixture(transport, None);
        assert!(
            matches!(
                RuntimeConfig::load(&control_path, DEFAULT_POSTURE),
                Err(RuntimeConfigError::Package(_))
            ),
            "{label}: control fixture failed before package load"
        );

        let (_root, path) = write_runtime_fixture(transport, Some(retired_value));
        let Err(error) = migrate_from_path(&path).await else {
            panic!("{label}: migration accepted the retired plaintext key");
        };
        let rendered = error.to_string();
        let debug = format!("{error:?}");
        let RuntimeError::ConfigurationRefused(report) = error else {
            panic!("{label}: migration did not refuse configuration before the database step");
        };

        for forbidden in std::iter::once(CANARY).chain(SQL_TOKENS) {
            assert!(
                !rendered.contains(forbidden) && !debug.contains(forbidden),
                "{label}: migration refusal leaked SQL or synthetic input"
            );
        }

        assert!(
            report.diagnostics().len() == 1,
            "{label}: expected only the retired key diagnostic"
        );
        let Some(finding) = report
            .diagnostics()
            .iter()
            .find(|item| item.path == "/database/testOnlyPlaintext")
        else {
            panic!("{label}: missing /database/testOnlyPlaintext diagnostic");
        };
        let path_display = path.display().to_string();
        assert!(
            finding.code == "config.removed-key"
                && finding.message == "`testOnlyPlaintext` is no longer accepted"
                && finding.suggested_action.contains("database.transport")
                && !finding.message.contains(CANARY)
                && !finding.suggested_action.contains(CANARY)
                && finding.source.as_ref().is_some_and(|source| {
                    source.file == path_display && source.line == Some(1) && source.column.is_some()
                }),
            "{label}: unexpected removed-key diagnostic code, guidance, redaction, or source location"
        );
        assert!(
            rendered.contains("config.removed-key")
                && rendered.contains("/database/testOnlyPlaintext")
                && rendered.contains("database.transport")
                && rendered.contains(&format!("{path_display}:1:"))
                && !rendered.contains("config.unknown-key"),
            "{label}: rendered refusal missing code, pointer, position, or database.transport guidance"
        );
    }
}
