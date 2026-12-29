// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

#[test]
fn help_and_version_ignore_invalid_operational_log_settings() {
    for value in [
        "",
        "debug",
        "registry_notifications=trace",
        "canary-invalid-log",
    ] {
        for argument in ["--help", "--version"] {
            let output = Command::new(env!("CARGO_BIN_EXE_notifications"))
                .arg(argument)
                .env("NOTIFICATIONS_LOG", value)
                .output()
                .expect("run Notifications informational command");
            assert!(output.status.success(), "{value:?} {argument}: {output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("notifications"));
            assert!(output.stderr.is_empty(), "{output:?}");
        }
    }
}

#[test]
fn serve_refuses_invalid_log_settings_before_reading_configuration() {
    for value in [
        "",
        "debug",
        "registry_notifications=trace",
        "canary-invalid-log",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_notifications"))
            .args(["--runtime-config", "/canary-missing/runtime.yaml", "serve"])
            .env("NOTIFICATIONS_LOG", value)
            .output()
            .expect("run Notifications serve");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty(), "{output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "notifications: NOTIFICATIONS_LOG must be one of error, warn, or info\n"
        );
    }
}

#[test]
fn development_startup_warns_that_an_issuer_admits_plain_http() {
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let starter = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/notifications/examples/starter");
    let package = root.path().join("package");
    let inputs = registry_notifications::package::package_inputs(&starter).unwrap();
    registry_notifications::package::write_package_inputs(&package, &inputs, None).unwrap();
    let runtime = serde_json::json!({
        "apiVersion": registry_notifications_core::NOTIFICATIONS_RUNTIME_API_VERSION,
        "kind": registry_notifications_core::NOTIFICATIONS_RUNTIME_KIND,
        "identity": {"databaseId": "notifications-test"},
        "package": {"root": package},
        "listener": {"bind": "127.0.0.1:0", "tlsTermination": "development-loopback"},
        "secretProviders": {"environment": {}},
        "database": {
            "runtimeUrlRef": "secret:env/NOTIFICATIONS_TEST_DATABASE_URL",
            "migrationUrlRef": "secret:env/NOTIFICATIONS_TEST_DATABASE_URL"
        },
        "authentication": {"oidc": {"issuers": {"main": {
            "issuer": "http://10.0.0.5:8091",
            "allowInsecureHttp": true,
            "audience": "urn:example:notifications",
            "allowedClients": "from-package"
        }}}},
        "audit": {
            "path": root.path().join("audit").join("notifications.jsonl"),
            "retentionDays": 90,
            "hashKeyRef": "secret:env/NOTIFICATIONS_TEST_AUDIT_KEY"
        }
    });
    let runtime_path = root.path().join("runtime.yaml");
    std::fs::write(&runtime_path, serde_norway::to_string(&runtime).unwrap()).unwrap();

    // The posture is logged before the database, which nothing listens for.
    let output = Command::new(env!("CARGO_BIN_EXE_notifications"))
        .arg("--runtime-config")
        .arg(&runtime_path)
        .args(["--posture", "development", "serve"])
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("NOTIFICATIONS_LOG")
        .env(
            "NOTIFICATIONS_TEST_DATABASE_URL",
            "postgres://notifications@127.0.0.1:1/notifications",
        )
        .env(
            "NOTIFICATIONS_TEST_AUDIT_KEY",
            "an-audit-master-secret-of-32-bytes!",
        )
        .output()
        .expect("run Notifications serve");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let logs: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    assert!(
        logs.iter().any(|log| log["level"] == "WARN"
            && log["fields"]["message"]
                == "development-only setting in use; production refuses it"
            && log["fields"]["error_code"] == "platform.posture.insecure-issuer-http"),
        "{stderr}"
    );
}
