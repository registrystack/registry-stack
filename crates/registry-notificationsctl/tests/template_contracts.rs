// SPDX-License-Identifier: Apache-2.0

//! Public CLI contract for deterministic Notifications template exports.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::{json, Value};

fn notificationsctl(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_notificationsctl"))
        .args(arguments)
        .output()
        .expect("notificationsctl runs")
}

fn success(arguments: &[&str]) -> Output {
    let output = notificationsctl(arguments);
    assert!(
        output.status.success(),
        "notificationsctl {arguments:?} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("stdout is JSON")
}

fn path(path: &Path) -> &str {
    path.to_str().expect("temporary path is UTF-8")
}

#[test]
fn generate_templates_exports_deterministic_checked_contracts_without_changing_the_package() {
    let temporary = tempfile::tempdir().unwrap();
    let project = temporary.path().join("project");
    success(&["init", path(&project)]);

    let before = json_stdout(&success(&[
        "--format=json",
        "package",
        path(&project),
        "--dry-run",
    ]));

    let first = project.join("template-contracts.json");
    let first_report = json_stdout(&success(&[
        "--format=json",
        "generate",
        "templates",
        path(&project),
        "--output",
        path(&first),
    ]));
    assert_eq!(first_report["command"], "generate templates");
    assert_eq!(first_report["project"], path(&project));
    assert_eq!(first_report["output"], path(&first));
    assert_eq!(first_report["templates"], 2);

    let second = temporary.path().join("template-contracts-second.json");
    success(&[
        "generate",
        "templates",
        "--output",
        path(&second),
        path(&project),
    ]);

    let first_bytes = std::fs::read(&first).unwrap();
    let second_bytes = std::fs::read(&second).unwrap();
    assert_eq!(first_bytes, second_bytes, "the export is byte-stable");
    assert_eq!(first_bytes.last(), Some(&b'\n'));

    let export: Value = serde_json::from_slice(&first_bytes).unwrap();
    assert_eq!(
        export,
        json!({
            "apiVersion": "id.registrystack.org/formats/notifications/template-contracts/v1",
            "kind": "NotificationsTemplateContracts",
            "templates": [
                {
                    "id": "appointment-reminder",
                    "version": "1",
                    "locales": ["en", "fr"],
                    "dataSchema": serde_json::from_slice::<Value>(
                        &std::fs::read(project.join(
                            "templates/appointment-reminder/1/schema.json"
                        )).unwrap()
                    ).unwrap(),
                },
                {
                    "id": "appointment-reminder-sms",
                    "version": "1",
                    "locales": ["en"],
                    "dataSchema": serde_json::from_slice::<Value>(
                        &std::fs::read(project.join(
                            "templates/appointment-reminder-sms/1/schema.json"
                        )).unwrap()
                    ).unwrap(),
                },
            ],
        })
    );

    let after = json_stdout(&success(&[
        "--format=json",
        "package",
        path(&project),
        "--dry-run",
    ]));
    assert_eq!(before["projectDigest"], after["projectDigest"]);

    let installed = temporary.path().join("installed");
    success(&["package", path(&project), "--output", path(&installed)]);
    assert!(installed.join("SHA256SUMS").is_file());
    assert!(!installed.join("template-contracts.json").exists());
}

#[test]
fn generate_templates_is_create_only() {
    let temporary = tempfile::tempdir().unwrap();
    let project = temporary.path().join("project");
    success(&["init", path(&project)]);
    let output = temporary.path().join("contracts.json");
    std::fs::write(&output, b"keep this").unwrap();

    let refused = notificationsctl(&[
        "--format=json",
        "generate",
        "templates",
        path(&project),
        "--output",
        path(&output),
    ]);
    assert_eq!(refused.status.code(), Some(1));
    let report = json_stdout(&refused);
    assert_eq!(report["diagnostics"][0]["code"], "output.exists");
    assert_eq!(std::fs::read(&output).unwrap(), b"keep this");
}

#[test]
fn generate_templates_refuses_retired_project_flag() {
    let temporary = tempfile::tempdir().unwrap();
    let project = temporary.path().join("project");
    success(&["init", path(&project)]);
    let output = temporary.path().join("contracts.json");

    let refused = notificationsctl(&[
        "--format=json",
        "generate",
        "templates",
        "--project",
        path(&project),
        "--output",
        path(&output),
    ]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(refused.stderr.is_empty());
    let report = json_stdout(&refused);
    assert_eq!(report["command"], "usage");
    assert_eq!(report["status"], "usage-error");
    assert_eq!(report["diagnostics"][0]["code"], "usage.invalid");
    let message = report["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains("--project"), "{message}");
    assert!(!message.contains(path(&project)), "{message}");
    assert!(!output.exists());
}
