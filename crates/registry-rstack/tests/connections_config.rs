// SPDX-License-Identifier: Apache-2.0

use std::{fs, path::Path, process::Command};

use serde_json::Value;

const HEADER: &str = "apiVersion: id.registrystack.org/formats/platform/connections/v1alpha1\nkind: PlatformConnectionsConfig\n";

fn check(file: &Path) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .args(["--format", "json", "service", "check-connections"])
        .arg(file)
        .arg("--deny-warnings")
        .output()
        .unwrap();
    let exit = output.status.code().unwrap();
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "exit {exit}, {error}: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (exit, report)
}

#[test]
fn accepts_connection_mappings_offline() {
    let scratch = tempfile::tempdir().unwrap();
    let file = scratch.path().join("connections.yaml");
    for mappings in [
        "{}",
        "\n  mainframe: {host: 'fd00::8', port: 65535}\n  ledger: {host: ledger.example.invalid, port: 5432, database: Ledger, credentialRef: secret:file/unmounted}",
    ] {
        fs::write(&file, format!("{HEADER}connections: {mappings}\n")).unwrap();
        let (exit, report) = check(&file);
        assert_eq!(exit, 0, "{report}");
        assert_eq!(report["status"], "complete");
        assert_eq!(report["diagnostics"], serde_json::json!([]));
    }
}

#[test]
fn follows_the_compose_destination_policy_for_literals() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../deploy/examples/business-registration/tests/connection-literals.json"
    ))
    .unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let file = scratch.path().join("connections.yaml");
    for key in ["refused", "composeBridge", "allowed"] {
        for host in fixture[key].as_array().unwrap() {
            let host = host.as_str().unwrap();
            fs::write(
                &file,
                format!("{HEADER}connections: {{target: {{host: '{host}', port: 80}}}}\n"),
            )
            .unwrap();
            let (exit, report) = check(&file);
            if key == "allowed" {
                assert_eq!(exit, 0, "{host}: {report}");
            } else {
                assert_eq!(exit, 1, "{host}: {report}");
                let diagnostic = &report["diagnostics"][0];
                assert_eq!(diagnostic["code"], "platform.connections.refused-host");
                assert_eq!(diagnostic["path"], "/connections/target/host");
            }
        }
    }
}

#[test]
fn refuses_bad_mappings_with_positioned_diagnostics() {
    let scratch = tempfile::tempdir().unwrap();
    let file = scratch.path().join("connections.yaml");
    for (mapping, code, pointer) in [
        (
            "ledger-: {host: ledger.example.invalid, port: 5432}",
            "platform.connections.invalid-name",
            "/connections/ledger-",
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 65536}",
            "config.out-of-range",
            "/connections/ledger/port",
        ),
        (
            "ledger: {host: 'https://ledger.example.invalid', port: 5432}",
            "platform.connections.invalid-host",
            "/connections/ledger/host",
        ),
        (
            "ledger: {host: '127.0.0.1', port: 5432}",
            "platform.connections.refused-host",
            "/connections/ledger/host",
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, kind: postgres}",
            "config.unknown-key",
            "/connections/ledger/kind",
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: ledger}",
            "config.missing-key",
            "/connections/ledger",
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, credentialRef: secret:file/ledger}",
            "config.missing-key",
            "/connections/ledger",
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: '', credentialRef: secret:file/ledger}",
            "platform.connections.invalid-database",
            "/connections/ledger/database",
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: null, credentialRef: secret:file/ledger}",
            "config.null-value",
            "/connections/ledger/database",
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: ledger, credentialRef: secret:env/CANARY}",
            "platform.connections.credential-provider",
            "/connections/ledger/credentialRef",
        ),
        (
            "ledger: {host: '${CANARY}', port: 5432}",
            "config.substitution-not-allowed",
            "/connections/ledger/host",
        ),
    ] {
        fs::write(&file, format!("{HEADER}connections: {{{mapping}}}\n")).unwrap();
        let (exit, report) = check(&file);
        assert_eq!(exit, 1, "{report}");
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["code"], code, "{report}");
        assert_eq!(diagnostic["path"], pointer, "{report}");
        assert_eq!(
            diagnostic["artifact"], "PlatformConnectionsConfig",
            "{report}"
        );
        assert!(diagnostic["source"]["line"].as_u64().is_some(), "{report}");
        assert!(!report.to_string().contains("CANARY"), "{report}");
    }
}

#[test]
fn generated_schema_closes_connection_names_and_mapping_shapes() {
    use serde_json::json;

    let schema: Value = serde_json::from_str(include_str!(
        "../../../products/platform/generated/connections/connections.schema.json"
    ))
    .unwrap();
    let schema = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let instance = |connections: Value| {
        json!({
            "apiVersion": "id.registrystack.org/formats/platform/connections/v1alpha1",
            "kind": "PlatformConnectionsConfig",
            "connections": connections,
        })
    };
    let tcp = json!({"host": "mainframe.example.invalid", "port": 3270});
    let postgres = json!({
        "host": "ledger.example.invalid", "port": 5432, "database": "ledger",
        "credentialRef": "secret:file/ledger",
    });
    assert!(schema.is_valid(&instance(json!({"ledger": postgres, "mainframe": tcp}))));
    assert!(!schema.is_valid(&instance(json!({"ledger-": postgres}))));
    for (key, value) in [
        ("kind", json!("postgres")),
        ("credentialRef", json!("secret:env/CANARY")),
        ("credentialRef", Value::Null),
        ("database", Value::Null),
    ] {
        let mut wrong = postgres.clone();
        wrong[key] = value;
        assert!(
            !schema.is_valid(&instance(json!({"ledger": wrong}))),
            "{key}"
        );
    }
    let mut incomplete = postgres;
    incomplete.as_object_mut().unwrap().remove("credentialRef");
    assert!(!schema.is_valid(&instance(json!({"ledger": incomplete}))));
}

#[test]
fn distinguishes_a_wrong_envelope_from_unavailable_input() {
    let scratch = tempfile::tempdir().unwrap();
    let file = scratch.path().join("connections.yaml");
    let (exit, report) = check(&file);
    assert_eq!(exit, 3, "{report}");
    assert_eq!(report["status"], "operational-failure");
    fs::write(
        &file,
        format!(
            "{}connections: {{}}\n",
            HEADER.replace("PlatformConnectionsConfig", "PlatformCliConnections")
        ),
    )
    .unwrap();
    let (exit, report) = check(&file);
    assert_eq!(exit, 1, "{report}");
    assert_eq!(
        report["diagnostics"][0]["code"], "config.wrong-kind",
        "{report}"
    );
}
