// SPDX-License-Identifier: Apache-2.0

use std::{fs, path::Path, process::Command};

use serde_json::{json, Value};

const HEADER: &str = "apiVersion: id.registrystack.org/formats/platform/connections/v1alpha1\nkind: PlatformConnectionsConfig\n";

const INVALID_PROVIDED_AND_EMPTY_MAPPINGS: &[(&str, &str)] = &[
    ("provided-false", r#"{"provided": false}"#),
    (
        "provided-false-with-postgres",
        r#"{"provided": false, "host": "ledger.example.invalid", "port": 5432, "database": "ledger", "credentialRef": "secret:file/ledger"}"#,
    ),
    (
        "provided-with-postgres",
        r#"{"provided": true, "host": "ledger.example.invalid", "port": 5432, "database": "ledger", "credentialRef": "secret:file/ledger"}"#,
    ),
    (
        "provided-with-tcp",
        r#"{"provided": true, "host": "mainframe.example.invalid", "port": 3270}"#,
    ),
    (
        "provided-with-database",
        r#"{"provided": true, "database": "canary"}"#,
    ),
    (
        "provided-with-ca-bundle",
        r#"{"provided": true, "caBundleRef": "secret:file/canary-ca.pem"}"#,
    ),
    ("empty", "{}"),
];

fn assert_positioned_diagnostic(diagnostic: &Value, context: &str) {
    assert_eq!(
        diagnostic["artifact"], "PlatformConnectionsConfig",
        "unexpected artifact for {context}: {diagnostic}"
    );
    assert!(
        diagnostic["source"]["line"].as_u64().is_some(),
        "missing source line for {context}: {diagnostic}"
    );
    assert!(
        diagnostic["source"]["column"].as_u64().is_some(),
        "missing source column for {context}: {diagnostic}"
    );
}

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
        "\n  ledger: {host: ledger.example.invalid, port: 5432, database: Ledger, credentialRef: secret:file/unmounted, caBundleRef: secret:file/unmounted-ca.pem}",
        "\n  ledger: {provided: true}",
        "\n  ledger: {provided: true}\n  mainframe: {host: mainframe.example.invalid, port: 65535}\n  archive: {host: ledger.example.invalid, port: 5432, database: Ledger, credentialRef: secret:file/unmounted}",
    ] {
        fs::write(&file, format!("{HEADER}connections: {mappings}\n")).unwrap();
        let (exit, report) = check(&file);
        assert_eq!(exit, 0, "{report}");
        assert_eq!(report["status"], "complete");
        assert_eq!(report["diagnostics"], json!([]));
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
    let cases: &[(&str, &[(&str, &str)])] = &[
        (
            "ledger-: {host: ledger.example.invalid, port: 5432}",
            &[("platform.connections.invalid-name", "/connections/ledger-")],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 65536}",
            &[("config.out-of-range", "/connections/ledger/port")],
        ),
        (
            "ledger: {host: 'https://ledger.example.invalid', port: 5432}",
            &[("platform.connections.invalid-host", "/connections/ledger/host")],
        ),
        (
            "ledger: {host: '127.0.0.1', port: 5432}",
            &[("platform.connections.refused-host", "/connections/ledger/host")],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, kind: postgres}",
            &[("config.unknown-key", "/connections/ledger/kind")],
        ),
        (
            "ledger: {port: 5432}",
            &[("config.missing-key", "/connections/ledger")],
        ),
        (
            "ledger: {host: ledger.example.invalid}",
            &[("config.missing-key", "/connections/ledger")],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: ledger}",
            &[("config.missing-key", "/connections/ledger")],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, credentialRef: secret:file/ledger}",
            &[("config.missing-key", "/connections/ledger")],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: '', credentialRef: secret:file/ledger}",
            &[("platform.connections.invalid-database", "/connections/ledger/database")],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: null, credentialRef: secret:file/ledger}",
            &[("config.null-value", "/connections/ledger/database")],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: ledger, credentialRef: secret:env/CANARY}",
            &[("platform.connections.credential-provider", "/connections/ledger/credentialRef")],
        ),
        (
            "ledger: {host: '${CANARY}', port: 5432}",
            &[("config.substitution-not-allowed", "/connections/ledger/host")],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: '${CANARY}', credentialRef: secret:file/ledger}",
            &[("config.substitution-not-allowed", "/connections/ledger/database")],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, caBundleRef: secret:file/canary-ca.pem}",
            &[(
                "platform.connections.ca-bundle-without-database",
                "/connections/ledger/caBundleRef",
            )],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: ledger, caBundleRef: secret:file/canary-ca.pem}",
            &[
                ("config.missing-key", "/connections/ledger"),
                (
                    "platform.connections.ca-bundle-without-database",
                    "/connections/ledger/caBundleRef",
                ),
            ],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, credentialRef: secret:file/ledger, caBundleRef: secret:file/canary-ca.pem}",
            &[
                ("config.missing-key", "/connections/ledger"),
                (
                    "platform.connections.ca-bundle-without-database",
                    "/connections/ledger/caBundleRef",
                ),
            ],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: ledger, credentialRef: secret:file/ledger, caBundleRef: secret:env/CANARY}",
            &[(
                "platform.connections.ca-bundle-provider",
                "/connections/ledger/caBundleRef",
            )],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: ledger, credentialRef: secret:file/ledger, caBundleRef: null}",
            &[("config.null-value", "/connections/ledger/caBundleRef")],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: ledger, credentialRef: secret:file/ledger, caBundleRef: '/etc/ssl/canary.pem'}",
            &[("config.invalid-value", "/connections/ledger/caBundleRef")],
        ),
        (
            "ledger: {host: ledger.example.invalid, port: 5432, database: ledger, credentialRef: secret:file/ledger, caBundleRef: secret:file/canary-ca.pem, insecure: true}",
            &[("config.unknown-key", "/connections/ledger/insecure")],
        ),
        (
            "ledger: {provided: null}",
            &[("config.null-value", "/connections/ledger/provided")],
        ),
        (
            "ledger: {provided: 'true'}",
            &[("config.expected-boolean", "/connections/ledger/provided")],
        ),
    ];
    for &(mapping, expected) in cases {
        fs::write(&file, format!("{HEADER}connections: {{{mapping}}}\n")).unwrap();
        let (exit, report) = check(&file);
        assert!(
            !report.to_string().to_ascii_lowercase().contains("canary"),
            "refusal report echoed a configured value for expected {expected:?}"
        );
        let diagnostics = report["diagnostics"].as_array().unwrap();
        let actual: Vec<(&str, &str)> = diagnostics
            .iter()
            .map(|diagnostic| {
                (
                    diagnostic["code"].as_str().unwrap_or(""),
                    diagnostic["path"].as_str().unwrap_or(""),
                )
            })
            .collect();
        assert_eq!(exit, 1, "expected exit 1 for {expected:?}, got {actual:?}");
        assert_eq!(
            actual.len(),
            expected.len(),
            "expected {expected:?}, got {actual:?}"
        );
        for &(code, pointer) in expected {
            let diagnostic = diagnostics
                .iter()
                .find(|diagnostic| diagnostic["code"] == code && diagnostic["path"] == pointer)
                .unwrap_or_else(|| panic!("missing ({code}, {pointer}) in {actual:?}"));
            assert_positioned_diagnostic(diagnostic, &format!("({code}, {pointer})"));
        }
    }
}

#[test]
fn refuses_invalid_provided_and_empty_mappings_with_positioned_diagnostics() {
    let scratch = tempfile::tempdir().unwrap();
    let file = scratch.path().join("connections.yaml");
    for &(label, mapping) in INVALID_PROVIDED_AND_EMPTY_MAPPINGS {
        let parsed: Value = serde_json::from_str(mapping).unwrap();
        let members = parsed.as_object().unwrap();
        fs::write(
            &file,
            format!("{HEADER}connections: {{ledger: {mapping}}}\n"),
        )
        .unwrap();
        let (exit, report) = check(&file);
        assert!(
            !report.to_string().to_ascii_lowercase().contains("canary"),
            "refusal report echoed a configured value for {label}"
        );
        assert_eq!(exit, 1, "expected exit 1 for {label}: {report}");
        assert_eq!(
            report["status"], "domain-refusal",
            "expected domain-refusal for {label}: {report}"
        );
        let diagnostics = report["diagnostics"].as_array().unwrap();
        assert!(
            !diagnostics.is_empty(),
            "expected diagnostics for {label}: {report}"
        );
        for diagnostic in diagnostics {
            let code = diagnostic["code"].as_str().unwrap_or("");
            let path = diagnostic["path"].as_str().unwrap_or("");
            assert!(
                !code.is_empty(),
                "missing diagnostic code for {label}: {report}"
            );
            assert!(
                !(code == "config.unknown-key" && path == "/connections/ledger/provided"),
                "provided must be recognized rather than unknown for {label}: {report}"
            );
            assert_eq!(
                diagnostic["severity"], "error",
                "expected error severity for {label}: {report}"
            );
            assert!(
                path == "/connections/ledger"
                    || path
                        .strip_prefix("/connections/ledger/")
                        .is_some_and(|member| members.contains_key(member)),
                "unexpected diagnostic path {path} for {label}: {report}"
            );
            assert_positioned_diagnostic(diagnostic, label);
        }
    }
}

#[test]
fn generated_schema_closes_connection_names_and_mapping_shapes() {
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
    let mut postgres_with_ca = postgres.clone();
    postgres_with_ca["caBundleRef"] = json!("secret:file/ledger-ca.pem");
    let provided = json!({"provided": true});
    assert!(schema.is_valid(&instance(json!({"ledger": postgres, "mainframe": tcp}))));
    assert!(schema.is_valid(&instance(json!({
        "ledger": postgres_with_ca,
        "mainframe": tcp,
    }))));
    assert!(schema.is_valid(&instance(json!({"ledger": provided}))));
    assert!(schema.is_valid(&instance(json!({
        "ledger": provided,
        "mainframe": tcp,
        "archive": postgres,
    }))));
    assert!(!schema.is_valid(&instance(json!({"ledger-": postgres}))));
    for (key, value) in [
        ("kind", json!("postgres")),
        ("credentialRef", json!("secret:env/CANARY")),
        ("credentialRef", Value::Null),
        ("database", Value::Null),
        ("caBundleRef", json!("secret:env/CANARY")),
        ("caBundleRef", Value::Null),
        ("caBundleRef", json!("/etc/ssl/canary.pem")),
        ("insecure", json!(true)),
    ] {
        let mut wrong = postgres.clone();
        wrong[key] = value;
        assert!(
            !schema.is_valid(&instance(json!({"ledger": wrong}))),
            "{key}"
        );
    }
    let mut unknown_with_ca = postgres_with_ca.clone();
    unknown_with_ca["insecure"] = json!(true);
    assert!(!schema.is_valid(&instance(json!({"ledger": unknown_with_ca}))));
    for (label, dropped) in [
        ("missing-credential", "credentialRef"),
        ("missing-database", "database"),
    ] {
        for base in [&postgres, &postgres_with_ca] {
            let mut incomplete = base.clone();
            incomplete.as_object_mut().unwrap().remove(dropped);
            assert!(
                !schema.is_valid(&instance(json!({"ledger": incomplete}))),
                "{label}"
            );
        }
    }
    let mut tcp_with_ca = tcp;
    tcp_with_ca["caBundleRef"] = json!("secret:file/ledger-ca.pem");
    assert!(!schema.is_valid(&instance(json!({"mainframe": tcp_with_ca}))));
    for (label, invalid) in INVALID_PROVIDED_AND_EMPTY_MAPPINGS
        .iter()
        .map(|&(label, mapping)| (label, serde_json::from_str::<Value>(mapping).unwrap()))
        .chain([
            ("provided-null", json!({"provided": Value::Null})),
            ("provided-string", json!({"provided": "true"})),
            ("missing-host", json!({"port": 5432})),
            ("missing-port", json!({"host": "ledger.example.invalid"})),
        ])
    {
        assert!(
            !schema.is_valid(&instance(json!({"ledger": invalid}))),
            "{label}"
        );
    }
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
