// SPDX-License-Identifier: Apache-2.0
//! Helpers for the PostgreSQL tests of the products that provision with this
//! crate. They panic with a message that names the variable or the failure,
//! never the URL or the password.

use tokio_postgres::Client;

use crate::admin_config;

/// Reads `PROVISION_TEST_DATABASE_URL` and the CA PEM file named by
/// `PROVISION_TEST_DATABASE_CA`. A missing variable or unreadable file fails
/// the test: a skipped database test is not database verification.
pub fn provision_test_env() -> (String, Vec<u8>) {
    let url = std::env::var("PROVISION_TEST_DATABASE_URL")
        .expect("PROVISION_TEST_DATABASE_URL names a disposable PostgreSQL superuser URL");
    let ca_path = std::env::var("PROVISION_TEST_DATABASE_CA")
        .expect("PROVISION_TEST_DATABASE_CA names the PEM CA of the test server");
    let ca = std::fs::read(&ca_path).unwrap_or_else(|error| {
        panic!("cannot read the file PROVISION_TEST_DATABASE_CA names: {error}")
    });
    (url, ca)
}

/// Opens a session over TLS verified against `ca_pem`, with the endpoint and
/// credentials of `url` (the same rules `provision` applies to an
/// administrator URL). `database` replaces the one the URL names. The
/// connection task runs on the current runtime.
pub async fn connect_verified(url: &str, ca_pem: &[u8], database: Option<&str>) -> Client {
    let config = admin_config(url, Some(ca_pem))
        .unwrap_or_else(|error| panic!("the test PostgreSQL URL or CA is refused: {error}"));
    config
        .connect_detached(database)
        .await
        .unwrap_or_else(|error| panic!("cannot open a verified-TLS test session: {error}"))
}

/// A PEM bundle holding one freshly issued self-signed certificate, for a
/// `caBundleRef` that print mode reads and accepts.
#[must_use]
pub fn ca_bundle_pem() -> String {
    use base64::Engine as _;

    let issued = rcgen::generate_simple_self_signed(vec!["db.example".to_owned()])
        .expect("a self-signed test certificate");
    let body = base64::engine::general_purpose::STANDARD.encode(issued.cert.der().as_ref());
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// Synthetic value inserted under `database.testOnlyPlaintext` by
/// [`assert_print_sql_refuses_retired_database_plaintext_key`].
#[cfg(feature = "cli")]
pub const RETIRED_DATABASE_PLAINTEXT_CANARY: &str = "SYNTHETIC_PROVISION_PLAINTEXT_CANARY";

/// Inserts the retired `database.testOnlyPlaintext` key under the top-level
/// `database:` block of `runtime`, runs `run_cli` (`provision --print-sql` in
/// JSON mode), asserts the value-free `domain-refusal` report at
/// `/database/testOnlyPlaintext`, and returns the 1-based line number of the
/// inserted key.
#[cfg(feature = "cli")]
pub fn assert_print_sql_refuses_retired_database_plaintext_key(
    runtime: &std::path::Path,
    forbidden_values: &[&str],
    run_cli: impl FnOnce() -> std::process::Output,
) -> usize {
    let base = std::fs::read_to_string(runtime).expect("read runtime fixture");
    let mut lines: Vec<String> = base.lines().map(str::to_owned).collect();
    let database_index = lines
        .iter()
        .position(|line| line == "database:")
        .expect("runtime fixture has top-level database block");
    let expected_line = database_index + 2;
    lines.insert(
        database_index + 1,
        format!("  testOnlyPlaintext: {RETIRED_DATABASE_PLAINTEXT_CANARY}"),
    );
    let mut edited = lines.join("\n");
    if base.ends_with('\n') {
        edited.push('\n');
    }
    std::fs::write(runtime, &edited).expect("write runtime fixture");

    let output = run_cli();
    assert_eq!(output.status.code(), Some(1), "exit code");
    let Ok(stdout) = std::str::from_utf8(&output.stdout) else {
        panic!("stdout must be UTF-8");
    };
    let Ok(stderr) = std::str::from_utf8(&output.stderr) else {
        panic!("stderr must be UTF-8");
    };
    assert!(stderr.is_empty(), "JSON refusal must leave stderr empty");

    const SQL_TOKENS: [&str; 4] = ["CREATE ROLE", "CREATE DATABASE", "GRANT ", "\\password"];
    for forbidden in std::iter::once(RETIRED_DATABASE_PLAINTEXT_CANARY)
        .chain(SQL_TOKENS)
        .chain(forbidden_values.iter().copied())
    {
        assert!(
            !stdout.contains(forbidden) && !stderr.contains(forbidden),
            "provision refusal leaked SQL or a configured value"
        );
    }

    let Ok(report) = serde_json::from_str::<serde_json::Value>(stdout) else {
        panic!("provision stdout must be valid JSON");
    };
    assert_eq!(report["ok"].as_bool(), Some(false), "report.ok");
    assert_eq!(
        report["status"].as_str(),
        Some("domain-refusal"),
        "report.status"
    );
    assert_eq!(report["executed"].as_bool(), Some(false), "report.executed");
    assert_eq!(
        report["statements"].as_array().map(Vec::len),
        Some(0),
        "report.statements"
    );

    let diagnostics = report["diagnostics"].as_array().expect("diagnostics array");
    let finding = diagnostics
        .iter()
        .find(|item| item["path"].as_str() == Some("/database/testOnlyPlaintext"))
        .expect("diagnostic at /database/testOnlyPlaintext");
    assert_eq!(
        finding["code"].as_str(),
        Some("config.removed-key"),
        "diagnostic code"
    );
    assert!(
        diagnostics.iter().all(|item| {
            item["path"].as_str() != Some("/database/testOnlyPlaintext")
                || item["code"].as_str() == Some("config.removed-key")
        }),
        "retired key pointer emitted another code"
    );

    let runtime_display = runtime.display().to_string();
    assert_eq!(
        finding["source"]["file"].as_str(),
        Some(runtime_display.as_str()),
        "diagnostic source file"
    );
    assert_eq!(
        finding["source"]["line"].as_u64(),
        u64::try_from(expected_line).ok(),
        "diagnostic source line"
    );
    assert_eq!(
        finding["source"]["column"].as_u64(),
        Some(3),
        "diagnostic source column"
    );

    let message = finding["message"].as_str().expect("diagnostic message");
    let action = finding["suggestedAction"]
        .as_str()
        .expect("diagnostic suggestedAction");
    assert!(
        message == "`testOnlyPlaintext` is no longer accepted",
        "unexpected diagnostic message"
    );
    assert!(
        action.contains("database.transport"),
        "diagnostic suggestedAction must name database.transport"
    );
    for forbidden in
        std::iter::once(RETIRED_DATABASE_PLAINTEXT_CANARY).chain(forbidden_values.iter().copied())
    {
        assert!(
            !message.contains(forbidden) && !action.contains(forbidden),
            "diagnostic text leaked a configured value"
        );
    }

    expected_line
}
