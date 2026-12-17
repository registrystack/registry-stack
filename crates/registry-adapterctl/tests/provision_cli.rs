// SPDX-License-Identifier: Apache-2.0

//! `adapterctl provision` without a database: print mode reads the runtime
//! file and writes the script without connecting or printing a password, and
//! the administrator flags refuse the combinations the shared command
//! refuses.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output};

const MIGRATION_PASSWORD: &str = "migration-password-for-print-mode";
const RUNTIME_PASSWORD: &str = "runtime-password-for-print-mode";
const CURSOR_KEY: &str = "synthetic-cursor-key-0123456789!";

/// A runtime file whose secret files name a migration and a runtime login on
/// one server that does not exist, so a connection attempt could only fail.
fn write_runtime(directory: &Path) -> String {
    let secrets = directory.join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (name, value) in [
        (
            "migration-database-url",
            format!("postgresql://adapter_migration:{MIGRATION_PASSWORD}@db.invalid:5432/adapter"),
        ),
        (
            "runtime-database-url",
            format!("postgresql://adapter_runtime:{RUNTIME_PASSWORD}@db.invalid:5432/adapter"),
        ),
        (
            "jwks.json",
            r#"{"keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB"}]}"#.to_owned(),
        ),
        ("cursor-key", CURSOR_KEY.to_owned()),
    ] {
        let path = secrets.join(name);
        std::fs::write(&path, value).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let runtime = directory.join("runtime.yaml");
    std::fs::write(
        &runtime,
        format!(
            "\
apiVersion: id.registrystack.org/formats/adapter/runtime/v1alpha1
kind: AdapterRuntimeConfig
id: adapter-provision-cli-test
endpoints:
  - endpoint: tracker
    baseUrl: https://192.168.1.10
    credential:
      type: basic
      usernameRef: secret:file/jwks.json
      passwordRef: secret:file/jwks.json
secretProviders:
  file:
    root: {secrets}
listener:
  bind: 127.0.0.1:0
database:
  runtimeUrlRef: secret:file/runtime-database-url
  migrationUrlRef: secret:file/migration-database-url
oidc:
  issuers:
    primary:
      issuer: https://identity.example.test
      audience: urn:example:adapter
      jwksSource:
        type: static
        documentRef: secret:file/jwks.json
      allowedClients:
      - provision-test-client
allowedPrivateCidrs:
  - 192.168.0.0/16
audit:
  hashKeyRef: secret:file/cursor-key
  path: /var/lib/registry-adapter/audit/audit.jsonl
idempotency:
  responseRetentionSeconds: 86400
cursorKeyRef: secret:file/cursor-key
",
            secrets = secrets.display(),
        ),
    )
    .unwrap();
    runtime.display().to_string()
}

fn ctl(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_adapterctl"))
        .args(arguments)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap()
}

fn scratch() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

/// The runtime file without its `database` block or the custody window that
/// needs one: a deployment that serves only reads.
fn write_read_only_runtime(directory: &Path) -> String {
    let runtime = write_runtime(directory);
    let text = std::fs::read_to_string(&runtime).unwrap();
    let text = text
        .replace(
            "database:\n  runtimeUrlRef: secret:file/runtime-database-url\n  migrationUrlRef: secret:file/migration-database-url\n",
            "",
        )
        .replace("idempotency:\n  responseRetentionSeconds: 86400\n", "");
    assert!(!text.contains("database:"), "{text}");
    std::fs::write(&runtime, text).unwrap();
    runtime
}

#[test]
fn a_runtime_without_a_database_has_nothing_to_provision_and_says_so() {
    let directory = scratch();
    let runtime = write_read_only_runtime(directory.path());
    // Neither the printed script nor a connection has anything to do.
    let output = ctl(&["provision", "--runtime-config", &runtime, "--print-sql"]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("nothing to provision"), "{stdout}");
    assert!(stdout.contains("no database"), "{stdout}");
    assert!(!stdout.contains("CREATE ROLE"), "{stdout}");

    let output = ctl(&[
        "--format",
        "json",
        "provision",
        "--runtime-config",
        &runtime,
        "--admin-url-env",
        "ADAPTERCTL_TEST_UNSET_ADMIN_URL",
    ]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["status"], "complete", "{report}");
    assert_eq!(report["command"], "provision");
    assert_eq!(report["product"], "adapter");
    assert_eq!(report["executed"], false);
    assert_eq!(report["statements"], serde_json::json!([]));
    assert!(report.get("database").is_none(), "{report}");
}

#[test]
fn print_sql_writes_the_script_and_no_password() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let output = ctl(&["provision", "--runtime-config", &runtime, "--print-sql"]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    for name in ["adapter_migration", "adapter_runtime", "adapter"] {
        assert!(stdout.contains(name), "the script names {name}: {stdout}");
    }
    assert!(stdout.contains("CREATE ROLE"), "{stdout}");
    assert!(stdout.contains("\\password"), "{stdout}");
    for secret in [MIGRATION_PASSWORD, RUNTIME_PASSWORD] {
        assert!(!stdout.contains(secret), "the script holds no password");
    }
}

#[test]
fn print_sql_as_json_reports_nothing_executed() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let output = ctl(&[
        "--format",
        "json",
        "provision",
        "--runtime-config",
        &runtime,
        "--print-sql",
    ]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        report["posture"],
        serde_json::json!({"value": "production", "source": "default"})
    );
    assert_eq!(report["command"], "provision");
    assert_eq!(report["product"], "adapter");
    assert_eq!(report["executed"], false);
    assert_eq!(report["status"], "complete");
    assert_eq!(report["database"], "adapter");
    for statement in report["statements"].as_array().unwrap() {
        assert_eq!(statement["outcome"], "not-run", "{statement}");
    }
    for secret in [MIGRATION_PASSWORD, RUNTIME_PASSWORD] {
        assert!(!stdout.contains(secret), "the report holds no password");
    }
}

#[test]
fn a_runtime_file_the_loader_refuses_is_reported_without_connecting() {
    let directory = scratch();
    let runtime = directory.path().join("runtime.yaml");
    std::fs::write(&runtime, "kind: AdapterRuntimeConfig\n").unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600)).unwrap();
    let output = ctl(&[
        "provision",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--print-sql",
    ]);
    assert_ne!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
}

#[test]
fn a_missing_database_secret_is_refused_at_its_member() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    std::fs::remove_file(directory.path().join("secrets/runtime-database-url")).unwrap();
    let output = ctl(&[
        "--format",
        "json",
        "provision",
        "--runtime-config",
        &runtime,
        "--print-sql",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(
        diagnostic["code"], "platform.provision.secret-unavailable",
        "{diagnostic}"
    );
    assert_eq!(
        diagnostic["path"], "/database/runtimeUrlRef",
        "{diagnostic}"
    );
}

#[test]
fn a_ca_bundle_without_a_certificate_is_refused_in_print_mode() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let bundle = directory.path().join("secrets/database-ca.pem");
    std::fs::write(&bundle, "a bundle that holds no certificate\n").unwrap();
    std::fs::set_permissions(&bundle, std::fs::Permissions::from_mode(0o644)).unwrap();
    let document = std::fs::read_to_string(&runtime).unwrap();
    let with_ca = document.replace(
        "  migrationUrlRef: secret:file/migration-database-url\n",
        "  migrationUrlRef: secret:file/migration-database-url\n  caBundleRef: secret:file/database-ca.pem\n",
    );
    assert_ne!(document, with_ca, "the runtime file names the CA bundle");
    std::fs::write(&runtime, with_ca).unwrap();
    let output = ctl(&[
        "--format",
        "json",
        "provision",
        "--runtime-config",
        &runtime,
        "--print-sql",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(
        diagnostic["code"], "platform.provision.ca-bundle-no-certificate",
        "{diagnostic}"
    );
    assert_eq!(diagnostic["path"], "/database/caBundleRef", "{diagnostic}");
}

#[test]
fn both_administrator_flags_are_refused() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    for arguments in [
        vec![
            "provision",
            "--runtime-config",
            &runtime,
            "--admin-url-file",
            "/nonexistent/admin-url",
            "--admin-url-env",
            "ADAPTER_ADMIN_URL",
        ],
        vec![
            "provision",
            "--runtime-config",
            &runtime,
            "--print-sql",
            "--admin-url-env",
            "ADAPTER_ADMIN_URL",
        ],
        vec!["provision", "--runtime-config", &runtime],
    ] {
        let output = ctl(&arguments);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty(), "{arguments:?}");
    }
}

#[test]
fn provision_refuses_invalid_and_conflicting_posture_declarations() {
    for (flag, environment, code) in [
        ("staging", None, "platform.posture.invalid-value"),
        (
            "production",
            Some("development"),
            "platform.posture.conflict",
        ),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_adapterctl"));
        command.env_remove("REGISTRY_STACK_POSTURE");
        if let Some(environment) = environment {
            command.env("REGISTRY_STACK_POSTURE", environment);
        }
        let output = command
            .args([
                "--format",
                "json",
                "provision",
                "--runtime-config",
                "/nonexistent/runtime.yaml",
                "--print-sql",
                "--posture",
                flag,
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["diagnostics"][0]["code"], code, "{report}");
    }
}

#[test]
fn provision_print_applies_the_declared_posture_to_the_runtime() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let contents = std::fs::read_to_string(&runtime).unwrap().replace(
        "database:\n",
        "database:\n  transport: private-network-plaintext\n",
    );
    std::fs::write(&runtime, contents).unwrap();

    let arguments = [
        "provision",
        "--runtime-config",
        runtime.as_str(),
        "--print-sql",
        "--posture",
    ];
    let production = ctl(&[arguments.as_slice(), &["production"]].concat());
    assert_eq!(production.status.code(), Some(1));
    assert!(production.stdout.is_empty());
    let refusal = String::from_utf8(production.stderr).unwrap();
    assert!(
        refusal.contains("platform.posture.database-private-plaintext"),
        "{refusal}"
    );
    assert!(refusal.contains("/database/transport"), "{refusal}");

    let development = ctl(&[arguments.as_slice(), &["development"]].concat());
    assert_eq!(
        development.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&development.stderr)
    );
    assert!(String::from_utf8(development.stdout)
        .unwrap()
        .contains("CREATE ROLE"));
}

/// Copy the minimal fixture project into `directory`; `read_only` drops its
/// write binding so the project serves reads only.
fn minimal_project(directory: &Path, read_only: bool) -> String {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal");
    let target = directory.join("project");
    std::fs::create_dir(&target).unwrap();
    for file in ["project.yaml", "profile.yaml", "pack.yaml"] {
        std::fs::copy(source.join(file), target.join(file)).unwrap();
    }
    if read_only {
        let path = target.join("project.yaml");
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace(
                "  - routeTemplate: create-case\n    routeId: createCase\n    parameters:\n      record-type: case\n",
                "",
            )
            .replace(
                "  - id: create-case\n    operation: cases-create\n    recordType: case\n    route: createCase\n    maximumUpstreamCalls: 5\n",
                "",
            )
            .replace("      - cases-create\n", "");
        assert!(!text.contains("cases-create"), "{text}");
        std::fs::write(&path, text).unwrap();
    }
    target.display().to_string()
}

fn payments_config(directory: &Path) -> String {
    let path = directory.join("payments.yaml");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/examples/payment-collections/payments.example.yaml"),
        &path,
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path.display().to_string()
}

/// Given the project it serves, `provision` applies the rule `adapter serve`
/// applies: a project that serves only reads leaves a declared `database`
/// block unused, so there is nothing to provision, while a write or a
/// payment host provisions it.
#[test]
fn provision_with_a_read_only_project_leaves_a_declared_database_unprovisioned() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let read_only = minimal_project(directory.path(), true);
    let output = ctl(&[
        "provision",
        "--runtime-config",
        &runtime,
        "--project",
        &read_only,
        "--print-sql",
    ]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("nothing to provision"), "{stdout}");
    assert!(stdout.contains("--payments-config"), "{stdout}");
    assert!(!stdout.contains("CREATE ROLE"), "{stdout}");

    let payments = payments_config(directory.path());
    let output = ctl(&[
        "provision",
        "--runtime-config",
        &runtime,
        "--project",
        &read_only,
        "--payments-config",
        &payments,
        "--posture",
        "development",
        "--print-sql",
    ]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("CREATE ROLE"),
        "a payment host provisions: {stdout}"
    );

    let other = scratch();
    let writes = minimal_project(other.path(), false);
    let output = ctl(&[
        "provision",
        "--runtime-config",
        &runtime,
        "--project",
        &writes,
        "--print-sql",
    ]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("CREATE ROLE"),
        "a served write provisions: {stdout}"
    );
}

/// A project that serves a write, given with a runtime file that declares no
/// database, is refused with the refusal `adapter serve` gives.
#[test]
fn provision_refuses_a_served_write_without_a_database() {
    let directory = scratch();
    let runtime = write_read_only_runtime(directory.path());
    let writes = minimal_project(directory.path(), false);
    let output = ctl(&[
        "provision",
        "--runtime-config",
        &runtime,
        "--project",
        &writes,
        "--print-sql",
    ]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_ne!(output.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        format!("{stdout}{stderr}")
            .contains(registry_adapter_core::DatabaseRequired::ServedWrite.message()),
        "{stdout}{stderr}"
    );
}
