// SPDX-License-Identifier: Apache-2.0

//! `bregctl provision` without a database: print mode reads the runtime file
//! and writes the script without connecting or printing a password, and the
//! administrator flags refuse the combinations the shared command refuses.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output};

const MIGRATION_PASSWORD: &str = "migration-password-for-print-mode";
const RUNTIME_PASSWORD: &str = "runtime-password-for-print-mode";

/// The runtime file states `accessTokenType: JWT`, an explicit production
/// setting, so `provision` reports it on stderr and nothing else.
fn assert_only_the_jwt_notice(stderr: &str) {
    assert_eq!(
        stderr,
        "Explicit production setting platform.posture.jwt-access-token at /authentication/oidc/issuers/primary/accessTokenType. This setting admits access tokens typed JWT. ID tokens stay refused.\n"
    );
}

/// A runtime file whose secret files name a migration and a runtime login on
/// one server that does not exist, so a connection attempt could only fail.
fn write_runtime(directory: &Path) -> String {
    let secrets = directory.join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (name, value) in [
        (
            "migration-database-url",
            format!("postgresql://breg_migration:{MIGRATION_PASSWORD}@db.invalid:5432/registry"),
        ),
        (
            "runtime-database-url",
            format!("postgresql://breg_runtime:{RUNTIME_PASSWORD}@db.invalid:5432/registry"),
        ),
        (
            "audit-key",
            "synthetic-audit-key-of-at-least-32-bytes".to_owned(),
        ),
        (
            "cursor-key",
            "synthetic-cursor-key-of-at-least-32-bytes".to_owned(),
        ),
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
apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: 127.0.0.1:0
  tlsTermination: loopback-plaintext
identity:
  environment: test
  instanceId: provision-cli-test
  databaseId: provision-cli-test-db

secretProviders:
  file:
    root: {secrets}
database:
  runtimeUrlRef: secret:file/runtime-database-url
  migrationUrlRef: secret:file/migration-database-url
  pool:
    maximumConnections: 4
  roles:
    migration: breg_migration
    runtime: breg_runtime
package:
  root: {package}
authentication:
  oidc:
    issuers:
      primary:
        issuer: https://issuer.example.test
        audience: urn:breg:provision-cli-test
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: \" \"
        allowedClients: [directory-client]
        maximumTokenLifetimeSeconds: 3600
        leewayMilliseconds: 60000
  authorityClaims:
    principal: registry_principal
    purpose: registry_purpose
audit:
  hashKeyRef: secret:file/audit-key
  path: {audit}
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
",
            package = directory.join("package").display(),
            secrets = secrets.display(),
            audit = directory.join("audit.jsonl").display(),
        ),
    )
    .unwrap();
    runtime.display().to_string()
}

fn ctl(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .args(arguments)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap()
}

fn scratch() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

#[test]
fn print_sql_writes_the_script_and_no_password() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let output = ctl(&["provision", "--runtime-config", &runtime, "--print-sql"]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stdout}{stderr}");
    assert_only_the_jwt_notice(&stderr);
    for name in [
        "breg_migration",
        "breg_runtime",
        "registry",
        "registry_internal",
        "registry_data",
        "registry_source",
        "registry_derived",
        "registry_context",
        "btree_gist",
    ] {
        assert!(stdout.contains(name), "the script names {name}: {stdout}");
    }
    assert!(stdout.contains("CREATE ROLE"), "{stdout}");
    assert!(stdout.contains("\\password"), "{stdout}");
    assert!(
        !stdout.contains("postgis"),
        "no package, so no PostGIS step: {stdout}"
    );
    for secret in [MIGRATION_PASSWORD, RUNTIME_PASSWORD] {
        assert!(!stdout.contains(secret), "the script holds no password");
    }
}

#[test]
fn print_sql_succeeds_before_the_package_root_exists() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    assert!(!directory.path().join("package").exists());
    let output = ctl(&["provision", "--runtime-config", &runtime, "--print-sql"]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stdout}{stderr}");
    assert_only_the_jwt_notice(&stderr);
    assert!(stdout.contains("CREATE ROLE"), "{stdout}");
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
    assert_eq!(report["product"], "breg");
    assert_eq!(report["executed"], false);
    assert_eq!(report["status"], "complete");
    assert_eq!(report["database"], "registry");
    assert_eq!(report["migrationRole"], "breg_migration");
    assert_eq!(report["runtimeRole"], "breg_runtime");
    for statement in report["statements"].as_array().unwrap() {
        assert_eq!(statement["outcome"], "not-run", "{statement}");
    }
    for secret in [MIGRATION_PASSWORD, RUNTIME_PASSWORD] {
        assert!(!stdout.contains(secret), "the report holds no password");
    }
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
            "BREG_ADMIN_URL",
        ],
        vec![
            "provision",
            "--runtime-config",
            &runtime,
            "--print-sql",
            "--admin-url-env",
            "BREG_ADMIN_URL",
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
fn a_package_that_is_not_a_package_is_refused_before_any_connection() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let missing = directory.path().join("no-such-package");
    let output = ctl(&[
        "--format",
        "json",
        "provision",
        "--runtime-config",
        &runtime,
        "--print-sql",
        "--package",
        missing.to_str().unwrap(),
    ]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["ok"], false, "{stdout}");
    assert_eq!(report["executed"], false, "{stdout}");
}

/// Runs `provision --print-sql --format json`, asserts the runtime file was
/// refused with exit 1 and no password anywhere in the output, and returns the
/// first diagnostic's code and path. The loader makes the checks `apply`
/// makes before it resolves the URLs itself, so these are the runtime file's
/// own codes.
fn loader_refusal(runtime: &str) -> (String, String) {
    let output = ctl(&[
        "--format",
        "json",
        "provision",
        "--runtime-config",
        runtime,
        "--print-sql",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(1), "{stdout}{stderr}");
    for secret in [MIGRATION_PASSWORD, RUNTIME_PASSWORD] {
        assert!(
            !stdout.contains(secret) && !stderr.contains(secret),
            "a refusal prints no password"
        );
    }
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["ok"], false, "{stdout}");
    assert_eq!(report["executed"], false, "{stdout}");
    let diagnostic = &report["diagnostics"][0];
    (
        diagnostic["code"].as_str().unwrap().to_owned(),
        diagnostic["path"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn a_missing_runtime_url_secret_is_refused() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    std::fs::remove_file(directory.path().join("secrets/runtime-database-url")).unwrap();
    assert_eq!(
        loader_refusal(&runtime),
        (
            "platform.provision.secret-unavailable".to_owned(),
            "/database/runtimeUrlRef".to_owned()
        )
    );
}

#[test]
fn a_runtime_url_that_is_not_utf8_is_refused() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let secret = directory.path().join("secrets/runtime-database-url");
    std::fs::write(&secret, [0xff, 0xfe, 0xfd]).unwrap();
    assert_eq!(
        loader_refusal(&runtime),
        (
            "platform.provision.secret-value-invalid".to_owned(),
            "/database/runtimeUrlRef".to_owned()
        )
    );
}

#[test]
fn a_url_user_that_differs_from_the_runtime_role_is_refused() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let secret = directory.path().join("secrets/runtime-database-url");
    std::fs::write(
        &secret,
        format!("postgresql://someone_else:{RUNTIME_PASSWORD}@db.invalid:5432/registry"),
    )
    .unwrap();
    let (code, path) = loader_refusal(&runtime);
    assert_eq!(code, "breg.runtime.invalid-database");
    assert_eq!(path, "/database");
}

#[test]
fn a_ca_bundle_without_a_certificate_is_refused_in_print_mode() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let bundle = directory.path().join("secrets/database-ca.pem");
    std::fs::write(&bundle, "a bundle that holds no certificate\n").unwrap();
    std::fs::set_permissions(&bundle, std::fs::Permissions::from_mode(0o644)).unwrap();
    let text = std::fs::read_to_string(&runtime).unwrap();
    let with_ca = text.replace(
        "  pool:\n",
        "  caBundleRef: secret:file/database-ca.pem\n  pool:\n",
    );
    assert_ne!(text, with_ca, "the runtime file gains the CA reference");
    std::fs::write(&runtime, with_ca).unwrap();
    assert_eq!(
        loader_refusal(&runtime),
        (
            "platform.provision.ca-bundle-no-certificate".to_owned(),
            "/database/caBundleRef".to_owned()
        )
    );
}

#[test]
fn a_missing_ca_bundle_is_refused() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let text = std::fs::read_to_string(&runtime).unwrap();
    let with_ca = text.replace(
        "  pool:\n",
        "  caBundleRef: secret:file/no-such-ca.pem\n  pool:\n",
    );
    assert_ne!(text, with_ca, "the runtime file gains the CA reference");
    std::fs::write(&runtime, with_ca).unwrap();
    assert_eq!(
        loader_refusal(&runtime),
        (
            "platform.provision.secret-unavailable".to_owned(),
            "/database/caBundleRef".to_owned()
        )
    );
}

#[test]
fn print_sql_with_generated_audit_custody_requires_development() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let source = std::fs::read_to_string(&runtime).unwrap();
    let edited = source.replace(
        "audit:\n",
        "audit:\n  hashKeyCustody: development-generated\n",
    );
    assert_ne!(source, edited);
    std::fs::write(&runtime, edited).unwrap();
    let args = ["provision", "--runtime-config", &runtime, "--print-sql"];
    let refused = ctl(&args);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("platform.posture.generated-audit-key")
    );
    let mut args = args.to_vec();
    args.extend(["--posture", "development"]);
    let accepted = ctl(&args);
    assert!(accepted.status.success(), "{accepted:?}");
}

#[test]
fn print_sql_reports_all_production_posture_refusals() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let source = std::fs::read_to_string(&runtime).unwrap();
    let source = source.replace(
        "audit:
",
        "audit:
  hashKeyCustody: development-generated
",
    );
    let key = directory.path().join("secrets/dek");
    std::fs::write(&key, [42_u8; 32]).unwrap();
    std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        &runtime,
        format!(
            "{source}
fieldEncryption:
  provider:
    type: local-file
    dekRef: secret:file/dek
"
        ),
    )
    .unwrap();
    let output = ctl(&[
        "--format",
        "json",
        "provision",
        "--runtime-config",
        &runtime,
        "--print-sql",
        "--posture",
        "production",
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["statements"], serde_json::json!([]));
    let diagnostics = report["diagnostics"].as_array().unwrap();
    for (code, pointer) in [
        (
            "platform.posture.generated-audit-key",
            "/audit/hashKeyCustody",
        ),
        (
            "breg.posture.local-key-custody",
            "/fieldEncryption/provider",
        ),
    ] {
        assert!(
            diagnostics
                .iter()
                .any(|item| item["code"] == code && item["path"] == pointer),
            "{report}"
        );
    }
    assert_eq!(
        report["posture"],
        serde_json::json!({"value": "production", "source": "flag"})
    );
}

#[test]
fn print_sql_refuses_the_retired_database_plaintext_key_without_package_root() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    assert!(
        !directory.path().join("package").exists(),
        "fixture must omit package.root"
    );

    let runtime_path = Path::new(&runtime);
    let expected_line =
        registry_platform_provision::test_support::assert_print_sql_refuses_retired_database_plaintext_key(
            runtime_path,
            &[MIGRATION_PASSWORD, RUNTIME_PASSWORD],
            || {
                ctl(&[
                    "--format",
                    "json",
                    "provision",
                    "--runtime-config",
                    &runtime,
                    "--print-sql",
                ])
            },
        );

    let canary = registry_platform_provision::test_support::RETIRED_DATABASE_PLAINTEXT_CANARY;
    let Err(error) = registry_breg::runtime_config::load_runtime_config_without_package_root(
        runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    ) else {
        panic!("loader without package root must refuse the retired key");
    };
    let rendered = format!(
        "{error:?} {error} {}",
        error.render_human(Some(runtime_path))
    );
    for forbidden in [canary, MIGRATION_PASSWORD, RUNTIME_PASSWORD] {
        assert!(
            !rendered.contains(forbidden),
            "loader refusal leaked a configured value"
        );
    }
    let loader_diagnostics = error.diagnostics(Some(runtime_path));
    let loader_finding = loader_diagnostics
        .iter()
        .find(|finding| finding.path == "/database/testOnlyPlaintext")
        .expect("loader diagnostic at /database/testOnlyPlaintext");
    assert_eq!(loader_finding.code, "config.removed-key");
    assert!(
        loader_finding.source.as_ref().is_some_and(|source| {
            source.file == runtime && source.line == Some(expected_line) && source.column == Some(3)
        }),
        "loader diagnostic source mismatch"
    );
    assert!(
        loader_finding.message == "`testOnlyPlaintext` is no longer accepted"
            && loader_finding
                .suggested_action
                .contains("database.transport")
            && !loader_finding.message.contains(canary)
            && !loader_finding.suggested_action.contains(canary),
        "loader diagnostic text mismatch"
    );
}
