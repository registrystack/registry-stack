// SPDX-License-Identifier: Apache-2.0

//! `adapterctl job provision` without a database: print mode reads the runtime
//! file and writes the script without connecting or printing a password, and
//! the administrator flags refuse the combinations the shared command
//! refuses.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output};

const MIGRATION_PASSWORD: &str = "migration-password-for-print-mode";
const RUNTIME_PASSWORD: &str = "runtime-password-for-print-mode";

/// Print mode has valid credentials for a deliberately unreachable host.
fn write_runtime(directory: &Path) -> String {
    let secrets = directory.join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (name, value) in [
        (
            "migration-url",
            format!("postgresql://adapter_job_migration:{MIGRATION_PASSWORD}@db.invalid:5432/adapter_job"),
        ),
        (
            "runtime-url",
            format!("postgresql://adapter_job_runtime:{RUNTIME_PASSWORD}@db.invalid:5432/adapter_job"),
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
apiVersion: id.registrystack.org/formats/adapter/job-runtime/v1alpha1
kind: AdapterJobRuntimeConfig
id: adapter-job-provision-test
endpoints: []
secretProviders:
  file:
    root: {secrets}
store:
  runtimeUrlRef: secret:file/runtime-url
  migrationUrlRef: secret:file/migration-url
",
            secrets = secrets.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600)).unwrap();
    runtime.display().to_string()
}

fn job(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_adapterctl"))
        .args(arguments)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap()
}

fn scratch() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

#[test]
fn print_sql_accepts_relative_paths_and_rejects_literal_dot_segments() {
    let directory = scratch();
    write_runtime(directory.path());
    for (path, expected) in [
        ("runtime.yaml", 0),
        ("./runtime.yaml", 1),
        ("sub/../runtime.yaml", 1),
        ("sub/./runtime.yaml", 1),
    ] {
        std::fs::create_dir_all(directory.path().join("sub")).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_adapterctl"))
            .current_dir(directory.path())
            .args(["job", "provision", "--runtime-config", path, "--print-sql"])
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{path}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if expected != 0 {
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("platform.runtime-config.path")
            );
        }
    }
}

#[test]
fn print_sql_refuses_an_unsafe_store_secret_at_its_member() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let path = directory.path().join("secrets/migration-url");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let output = job(&[
        "--format",
        "json",
        "job",
        "provision",
        "--runtime-config",
        &runtime,
        "--print-sql",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("/store/migrationUrlRef"), "{report}");
    let report: serde_json::Value = serde_json::from_str(&report).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "platform.provision.secret-file-unsafe");
    assert_eq!(diagnostic["source"]["file"], runtime);
    assert!(
        diagnostic["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("mode 0400"),
        "{report}"
    );
    let rendered = report.to_string();
    assert!(
        !rendered.contains(MIGRATION_PASSWORD) && !rendered.contains("secret:file/migration-url")
    );
}

#[test]
fn print_sql_writes_the_script_and_no_password() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let output = job(&[
        "job",
        "provision",
        "--runtime-config",
        &runtime,
        "--print-sql",
    ]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    for name in [
        "adapter_job_migration",
        "adapter_job_runtime",
        "adapter_job",
    ] {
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
    let output = job(&[
        "--format",
        "json",
        "job",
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
    assert_eq!(report["product"], "adapter-job");
    assert_eq!(report["executed"], false);
    assert_eq!(report["status"], "complete");
    assert_eq!(report["database"], "adapter_job");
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
    std::fs::write(&runtime, "kind: AdapterJobRuntimeConfig\n").unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600)).unwrap();
    let output = job(&[
        "job",
        "provision",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--print-sql",
    ]);
    assert_ne!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
}

#[test]
fn both_administrator_flags_are_refused() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    for arguments in [
        vec![
            "job",
            "provision",
            "--runtime-config",
            &runtime,
            "--admin-url-file",
            "/nonexistent/admin-url",
            "--admin-url-env",
            "ADAPTER_ADMIN_URL",
        ],
        vec![
            "job",
            "provision",
            "--runtime-config",
            &runtime,
            "--print-sql",
            "--admin-url-env",
            "ADAPTER_ADMIN_URL",
        ],
        vec!["job", "provision", "--runtime-config", &runtime],
    ] {
        let output = job(&arguments);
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
                "job",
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
        "store:\n",
        "store:\n  transport: private-network-plaintext\n",
    );
    std::fs::write(&runtime, contents).unwrap();

    let arguments = [
        "job",
        "provision",
        "--runtime-config",
        runtime.as_str(),
        "--print-sql",
        "--posture",
    ];
    let production = job(&[arguments.as_slice(), &["production"]].concat());
    assert_eq!(production.status.code(), Some(1));
    assert!(production.stdout.is_empty());
    let refusal = String::from_utf8(production.stderr).unwrap();
    assert!(
        refusal.contains("platform.posture.database-private-plaintext"),
        "{refusal}"
    );
    assert!(refusal.contains("/store/transport"), "{refusal}");

    let development = job(&[arguments.as_slice(), &["development"]].concat());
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

#[test]
fn provision_requires_a_store_and_an_explicit_migration_reference() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let contents = std::fs::read_to_string(&runtime).unwrap();
    let missing_migration = contents.replace("  migrationUrlRef: secret:file/migration-url\n", "");
    let missing_store = contents.split_once("store:\n").unwrap().0;
    for (document, pointer) in [
        (&*missing_migration, "/store/migrationUrlRef"),
        (missing_store, "/store"),
    ] {
        std::fs::write(&runtime, document).unwrap();
        let output = job(&[
            "--format",
            "json",
            "job",
            "provision",
            "--runtime-config",
            &runtime,
            "--print-sql",
        ]);
        assert_eq!(output.status.code(), Some(1));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["diagnostics"][0]["path"], pointer, "{report}");
    }
}

#[test]
fn post_load_refusals_name_the_job_store() {
    for (case, code, status, exit, path, field) in [
        (
            "target",
            "target-invalid",
            "usage-error",
            2,
            "",
            "store.migrationUrlRef",
        ),
        (
            "plan",
            "target-invalid",
            "usage-error",
            2,
            "",
            "store.migrationUrlRef",
        ),
        (
            "password",
            "target-invalid",
            "usage-error",
            2,
            "",
            "store.runtimeUrlRef",
        ),
        (
            "ca",
            "ca-bundle-no-certificate",
            "domain-refusal",
            1,
            "/store/caBundleRef",
            "store.caBundleRef",
        ),
        (
            "private",
            "transport-unsupported",
            "domain-refusal",
            1,
            "/store/transport",
            "",
        ),
        (
            "sslmode",
            "admin-url-invalid",
            "usage-error",
            2,
            "",
            "store.transport",
        ),
    ] {
        let directory = scratch();
        let runtime = write_runtime(directory.path());
        let admin = directory.path().join("admin-url");
        const ADMIN_PASSWORD: &str = "admin-password-for-store-diagnostics";
        std::fs::write(
            &admin,
            format!("postgresql://admin:{ADMIN_PASSWORD}@127.0.0.1:5432/postgres?sslmode=require"),
        )
        .unwrap();
        std::fs::set_permissions(&admin, std::fs::Permissions::from_mode(0o600)).unwrap();
        let extra = match case {
            "target" | "plan" | "password" => {
                let url = match case {
                    "target" => format!("invalid-{MIGRATION_PASSWORD}"),
                    "plan" => format!("postgresql://pg_reserved:{MIGRATION_PASSWORD}@db.invalid:5432/adapter_job"),
                    _ => format!("postgresql://adapter_job_runtime:{MIGRATION_PASSWORD}@db.invalid:5432/adapter_job"),
                };
                std::fs::write(directory.path().join("secrets/migration-url"), url).unwrap();
                ""
            }
            "ca" => {
                let ca = directory.path().join("secrets/ca");
                std::fs::write(&ca, "invalid-ca-canary").unwrap();
                std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o600)).unwrap();
                "  caBundleRef: secret:file/ca\n"
            }
            "private" => "  transport: private-network-plaintext\n",
            _ => "  transport: loopback-plaintext\n",
        };
        if !extra.is_empty() {
            let contents = std::fs::read_to_string(&runtime).unwrap();
            std::fs::write(&runtime, format!("{contents}{extra}")).unwrap();
        }
        let output = job(&[
            "--format",
            "json",
            "job",
            "provision",
            "--runtime-config",
            &runtime,
            "--posture",
            "development",
            "--admin-url-file",
            admin.to_str().unwrap(),
        ]);
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        for value in [
            MIGRATION_PASSWORD,
            RUNTIME_PASSWORD,
            ADMIN_PASSWORD,
            "invalid-ca-canary",
        ] {
            assert!(
                !stdout.contains(value) && !stderr.contains(value),
                "{case}: leaked a value"
            );
        }
        assert_eq!(output.status.code(), Some(exit), "{case}: {stdout}{stderr}");
        let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(report["status"], status, "{case}: {report}");
        assert_eq!(report["executed"], false, "{case}: {report}");
        assert_eq!(
            diagnostic["code"],
            format!("platform.provision.{code}"),
            "{case}"
        );
        assert_eq!(diagnostic["path"], path, "{case}");
        assert!(
            diagnostic.to_string().contains(field),
            "{case}: {diagnostic}"
        );
        assert!(
            !diagnostic.to_string().contains("database."),
            "{case}: {diagnostic}"
        );
    }
}

#[test]
fn print_sql_refuses_the_retired_store_plaintext_key() {
    let directory = scratch();
    let runtime = write_runtime(directory.path());
    let base = std::fs::read_to_string(&runtime).unwrap();

    let without_store = base.split_once("store:\n").unwrap().0;
    std::fs::write(
        &runtime,
        format!("{without_store}database:\n  testOnlyPlaintext: true\n"),
    )
    .unwrap();
    let output = job(&[
        "--format",
        "json",
        "job",
        "provision",
        "--runtime-config",
        &runtime,
        "--print-sql",
    ]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected refusal on /database"
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics array");
    assert!(
        report["executed"] == false
            && diagnostics
                .iter()
                .any(|item| item["code"] == "config.unknown-key" && item["path"] == "/database")
            && diagnostics.iter().all(|item| {
                item["code"] != "config.removed-key"
                    && !item["suggestedAction"]
                        .as_str()
                        .unwrap_or_default()
                        .contains("database.transport")
            }),
        "job provision must reject /database as unknown without mislabeling a removed key"
    );

    let canary = "SYNTHETIC_JOB_PROVISION_CANARY";
    let forbidden = [canary, MIGRATION_PASSWORD, RUNTIME_PASSWORD];
    for (label, transport, scalar) in [
        (
            "loopback/canary",
            "  transport: loopback-plaintext\n",
            canary,
        ),
        ("omitted/true", "", "true"),
    ] {
        let text = format!("{base}{transport}  testOnlyPlaintext: {scalar}\n");
        let expected_line = text.lines().count();
        std::fs::write(&runtime, text).unwrap();

        for (json, args) in [
            (
                true,
                &[
                    "--format",
                    "json",
                    "job",
                    "provision",
                    "--runtime-config",
                    runtime.as_str(),
                    "--print-sql",
                ][..],
            ),
            (
                false,
                &[
                    "job",
                    "provision",
                    "--runtime-config",
                    runtime.as_str(),
                    "--print-sql",
                ][..],
            ),
        ] {
            let output = job(args);
            let stdout = String::from_utf8(output.stdout).unwrap();
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(1), "{label}: expected exit 1");
            assert!(
                forbidden
                    .iter()
                    .all(|value| !stdout.contains(value) && !stderr.contains(value)),
                "{label}: provision refusal leaked a sensitive value"
            );
            if json {
                let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
                assert_eq!(report["executed"], false, "{label}: must not execute");
                let finding = report["diagnostics"]
                    .as_array()
                    .expect("diagnostics array")
                    .iter()
                    .find(|item| item["path"] == "/store/testOnlyPlaintext")
                    .unwrap_or_else(|| panic!("{label}: missing /store/testOnlyPlaintext"));
                let message = finding["message"].as_str().expect("diagnostic message");
                let action = finding["suggestedAction"]
                    .as_str()
                    .expect("diagnostic suggestedAction");
                assert!(
                    finding["code"] == "config.removed-key"
                        && finding["source"]["file"] == runtime
                        && finding["source"]["line"] == serde_json::json!(expected_line)
                        && finding["source"]["column"] == serde_json::json!(3)
                        && action.contains("store.transport"),
                    "{label}: unexpected JSON removed-key diagnostic"
                );
                assert!(
                    [canary, "database."].iter().all(|disallowed| {
                        !message.contains(disallowed) && !action.contains(disallowed)
                    }),
                    "{label}: JSON diagnostic leaked canary or mislabeled database path"
                );
            } else {
                assert!(stdout.is_empty(), "{label}: expected empty stdout");
                assert!(
                    !stderr.contains("database."),
                    "{label}: text refusal mislabeled database path"
                );
                let position = format!("{runtime}:{expected_line}:3");
                for expected in [
                    "config.removed-key",
                    "/store/testOnlyPlaintext",
                    "store.transport",
                    position.as_str(),
                ] {
                    assert!(
                        stderr.contains(expected),
                        "{label}: text refusal missing {expected}"
                    );
                }
            }
        }
    }
}
