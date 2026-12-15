// SPDX-License-Identifier: Apache-2.0

use std::path::Path;
use std::process::{Command, Output};

fn config(directory: &Path, store: &str) -> std::path::PathBuf {
    let path = directory.join("store-provision.yaml");
    std::fs::write(
        &path,
        format!(
            "\
apiVersion: id.registrystack.org/formats/evidence/store-provision/v1alpha1
kind: EvidenceStoreProvisionConfig
store: {store}
database:
  migrationUrlRef: secret:env/EVIDENCE_TEST_STORE_MIGRATION
  runtimeUrlRef: secret:env/EVIDENCE_TEST_STORE_RUNTIME
secretProviders:
  environment: {{}}
"
        ),
    )
    .expect("write operator configuration");
    path
}

fn evidencectl() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_evidencectl"));
    command
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("EVIDENCE_TEST_STORE_MIGRATION")
        .env_remove("EVIDENCE_TEST_STORE_RUNTIME");
    command
}

fn check(path: &Path) -> Output {
    evidencectl()
        .args(["--format", "json", "check", "--store-provision-config"])
        .arg(path)
        .output()
        .expect("run offline check")
}

const SYNTHETIC_CREDENTIAL_CANARY: &str = "synthetic-canary";

fn plan_with_format(path: &Path, migration_role: &str, runtime_role: &str, json: bool) -> Output {
    let endpoint = |role: &str| {
        format!("postgresql://{role}:{SYNTHETIC_CREDENTIAL_CANARY}@db.example.test/store")
    };
    let mut command = evidencectl();
    if json {
        command.args(["--format", "json"]);
    }
    command
        .args(["provision", "--print-sql", "--runtime-config"])
        .arg(path)
        .env("EVIDENCE_TEST_STORE_MIGRATION", endpoint(migration_role))
        .env("EVIDENCE_TEST_STORE_RUNTIME", endpoint(runtime_role))
        .output()
        .expect("plan provisioning")
}

fn plan(path: &Path, migration_role: &str, runtime_role: &str) -> Output {
    plan_with_format(path, migration_role, runtime_role, false)
}

#[test]
fn both_store_documents_check_without_resolving_secrets() {
    let directory = tempfile::tempdir().expect("private test directory");
    for store in ["status", "oid4vci"] {
        let output = check(&config(directory.path(), store));
        assert!(
            output.status.success(),
            "{store} check: {:?}",
            output.status
        );
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("check report");
        assert_eq!(report["status"], "complete");
    }
}

#[test]
fn an_unknown_store_is_refused_offline() {
    let directory = tempfile::tempdir().expect("private test directory");
    let output = check(&config(directory.path(), "unrecognised"));
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("check report");
    assert_eq!(report["diagnostics"][0]["path"], "/store");
}

const RETIRED_PLAINTEXT_CANARY: &str = "SYNTHETIC_PLAINTEXT_CANARY";

const RETIRED_PLAINTEXT_CASES: &[(&str, &str, &str)] = &[
    ("omitted/false", "", "false"),
    ("omitted/true", "", "true"),
    ("omitted/canary", "", RETIRED_PLAINTEXT_CANARY),
    ("verified/false", "  transport: verified-tls\n", "false"),
    ("loopback/true", "  transport: loopback-plaintext\n", "true"),
    (
        "loopback/false",
        "  transport: loopback-plaintext\n",
        "false",
    ),
    (
        "verified/canary",
        "  transport: verified-tls\n",
        RETIRED_PLAINTEXT_CANARY,
    ),
];

fn config_with_retired_plaintext(
    directory: &Path,
    store: &str,
    transport: &str,
    scalar: &str,
) -> std::path::PathBuf {
    let path = config(directory, store);
    let document = std::fs::read_to_string(&path).expect("read test configuration");
    let members = format!("database:\n{transport}  testOnlyPlaintext: {scalar}\n");
    std::fs::write(&path, document.replace("database:\n", &members)).expect("write retired key");
    path
}

fn assert_retired_plaintext_refusal(output: &Output, label: &str, json: bool) {
    let out = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        [RETIRED_PLAINTEXT_CANARY, SYNTHETIC_CREDENTIAL_CANARY]
            .iter()
            .all(|canary| !out.contains(canary) && !err.contains(canary)),
        "{label}: canary leaked"
    );
    assert_eq!(output.status.code(), Some(1), "{label}");
    let guidance = if json {
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("JSON report");
        let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
        assert_eq!(diagnostics.len(), 1, "{label}");
        let diag = &diagnostics[0];
        assert_eq!(diag["code"], "config.removed-key", "{label}");
        assert_eq!(diag["path"], "/database/testOnlyPlaintext", "{label}");
        assert!(
            diag["source"]["file"]
                .as_str()
                .is_some_and(|file| !file.is_empty())
                && diag["source"]["line"].as_u64().is_some()
                && diag["source"]["column"].as_u64().is_some()
                && diag["message"].as_str() == Some("`testOnlyPlaintext` is no longer accepted"),
            "{label}: missing source location or message"
        );
        diag["suggestedAction"]
            .as_str()
            .expect("suggestedAction")
            .to_owned()
    } else {
        assert!(output.stdout.is_empty(), "{label}: expected empty stdout");
        let stderr = std::str::from_utf8(&output.stderr).expect("UTF-8 stderr");
        assert!(
            stderr.contains("config.removed-key") && stderr.contains("/database/testOnlyPlaintext"),
            "{label}: missing diagnostic identity in stderr"
        );
        stderr.to_owned()
    };
    assert!(
        guidance.contains("database.testOnlyPlaintext")
            && guidance.contains("database.transport")
            && guidance.contains("verified-tls")
            && !guidance.contains("private-network-plaintext")
            && !guidance.contains("--posture"),
        "{label}: unexpected replacement guidance"
    );
}

#[test]
fn offline_check_refuses_the_retired_database_plaintext_key() {
    let directory = tempfile::tempdir().expect("private test directory");
    for &(label, transport, scalar) in RETIRED_PLAINTEXT_CASES {
        let path = config_with_retired_plaintext(directory.path(), "status", transport, scalar);
        assert_retired_plaintext_refusal(&check(&path), label, true);
    }
    let path =
        config_with_retired_plaintext(directory.path(), "oid4vci", "", RETIRED_PLAINTEXT_CANARY);
    assert_retired_plaintext_refusal(&check(&path), "oid4vci: omitted/canary", true);
}

#[test]
fn provision_print_sql_refuses_the_retired_database_plaintext_key() {
    let directory = tempfile::tempdir().expect("private test directory");
    for &(label, transport, scalar) in RETIRED_PLAINTEXT_CASES {
        let path = config_with_retired_plaintext(directory.path(), "status", transport, scalar);
        assert_retired_plaintext_refusal(
            &plan_with_format(&path, "migration", "runtime", true),
            label,
            true,
        );
    }
    let path = config_with_retired_plaintext(
        directory.path(),
        "oid4vci",
        "  transport: verified-tls\n",
        RETIRED_PLAINTEXT_CANARY,
    );
    let label = "oid4vci: verified/canary";
    assert_retired_plaintext_refusal(
        &plan_with_format(&path, "migration", "runtime", true),
        label,
        true,
    );
    assert_retired_plaintext_refusal(&plan(&path, "migration", "runtime"), label, false);
}

#[test]
fn store_name_requires_a_string() {
    let directory = tempfile::tempdir().expect("private test directory");
    for store in ["true", "3", "2.5"] {
        let output = check(&config(directory.path(), store));
        assert_eq!(output.status.code(), Some(1));
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("check report");
        assert_eq!(report["diagnostics"][0]["path"], "/store");
        assert_eq!(report["diagnostics"][0]["code"], "config.expected-string");
    }
}

#[test]
fn provisioning_check_resolves_authored_text_only_when_requested() {
    let directory = tempfile::tempdir().expect("private test directory");
    let path = config(directory.path(), "status");
    let document = std::fs::read_to_string(&path).expect("read test configuration");
    std::fs::write(&path, document.replace(
        "database:\n",
        "database:\n  transport: \"${EVIDENCE_TEST_TRANSPORT:?synthetic-private-diagnostic}\"\n",
    )).expect("write a deferred transport setting");
    assert!(check(&path).status.success());

    let inspect = |transport: Option<&str>| {
        let mut command = evidencectl();
        command
            .args([
                "--format",
                "json",
                "check",
                "--environment",
                "--store-provision-config",
            ])
            .arg(&path)
            .env_remove("EVIDENCE_TEST_TRANSPORT");
        if let Some(transport) = transport {
            command.env("EVIDENCE_TEST_TRANSPORT", transport);
        }
        command.output().expect("run provisioning check")
    };
    assert!(inspect(Some("verified-tls")).status.success());
    let refused = inspect(None);
    assert_eq!(refused.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&refused.stdout).contains("synthetic-private-diagnostic"));
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).expect("check report");
    assert_eq!(report["diagnostics"][0]["code"], "config.substitution");
    assert_eq!(report["diagnostics"][0]["path"], "/database/transport");
}

#[test]
fn a_shared_url_reference_is_refused_without_resolving_it() {
    let directory = tempfile::tempdir().expect("private test directory");
    let path = config(directory.path(), "status");
    let document = std::fs::read_to_string(&path).expect("read test configuration");
    std::fs::write(
        &path,
        document.replace(
            "EVIDENCE_TEST_STORE_RUNTIME",
            "EVIDENCE_TEST_STORE_MIGRATION",
        ),
    )
    .expect("write shared reference");
    let output = check(&path);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("check report");
    assert_eq!(report["diagnostics"][0]["path"], "/database/runtimeUrlRef");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "evidence.store-provision.split-roles-required"
    );
}

#[test]
fn an_unset_url_secret_is_refused_at_its_member() {
    let directory = tempfile::tempdir().expect("private test directory");
    let output = evidencectl()
        .args([
            "--format",
            "json",
            "provision",
            "--print-sql",
            "--runtime-config",
        ])
        .arg(config(directory.path(), "status"))
        .env(
            "EVIDENCE_TEST_STORE_MIGRATION",
            "postgresql://migration:synthetic-canary@db.example.test/store",
        )
        .output()
        .expect("plan provisioning");
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "platform.provision.secret-unavailable"
    );
    assert_eq!(report["diagnostics"][0]["path"], "/database/runtimeUrlRef");
}

#[test]
fn a_ca_bundle_without_a_certificate_is_refused_in_print_mode() {
    let directory = tempfile::tempdir().expect("private test directory");
    let path = config(directory.path(), "status");
    let document = std::fs::read_to_string(&path).expect("read test configuration");
    std::fs::write(
        &path,
        document.replace(
            "database:\n",
            "database:\n  caBundleRef: secret:env/EVIDENCE_TEST_STORE_CA\n",
        ),
    )
    .expect("add the CA reference");
    let endpoint =
        |role: &str| format!("postgresql://{role}:synthetic-canary@db.example.test/store");
    let output = evidencectl()
        .args([
            "--format",
            "json",
            "provision",
            "--print-sql",
            "--runtime-config",
        ])
        .arg(&path)
        .env("EVIDENCE_TEST_STORE_MIGRATION", endpoint("migration"))
        .env("EVIDENCE_TEST_STORE_RUNTIME", endpoint("runtime"))
        .env(
            "EVIDENCE_TEST_STORE_CA",
            "a bundle that holds no certificate",
        )
        .output()
        .expect("plan provisioning");
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "platform.provision.ca-bundle-no-certificate"
    );
    assert_eq!(report["diagnostics"][0]["path"], "/database/caBundleRef");
}

#[test]
fn provisioning_plans_split_roles_and_leaves_migration_separate() {
    let directory = tempfile::tempdir().expect("private test directory");
    for store in ["status", "oid4vci"] {
        let output = plan(&config(directory.path(), store), "migration", "runtime");
        assert!(output.status.success(), "{store} plan: {:?}", output.status);
        let sql = std::str::from_utf8(&output.stdout).expect("SQL text");
        assert!(sql.contains("CREATE ROLE \"migration\""));
        assert!(sql.contains("CREATE ROLE \"runtime\""));
        assert!(sql.contains("GRANT CREATE ON DATABASE \"store\" TO \"migration\""));
        assert!(!sql.contains("CREATE TABLE"));
        assert!(!sql.contains("synthetic-canary"));
        assert!(!sql.contains("SCRAM-SHA-256"));
    }
}

#[test]
fn a_shared_login_is_refused_even_when_one_url_encodes_it() {
    let directory = tempfile::tempdir().expect("private test directory");
    let output = plan(&config(directory.path(), "status"), "same", "%73ame");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let refusal = std::str::from_utf8(&output.stderr).expect("refusal text");
    assert!(refusal.contains("evidence.store-provision.split-roles-required"));
    assert!(!refusal.contains("synthetic-canary"));
}

/// Use the shared verified-TLS fixture. Both variables must point to a
/// disposable server, as in the other products' provisioning tests.
#[cfg(feature = "postgres-test")]
#[tokio::test]
async fn both_stores_provision_idempotently_without_migrating() {
    use registry_platform_provision::test_support::{connect_verified, provision_test_env};

    let (admin_url, ca) = provision_test_env();
    let admin = connect_verified(&admin_url, &ca, None).await;
    let base = registry_platform_provision::admin_config(&admin_url, Some(&ca))
        .expect("parse the disposable TLS endpoint");
    let directory = tempfile::tempdir().expect("private test directory");
    for (store, schema) in [
        ("status", "evidence_status"),
        ("oid4vci", "evidence_oid4vci"),
    ] {
        let suffix: u64 = rand::random();
        let database = format!("evidence_store_{suffix:x}");
        let migration = format!("evidence_mig_{suffix:x}");
        let runtime = format!("evidence_run_{suffix:x}");
        let url = |role: &str| {
            format!(
                "postgresql://{role}:synthetic-canary@{}:{}/{database}?sslmode=verify-full",
                base.host(),
                base.port()
            )
        };
        let migration_url = url(&migration);
        let runtime_url = url(&runtime);
        let config_path = config(directory.path(), store);
        let document = std::fs::read_to_string(&config_path).expect("read test configuration");
        std::fs::write(
            &config_path,
            document.replace(
                "database:\n",
                "database:\n  caBundleRef: secret:env/EVIDENCE_TEST_STORE_CA\n",
            ),
        )
        .expect("add the disposable CA reference");
        for _ in 0..2 {
            let output = evidencectl()
                .args([
                    "--format",
                    "json",
                    "provision",
                    "--admin-url-env",
                    "EVIDENCE_TEST_STORE_ADMIN",
                    "--runtime-config",
                ])
                .arg(&config_path)
                .env("EVIDENCE_TEST_STORE_MIGRATION", &migration_url)
                .env("EVIDENCE_TEST_STORE_RUNTIME", &runtime_url)
                .env(
                    "EVIDENCE_TEST_STORE_CA",
                    std::str::from_utf8(&ca).expect("fixture PEM"),
                )
                .env("EVIDENCE_TEST_STORE_ADMIN", &admin_url)
                .output()
                .expect("invoke the provision command");
            assert!(
                output.status.success(),
                "{store} provision: {:?}",
                output.status
            );
            let report: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("provision report");
            assert_eq!(report["roleMode"], "split");
            assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-canary"));
        }
        let runtime_client = connect_verified(&runtime_url, &ca, None).await;
        let migration_client = connect_verified(&migration_url, &ca, None).await;
        let privilege = "SELECT has_database_privilege(current_database(), 'CREATE')";
        assert!(!runtime_client
            .query_one(privilege, &[])
            .await
            .unwrap()
            .get::<_, bool>(0));
        assert!(migration_client
            .query_one(privilege, &[])
            .await
            .unwrap()
            .get::<_, bool>(0));
        assert!(migration_client
            .query_one("SELECT to_regnamespace($1) IS NULL", &[&schema])
            .await
            .unwrap()
            .get::<_, bool>(0));
        // The separate migration can create the store schema under its own role.
        migration_client
            .batch_execute(&format!("BEGIN; CREATE SCHEMA {schema}; ROLLBACK"))
            .await
            .expect("migration role can create the store schema");
        drop(runtime_client);
        drop(migration_client);
        admin
            .batch_execute(&format!("DROP DATABASE {database} WITH (FORCE)"))
            .await
            .expect("clean up owned disposable database");
        admin
            .batch_execute(&format!("DROP ROLE {migration}, {runtime}"))
            .await
            .expect("clean up owned disposable roles");
    }
}
