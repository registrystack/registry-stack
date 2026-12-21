// SPDX-License-Identifier: Apache-2.0

//! `documentsctl provision` and `apply` against a plain loopback PostgreSQL
//! server without TLS, using `database.transport: loopback-plaintext`.
//!
//! `PROVISION_TEST_PLAINTEXT_DATABASE_URL` names a disposable loopback
//! PostgreSQL 17+ superuser URL (for example
//! `postgresql://postgres:password@127.0.0.1:5432/postgres`). Without the
//! variable the test fails on the spot: a skipped database test is not
//! database verification.
#![cfg(feature = "postgres-test")]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use uuid::Uuid;

/// The public half of a P-256 key, as a key set the runtime trusts.
const PUBLIC_KEY_SET: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","kid":"documentsctl-test-1","x":"gEHpg5PeV9TxLeisE9SSOQLb8FibjLxUHbQANAxmS4A","y":"wPnAyYS42uEWe2vyT4ys7yOAPoQwYU5FkogAZYroLbk"}]}"#;

/// Run the built binary with `--format json` and return its exit code and
/// report.
fn ctl(arguments: &[&str]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_documentsctl"))
        .args(["--format", "json"])
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stdout)));
    (output.status.code().unwrap(), report)
}

fn write_secret(secrets: &Path, name: &str, value: &str) {
    let path = secrets.join(name);
    std::fs::write(&path, value).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn write_runtime(directory: &Path, package: &Path, digest: &str) -> PathBuf {
    let document = format!(
        "\
apiVersion: id.registrystack.org/formats/documents/runtime/v1alpha1
kind: DocumentsRuntimeConfig
identity:
  databaseId: registry-documents-ctl-test
package:
  root: {package}
  expectedDigest: {digest}
listener:
  bind: 127.0.0.1:0
  tlsTermination: loopback-plaintext
  networkExposure: private-address
secretProviders:
  file:
    root: {secrets}
database:
  runtimeUrlRef: secret:file/runtime-database-url
  migrationUrlRef: secret:file/migration-database-url
  transport: loopback-plaintext
authentication:
  oidc:
    issuers:
      main:
        issuer: https://identity.example.test/realms/registry
        audience: urn:example:documents
        scopeClaim: scope
        allowedClients: [civil-registry-app, citizen-portal, case-portal, partner-portal, operations-console]
        jwksSource:
          type: static
          documentRef: secret:file/jwks.json
audit:
  destination: file
  path: {audit}
  retentionDays: 90
  hashKeyRef: secret:file/documents-audit-key
storage:
  type: database
contentVerification:
  type: http
  url: http://127.0.0.1:9/verify
  authorizationRef: secret:file/hook-key
  policyId: documents-test
cleanup:
  erasure: active
destinations:
  hooks:
    owning-system-events:
      url: http://127.0.0.1:9/document-events
      hmacSha256KeyRef: secret:file/hook-key
",
        package = package.display(),
        secrets = directory.join("secrets").display(),
        audit = directory.join("audit.ndjson").display(),
    );
    let path = directory.join("runtime.yaml");
    std::fs::write(&path, document).unwrap();
    path
}

#[tokio::test]
async fn provision_then_apply_over_loopback_plaintext() {
    let base_url = std::env::var("PROVISION_TEST_PLAINTEXT_DATABASE_URL")
        .expect("PROVISION_TEST_PLAINTEXT_DATABASE_URL names a loopback PostgreSQL superuser URL");
    let base = registry_platform_provision::admin_config_with_transport(
        &base_url,
        None,
        registry_platform_config::DatabaseTransport::LoopbackPlaintext,
    )
    .expect("PROVISION_TEST_PLAINTEXT_DATABASE_URL is a valid loopback administrator URL");
    let (host, port) = (base.host().to_owned(), base.port());
    let (admin, connection) = tokio_postgres::connect(&base_url, tokio_postgres::NoTls)
        .await
        .expect("connect to plain loopback PostgreSQL");
    let connection_task = tokio::spawn(connection);

    let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let secrets = directory.path().join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (name, value) in [
        (
            "documents-audit-key",
            "documentsctl-test-audit-key-not-a-secret",
        ),
        (
            "hook-key",
            "documentsctl-test-hook-key-not-a-secret-0123456789",
        ),
        ("jwks.json", PUBLIC_KEY_SET),
    ] {
        write_secret(&secrets, name, value);
    }

    let project = directory.path().join("project").display().to_string();
    let (code, report) = ctl(&["init", &project]);
    assert_eq!(code, 0, "{report:#}");
    let package = directory.path().join("package");
    let (code, report) = ctl(&["package", &project, "--output", package.to_str().unwrap()]);
    assert_eq!(code, 0, "{report:#}");
    let digest = report["packageDigest"].as_str().unwrap().to_owned();
    let runtime = write_runtime(directory.path(), &package, &digest)
        .display()
        .to_string();

    let suffix = Uuid::new_v4().simple().to_string()[..8].to_owned();
    let (owner, migration, runtime_role, database) = (
        format!("documents_plain_owner_{suffix}"),
        format!("documents_plain_mig_{suffix}"),
        format!("documents_plain_rt_{suffix}"),
        format!("documents_plain_db_{suffix}"),
    );
    let password = |purpose: &str| format!("{purpose}-{}", Uuid::new_v4().simple());
    let (owner_password, migration_password, runtime_password) = (
        password("owner"),
        password("migration"),
        password("runtime"),
    );
    admin
        .batch_execute(&format!(
            "CREATE ROLE {owner} LOGIN PASSWORD '{owner_password}' NOSUPERUSER CREATEROLE CREATEDB"
        ))
        .await
        .unwrap();

    let url = |role: &str, password: &str, database: &str| {
        format!("postgresql://{role}:{password}@{host}:{port}/{database}")
    };
    write_secret(
        &secrets,
        "migration-database-url",
        &url(&migration, &migration_password, &database),
    );
    write_secret(
        &secrets,
        "runtime-database-url",
        &url(&runtime_role, &runtime_password, &database),
    );
    let admin_file = directory.path().join("admin-url");
    std::fs::write(&admin_file, url(&owner, &owner_password, "postgres")).unwrap();
    std::fs::set_permissions(&admin_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Accepted under the default production posture without TLS.
    let (code, provisioned) = ctl(&[
        "provision",
        "--runtime-config",
        &runtime,
        "--admin-url-file",
        admin_file.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{provisioned:#}");
    assert_eq!(provisioned["status"], "complete");
    assert_eq!(provisioned["executed"], true);
    assert_eq!(provisioned["roleMode"], "split");
    assert_eq!(provisioned["database"], database.as_str());
    for secret in [&owner_password, &migration_password, &runtime_password] {
        assert!(!provisioned.to_string().contains(secret.as_str()));
    }

    // Converges cleanly under declared development posture as well.
    let (code, again) = ctl(&[
        "provision",
        "--posture",
        "development",
        "--runtime-config",
        &runtime,
        "--admin-url-file",
        admin_file.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{again:#}");
    for statement in again["statements"].as_array().unwrap() {
        assert_ne!(statement["outcome"], "created", "{statement}");
    }

    let (code, applied) = ctl(&["apply", "--runtime-config", &runtime]);
    assert_eq!(code, 0, "{applied:#}");
    assert_eq!(applied["activation"]["roleMode"], "split");

    for statement in [
        format!("DROP DATABASE {database} WITH (FORCE)"),
        format!("DROP ROLE {runtime_role}"),
        format!("DROP ROLE {migration}"),
        format!("DROP ROLE {owner}"),
    ] {
        admin.batch_execute(&statement).await.unwrap();
    }
    connection_task.abort();
}
