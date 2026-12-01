// SPDX-License-Identifier: Apache-2.0

//! Public pre-package lifecycle regression for WASM action fixtures. The test
//! launches `bregctl test` as a child process so no in-process test can have
//! populated the process-wide executor before the command starts.

#![cfg(all(feature = "wasm", unix))]

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use registry_breg::postgres::{provision_managed_schemas, SqlIdentifier};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::{
    package::{write_sum_file, PackageLimits},
    sha256_uri,
};
use registry_platform_crypto::PrivateJwk;
use registry_platform_testing::{fixtures, jwks_from_private_jwk, MockIdp};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tokio_postgres::{config::SslMode, Client, Config};
use tokio_postgres_rustls::MakeRustlsConnect;

const INSTANCE_ID: &str = "wasm-schema-test-instance";
const DATABASE_ID: &str = "wasm-schema-test-database";
const AUDIENCE: &str = "urn:breg:wasm-schema-test";
const JOURNEY_ID: &str = "wasm-fixed-output";

#[test]
#[ignore = "requires BREG_TEST_DATABASE_URL and a PostgreSQL administrator"]
fn public_bregctl_test_executes_fixed_output_wasm_and_emits_receipt() {
    let (output, receipt) = run_schema_test(FixtureAudit::File);

    assert_command_succeeded(&output);
    let stdout =
        serde_json::from_slice::<Value>(&output.stdout).expect("successful command output is JSON");
    assert_eq!(stdout["command"], "test");
    assert_eq!(stdout["successfulJourneyIds"], json!([JOURNEY_ID]));
    let receipt = receipt.expect("the successful schema test publishes its receipt");
    assert_eq!(receipt["kind"], "BRegSchemaTestReceipt");
    assert_eq!(receipt["successfulJourneyIds"], json!([JOURNEY_ID]));
}

#[test]
#[ignore = "requires BREG_TEST_DATABASE_URL and a PostgreSQL administrator"]
fn public_bregctl_test_keeps_stdout_for_its_report_when_audit_goes_to_stdout() {
    let (output, receipt) = run_schema_test(FixtureAudit::Stdout);

    assert_command_succeeded(&output);
    // The whole of stdout is the one JSON report; the companion audit
    // entries go to stderr instead.
    let stdout = serde_json::from_slice::<Value>(&output.stdout)
        .expect("stdout holds exactly one JSON document");
    assert_eq!(stdout["command"], "test");
    assert_eq!(stdout["successfulJourneyIds"], json!([JOURNEY_ID]));
    let audit_lines: Vec<Value> = String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry.get("phase").is_some())
        .collect();
    assert!(
        !audit_lines.is_empty(),
        "the schema test writes its audit entries to stderr"
    );
    assert!(receipt.is_some(), "the schema test publishes its receipt");
}

#[test]
#[ignore = "requires BREG_TEST_DATABASE_URL and a PostgreSQL administrator"]
fn public_bregctl_test_fingerprint_only_measures_the_schema_the_full_run_binds() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime builds");
    let mut database = runtime.block_on(TestDatabase::create());
    let idp = runtime.block_on(MockIdp::start());
    let project = ProjectFixture::write(&database, &idp, FixtureAudit::File);

    let measured = Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args([
            "--format",
            "json",
            "test",
            path(&project.project_root),
            "--fingerprint-only",
            "--runtime-config",
            path(&project.runtime_config),
        ])
        .output()
        .expect("bregctl test --fingerprint-only starts");
    let receipt_after_measure = project.receipt.exists();
    // The full run installs on the same database, so it also proves the
    // measurement left nothing behind.
    let full = project.schema_test(None);
    runtime.block_on(idp.stop());
    runtime.block_on(database.cleanup());

    assert_command_succeeded(&measured);
    assert!(!receipt_after_measure, "a measurement writes no receipt");
    let measured =
        serde_json::from_slice::<Value>(&measured.stdout).expect("measurement output is JSON");
    assert_eq!(measured["ok"], true);
    assert_eq!(measured["command"], "test");
    assert!(measured.get("successfulJourneyIds").is_none());
    assert!(measured.get("receipt").is_none());
    assert_command_succeeded(&full);
    let full = serde_json::from_slice::<Value>(&full.stdout).expect("test output is JSON");
    assert_eq!(measured["schemaFingerprint"], full["schemaFingerprint"]);
    assert_eq!(measured["registryRevision"], full["registryRevision"]);
}

#[test]
#[ignore = "requires BREG_TEST_DATABASE_URL and a PostgreSQL administrator"]
fn public_bregctl_rehearses_and_packages_a_successor_over_historical_action_plans() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime builds");
    let idp = runtime.block_on(MockIdp::start());
    let mut initial_db = runtime.block_on(TestDatabase::create());
    let initial = ProjectFixture::write(&initial_db, &idp, FixtureAudit::File);
    let initial_test = initial.schema_test(None);
    runtime.block_on(initial_db.cleanup());
    assert_command_succeeded(&initial_test);
    let initial_build = initial.project_root.join("initial-build");
    assert_command_succeeded(&initial.package(&initial_build, None));

    let check_package = |package: &Path| {
        Command::new(env!("CARGO_BIN_EXE_bregctl"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["--format", "json", "check", "--package", path(package)])
            .output()
            .expect("strict check starts")
    };
    let predecessor = initial_build.join("package");
    assert_command_succeeded(&check_package(&predecessor));
    seal_historical_vocabulary(&predecessor);
    let strict = check_package(&predecessor);
    assert_eq!(strict.status.code(), Some(1), "{strict:?}");
    let refusal: Value = serde_json::from_slice(&strict.stdout).unwrap();
    let diagnostic = &refusal["diagnostics"][0];
    assert_eq!(
        diagnostic["code"],
        "breg.package.generated-artifacts-refused"
    );
    assert!(diagnostic["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("bregctl test and bregctl package with --baseline-package ACTIVE"));

    let mut successor_db = runtime.block_on(TestDatabase::create());
    let successor = ProjectFixture::write(&successor_db, &idp, FixtureAudit::File);
    let rehearsal = successor.schema_test(Some(&predecessor));
    runtime.block_on(idp.stop());
    runtime.block_on(successor_db.cleanup());
    assert_command_succeeded(&rehearsal);
    let successor_build = successor.project_root.join("successor-build");
    assert_command_succeeded(&successor.package(&successor_build, Some(&predecessor)));
    assert_command_succeeded(&check_package(&successor_build.join("package")));
}

fn seal_historical_vocabulary(root: &Path) {
    let manifest = root.join("package.json");
    let mut envelope: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    for (relative, renames) in [
        (
            "source/registry.yaml",
            &[
                ("actionPlans:", "functions:"),
                ("type: scripted", "type: function"),
                ("actionPlan:", "function:"),
            ][..],
        ),
        (
            "openapi/openapi.json",
            &[("\"limit\"", "\"$top\""), ("\"cursor\"", "\"$skiptoken\"")][..],
        ),
    ] {
        let file = root.join(relative);
        let mut text = fs::read_to_string(&file).unwrap();
        for &(current, historical) in renames {
            assert!(text.contains(current), "{relative} lacks {current}");
            text = text.replace(current, historical);
        }
        set_private(&file);
        fs::write(file, &text).unwrap();
        let entry = envelope["manifest"]["files"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["path"] == relative)
            .unwrap();
        entry["sha256"] = json!(sha256_uri(text.as_bytes()));
        entry["size"] = json!(text.len());
    }
    set_private(&manifest);
    fs::write(manifest, canonicalize_json(&envelope).unwrap()).unwrap();
    fs::remove_file(root.join("SHA256SUMS")).unwrap();
    write_sum_file(
        root,
        None,
        &PackageLimits {
            max_files: 4096,
            max_file_bytes: 64 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_depth: 16,
            max_path_bytes: 512,
        },
        "test package",
    )
    .unwrap();
}

#[derive(Clone, Copy)]
enum FixtureAudit {
    File,
    Stdout,
}

fn run_schema_test(audit: FixtureAudit) -> (Output, Option<Value>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime builds");
    let mut database = runtime.block_on(TestDatabase::create());
    let idp = runtime.block_on(MockIdp::start());
    let project = ProjectFixture::write(&database, &idp, audit);

    let output = project.schema_test(None);

    let receipt = fs::read(&project.receipt)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());

    runtime.block_on(idp.stop());
    runtime.block_on(database.cleanup());
    (output, receipt)
}

fn assert_command_succeeded(output: &Output) {
    assert!(
        output.status.success(),
        "bregctl failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

struct ProjectFixture {
    _root: TempDir,
    project_root: PathBuf,
    runtime_config: PathBuf,
    credentials: PathBuf,
    receipt: PathBuf,
}

impl ProjectFixture {
    fn schema_test(&self, baseline: Option<&Path>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bregctl"));
        command.env_remove("REGISTRY_STACK_POSTURE").args([
            "--format",
            "json",
            "test",
            path(&self.project_root),
            "--runtime-config",
            path(&self.runtime_config),
            "--credentials",
            path(&self.credentials),
            "--output",
            path(&self.receipt),
        ]);
        if let Some(baseline) = baseline {
            command.args(["--baseline-package", path(baseline)]);
        }
        command.output().expect("bregctl test starts")
    }

    fn package(&self, build: &Path, baseline: Option<&Path>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bregctl"));
        command.env_remove("REGISTRY_STACK_POSTURE").args([
            "--format",
            "json",
            "package",
            path(&self.project_root),
            "--test-receipt",
            path(&self.receipt),
            "--output",
            path(build),
        ]);
        if let Some(baseline) = baseline {
            command.args(["--baseline-package", path(baseline)]);
        }
        command.output().expect("bregctl package starts")
    }

    fn write(database: &TestDatabase, idp: &MockIdp, audit: FixtureAudit) -> Self {
        let root = tempfile::tempdir().expect("fixture directory creates");
        let root_path = root.path().canonicalize().expect("fixture path resolves");
        let handlers = root_path.join("handlers");
        let tests = root_path.join("tests");
        let secrets = root_path.join("secrets");
        let empty_package = root_path.join("empty-package");
        fs::create_dir_all(&handlers).expect("handler directory creates");
        fs::create_dir_all(&tests).expect("journey directory creates");
        fs::create_dir_all(&secrets).expect("secret directory creates");
        fs::create_dir_all(&empty_package).expect("empty package directory creates");

        fs::write(root_path.join("registry.yaml"), project_source())
            .expect("project source writes");
        fs::write(
            handlers.join("fixed-output.wasm"),
            outcome_guest(r#"{"effects":[{"id":"record","set":{"code":"WASM-FIXED"}}]}"#),
        )
        .expect("WASM handler writes");
        fs::write(tests.join("journeys.yaml"), journey_source()).expect("journey source writes");

        write_secret(
            &secrets.join("runtime-url"),
            database.runtime_url.as_bytes(),
        );
        write_secret(
            &secrets.join("migration-url"),
            database.migration_url.as_bytes(),
        );
        write_secret(&secrets.join("audit-key"), &[0x71; 32]);
        write_secret(&secrets.join("cursor-key"), &[0x52; 32]);
        write_secret(
            &secrets.join("oidc-jwks"),
            &serde_json::to_vec(&jwks_from_private_jwk(
                &PrivateJwk::parse(fixtures::ED25519_PRIVATE_JWK).expect("test signing key parses"),
            ))
            .expect("test JWKS serializes"),
        );
        write_secret(
            &secrets.join("operator-token"),
            idp.mint_token(json!({
                "aud": AUDIENCE,
                "registry_actor_kind": "service",
                "registry_principal": "wasm-fixture-operator",
                "registry_purpose": "fixture-assurance",
                "scope": "registry:wasm-fixture:invoke",
            }))
            .as_bytes(),
        );

        let runtime_config = root_path.join("runtime.yaml");
        fs::write(
            &runtime_config,
            runtime_source(&secrets, &empty_package, database, idp, audit),
        )
        .expect("runtime configuration writes");
        set_private(&runtime_config);
        registry_breg::runtime_config::load_runtime_config(
            &runtime_config,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Default,
            },
        )
        .expect("runtime configuration loads")
        .secret_resolver()
        .expect("runtime secret resolver builds")
        .resolve("secret:file/operator-token")
        .expect("operator token resolves through the public runtime configuration");

        let credentials = root_path.join("credentials.yaml");
        fs::write(
            &credentials,
            format!(
                r#"apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1
kind: BRegSchemaTestCredentials
bindings:
  - journeyId: {JOURNEY_ID}
    stepId: invoke-fixed-output
    credential: {{type: bearer, tokenRef: secret:file/operator-token}}
"#,
            ),
        )
        .expect("schema-test credentials write");
        set_private(&credentials);
        let receipt = root_path.join("schema-test-receipt.json");
        Self {
            _root: root,
            project_root: root_path,
            runtime_config,
            credentials,
            receipt,
        }
    }
}

fn project_source() -> &'static str {
    r#"apiVersion: id.registrystack.org/formats/breg/project/v1alpha1
kind: BRegProject
project:
  id: wasm-schema-test
  canonicalBaseIri: https://wasm-schema-test.example.test
  version: 0.1.0
  defaultLanguage: en
package:
  sourceRevision: wasm-schema-test-source
datasets:
  wasm-schema-test: {}
manifestProjection:
  accessProfile: operator
  classificationCeiling: public
  catalog:
    baseUrl: https://wasm-schema-test.invalid
    title: WASM Schema Test
    publisher: {id: wasm-schema-test-authority, name: Synthetic Publisher}
  authorities: [{id: wasm-schema-test-authority, name: Synthetic Publisher}]
  publicServices: [{id: wasm-schema-test-service, title: WASM Schema Test, competentAuthority: wasm-schema-test-authority}]
  datasets:
    - {id: wasm-schema-test, title: WASM Schema Test, owner: Synthetic Publisher, status: active}
  dataServices:
    - {id: wasm-schema-test-data, title: WASM Schema Test, endpointUrl: https://wasm-schema-test.invalid, servesDatasets: [wasm-schema-test]}
  distributions: []
recordTypes:
  record:
    primaryDataset: wasm-schema-test
    route: records
    mutationMode: create-only
    classification: public
    fields:
      - {id: code, type: string, required: true, maximumLength: 32, classification: public}
actionPlans:
  fixed-output-plan:
    runtime: wasm
    source: handlers/fixed-output.wasm
    entrypoint: handle
    abi: registry.action-plan/v1
actions:
  create-fixed-record:
    execution: {mode: immediate}
    inputs:
      - {id: request, type: string, required: true, maximumLength: 32, classification: public}
    plan:
      type: scripted
      actionPlan: fixed-output-plan
      inputs: [request]
      writes:
        - id: record
          target: {recordType: record}
          operation: create
          fields: [code]
accessProfiles:
  operator:
    default: true
    principalClaim: registry_principal
    requiredScopes: [registry:wasm-fixture:invoke]
    requiredPurposes: [fixture-assurance]
    permissions:
      records:
        - {recordType: record, operations: [get, list], readableFields: [code], rowBoundaries: unrestricted}
      actions:
        - action: create-fixed-record
          operations: [invoke]
          targets: [{recordType: record, rowBoundaries: unrestricted}]
          results: [record]
"#
}

fn journey_source() -> &'static str {
    r#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: wasm-fixed-output
    steps:
      - id: invoke-fixed-output
        action: create-fixed-record
        accessProfile: operator
        claims:
          principal: wasm-fixture-operator
          scopes: [registry:wasm-fixture:invoke]
          purpose: fixture-assurance
        request:
          type: invoke
          idempotencyKey: wasm-fixed-output
          input: {request: ignored-by-fixed-output}
        expect: {outcome: success, status: 200}
        captureResults: {record: fixed-record}
"#
}

fn runtime_source(
    root: &Path,
    package: &Path,
    database: &TestDatabase,
    idp: &MockIdp,
    audit: FixtureAudit,
) -> String {
    let audit_target = match audit {
        FixtureAudit::File => {
            let audit_path = root.with_file_name("audit").join("audit.jsonl");
            format!("path: {}", audit_path.display())
        }
        FixtureAudit::Stdout => "destination: stdout".to_owned(),
    };
    format!(
        r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1alpha1
kind: BRegRuntimeConfig
listener: {{bind: 127.0.0.1:0}}
identity:
  environment: local
  instanceId: {INSTANCE_ID}
  databaseId: {DATABASE_ID}

secretProviders:
  file: {{root: {}}}
database:
  runtimeUrlRef: secret:file/runtime-url
  migrationUrlRef: secret:file/migration-url
  pool:
    maximumConnections: 4
    waitTimeoutMilliseconds: 2000
    createTimeoutMilliseconds: 2000
    recycleTimeoutMilliseconds: 2000
  roles:
    migration: {}
    runtime: {}
package:
  root: {}
authentication:
  oidc:
    issuers:
      primary:
        issuer: {}
        audience: {AUDIENCE}
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: unrestricted
        maximumTokenLifetimeSeconds: 3600
        leewayMilliseconds: 60000
        jwksSource: {{type: static, documentRef: secret:file/oidc-jwks}}
        jwksCache:
          cacheTtlSeconds: 60
          negativeCacheTtlSeconds: 1
          refreshCooldownSeconds: 1
          maximumDocumentBytes: 65536
          attemptTimeoutMilliseconds: 5000
          outageToleranceSeconds: 0
  authorityClaims:
    principal: registry_principal
    purpose: registry_purpose
audit: {{hashKeyRef: secret:file/audit-key, {audit_target}}}
cursor: {{secretRef: secret:file/cursor-key, maximumAgeSeconds: 300}}
wasmExecution:
  backend: pulley
  maximumModuleBytes: 2097152
  maximumGuestMemoryBytes: 33554432
operationalTimeouts:
  httpRequestMilliseconds: 5000
  shutdownGraceMilliseconds: 1000
  recordLockMilliseconds: 2000
  migrationLockMilliseconds: 2000
  migrationStatementMilliseconds: 5000
"#,
        root.display(),
        database.migration_role.as_str(),
        database.runtime_role.as_str(),
        package.display(),
        idp.issuer(),
    )
}

fn outcome_guest(document: &str) -> Vec<u8> {
    let document = document.as_bytes();
    let escaped = document
        .iter()
        .map(|byte| format!("\\{byte:02x}"))
        .collect::<String>();
    wat::parse_str(format!(
        r#"(module
  (memory (export "memory") 1)
  (data (i32.const 1024) "{escaped}")
  (func (export "alloc") (param i32) (result i32) (i32.const 4096))
  (func (export "handle") (param i32 i32) (result i32) (i32.const 0))
  (func (export "result_ptr") (result i32) (i32.const 1024))
  (func (export "result_len") (result i32) (i32.const {length})))"#,
        length = document.len(),
    ))
    .expect("fixed-output guest compiles")
}

struct TestDatabase {
    admin_url: String,
    database: SqlIdentifier,
    migration_role: SqlIdentifier,
    runtime_role: SqlIdentifier,
    migration_url: String,
    runtime_url: String,
    cleaned: bool,
}

impl TestDatabase {
    async fn create() -> Self {
        let root_url = env::var("BREG_TEST_DATABASE_URL")
            .expect("BREG_TEST_DATABASE_URL is required for this ignored test");
        let suffix = unique_suffix();
        let database = SqlIdentifier::parse(&format!("breg_wasm_{suffix}"))
            .expect("generated database identifier validates");
        let migration_role = SqlIdentifier::parse(&format!("breg_wasm_migration_{suffix}"))
            .expect("generated migration role validates");
        let runtime_role = SqlIdentifier::parse(&format!("breg_wasm_runtime_{suffix}"))
            .expect("generated runtime role validates");
        let password = format!("rs{suffix}password");

        let (root, _root_connection) = connect(&root_url).await;
        root.batch_execute(&format!(
            "CREATE ROLE \"{}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{}';\n\
             CREATE ROLE \"{}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{}';",
            migration_role.as_str(),
            password,
            runtime_role.as_str(),
            password,
        ))
        .await
        .expect("test administrator provisions isolated roles");
        root.batch_execute(&format!("CREATE DATABASE \"{}\";", database.as_str()))
            .await
            .expect("test administrator provisions an isolated database");

        let (admin, _admin_connection) = connect(&database_url(&root_url, &database)).await;
        admin
            .batch_execute(&format!(
                "REVOKE ALL ON DATABASE \"{}\" FROM PUBLIC;\n\
                 GRANT CONNECT ON DATABASE \"{}\" TO \"{}\", \"{}\";",
                database.as_str(),
                database.as_str(),
                migration_role.as_str(),
                runtime_role.as_str(),
            ))
            .await
            .expect("test database privileges are constrained");
        provision_managed_schemas(&admin, &migration_role)
            .await
            .expect("managed schemas are provisioned");

        let migration_url = role_url(&root_url, &database, &migration_role, &password);
        let runtime_url = role_url(&root_url, &database, &runtime_role, &password);
        verify_role_connection(&migration_url, &migration_role).await;
        verify_role_connection(&runtime_url, &runtime_role).await;

        Self {
            migration_url,
            runtime_url,
            admin_url: root_url,
            database,
            migration_role,
            runtime_role,
            cleaned: false,
        }
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        let (root, _root_connection) = connect(&self.admin_url).await;
        root.batch_execute(&format!(
            "DROP DATABASE \"{}\" WITH (FORCE);",
            self.database.as_str(),
        ))
        .await
        .expect("isolated WASM schema-test database drops");
        root.batch_execute(&format!(
            "DROP ROLE \"{}\"; DROP ROLE \"{}\";",
            self.runtime_role.as_str(),
            self.migration_role.as_str(),
        ))
        .await
        .expect("isolated WASM schema-test roles drop");
        self.cleaned = true;
    }
}

async fn verify_role_connection(url: &str, expected: &SqlIdentifier) {
    let (client, _connection) = connect(url).await;
    let current: String = client
        .query_one("SELECT current_user", &[])
        .await
        .expect("generated role can query its disposable database")
        .get(0);
    assert_eq!(current, expected.as_str());
}

fn role_url(root: &str, database: &SqlIdentifier, role: &SqlIdentifier, password: &str) -> String {
    let mut url = url::Url::parse(root).expect("PostgreSQL URL parses as a URL");
    url.set_username(role.as_str())
        .expect("generated role is URL-safe");
    url.set_password(Some(password))
        .expect("generated password is URL-safe");
    url.set_path(database.as_str());
    url.to_string()
}

fn database_url(root: &str, database: &SqlIdentifier) -> String {
    let mut url = url::Url::parse(root).expect("PostgreSQL URL parses as a URL");
    url.set_path(database.as_str());
    url.to_string()
}

async fn connect(url: &str) -> (Client, JoinHandle<()>) {
    let provider = rustls::crypto::ring::default_provider();
    assert!(
        provider.install_default().is_ok()
            || rustls::crypto::CryptoProvider::get_default().is_some(),
        "Rustls crypto provider installs",
    );
    let (connector, _) =
        MakeRustlsConnect::with_native_certs().expect("native TLS certificate roots are available");
    let mut config = Config::from_str(url).expect("PostgreSQL URL parses");
    config.ssl_mode(SslMode::Require);
    let (client, connection) = config
        .connect(connector)
        .await
        .expect("TLS PostgreSQL connection succeeds");
    let task = tokio::spawn(async move {
        connection
            .await
            .expect("TLS PostgreSQL connection remains healthy");
    });
    (client, task)
}

fn unique_suffix() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time follows the Unix epoch")
        .as_nanos();
    format!(
        "{}_{}_{}",
        std::process::id(),
        nanos,
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

fn write_secret(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("fixture secret writes");
    set_private(path);
}

fn set_private(path: &Path) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .expect("fixture file permissions restrict access");
}

fn path(path: &Path) -> &str {
    path.to_str().expect("fixture path is UTF-8")
}
