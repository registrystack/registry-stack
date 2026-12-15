// SPDX-License-Identifier: Apache-2.0
//! Field-encryption key state over real PostgreSQL: governed activation binds
//! the local-file data key to a durable identifier, a package with encrypted
//! fields but no configured provider refuses startup, and the Transit provider
//! creates and re-derives the wrapped key row through a scripted Unix socket.

#![cfg(all(feature = "postgres-test", feature = "tooling", unix))]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEVELOPMENT_POSTURE: registry_platform_config::DeclaredPosture =
    registry_platform_config::DeclaredPosture {
        posture: registry_platform_config::Posture::Development,
        source: registry_platform_config::PostureSource::Flag,
    };

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use postgres_harness::TestDatabase;
use registry_breg::compiler::{compile_project, module_digest, CompileProfile};
use registry_breg::contract::{parse_module_yaml, parse_project_yaml};
use registry_breg::field_encryption::{
    FieldEncryptionError, FieldEncryptionProvider, FieldEncryptionService,
};
use registry_breg::package::{
    load_package, prepare_package, PackageBuildRequest, PackageLoadContext,
    PackageMigrationPlanInput, PackageModuleSource, PackageSourceFile, VerifiedPackage,
    FIXTURE_JOURNEYS_PATH,
};
use registry_breg::postgres::{
    initialize_compiled_registry_state_with_posture_for_test, install_compiled_schema,
    managed_schema_fingerprint, ExpectedManagedCatalog, RegistryStateTestIdentity,
};
use registry_breg::startup::{
    prepare_with_connection_config_for_test, PreparedServer, StartupError,
};
use registry_breg::CompiledRegistry;
use registry_platform_config::{SecretProvider, SecretReference, SecretResolver};
use registry_platform_crypto::transit_datakey::TransitDataKeyConfig;
use registry_platform_testing::{
    fixtures as testing_fixtures, jwks_from_private_jwk, sign_ed25519_compact_jwt,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::task::JoinHandle;
use tower::ServiceExt as _;
use uuid::Uuid;

const COMPILER_SOURCE_REVISION: &str = "field-encryption-source";
const INSTANCE_ID: &str = "field-encryption-instance";
const DATABASE_ID: &str = "field-encryption-database";
const MODULE_ID: &str = "field-encryption-core";
const KEY_TABLE: &str = "registry_internal.registry_field_encryption_keys";
/// The one data key the scripted Transit provider hands out.
const DEK: [u8; 32] = [0x42; 32];
/// Its wrapped form, naming Transit key version 3.
const WRAPPED: &str = "vault:v3:QpQ=";
const METADATA_PATH: &str = "/v1/transit/keys/breg-field-dek";
const DATAKEY_PATH: &str = "/v1/transit/datakey/plaintext/breg-field-dek";
const DECRYPT_PATH: &str = "/v1/transit/decrypt/breg-field-dek";

const MODULE_SOURCE: &str =
    "apiVersion: id.registrystack.org/formats/breg/module/v1\nkind: BRegModule\n\
     id: field-encryption-core\nversion: 1.0.0\n";

const PROJECT_TEMPLATE: &str = r#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: field-encryption-fixture
  canonicalBaseIri: https://field-encryption.example.test
  version: 1.0.0
  defaultLanguage: en
package:
  sourceRevision: field-encryption-source
datasets:
  fixture-registry:
    label: Fixture Dataset
manifestProjection:
  accessProfile: operator
  classificationCeiling: public
  catalog:
    baseUrl: https://field-encryption.invalid
    title: Field Encryption Fixture Registry
    publisher: {id: field-encryption-authority, name: Fixture Publisher}
  authorities: [{id: field-encryption-authority, name: Fixture Publisher}]
  publicServices: [{id: field-encryption-service, title: Field Encryption Fixture Registry, competentAuthority: field-encryption-authority}]
  datasets:
    - id: fixture-registry
      title: Fixture Dataset
      owner: Fixture Publisher
      status: active
  dataServices:
    - id: fixture-data-service
      title: Field Encryption Fixture Registry
      endpointUrl: https://field-encryption.invalid
      servesDatasets: [fixture-registry]
  distributions: []
modules:
  field-encryption-core:
    version: 1.0.0
    digest: MODULE_DIGEST
recordTypes:
  holder:
    primaryDataset: fixture-registry
    route: holders
    mutationMode: mutable
    tombstone: true
    classification: restricted
    batch: {maximumItems: 10, maximumBytes: 65536}
    lookups:
      - {id: by-secret, fields: [secret]}
    fields:
      - {id: jurisdiction, type: string, maximumLength: 32, required: true, classification: public}
      - {id: label, type: string, maximumLength: 128, required: true, classification: public}
      - {id: secret, type: string, maximumLength: 256, required: true, classification: restricted, encrypted: true,
         lookup: {normalization: [trim, uppercase], unique: true}}
      - {id: code, type: string, maximumLength: 32, classification: restricted, encrypted: true}
      - {id: big, type: string, maximumLength: 16384, classification: restricted, encrypted: true}
    constraints:
      - {type: unique, fields: [label]}
  note:
    primaryDataset: fixture-registry
    route: notes
    mutationMode: create-only
    classification: restricted
    fields:
      - {id: text, type: string, maximumLength: 200, required: true, classification: restricted}
accessProfiles:
  operator:
    default: true
    principalClaim: registry_principal
    requiredScopes: [registry:field-encryption:operate]
    requiredPurposes: [case-management]
    permissions:
      records:
        - recordType: holder
          operations: [create, get, list, patch, batch, lookup, revisions, snapshot]
          revisionAccess: true
          allowCount: true
          readableFields: [jurisdiction, label, secret, code, big]
          writableFields: [jurisdiction, label, secret, code, big]
          lookups:
            - {selector: by-secret, valueOrigin: request}
          rowBoundaries:
            - {field: jurisdiction, claim: jurisdiction, operator: equals}
        - recordType: note
          rowBoundaries: unrestricted
          operations: [create, get, list]
          readableFields: [text]
          writableFields: [text]
"#;

const JOURNEY_SOURCE: &str = r#"journeys:
  - id: holder-list
    steps:
      - id: list-holders
        entity: holder
        accessProfile: operator
        claims: {registry_principal: operator, jurisdiction: area-a}
        request: {operation: list}
        expect: {outcome: success, status: 200, count: 0}
"#;

/// One installed unsigned local package whose registry declares an encrypted
/// field. The temporary directory keeps the published package alive.
struct EncryptedFixture {
    _root: TempDir,
    package_root: PathBuf,
    revision: String,
    package: VerifiedPackage,
}

fn project_source(template: &str, module_digest_value: &str) -> Vec<u8> {
    template
        .replace("MODULE_DIGEST", module_digest_value)
        .into_bytes()
}

fn encrypted_fixture(schema_fingerprint: &str, project: &[u8]) -> EncryptedFixture {
    let prepared = prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: COMPILER_SOURCE_REVISION.to_owned(),
        schema_fingerprint: schema_fingerprint.to_owned(),
        project: PackageSourceFile {
            path: "sources/project.yaml".to_owned(),
            bytes: project.to_vec(),
        },
        modules: vec![PackageModuleSource {
            id: MODULE_ID.to_owned(),
            path: "sources/modules/field-encryption-core/module.yaml".to_owned(),
            bytes: MODULE_SOURCE.as_bytes().to_vec(),
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: JOURNEY_SOURCE.as_bytes().to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .expect("local encrypted package prepares");
    let root = tempfile::tempdir().expect("temporary package root creates");
    let directory = root
        .path()
        .canonicalize()
        .expect("temporary package root canonicalizes");
    let package_root = directory.join("package");
    let revision = prepared.package_digest().unwrap().to_owned();
    prepared
        .publish_to_directory(&package_root)
        .expect("local encrypted package publishes");
    let package = load_package(
        &package_root,
        &PackageLoadContext {
            posture: registry_platform_config::Posture::Development,
        },
    )
    .expect("local encrypted package closure rederives into VerifiedPackage");
    EncryptedFixture {
        _root: root,
        package_root,
        revision,
        package,
    }
}

/// The installed database an encrypted package is activated on: schema
/// installed, fingerprint measured, package built with that fingerprint, and
/// registry state initialized. The compiled registry stays with it so tests
/// can name physical columns for their direct-SQL assertions.
struct BootedDatabase {
    database: TestDatabase,
    fixture: EncryptedFixture,
    directory: PathBuf,
    registry: Arc<CompiledRegistry>,
}

async fn boot_encrypted_database() -> BootedDatabase {
    boot_encrypted_database_with_identity("https://field-encryption.example.test").await
}

async fn boot_encrypted_database_with_identity(canonical_base_iri: &str) -> BootedDatabase {
    boot_encrypted_database_with_template(canonical_base_iri, PROJECT_TEMPLATE).await
}

async fn boot_encrypted_database_with_template(
    canonical_base_iri: &str,
    project_template: &str,
) -> BootedDatabase {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let module = parse_module_yaml(MODULE_SOURCE.as_bytes()).expect("fixture module parses");
    let project_bytes =
        String::from_utf8(project_source(project_template, &module_digest(&module)))
            .unwrap()
            .replace("https://field-encryption.example.test", canonical_base_iri)
            .into_bytes();
    let project = parse_project_yaml(&project_bytes).expect("fixture project parses");
    let registry = Arc::new(
        compile_project(&project, &[module], CompileProfile::Production)
            .expect("encrypted fixture project compiles in Production"),
    );
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("administrator installs the compiler-owned schema");
    let expected_catalog = ExpectedManagedCatalog::compiled(&registry);
    let schema_fingerprint =
        managed_schema_fingerprint(&migration, &database.runtime_role, &expected_catalog)
            .await
            .expect("closed managed schema fingerprint computes");
    let fixture = encrypted_fixture(&schema_fingerprint, &project_bytes);
    let manifest = fixture.package.manifest();
    initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: &manifest.package_id,
            database_id: DATABASE_ID,
            label: fixture.package.package_digest(),
        },
        registry_platform_config::Posture::Development,
    )
    .await
    .expect("administrator activates the exact verified package identity");
    drop(migration);
    migration_task.abort();
    let directory = fixture
        .package_root
        .parent()
        .expect("package root has a parent")
        .to_path_buf();
    BootedDatabase {
        database,
        fixture,
        directory,
        registry,
    }
}

/// Write one strict local runtime configuration. `field_encryption` is the
/// already-rendered `fieldEncryption:` YAML block, or `None` to omit it.
fn write_runtime_config(booted: &BootedDatabase, field_encryption: Option<String>) -> PathBuf {
    let secrets = booted.directory.join("secrets");
    fs::create_dir_all(&secrets).expect("fixture secret root creates");
    write_private(&secrets.join("database-url"), b"unused-by-test-startup");
    write_private(&secrets.join("audit-key"), &[0x71; 32]);
    write_private(&secrets.join("cursor-key"), &[0x52; 32]);
    write_private(
        &secrets.join("oidc-jwks"),
        &serde_json::to_vec(&jwks_from_private_jwk(
            &registry_platform_crypto::PrivateJwk::parse(testing_fixtures::ED25519_PRIVATE_JWK)
                .expect("test IdP key parses"),
        ))
        .expect("static JWKS serializes"),
    );
    let field_encryption = field_encryption.unwrap_or_default();
    let path = booted.directory.join("runtime.yaml");
    let audit_path = secrets
        .with_file_name("audit")
        .join("audit.jsonl")
        .display()
        .to_string();
    fs::write(
        &path,
        format!(
            r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: 127.0.0.1:9
identity:
  environment: local
  instanceId: {INSTANCE_ID}
  databaseId: {DATABASE_ID}
secretProviders:
  file:
    root: {}
database:
  runtimeUrlRef: secret:file/database-url
  migrationUrlRef: secret:file/migration-database-url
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
        issuer: https://auth.example.test
        audience: urn:breg:field-encryption
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: unrestricted
        maximumTokenLifetimeSeconds: 3600
        leewayMilliseconds: 60000
        jwksSource:
          type: static
          documentRef: secret:file/oidc-jwks
        jwksCache:
          cacheTtlSeconds: 60
          negativeCacheTtlSeconds: 1
          refreshCooldownSeconds: 1
          maximumDocumentBytes: 65536
          attemptTimeoutMilliseconds: 5000
          outageToleranceSeconds: 0
  authorityClaims:
    principal: registry_principal
    purpose: purpose
audit:
  hashKeyRef: secret:file/audit-key
  path: {audit_path}
cursor:
  secretRef: secret:file/cursor-key
  maximumAgeSeconds: 300
operationalTimeouts:
  httpRequestMilliseconds: 5000
  shutdownGraceMilliseconds: 1000
  recordLockMilliseconds: 2000
  migrationLockMilliseconds: 2000
  migrationStatementMilliseconds: 5000
{field_encryption}"#,
            secrets.display(),
            booted.database.migration_role.as_str(),
            booted.database.runtime_role.as_str(),
            booted.fixture.package_root.display(),
        ),
    )
    .expect("strict fixture runtime configuration writes");
    set_private_permissions(&path);
    path
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("private fixture file writes");
    set_private_permissions(path);
}

fn set_private_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .expect("private fixture permissions set");
}

async fn assert_ready(prepared: &PreparedServer, expected: StatusCode) {
    let response = prepared
        .app()
        .oneshot(
            Request::builder()
                .uri("/ready")
                .body(Body::empty())
                .expect("request builds"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), expected);
    assert_eq!(response.headers()["registry-posture"], "development");
    if expected == StatusCode::OK {
        let body = axum::body::to_bytes(response.into_body(), 65_536)
            .await
            .unwrap();
        let ready: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(ready["status"], "ready");
        assert_eq!(ready["posture"], "development");
        assert!(ready["developmentSettings"].is_array());
    }
}

async fn key_row_count(client: &tokio_postgres::Client) -> i64 {
    client
        .query_one(&format!("SELECT count(*) FROM {KEY_TABLE}"), &[])
        .await
        .expect("key row count reads")
        .get(0)
}

async fn activate_local_field_key(booted: &BootedDatabase, secrets_root: &Path) {
    let (migration, migration_task) = booted.database.connect_migration().await;
    let dek_ref =
        SecretReference::parse("secret:file/field-dek").expect("local-file key reference parses");
    let secrets = SecretResolver::new([SecretProvider::File], secrets_root)
        .expect("local-file secret resolver builds");
    FieldEncryptionService::activate(
        &FieldEncryptionProvider::LocalFile { dek_ref },
        booted.registry.registry_id(),
        &booted.fixture.revision,
        &secrets,
        &migration,
    )
    .await
    .expect("governed apply activates local-file key state");
    drop(migration);
    migration_task.abort();
}

/// The runtime role can only read the key table. Governed apply writes through
/// the migration role, and the public pseudo-role holds nothing.
async fn assert_key_table_grants(client: &tokio_postgres::Client, runtime_role: &str) {
    let privileges = ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"];
    for privilege in privileges {
        let expected = privilege == "SELECT";
        let granted: bool = client
            .query_one(
                "SELECT has_table_privilege($1, $2, $3)",
                &[&runtime_role, &KEY_TABLE, &privilege],
            )
            .await
            .expect("runtime role privilege reads")
            .get(0);
        assert_eq!(
            granted, expected,
            "runtime role {privilege} on the key table"
        );
        let public_granted: bool = client
            .query_one(
                "SELECT has_table_privilege('public', $1, $2)",
                &[&KEY_TABLE, &privilege],
            )
            .await
            .expect("public privilege reads")
            .get(0);
        assert!(!public_granted, "public holds {privilege} on the key table");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_file_data_key_is_bound_during_apply_and_prepares_ready() {
    let _runtime_guard = WASM_RUNTIME_TEST_LOCK.lock().await;
    let booted = boot_encrypted_database_with_identity("https://field-encryption.invalid").await;
    let (migration, migration_task) = booted.database.connect_migration().await;
    assert_key_table_grants(&migration, booted.database.runtime_role.as_str()).await;

    let secrets = booted.directory.join("secrets");
    fs::create_dir_all(&secrets).expect("fixture secret root creates");
    write_private(
        &secrets.join("field-dek"),
        format!(
            "{}\n",
            base64::engine::general_purpose::STANDARD.encode(DEK)
        )
        .as_bytes(),
    );
    activate_local_field_key(&booted, &secrets).await;
    let config = write_runtime_config(
        &booted,
        Some(
            "fieldEncryption:\n  provider:\n    type: local-file\n    dekRef: secret:file/field-dek\n"
                .to_owned(),
        ),
    );
    let raw = fs::read_to_string(&config).unwrap();
    write_private(
        &config,
        raw.replace(
            "allowedClients: unrestricted",
            "allowedClients: [grant-client]",
        )
        .as_bytes(),
    );
    let production = registry_platform_config::DeclaredPosture {
        posture: registry_platform_config::Posture::Production,
        source: registry_platform_config::PostureSource::Default,
    };
    let Some(StartupError::RuntimeConfig(refusal)) = prepare_with_connection_config_for_test(
        &config,
        booted.database.runtime_config.clone(),
        production,
    )
    .await
    .err() else {
        panic!("production refuses both development settings");
    };
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_breg"))
        .arg("--runtime-config")
        .arg(&config)
        .args(["--posture", "production"])
        .env_remove("REGISTRY_STACK_POSTURE")
        .env("BREG_LOG", "info")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("the Registry runtime configuration was refused"),
        "{stdout}"
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.starts_with("breg did not start: its deployment posture was refused."),
        "{stderr}"
    );
    assert!(stderr.contains("2 files"), "{stderr}");
    let diagnostics = refusal.diagnostics(None);
    assert_eq!(diagnostics.len(), 2);
    for (code, pointer, source, action) in [
        (
            "breg.posture.local-key-custody",
            "/fieldEncryption/provider",
            "runtime.yaml",
            "transit",
        ),
        (
            "breg.posture.placeholder-identity",
            "/project/canonicalBaseIri",
            "sources/project.yaml",
            "rebuild",
        ),
    ] {
        let finding = diagnostics
            .iter()
            .find(|item| item.code == code)
            .expect(code);
        assert_eq!(finding.path, pointer);
        assert!(finding.source.as_ref().unwrap().file.ends_with(source));
        assert!(finding.suggested_action.contains(action));
        assert!(finding.suggested_action.contains("--posture development"));
    }

    use tracing::instrument::WithSubscriber as _;
    let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
    let prepared = prepare_with_connection_config_for_test(
        &config,
        booted.database.runtime_config.clone(),
        DEVELOPMENT_POSTURE,
    )
    .with_subscriber(logs.subscriber())
    .await
    .expect("local file key state prepares the encrypted registry");
    let startup = logs.text();
    assert!(startup.contains("posture declared"), "{startup}");
    assert!(
        startup.contains("breg.posture.local-key-custody"),
        "{startup}"
    );
    assert!(startup.contains("/fieldEncryption/provider"), "{startup}");

    let ready = prepared
        .app()
        .oneshot(
            Request::builder()
                .uri("/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);
    assert_eq!(ready.headers()["registry-posture"], "development");
    assert!(!ready
        .headers()
        .contains_key(axum::http::header::STRICT_TRANSPORT_SECURITY));
    let body = axum::body::to_bytes(ready.into_body(), 65_536)
        .await
        .unwrap();
    let ready: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["posture"], "development");
    assert_eq!(
        ready["developmentSettings"],
        json!([
            {"code": "breg.posture.local-key-custody", "pointer": "/fieldEncryption/provider"},
        {"code": "breg.posture.placeholder-identity", "pointer": "/project/canonicalBaseIri"}
        ])
    );

    assert_development_task_assertion_is_authenticated(&prepared).await;

    // The local key stays in its owner-only file. The database stores only a
    // nonsecret identifier so restart can refuse a changed or mis-mounted key.
    assert_eq!(key_row_count(&migration).await, 1);
    let row = migration
        .query_one(
            &format!(
                "SELECT provider_kind, key_identifier, wrapped_dek, transit_key_version
                   FROM {KEY_TABLE}"
            ),
            &[],
        )
        .await
        .expect("local-file key identity row reads");
    assert_eq!(row.get::<_, String>(0), "local_datakey_file");
    assert!(row.get::<_, String>(1).starts_with("sha256:"));
    assert_eq!(row.get::<_, Option<String>>(2), None);
    assert_eq!(row.get::<_, Option<i32>>(3), None);
    drop(prepared);
    migration_task.abort();
    booted.database.cleanup().await;
}

async fn assert_development_task_assertion_is_authenticated(prepared: &PreparedServer) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut claims = json!({
        "iss": "https://auth.example.test",
        "aud": "urn:breg:field-encryption",
        "iat": now,
        "nbf": now,
        "exp": now + 120,
        "sub": "operator",
        "registry_principal": "operator",
        "azp": "grant-client",
        "registry_actor_kind": "agent",
        // Any non-OIDC scope, so the token is not refused as identity-only.
        "scope": "registry:field-encryption:operate",
        "registry_purpose": "case-management",
        "registry_grant_id": "00000000-0000-4000-8000-0000000000bf",
        "registry_approver": "h:synthetic-approver",
        "registry_grant_source_issuer": "https://casework.example",
        "registry_grant_client": "grant-client",
        "registry_grant_resource": "urn:breg:field-encryption",
        "registry_grant_exp": now + 120,
        "registry_grant_bounds": {"type":"breg","permissions":[{"collection":"assets","operations":["get"]}]},
        "identity": {"jurisdiction":"area-a"},
    });
    claims[registry_platform_oidc::POSTURE_CLAIM] = json!("development");
    let token = sign_ed25519_compact_jwt(
        testing_fixtures::ED25519_PRIVATE_JWK,
        "JWT",
        AUTHORITY_KID,
        claims,
    );
    let response = prepared
        .app()
        .oneshot(
            Request::get("/unserved-route")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // The authenticated router only reaches the unknown-route fallback after
    // the signed assertion has passed bearer admission.
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_field_encryption_provider_refuses_startup() {
    let booted = boot_encrypted_database().await;
    let (migration, migration_task) = booted.database.connect_migration().await;

    let config = write_runtime_config(&booted, None);
    assert_eq!(
        prepare_with_connection_config_for_test(
            &config,
            booted.database.runtime_config.clone(),
            DEVELOPMENT_POSTURE
        )
        .await
        .err(),
        Some(StartupError::FieldEncryption),
        "an active package with encrypted fields refuses to run without key state"
    );

    // Nothing was activated: the key table stays empty.
    assert_eq!(key_row_count(&migration).await, 0);
    migration_task.abort();
    booted.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transit_provider_activates_the_first_key_row_and_restart_unwraps_it() {
    let _runtime_guard = WASM_RUNTIME_TEST_LOCK.lock().await;
    let booted = boot_encrypted_database().await;
    let (migration, migration_task) = booted.database.connect_migration().await;

    // Governed apply activates the first row. Startup then validates custody
    // and unwraps that row without holding INSERT authority.
    let first = spawn_transit_mock(vec![
        metadata_reply(),
        datakey_reply(),
        decrypt_reply(),
        datakey_reply(),
        decrypt_reply(),
        metadata_reply(),
        datakey_reply(),
        decrypt_reply(),
        decrypt_reply(),
    ]);
    let transit = TransitDataKeyConfig::new(
        first.socket_path.clone(),
        "transit",
        "breg-field-dek",
        Duration::from_secs(2),
    )
    .expect("Transit fixture config validates");
    let secret_root = booted.directory.join("secrets");
    fs::create_dir_all(&secret_root).expect("fixture secret root creates");
    FieldEncryptionService::activate(
        &FieldEncryptionProvider::Transit(transit),
        booted.registry.registry_id(),
        &booted.fixture.revision,
        &SecretResolver::new([SecretProvider::File], secret_root)
            .expect("fixture secret resolver builds"),
        &migration,
    )
    .await
    .expect("governed apply activates Transit key state");
    let config = write_runtime_config(
        &booted,
        Some(format!(
            "fieldEncryption:\n  provider:\n    type: transit\n    unixSocketPath: {}\n    mount: transit\n    keyName: breg-field-dek\n    attemptTimeoutMilliseconds: 2000\n",
            first.socket_path.display()
        )),
    );
    let prepared = prepare_with_connection_config_for_test(
        &config,
        booted.database.runtime_config.clone(),
        DEVELOPMENT_POSTURE,
    )
    .await
    .expect("Transit key state activates the encrypted registry");
    assert_ready(&prepared, StatusCode::OK).await;
    drop(prepared);

    let row = migration
        .query_one(
            &format!(
                "SELECT key_version, provider_kind, algorithm, key_identifier, wrapped_dek, transit_key_version,
                        activated_package_revision
                 FROM {KEY_TABLE}"
            ),
            &[],
        )
        .await
        .expect("activated key row reads");
    assert_eq!(row.get::<_, i32>(0), 1, "first activation is key version 1");
    assert_eq!(row.get::<_, String>(1), "transit_datakey");
    assert_eq!(row.get::<_, String>(2), "aes-256-gcm");
    assert!(row.get::<_, String>(3).starts_with("sha256:"));
    assert_eq!(row.get::<_, String>(4), WRAPPED);
    assert_eq!(
        row.get::<_, i32>(5),
        3,
        "the wrapped form names Transit key version 3"
    );
    assert_eq!(
        row.get::<_, String>(6),
        booted.fixture.revision,
        "the row records the activating package revision"
    );

    // Restart against the same database: custody validation again, then the
    // stored row is unwrapped instead of a second row being written.
    let second = spawn_transit_mock(vec![
        metadata_reply(),
        datakey_reply(),
        decrypt_reply(),
        decrypt_reply(),
    ]);
    let restart_config = write_runtime_config(
        &booted,
        Some(format!(
            "fieldEncryption:\n  provider:\n    type: transit\n    unixSocketPath: {}\n    mount: transit\n    keyName: breg-field-dek\n    attemptTimeoutMilliseconds: 2000\n",
            second.socket_path.display()
        )),
    );
    let restarted = prepare_with_connection_config_for_test(
        &restart_config,
        booted.database.runtime_config.clone(),
        DEVELOPMENT_POSTURE,
    )
    .await
    .expect("stored Transit key row re-derives the key state");
    assert_ready(&restarted, StatusCode::OK).await;
    drop(restarted);
    assert_eq!(
        key_row_count(&migration).await,
        1,
        "restart unwraps the stored row instead of inserting another"
    );

    // An unreachable provider is a fail-closed refusal, not a degraded start.
    let unreachable = write_runtime_config(
        &booted,
        Some(
            "fieldEncryption:\n  provider:\n    type: transit\n    unixSocketPath: /nonexistent/transit-proxy.sock\n    mount: transit\n    keyName: breg-field-dek\n"
                .to_owned(),
        ),
    );
    assert_eq!(
        prepare_with_connection_config_for_test(
            &unreachable,
            booted.database.runtime_config.clone(),
            DEVELOPMENT_POSTURE
        )
        .await
        .err(),
        Some(StartupError::FieldEncryption),
        "a provider that does not answer refuses startup"
    );

    drop(first.directory);
    drop(second.directory);
    migration_task.abort();
    booted.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transit_provider_refuses_a_mismatched_generated_pair_before_persistence() {
    let booted = boot_encrypted_database().await;
    let (migration, migration_task) = booted.database.connect_migration().await;
    let transit_mock = spawn_transit_mock(vec![
        metadata_reply(),
        datakey_reply(),
        decrypt_reply(),
        datakey_reply(),
        decrypt_reply_with_plaintext([0x6B; 32]),
    ]);
    let transit = TransitDataKeyConfig::new(
        transit_mock.socket_path.clone(),
        "transit",
        "breg-field-dek",
        Duration::from_secs(2),
    )
    .expect("Transit fixture config validates");
    let secret_root = booted.directory.join("secrets");
    fs::create_dir_all(&secret_root).expect("fixture secret root creates");

    let result = FieldEncryptionService::activate(
        &FieldEncryptionProvider::Transit(transit),
        booted.registry.registry_id(),
        &booted.fixture.revision,
        &SecretResolver::new([SecretProvider::File], secret_root)
            .expect("fixture secret resolver builds"),
        &migration,
    )
    .await;

    assert!(
        matches!(result, Err(FieldEncryptionError::DataKeyUnavailable)),
        "the exact generated ciphertext must unwrap to its returned plaintext"
    );
    assert_eq!(
        key_row_count(&migration).await,
        0,
        "a mismatched generated pair must not persist key state"
    );

    drop(transit_mock.directory);
    migration_task.abort();
    booted.database.cleanup().await;
}

/// One scripted reply for the mock Transit provider.
struct TransitReply {
    method: &'static str,
    path: &'static str,
    body: Option<Value>,
    response: Value,
}

struct MockTransit {
    directory: TempDir,
    socket_path: PathBuf,
    _server: JoinHandle<()>,
}

/// Serve one Unix-socket Transit provider that answers each reply to exactly
/// one request, in order, asserting the method, path, JSON body, and the
/// trusted-proxy header the client must send.
fn spawn_transit_mock(replies: Vec<TransitReply>) -> MockTransit {
    let directory = tempfile::tempdir().expect("temporary Transit directory");
    let socket_path = directory.path().join("transit.sock");
    let listener = UnixListener::bind(&socket_path).expect("mock Transit socket binds");
    let server = tokio::spawn(async move {
        for reply in replies {
            let (mut stream, _) = listener.accept().await.expect("mock Transit accept");
            let mut request = Vec::new();
            let header_end = loop {
                let mut chunk = [0_u8; 4096];
                let read = stream.read(&mut chunk).await.expect("request reads");
                assert_ne!(read, 0, "request ended before its headers");
                request.extend_from_slice(&chunk[..read]);
                if let Some(position) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                    break position + 4;
                }
            };
            let headers = String::from_utf8_lossy(&request[..header_end]).into_owned();
            let mut lines = headers.lines();
            let request_line = lines.next().expect("request line");
            let mut parts = request_line.split_whitespace();
            assert_eq!(parts.next(), Some(reply.method));
            assert_eq!(parts.next(), Some(reply.path));
            assert!(
                headers
                    .to_ascii_lowercase()
                    .contains("x-vault-request: true"),
                "Transit request marks the trusted proxy hop"
            );
            let content_length = lines
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .map(|(_, value)| value.trim().parse::<usize>().expect("content length"))
                .unwrap_or(0);
            while request.len() < header_end + content_length {
                let mut chunk = [0_u8; 4096];
                let read = stream.read(&mut chunk).await.expect("request body reads");
                assert_ne!(read, 0, "request body ended early");
                request.extend_from_slice(&chunk[..read]);
            }
            match reply.body {
                Some(expected) => {
                    let actual: Value =
                        serde_json::from_slice(&request[header_end..header_end + content_length])
                            .expect("request JSON parses");
                    assert_eq!(actual, expected);
                }
                None => assert!(content_length == 0, "no body was expected"),
            }
            let body = serde_json::to_vec(&reply.response).expect("mock response serializes");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        }
    });
    MockTransit {
        directory,
        socket_path,
        _server: server,
    }
}

fn metadata_reply() -> TransitReply {
    TransitReply {
        method: "GET",
        path: METADATA_PATH,
        body: None,
        response: json!({
            "data": {
                "type": "aes256-gcm",
                "supports_encryption": true,
                "exportable": false,
                "derived": false,
                "allow_plaintext_backup": false,
                "latest_version": 3,
                "min_decryption_version": 1,
                "min_encryption_version": 1,
            }
        }),
    }
}

fn datakey_reply() -> TransitReply {
    TransitReply {
        method: "POST",
        path: DATAKEY_PATH,
        body: Some(json!({ "bits": 256 })),
        response: json!({
            "data": {
                "plaintext": base64::engine::general_purpose::STANDARD.encode(DEK),
                "ciphertext": WRAPPED,
            }
        }),
    }
}

fn decrypt_reply() -> TransitReply {
    decrypt_reply_with_plaintext(DEK)
}

fn decrypt_reply_with_plaintext(plaintext: [u8; 32]) -> TransitReply {
    TransitReply {
        method: "POST",
        path: DECRYPT_PATH,
        body: Some(json!({ "ciphertext": WRAPPED })),
        response: json!({ "data": { "plaintext": base64::engine::general_purpose::STANDARD.encode(plaintext) } }),
    }
}

// ---------------------------------------------------------------------------
// Write and current-read path over live key state
// ---------------------------------------------------------------------------

const LOCAL_FILE_FIELD_ENCRYPTION: &str =
    "fieldEncryption:\n  provider:\n    type: local-file\n    dekRef: secret:file/field-dek\n";
const AUTHORITY_KID: &str = "registry-platform-testing-ed25519-1";
// Each prepared server owns the process-global configured WASM runtime.
static WASM_RUNTIME_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A prepared runtime over the encrypted fixture with local-file key state.
/// The booted database stays alive with it: the package directory and the
/// administrator connection the ciphertext-at-rest assertions need both live
/// on it.
struct LiveServer {
    runtime_guard: tokio::sync::MutexGuard<'static, ()>,
    prepared: PreparedServer,
    booted: BootedDatabase,
}

impl LiveServer {
    fn registry(&self) -> &CompiledRegistry {
        &self.booted.registry
    }

    async fn shutdown(self) {
        let LiveServer {
            runtime_guard,
            prepared,
            booted,
        } = self;
        drop(prepared);
        booted.database.cleanup().await;
        drop(runtime_guard);
    }
}

async fn boot_live_server() -> LiveServer {
    boot_live_server_with_template(PROJECT_TEMPLATE).await
}

async fn boot_live_server_with_template(project_template: &str) -> LiveServer {
    let runtime_guard = WASM_RUNTIME_TEST_LOCK.lock().await;
    let booted = boot_encrypted_database_with_template(
        "https://field-encryption.example.test",
        project_template,
    )
    .await;
    let secrets = booted.directory.join("secrets");
    fs::create_dir_all(&secrets).expect("fixture secret root creates");
    write_private(
        &secrets.join("field-dek"),
        format!(
            "{}\n",
            base64::engine::general_purpose::STANDARD.encode(DEK)
        )
        .as_bytes(),
    );
    activate_local_field_key(&booted, &secrets).await;
    let config = write_runtime_config(&booted, Some(LOCAL_FILE_FIELD_ENCRYPTION.to_owned()));
    let prepared = prepare_with_connection_config_for_test(
        &config,
        booted.database.runtime_config.clone(),
        DEVELOPMENT_POSTURE,
    )
    .await
    .expect("local file key state prepares the encrypted registry");
    assert_ready(&prepared, StatusCode::OK).await;
    LiveServer {
        runtime_guard,
        prepared,
        booted,
    }
}

/// One access token for the full authenticated router: issuer, audience, and
/// authority claims match the fixture runtime configuration.
fn token_for(principal: &str, jurisdiction: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock follows epoch")
        .as_secs();
    sign_ed25519_compact_jwt(
        testing_fixtures::ED25519_PRIVATE_JWK,
        "JWT",
        AUTHORITY_KID,
        json!({
            "iss": "https://auth.example.test",
            "aud": "urn:breg:field-encryption",
            "iat": now,
            "nbf": now,
            "exp": now + 600,
            "registry_actor_kind": "service",
            "registry_principal": principal,
            // Any non-OIDC scope, so the token is not refused as identity-only.
            "scope": "registry:field-encryption:operate",
            "jurisdiction": jurisdiction,
            "purpose": "case-management",
        }),
    )
}

/// The default operator principal, inside the area-a row boundary.
fn operator_token() -> String {
    token_for("operator", "area-a")
}

async fn send(
    server: &LiveServer,
    method: Method,
    uri: &str,
    headers: &[(&'static str, String)],
    body: Option<Value>,
) -> axum::response::Response {
    send_as(server, method, uri, headers, body, &operator_token()).await
}

async fn send_as(
    server: &LiveServer,
    method: Method,
    uri: &str,
    headers: &[(&'static str, String)],
    body: Option<Value>,
    token: &str,
) -> axum::response::Response {
    let body = body.map(|value| serde_json::to_vec(&value).expect("request serializes"));
    send_bytes_as(server, method, uri, headers, body, token).await
}

async fn send_bytes_as(
    server: &LiveServer,
    method: Method,
    uri: &str,
    headers: &[(&'static str, String)],
    body: Option<Vec<u8>>,
    token: &str,
) -> axum::response::Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    for (name, value) in headers {
        builder = builder.header(*name, value.as_str());
    }
    let request = match body {
        Some(bytes) => builder.body(Body::from(bytes)),
        None => builder.body(Body::empty()),
    }
    .expect("request builds");
    server
        .prepared
        .app()
        .oneshot(request)
        .await
        .expect("router returns a response")
}

async fn body_json(response: axum::response::Response) -> Value {
    serde_json::from_slice(&body_bytes(response).await).expect("response body is JSON")
}

async fn body_bytes(response: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("response body is bounded")
        .to_vec()
}

fn response_etag(response: &axum::response::Response) -> String {
    response
        .headers()
        .get("etag")
        .expect("response carries an ETag")
        .to_str()
        .expect("ETag is text")
        .to_owned()
}

/// Create one holder and return its status, body, and ETag. `key` is the
/// per-call idempotency key, so replays stay distinguishable.
#[allow(clippy::type_complexity)]
async fn create_holder(
    server: &LiveServer,
    key: &str,
    data: Value,
) -> (StatusCode, Value, Option<String>) {
    let response = send(
        server,
        Method::POST,
        "/v1/records/holders",
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", key.to_owned()),
        ],
        Some(json!({ "data": data })),
    )
    .await;
    let etag = response
        .headers()
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let status = response.status();
    (status, body_json(response).await, etag)
}

/// The physical envelope column of one encrypted holder field.
fn envelope_column(registry: &CompiledRegistry, field_id: &str) -> String {
    registry
        .entities()
        .get("holder")
        .expect("holder entity compiles")
        .fields
        .get(field_id)
        .unwrap_or_else(|| panic!("holder field {field_id} compiles"))
        .physical_name
        .clone()
}

/// The physical blind-index column of one encrypted holder field.
fn blind_column(registry: &CompiledRegistry, field_id: &str) -> String {
    registry
        .entities()
        .get("holder")
        .expect("holder entity compiles")
        .fields
        .get(field_id)
        .unwrap_or_else(|| panic!("holder field {field_id} compiles"))
        .encryption
        .as_ref()
        .and_then(|encryption| encryption.blind_index.as_ref())
        .unwrap_or_else(|| panic!("holder field {field_id} declares a blind index"))
        .physical_name
        .clone()
}

fn holder_table(registry: &CompiledRegistry) -> String {
    registry
        .entities()
        .get("holder")
        .expect("holder entity compiles")
        .physical_table
        .clone()
}

/// Count the holder rows currently at rest.
async fn holder_row_count(server: &LiveServer) -> i64 {
    server
        .booted
        .database
        .admin
        .query_one(
            &format!(
                "SELECT count(*) FROM registry_data.{}",
                holder_table(server.registry())
            ),
            &[],
        )
        .await
        .expect("holder row count reads")
        .get(0)
}

/// The stored bytes of one encrypted column of one record.
async fn stored_column(server: &LiveServer, column: &str, record_id: &str) -> Vec<u8> {
    server
        .booted
        .database
        .admin
        .query_one(
            &format!(
                "SELECT {} FROM registry_data.{} WHERE record_id = $1",
                column,
                holder_table(server.registry())
            ),
            &[&Uuid::parse_str(record_id).expect("record id is a UUID")],
        )
        .await
        .unwrap_or_else(|error| panic!("stored column {column} reads: {error}"))
        .get(0)
}

/// The stored snapshot bytes of one revision journal row.
async fn revision_snapshot(
    server: &LiveServer,
    entity_id: &str,
    record_id: &str,
    revision: i64,
) -> Vec<u8> {
    server
        .booted
        .database
        .admin
        .query_one(
            "SELECT snapshot FROM registry_internal.registry_revisions
             WHERE entity_id = $1 AND record_id = $2 AND record_revision = $3",
            &[
                &entity_id,
                &Uuid::parse_str(record_id).expect("record id is a UUID"),
                &revision,
            ],
        )
        .await
        .unwrap_or_else(|error| panic!("revision {revision} snapshot reads: {error}"))
        .get(0)
}

/// Corrupt one base64 character of the first tagged envelope member in a
/// stored snapshot without touching any other byte, so the tamper targets the
/// envelope alone.
fn tamper_encrypted_member(snapshot: &[u8]) -> Vec<u8> {
    let text = String::from_utf8(snapshot.to_vec()).expect("snapshot is UTF-8");
    let tag = "\"__bregEncryptedV1\":\"";
    let start = text.find(tag).expect("snapshot carries a tagged member");
    let payload_start = start + tag.len();
    let payload_end = text[payload_start..].find('"').expect("member value ends") + payload_start;
    assert!(payload_end > payload_start, "member carries base64 bytes");
    let mut tampered = text.into_bytes();
    let flipped = if tampered[payload_start] == b'A' {
        b'B'
    } else {
        b'A'
    };
    tampered[payload_start] = flipped;
    tampered
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn encrypted_fields_round_trip_and_store_only_envelopes() {
    let server = boot_live_server().await;

    // The mutation response decrypts at the response edge.
    let (status, created, etag) = create_holder(
        &server,
        "round-trip-create",
        json!({
            "jurisdiction": "area-a",
            "label": "round-trip",
            "secret": "gamma-seven",
            "code": "ABC-1234",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["data"]["domainData"]["secret"], "gamma-seven");
    assert_eq!(created["data"]["domainData"]["code"], "ABC-1234");
    assert!(etag.is_some(), "the create response carries an ETag");
    let record_id = created["data"]["recordId"]
        .as_str()
        .expect("record identifier is present")
        .to_owned();

    // Current reads decrypt at the response edge too.
    let fetched = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}"),
        &[],
        None,
    )
    .await;
    assert_eq!(fetched.status(), StatusCode::OK);
    let fetched = body_json(fetched).await;
    assert_eq!(fetched["data"]["domainData"]["secret"], "gamma-seven");
    assert_eq!(fetched["data"]["domainData"]["code"], "ABC-1234");
    assert_eq!(fetched["data"]["domainData"]["big"], Value::Null);

    let listed = send(
        &server,
        Method::GET,
        "/v1/records/holders?$select=jurisdiction,label,secret,code,big",
        &[],
        None,
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed = body_json(listed).await;
    let items = listed["items"].as_array().expect("list items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["domainData"]["secret"], "gamma-seven");

    // At rest, only envelope and blind-index bytes exist.
    let secret_envelope = stored_column(
        &server,
        &envelope_column(server.registry(), "secret"),
        &record_id,
    )
    .await;
    assert!(
        !secret_envelope
            .windows(b"gamma-seven".len())
            .any(|window| window == b"gamma-seven"),
        "the secret envelope does not contain its plaintext"
    );
    assert!(
        secret_envelope.len() > 32,
        "the envelope carries nonce, ciphertext, and tag"
    );
    let blind = stored_column(
        &server,
        &blind_column(server.registry(), "secret"),
        &record_id,
    )
    .await;
    assert_eq!(blind.len(), 32, "the blind index is one HMAC-SHA256 digest");
    let code_envelope = stored_column(
        &server,
        &envelope_column(server.registry(), "code"),
        &record_id,
    )
    .await;
    assert!(
        !code_envelope
            .windows(b"ABC-1234".len())
            .any(|window| window == b"ABC-1234"),
        "the code envelope does not contain its plaintext"
    );

    // The registry_source view exposes neither the envelopes nor the indexes.
    let registry = server.registry();
    let holder = registry.entities().get("holder").expect("holder compiles");
    let view_name = holder.source_relation.sql_name.clone();
    let encrypted_columns = vec![
        envelope_column(registry, "secret"),
        envelope_column(registry, "code"),
        envelope_column(registry, "big"),
        blind_column(registry, "secret"),
    ];
    let exposed: i64 = server
        .booted
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM information_schema.columns
             WHERE table_schema = 'registry_source' AND table_name = $1
               AND column_name = ANY($2)",
            &[&view_name, &encrypted_columns],
        )
        .await
        .expect("source view columns read")
        .get(0);
    assert_eq!(exposed, 0, "the source view excludes encrypted columns");

    // The revision snapshot keeps the tagged member, so journal comparison
    // canonicalizes byte-identically without decryption.
    let snapshot: Vec<u8> = server
        .booted
        .database
        .admin
        .query_one(
            "SELECT snapshot FROM registry_internal.registry_revisions
             WHERE entity_id = 'holder' AND record_id = $1 AND record_revision = 1",
            &[&Uuid::parse_str(&record_id).expect("record id is a UUID")],
        )
        .await
        .expect("revision 1 snapshot exists")
        .get(0);
    let snapshot = String::from_utf8(snapshot).expect("snapshot is UTF-8");
    assert!(
        snapshot.contains("__bregEncryptedV1"),
        "the snapshot carries the tagged member: {snapshot}"
    );
    assert!(!snapshot.contains("gamma-seven"));
    assert!(!snapshot.contains("ABC-1234"));

    // The idempotency cache stores the sealed body the replay path serves
    // from: no plaintext member ever lands in registry_idempotency.
    let cached = cached_response_body(&server, "record").await;
    assert!(
        cached.contains("__bregEncryptedV1"),
        "the cached create response keeps the tagged member: {cached}"
    );
    assert!(!cached.contains("gamma-seven"));
    assert!(!cached.contains("ABC-1234"));

    server.shutdown().await;
}

/// An encrypted value long enough that its stored envelope exceeds 57 bytes,
/// so PostgreSQL's `encode(..., 'base64')` wraps the projection at 76
/// characters. Every read projection must still hand back the plaintext.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_envelopes_read_back_through_every_read_projection() {
    let server = boot_live_server().await;
    let long_secret = "long-secret-value-".repeat(10);
    let (status, created, _etag) = create_holder(
        &server,
        "long-envelope-create",
        json!({
            "jurisdiction": "area-a",
            "label": "long-envelope",
            "secret": long_secret,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["data"]["domainData"]["secret"], long_secret);
    let record_id = created["data"]["recordId"]
        .as_str()
        .expect("record identifier is present")
        .to_owned();

    let envelope = stored_column(
        &server,
        &envelope_column(server.registry(), "secret"),
        &record_id,
    )
    .await;
    assert!(
        envelope.len() > 57,
        "the envelope must wrap PostgreSQL's base64 output: {} bytes",
        envelope.len()
    );

    let fetched = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}"),
        &[],
        None,
    )
    .await;
    assert_eq!(fetched.status(), StatusCode::OK);
    let fetched = body_json(fetched).await;
    assert_eq!(fetched["data"]["domainData"]["secret"], long_secret);

    let listed = send(
        &server,
        Method::GET,
        "/v1/records/holders?$select=jurisdiction,label,secret",
        &[],
        None,
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed = body_json(listed).await;
    let items = listed["items"].as_array().expect("list items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["domainData"]["secret"], long_secret);

    let snapshot = send(
        &server,
        Method::GET,
        "/v1/records/holders:snapshot?$select=jurisdiction,label,secret",
        &[],
        None,
    )
    .await;
    assert_eq!(snapshot.status(), StatusCode::OK);
    let snapshot = body_json(snapshot).await;
    assert_eq!(snapshot["items"][0]["domainData"]["secret"], long_secret);

    let revisions = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}/revisions"),
        &[],
        None,
    )
    .await;
    assert_eq!(revisions.status(), StatusCode::OK);
    let revisions = body_json(revisions).await;
    assert_eq!(revisions["items"][0]["domainData"]["secret"], long_secret);

    let detail = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}/revisions/1"),
        &[],
        None,
    )
    .await;
    assert_eq!(detail.status(), StatusCode::OK);
    let detail = body_json(detail).await;
    assert_eq!(detail["data"]["domainData"]["secret"], long_secret);

    server.shutdown().await;
}

/// The single stored idempotency body of one result kind, as UTF-8 text.
async fn cached_response_body(server: &LiveServer, result_kind: &str) -> String {
    let rows = server
        .booted
        .database
        .admin
        .query(
            "SELECT convert_from(response_body, 'UTF8')
               FROM registry_internal.registry_idempotency
              WHERE result_kind = $1",
            &[&result_kind],
        )
        .await
        .expect("cached responses read");
    assert_eq!(
        rows.len(),
        1,
        "exactly one {result_kind} response is cached"
    );
    rows.first().expect("row exists").get(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sealed_idempotency_bodies_serve_plaintext_and_replay_exactly() {
    let server = boot_live_server().await;

    // Direct mutation: the served create opens the sealed members while the
    // cached row keeps them tagged.
    let (status, created, etag) = create_holder(
        &server,
        "sealed-idempotency-create",
        json!({
            "jurisdiction": "area-a",
            "label": "sealed-create",
            "secret": "omega-three",
            "code": "QRS-7777",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["data"]["domainData"]["secret"], "omega-three");
    assert_eq!(created["data"]["domainData"]["code"], "QRS-7777");
    let record_id = created["data"]["recordId"]
        .as_str()
        .expect("record identifier is present")
        .to_owned();
    let cached_create = cached_response_body(&server, "record").await;
    assert!(
        cached_create.contains("__bregEncryptedV1"),
        "the cached create keeps the tagged member: {cached_create}"
    );
    assert!(!cached_create.contains("omega-three"));
    assert!(!cached_create.contains("QRS-7777"));

    // The replay serves the identical opened plaintext from that sealed row.
    let replayed = send(
        &server,
        Method::POST,
        "/v1/records/holders",
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "sealed-idempotency-create".to_owned()),
        ],
        Some(json!({ "data": {
            "jurisdiction": "area-a",
            "label": "sealed-create",
            "secret": "omega-three",
            "code": "QRS-7777",
        }})),
    )
    .await;
    assert_eq!(replayed.status(), StatusCode::CREATED);
    assert_eq!(body_json(replayed).await, created);
    assert_eq!(
        cached_response_body(&server, "record").await,
        cached_create,
        "the replay does not rewrite the cached sealed body"
    );

    // Batch import: the same contract over the batch body, whose snapshot and
    // per-item id and revision sit beside the sealed data members.
    let batch_body = json!({
        "changeContext": {
            "kind": "correction",
            "reasonCode": "holder-corrected",
            "sourceReferences": ["holder:sealed"]
        },
        "items": [
            {"operation": "create", "data": {
                "jurisdiction": "area-a",
                "label": "sealed-batch-created",
                "secret": "sigma-five",
                "code": "TUV-8888"
            }},
            {"operation": "patch", "recordId": record_id,
             "ifMatch": etag.expect("the create carries an ETag"),
             "patch": [{"op": "replace", "path": "/data/secret", "value": "omega-four"}]}
        ]
    });
    let batch = send(
        &server,
        Method::POST,
        "/v1/records/holders:batch",
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "sealed-idempotency-batch".to_owned()),
        ],
        Some(batch_body.clone()),
    )
    .await;
    assert_eq!(batch.status(), StatusCode::OK);
    let batch_served = body_bytes(batch).await;
    let batch_json: Value = serde_json::from_slice(&batch_served).expect("batch response is JSON");
    assert!(batch_json["snapshot"]
        .as_str()
        .is_some_and(|snapshot| !snapshot.is_empty()));
    assert_eq!(batch_json["results"][0]["operation"], "create");
    assert_eq!(
        batch_json["results"][0]["record"]["domainData"]["secret"],
        "sigma-five"
    );
    assert_eq!(
        batch_json["results"][0]["record"]["domainData"]["code"],
        "TUV-8888"
    );
    assert_eq!(batch_json["results"][1]["operation"], "patch");
    assert_eq!(
        batch_json["results"][1]["record"]["recordId"],
        json!(record_id)
    );
    assert_eq!(
        batch_json["results"][1]["record"]["domainData"]["secret"],
        "omega-four"
    );
    let cached_batch = cached_response_body(&server, "batch").await;
    assert!(
        cached_batch.contains("__bregEncryptedV1"),
        "the cached batch keeps the tagged members: {cached_batch}"
    );
    assert!(!cached_batch.contains("sigma-five"));
    assert!(!cached_batch.contains("TUV-8888"));
    assert!(!cached_batch.contains("omega-four"));

    // The batch replay serves byte-identical opened plaintext.
    let batch_replay = send(
        &server,
        Method::POST,
        "/v1/records/holders:batch",
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "sealed-idempotency-batch".to_owned()),
        ],
        Some(batch_body),
    )
    .await;
    assert_eq!(batch_replay.status(), StatusCode::OK);
    assert_eq!(body_bytes(batch_replay).await, batch_served);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blind_index_lookup_resolves_normalized_equality() {
    let server = boot_live_server().await;
    let (status, created, _) = create_holder(
        &server,
        "lookup-create",
        json!({
            "jurisdiction": "area-a",
            "label": "lookup-target",
            "secret": "gamma-seven",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let record_id = created["data"]["recordId"]
        .as_str()
        .expect("record identifier is present")
        .to_owned();

    let lookup = send(
        &server,
        Method::POST,
        "/v1/records/holders:lookup?$select=jurisdiction,label,secret",
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "lookup-hit".to_owned()),
        ],
        Some(json!({"selector": "by-secret", "values": {"secret": "  GAMMA-SEVEN "}})),
    )
    .await;
    assert_eq!(lookup.status(), StatusCode::OK);
    let lookup = body_json(lookup).await;
    assert_eq!(lookup["data"]["recordId"], record_id);
    assert_eq!(lookup["data"]["domainData"]["secret"], "gamma-seven");

    // A value nothing normalizes to leaves the lookup unresolved and the
    // response value-free.
    let unresolved = send(
        &server,
        Method::POST,
        "/v1/records/holders:lookup?$select=jurisdiction,label,secret",
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "lookup-miss".to_owned()),
        ],
        Some(json!({"selector": "by-secret", "values": {"secret": "unknown-value"}})),
    )
    .await;
    assert_eq!(unresolved.status(), StatusCode::NOT_FOUND);
    let unresolved = body_json(unresolved).await;
    assert_eq!(unresolved["code"], "lookup.unresolved");
    assert!(!unresolved.to_string().contains("unknown-value"));

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blind_index_unique_violation_maps_to_conflict() {
    let server = boot_live_server().await;
    let (status, _, _) = create_holder(
        &server,
        "unique-first",
        json!({
            "jurisdiction": "area-a",
            "label": "unique-first",
            "secret": "alpha-one",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // The trim-and-uppercase normalization makes "ALPHA-ONE" collide on the
    // unique blind index, and the violation surfaces as an ordinary conflict.
    let (status, body, _) = create_holder(
        &server,
        "unique-second",
        json!({
            "jurisdiction": "area-a",
            "label": "unique-second",
            "secret": "ALPHA-ONE",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "mutation.conflict");
    assert!(!body.to_string().contains("ALPHA-ONE"));
    assert_eq!(holder_row_count(&server).await, 1);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_encrypted_plaintext_is_refused() {
    let server = boot_live_server().await;
    let (status, body, _) = create_holder(
        &server,
        "oversize",
        json!({
            "jurisdiction": "area-a",
            "label": "oversize",
            "secret": "gamma-seven",
            "big": "x".repeat(70_000),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "request.invalid");
    assert_eq!(holder_row_count(&server).await, 0, "no row was written");

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_envelope_fails_closed_and_sibling_entity_serves() {
    let server = boot_live_server().await;

    // A sibling entity without encrypted fields keeps serving.
    let note = send(
        &server,
        Method::POST,
        "/v1/records/notes",
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "tamper-note".to_owned()),
        ],
        Some(json!({"data": {"text": "plain note"}})),
    )
    .await;
    assert_eq!(note.status(), StatusCode::CREATED);

    let (status, created, _) = create_holder(
        &server,
        "tamper-create",
        json!({
            "jurisdiction": "area-a",
            "label": "tamper-target",
            "secret": "gamma-seven",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let record_id = created["data"]["recordId"]
        .as_str()
        .expect("record identifier is present")
        .to_owned();

    // Corrupt one tag byte of the stored envelope directly in the database.
    let envelope = envelope_column(server.registry(), "secret");
    server
        .booted
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{table}
                 SET {envelope} = set_byte(
                     {envelope},
                     octet_length({envelope}) - 1,
                     get_byte({envelope}, octet_length({envelope}) - 1) # 1)
                 WHERE record_id = $1",
                table = holder_table(server.registry()),
            ),
            &[&Uuid::parse_str(&record_id).expect("record id is a UUID")],
        )
        .await
        .expect("tampered envelope writes");

    let fetched = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}"),
        &[],
        None,
    )
    .await;
    assert_eq!(fetched.status(), StatusCode::SERVICE_UNAVAILABLE);
    let fetched = body_json(fetched).await;
    assert_eq!(fetched["code"], "runtime.field-encryption.unavailable");
    assert!(
        !fetched.to_string().contains("gamma"),
        "the refusal stays value-free"
    );

    let listed = send(
        &server,
        Method::GET,
        "/v1/records/holders?$select=jurisdiction,label,secret",
        &[],
        None,
    )
    .await;
    assert_eq!(
        listed.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "a listing that would surface the tampered row fails closed too"
    );

    let notes = send(
        &server,
        Method::GET,
        "/v1/records/notes?$select=text",
        &[],
        None,
    )
    .await;
    assert_eq!(notes.status(), StatusCode::OK);
    let notes = body_json(notes).await;
    let items = notes["items"].as_array().expect("note items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["domainData"]["text"], "plain note");

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aad_binds_the_record_row() {
    let server = boot_live_server().await;
    let (_, first, _) = create_holder(
        &server,
        "aad-first",
        json!({
            "jurisdiction": "area-a",
            "label": "aad-first",
            "secret": "alpha-secret",
        }),
    )
    .await;
    let (_, second, _) = create_holder(
        &server,
        "aad-second",
        json!({
            "jurisdiction": "area-a",
            "label": "aad-second",
            "secret": "beta-secret",
        }),
    )
    .await;
    let first_id = first["data"]["recordId"]
        .as_str()
        .expect("first record identifier is present")
        .to_owned();
    let second_id = second["data"]["recordId"]
        .as_str()
        .expect("second record identifier is present")
        .to_owned();

    // Move the first record's envelope onto the second row. The envelope's
    // AAD names the first record, so it must not open there. The blind index
    // stays per-row: its unique index would refuse the copy anyway.
    let envelope = envelope_column(server.registry(), "secret");
    server
        .booted
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{table} AS target
                 SET {envelope} = source.{envelope}
                 FROM registry_data.{table} AS source
                 WHERE source.record_id = $1 AND target.record_id = $2",
                table = holder_table(server.registry()),
            ),
            &[
                &Uuid::parse_str(&first_id).expect("first record id is a UUID"),
                &Uuid::parse_str(&second_id).expect("second record id is a UUID"),
            ],
        )
        .await
        .expect("row-move tamper writes");

    let moved = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{second_id}"),
        &[],
        None,
    )
    .await;
    assert_eq!(moved.status(), StatusCode::SERVICE_UNAVAILABLE);
    let moved = body_json(moved).await;
    assert_eq!(moved["code"], "runtime.field-encryption.unavailable");
    assert!(
        !moved.to_string().contains("secret"),
        "the refusal stays value-free"
    );

    let original = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{first_id}"),
        &[],
        None,
    )
    .await;
    assert_eq!(original.status(), StatusCode::OK);
    let original = body_json(original).await;
    assert_eq!(original["data"]["domainData"]["secret"], "alpha-secret");

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn patch_replaces_the_envelope_and_test_op_is_refused() {
    let server = boot_live_server().await;
    let (status, created, create_etag) = create_holder(
        &server,
        "patch-create",
        json!({
            "jurisdiction": "area-a",
            "label": "patch-target",
            "secret": "gamma-seven",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let record_id = created["data"]["recordId"]
        .as_str()
        .expect("record identifier is present")
        .to_owned();
    let before = stored_column(
        &server,
        &envelope_column(server.registry(), "secret"),
        &record_id,
    )
    .await;

    let patched = send(
        &server,
        Method::PATCH,
        &format!("/v1/records/holders/{record_id}"),
        &[
            ("content-type", "application/json-patch+json".to_owned()),
            ("idempotency-key", "patch-replace".to_owned()),
            ("if-match", create_etag.expect("create carries an ETag")),
        ],
        Some(json!([
            {"op": "replace", "path": "/data/secret", "value": "delta-two"},
        ])),
    )
    .await;
    assert_eq!(patched.status(), StatusCode::OK);
    let patched_etag = response_etag(&patched);
    let patched = body_json(patched).await;
    assert_eq!(patched["data"]["domainData"]["secret"], "delta-two");

    // The stored envelope was resealed, not edited in place.
    let after = stored_column(
        &server,
        &envelope_column(server.registry(), "secret"),
        &record_id,
    )
    .await;
    assert_ne!(before, after);

    let fetched = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}"),
        &[],
        None,
    )
    .await;
    assert_eq!(fetched.status(), StatusCode::OK);
    let fetched = body_json(fetched).await;
    assert_eq!(fetched["data"]["domainData"]["secret"], "delta-two");

    // The blind index followed the new value.
    let lookup = send(
        &server,
        Method::POST,
        "/v1/records/holders:lookup?$select=label,secret",
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "patch-lookup".to_owned()),
        ],
        Some(json!({"selector": "by-secret", "values": {"secret": "delta-two"}})),
    )
    .await;
    assert_eq!(lookup.status(), StatusCode::OK);

    // A JSON-Patch test against an opaque envelope can neither pass nor fail
    // honestly, so the operation is refused instead of compared.
    let tested = send(
        &server,
        Method::PATCH,
        &format!("/v1/records/holders/{record_id}"),
        &[
            ("content-type", "application/json-patch+json".to_owned()),
            ("idempotency-key", "patch-test-op".to_owned()),
            ("if-match", patched_etag),
        ],
        Some(json!([
            {"op": "test", "path": "/data/secret", "value": "delta-two"},
        ])),
    )
    .await;
    assert_eq!(tested.status(), StatusCode::BAD_REQUEST);
    let tested = body_json(tested).await;
    assert_eq!(tested["code"], "request.invalid");

    server.shutdown().await;
}

// ---------------------------------------------------------------------------
// History and revision read edges
// ---------------------------------------------------------------------------

/// Create one holder, patch its secret, and return the record id. The holder
/// ends at revision 2 with `delta-nine` sealed in place of `gamma-seven`.
async fn holder_at_revision_two(server: &LiveServer, key: &str) -> String {
    let (status, created, etag) = create_holder(
        server,
        key,
        json!({
            "jurisdiction": "area-a",
            "label": "history-target",
            "secret": "gamma-seven",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let record_id = created["data"]["recordId"]
        .as_str()
        .expect("record identifier is present")
        .to_owned();
    let patched = send(
        server,
        Method::PATCH,
        &format!("/v1/records/holders/{record_id}"),
        &[
            ("content-type", "application/json-patch+json".to_owned()),
            ("idempotency-key", format!("{key}-patch")),
            ("if-match", etag.expect("create carries an ETag")),
        ],
        Some(json!([
            {"op": "replace", "path": "/data/secret", "value": "delta-nine"},
        ])),
    )
    .await;
    assert_eq!(patched.status(), StatusCode::OK);
    record_id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revision_and_history_reads_decrypt_at_the_response_edge() {
    // The decoder keeps its own copy of the envelope tag because it cannot
    // link the runtime-only crypto crate; this pins the two together.
    assert_eq!(
        registry_breg::history_schema::ENVELOPE_MEMBER_TAG,
        registry_platform_crypto::field_encryption::ENVELOPE_MEMBER_TAG
    );
    let server = boot_live_server().await;
    let record_id = holder_at_revision_two(&server, "history-edge").await;

    // The revision list serves both revisions with opened members.
    let listed = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}/revisions"),
        &[],
        None,
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed = body_json(listed).await;
    let items = listed["items"].as_array().expect("revision items");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["revisionId"], "2");
    assert_eq!(items[0]["domainData"]["secret"], "delta-nine");
    assert_eq!(items[1]["domainData"]["secret"], "gamma-seven");

    // The revision detail read opens the same stored member.
    let detail = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}/revisions/1"),
        &[],
        None,
    )
    .await;
    assert_eq!(detail.status(), StatusCode::OK);
    let detail = body_json(detail).await;
    assert_eq!(detail["data"]["domainData"]["secret"], "gamma-seven");

    // The stored-record snapshot query surface opens the latest revision.
    let snapshot = send(
        &server,
        Method::GET,
        "/v1/records/holders:snapshot?$select=jurisdiction,label,secret&$count=true",
        &[],
        None,
    )
    .await;
    assert_eq!(snapshot.status(), StatusCode::OK);
    let snapshot = body_json(snapshot).await;
    let items = snapshot["items"].as_array().expect("snapshot items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["domainData"]["secret"], "delta-nine");

    // Every stored revision snapshot keeps only the tagged member.
    for revision in [1, 2] {
        let bytes = revision_snapshot(&server, "holder", &record_id, revision).await;
        let text = String::from_utf8(bytes).expect("snapshot is UTF-8");
        assert!(
            text.contains("__bregEncryptedV1"),
            "revision {revision} keeps the tagged member: {text}"
        );
        assert!(!text.contains("gamma-seven"));
        assert!(!text.contains("delta-nine"));
    }

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_revision_snapshot_fails_closed_and_sibling_surfaces_serve() {
    let server = boot_live_server().await;

    let note = send(
        &server,
        Method::POST,
        "/v1/records/notes",
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "history-tamper-note".to_owned()),
        ],
        Some(json!({"data": {"text": "plain note"}})),
    )
    .await;
    assert_eq!(note.status(), StatusCode::CREATED);

    let record_id = holder_at_revision_two(&server, "history-tamper").await;

    // Corrupt revision 1's tagged envelope directly in the journal.
    let stored = revision_snapshot(&server, "holder", &record_id, 1).await;
    let tampered = tamper_encrypted_member(&stored);
    server
        .booted
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_revisions SET snapshot = $1
             WHERE entity_id = 'holder' AND record_id = $2 AND record_revision = 1",
            &[
                &tampered,
                &Uuid::parse_str(&record_id).expect("record id is a UUID"),
            ],
        )
        .await
        .expect("tampered revision snapshot writes");

    // The listing that would surface the tampered revision refuses closed,
    // value-free.
    let listed = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}/revisions"),
        &[],
        None,
    )
    .await;
    assert_eq!(listed.status(), StatusCode::SERVICE_UNAVAILABLE);
    let listed = body_json(listed).await;
    assert_eq!(listed["code"], "runtime.field-encryption.unavailable");
    assert!(
        !listed.to_string().contains("gamma"),
        "the refusal stays value-free"
    );

    // The tampered revision's own detail read refuses the same way, while the
    // untampered revision beside it still serves.
    let tampered_detail = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}/revisions/1"),
        &[],
        None,
    )
    .await;
    assert_eq!(tampered_detail.status(), StatusCode::SERVICE_UNAVAILABLE);
    let tampered_detail = body_json(tampered_detail).await;
    assert_eq!(
        tampered_detail["code"],
        "runtime.field-encryption.unavailable"
    );

    let intact_detail = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}/revisions/2"),
        &[],
        None,
    )
    .await;
    assert_eq!(intact_detail.status(), StatusCode::OK);
    let intact_detail = body_json(intact_detail).await;
    assert_eq!(intact_detail["data"]["domainData"]["secret"], "delta-nine");

    // The live row and the latest-revision snapshot surface never read the
    // tampered journal row, and the sibling entity keeps serving.
    let fetched = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}"),
        &[],
        None,
    )
    .await;
    assert_eq!(fetched.status(), StatusCode::OK);

    let snapshot = send(
        &server,
        Method::GET,
        "/v1/records/holders:snapshot?$select=jurisdiction,label,secret",
        &[],
        None,
    )
    .await;
    assert_eq!(snapshot.status(), StatusCode::OK);

    let notes = send(
        &server,
        Method::GET,
        "/v1/records/notes?$select=text",
        &[],
        None,
    )
    .await;
    assert_eq!(notes.status(), StatusCode::OK);

    server.shutdown().await;
}

const ACTION_AND_PROPOSAL_BLOCK: &str = r#"actions:
  update-holder-secret:
    execution:
      mode: immediate
    inputs:
      - {id: holder, type: reference, target: holder, required: true, classification: restricted}
      - {id: secret, type: string, maximumLength: 256, required: true, classification: restricted}
      - {id: code, type: string, maximumLength: 32, required: true, classification: restricted}
    plan:
      type: fixed
      effects:
        - id: update-holder
          target: {fromInput: holder}
          operation: patch
          set:
            secret: {fromInput: secret}
            code: {fromInput: code}
  update-holder-label:
    execution:
      mode: proposal
      proposal:
        review: {type: none}
        application: {mode: manual}
        retention: {mode: retain}
    inputs:
      - {id: holder, type: reference, target: holder, required: true, classification: restricted}
      - {id: label, type: string, maximumLength: 128, required: true, classification: public}
    plan:
      type: fixed
      effects:
        - id: update-label
          target: {fromInput: holder}
          operation: patch
          set:
            label: {fromInput: label}
"#;

const ACTION_AND_PROPOSAL_PERMISSIONS: &str = r#"      actions:
        - action: update-holder-secret
          operations: [invoke]
          results: [update-holder]
          targets:
            - recordType: holder
              rowBoundaries:
                - {field: jurisdiction, claim: jurisdiction, operator: equals}
        - action: update-holder-label
          operations: [start]
          targets:
            - recordType: holder
              rowBoundaries:
                - {field: jurisdiction, claim: jurisdiction, operator: equals}
      proposals:
        - action: update-holder-label
          operations: [get, edit, submit, apply]
          party: owner
          readableInputs: [holder, label]
          targets:
            - recordType: holder
              rowBoundaries:
                - {field: jurisdiction, claim: jurisdiction, operator: equals}
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immediate_action_seals_encrypted_field_while_proposal_write_is_refused_before_execution() {
    let valid_template = format!(
        "{}{}{}",
        PROJECT_TEMPLATE.replace(
            "accessProfiles:\n",
            &format!("{ACTION_AND_PROPOSAL_BLOCK}accessProfiles:\n")
        ),
        "",
        ACTION_AND_PROPOSAL_PERMISSIONS
    );

    // Turning the encrypted-field writer into a Proposal is refused at check
    // time before any package build or PostgreSQL execution.
    let module = parse_module_yaml(MODULE_SOURCE.as_bytes()).expect("fixture module parses");
    let unsupported_yaml = valid_template
        .replace(
            "  update-holder-secret:\n    execution:\n      mode: immediate\n",
            "  update-holder-secret:\n    execution:\n      mode: proposal\n      proposal:\n        review: {type: none}\n        application: {mode: manual}\n        retention: {mode: retain}\n",
        )
        .replace(
            "        - action: update-holder-secret\n          operations: [invoke]\n          results: [update-holder]\n",
            "        - action: update-holder-secret\n          operations: [start]\n",
        )
        + r#"        - action: update-holder-secret
          operations: [get, edit, submit, apply]
          party: owner
          readableInputs: [holder, secret, code]
          targets:
            - recordType: holder
              rowBoundaries:
                - {field: jurisdiction, claim: jurisdiction, operator: equals}
"#;
    let unsupported_bytes = project_source(&unsupported_yaml, &module_digest(&module));
    let unsupported_project =
        parse_project_yaml(&unsupported_bytes).expect("unsupported Proposal fixture parses");
    let failure = compile_project(&unsupported_project, &[module], CompileProfile::Production)
        .expect_err("Proposal writing encrypted fields must be refused before deployment");
    let refusal_paths = failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "breg.proposal.effect-field-encrypted")
        .map(|diagnostic| {
            assert!(
                diagnostic.message.contains("update-holder-secret")
                    && diagnostic.message.contains("immediate Action"),
                "expected Action and repair guidance: {}",
                diagnostic.message
            );
            diagnostic.path.as_str()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        refusal_paths,
        vec![
            "actions[id=update-holder-secret].plan.effects[id=update-holder].set.code",
            "actions[id=update-holder-secret].plan.effects[id=update-holder].set.secret",
        ]
    );

    // Boot real PostgreSQL with the valid immediate Action and plaintext Proposal.
    let server = boot_live_server_with_template(&valid_template).await;
    let (status, created, _) = create_holder(
        &server,
        "action-encrypted-create",
        json!({
            "jurisdiction": "area-a",
            "label": "action-initial",
            "secret": "initial-secret",
            "code": "INIT-0001",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let record_id = created["data"]["recordId"]
        .as_str()
        .expect("record identifier is present")
        .to_owned();
    let before_secret = stored_column(
        &server,
        &envelope_column(server.registry(), "secret"),
        &record_id,
    )
    .await;
    let before_code = stored_column(
        &server,
        &envelope_column(server.registry(), "code"),
        &record_id,
    )
    .await;

    // Immediate Action writes both encrypted fields, resealing them at rest.
    let condition = send(
        &server,
        Method::POST,
        "/v1/actions/update-holder-secret/target-conditions",
        &[("content-type", "application/json".to_owned())],
        Some(json!({"input": {"holder": record_id}})),
    )
    .await;
    assert_eq!(condition.status(), StatusCode::OK);
    let condition = body_json(condition).await;

    let invoked = send(
        &server,
        Method::POST,
        "/v1/actions/update-holder-secret",
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "action-encrypted-write".to_owned()),
        ],
        Some(json!({
            "input": {
                "holder": record_id,
                "secret": "action-sealed-secret",
                "code": "ACT-9999",
            },
            "preconditions": condition["preconditions"].clone(),
        })),
    )
    .await;
    assert_eq!(invoked.status(), StatusCode::OK);
    let invoked = body_json(invoked).await;
    assert_eq!(invoked["results"]["update-holder"]["recordId"], record_id);
    assert_eq!(invoked["results"]["update-holder"]["revision"], 2);

    // Stored envelopes changed and hold no plaintext.
    let after_secret = stored_column(
        &server,
        &envelope_column(server.registry(), "secret"),
        &record_id,
    )
    .await;
    let after_code = stored_column(
        &server,
        &envelope_column(server.registry(), "code"),
        &record_id,
    )
    .await;
    assert_ne!(before_secret, after_secret);
    assert_ne!(before_code, after_code);
    assert!(after_secret.len() > 32);
    assert!(
        !after_secret
            .windows(b"action-sealed-secret".len())
            .any(|window| window == b"action-sealed-secret"),
        "the action-written secret envelope must not contain plaintext"
    );
    assert!(
        !after_code
            .windows(b"ACT-9999".len())
            .any(|window| window == b"ACT-9999"),
        "the action-written code envelope must not contain plaintext"
    );
    let blind = stored_column(
        &server,
        &blind_column(server.registry(), "secret"),
        &record_id,
    )
    .await;
    assert_eq!(blind.len(), 32);

    // Revision 2 snapshot stays sealed with tagged envelopes, and cached
    // idempotency bodies never retain encrypted plaintext.
    let rev2_snapshot =
        String::from_utf8(revision_snapshot(&server, "holder", &record_id, 2).await)
            .expect("revision 2 snapshot is UTF-8");
    assert!(
        rev2_snapshot.contains("__bregEncryptedV1"),
        "{rev2_snapshot}"
    );
    assert!(!rev2_snapshot.contains("action-sealed-secret"));
    assert!(!rev2_snapshot.contains("ACT-9999"));
    let cached_rows = server
        .booted
        .database
        .admin
        .query(
            "SELECT convert_from(response_body, 'UTF8') FROM registry_internal.registry_idempotency",
            &[],
        )
        .await
        .expect("idempotency responses read");
    assert!(
        cached_rows.len() >= 2,
        "create and immediate action responses are cached"
    );
    for row in cached_rows {
        let body: String = row.get(0);
        assert!(!body.contains("action-sealed-secret"), "{body}");
        assert!(!body.contains("ACT-9999"), "{body}");
    }

    // Current read and blind-index lookup resolve the newly sealed value.
    let fetched = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}"),
        &[],
        None,
    )
    .await;
    assert_eq!(fetched.status(), StatusCode::OK);
    let fetched = body_json(fetched).await;
    assert_eq!(
        fetched["data"]["domainData"]["secret"],
        "action-sealed-secret"
    );
    assert_eq!(fetched["data"]["domainData"]["code"], "ACT-9999");

    let lookup = send(
        &server,
        Method::POST,
        "/v1/records/holders:lookup?$select=label,secret,code",
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "action-encrypted-lookup".to_owned()),
        ],
        Some(json!({"selector": "by-secret", "values": {"secret": "  ACTION-SEALED-SECRET "}})),
    )
    .await;
    assert_eq!(lookup.status(), StatusCode::OK);
    let lookup = body_json(lookup).await;
    assert_eq!(lookup["data"]["recordId"], record_id);
    assert_eq!(
        lookup["data"]["domainData"]["secret"],
        "action-sealed-secret"
    );

    // Existing support: a Proposal patching only plaintext `label` on the same
    // encrypted Record type still succeeds and preserves untouched envelopes.
    let started = send(
        &server,
        Method::POST,
        "/v1/actions/update-holder-label/proposals",
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "proposal-plaintext-start".to_owned()),
        ],
        Some(json!({"input": {"holder": record_id, "label": "proposal-renamed"}})),
    )
    .await;
    assert_eq!(started.status(), StatusCode::CREATED);
    let draft_etag = response_etag(&started);
    let started = body_json(started).await;
    let proposal_id = started["id"]
        .as_str()
        .expect("proposal identifier is present")
        .to_owned();

    let submitted = send(
        &server,
        Method::POST,
        &format!("/v1/proposals/{proposal_id}/submit"),
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "proposal-plaintext-submit".to_owned()),
            ("if-match", draft_etag),
        ],
        Some(json!({})),
    )
    .await;
    assert_eq!(submitted.status(), StatusCode::OK);
    let submitted_etag = response_etag(&submitted);
    let submitted = body_json(submitted).await;
    let submission_version = submitted["submissionVersion"]
        .as_u64()
        .expect("submissionVersion is present");
    let effect_digest = submitted["effectDigest"]
        .as_str()
        .expect("effectDigest is present")
        .to_owned();

    let applied = send(
        &server,
        Method::POST,
        &format!("/v1/proposals/{proposal_id}/apply"),
        &[
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", "proposal-plaintext-apply".to_owned()),
            ("if-match", submitted_etag),
        ],
        Some(json!({
            "submissionVersion": submission_version,
            "effectDigest": effect_digest,
        })),
    )
    .await;
    assert_eq!(applied.status(), StatusCode::OK);

    let after_proposal = send(
        &server,
        Method::GET,
        &format!("/v1/records/holders/{record_id}"),
        &[],
        None,
    )
    .await;
    assert_eq!(after_proposal.status(), StatusCode::OK);
    let after_proposal = body_json(after_proposal).await;
    assert_eq!(
        after_proposal["data"]["domainData"]["label"],
        "proposal-renamed"
    );
    assert_eq!(
        after_proposal["data"]["domainData"]["secret"],
        "action-sealed-secret"
    );
    assert_eq!(after_proposal["data"]["domainData"]["code"], "ACT-9999");

    // The untouched encrypted envelope bytes survived Proposal application unchanged.
    assert_eq!(
        stored_column(
            &server,
            &envelope_column(server.registry(), "secret"),
            &record_id,
        )
        .await,
        after_secret
    );
    let rev3_snapshot =
        String::from_utf8(revision_snapshot(&server, "holder", &record_id, 3).await)
            .expect("revision 3 snapshot is UTF-8");
    assert!(
        rev3_snapshot.contains("__bregEncryptedV1"),
        "{rev3_snapshot}"
    );
    assert!(!rev3_snapshot.contains("action-sealed-secret"));
    assert!(!rev3_snapshot.contains("ACT-9999"));

    server.shutdown().await;
}
