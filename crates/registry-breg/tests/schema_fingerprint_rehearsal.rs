// SPDX-License-Identifier: Apache-2.0

#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use postgres_harness::TestDatabase;
use registry_breg::compiler::{compile_project, CompileProfile, AUTHORING_API_VERSION};
use registry_breg::contract::parse_project_json;
use registry_breg::diagnostics::DiagnosticSeverity;
use registry_breg::package::{
    load_package, load_predecessor_rehearsal_baseline, prepare_package, PackageBuildRequest,
    PackageError, PackageLoadContext, PackageMigrationPlanInput, PackageSourceFile,
    PreparedPackage,
};
use registry_breg::postgres::{
    install_compiled_schema, managed_schema_fingerprint, rehearse_successor_migration,
    verify_catalog_identity_for_catalog, ExpectedManagedCatalog, ExpectedRegistryIdentity,
    PostgresKernelError, SuccessorMigrationRehearsal,
};
use registry_breg::runtime_config::{parse_runtime_config, RuntimeConfig};
use registry_breg::startup::{
    prepare_schema_test_database_with_connection_configs_for_test, rehearse_schema_fingerprint,
    rehearse_schema_fingerprint_with_connection_config_for_test, StartupError,
};
use registry_breg::CompiledRegistry;
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::package::{write_sum_file, PackageLimits};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

const ENVIRONMENT: &str = "production";
const INSTANCE: &str = "rehearsal-instance";
const DATABASE: &str = "rehearsal-database";
const SOURCE_REVISION: &str = "rehearsal-source-revision";
// Includes the runtime Evidence expiry function, both expires_at indexes, the
// Proposal blocked-reason constraint that admits a durable Apply refusal, and
// the always-present Record timer ledger, retention function, bounded state/block
// observation index, partial activation-preview index, the hand-off
// refusal code column, and the subject access log access-reason and
// access-kind columns, the index of Proposal results by target revision, the
// registry_record_attachments table of record file references, and the
// record attachment live-reference index, and nullable file metadata with
// live/erased shape constraints for stripped Record/Proposal attachment
// erasure markers. The migration ledger bounds statement checksums at 4,096 entries.
// The fingerprint also includes the Proposal additions and review ask tables
// and their indexes, the application-rebase blocked reason, and the Proposal
// subject reference column and its partial index, the Proposal form entry
// and ask citation tables with the form entry index, and the message table
// with each side's read position on the Proposal state row, the acting-for
// party column on the Proposal state row, the GIN expression index for
// Proposal input target IDs, the frozen party scope and refused-Apply replay
// binding columns on the Proposal state row with their paired-null check, and
// the two party-scope blocked reasons, the stated-actor columns on Proposal
// attachments and additions, the carry ledger's nullable closure-proof
// columns with the check that sets them all or none, and the Proposal
// state row's blocked-detail column with its allowed-code check, whose codes
// include the per-submission `evidence-input-changed`, `field-changed`,
// `promotion-changed`, `target-changed`, `review-pin-changed` and
// `review-context-changed`, and none for an Action the candidate drops (such
// an activation is refused), `evidence-changed`,
// `evaluation-contract-retired`, and the `review-ended` blocked reason. The
// blocked-detail constraint admits identifier-allocation-changed
// even in registries that do not generate identifiers.
// The Proposal state row carries the time of its first submission and the
// submission version it waits with when Evidence moved to another revision,
// which is no blocked reason. Import runs and import authorities carry the
// contract they were opened under.
// Even without configured hooks, the fingerprint includes the definition of
// prune_terminal_hook_deliveries and its owner's EXECUTE privilege.
// The statistical release header carries the code lists column and its
// object check.
// The fingerprint also includes the ledger of indexes prepared before an
// activation. Role-scoped PostgreSQL row policies add the `policy_layout`
// column and check on active package state, scope non-restrictive policies to
// per-profile derived roles, and wrap row-boundary checks in InitPlan subqueries.
// The delivery tables admit 100 attempts and carry the index that gives each
// compiled hook its own queue. The table of continued Action revisions is one
// of the engine's own.
// Proposal attachments carry the nullable document type the applicant stated,
// with the check that a stated type is not empty and leaves with its file.
const PORTABLE_SCHEMA_FINGERPRINT: &str =
    "sha256:a294fe6a0c799566fc4b52ccf4360c3daef4d2ed4dd6474436eb3cc3a2971cba";
const FIXTURE_JOURNEYS: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys: []
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rehearsal_rolls_back_and_matches_committed_schema_test_preparation() {
    let registry = compiled_registry(SOURCE_REVISION);
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    let config = runtime_config(&database, ENVIRONMENT, INSTANCE);

    let fingerprint = rehearse_schema_fingerprint_with_connection_config_for_test(
        &config,
        &registry,
        &database.migration_config,
    )
    .await
    .expect("schema fingerprint rehearsal succeeds on an empty disposable database");
    assert_eq!(fingerprint, PORTABLE_SCHEMA_FINGERPRINT);

    assert!(
        managed_schemas_empty_by_restrict(&database).await,
        "successful rehearsal rolls back every managed schema dependency"
    );
    assert!(
        registry_state_table(&database).await.is_none(),
        "successful rehearsal never leaves active package state behind"
    );

    let package = prepared_package(&fingerprint);
    prepare_schema_test_database_with_connection_configs_for_test(
        &config,
        &package,
        &database.migration_config,
        &database.runtime_config,
    )
    .await
    .expect("schema-test preparation can commit into the same database after rehearsal");
    assert_eq!(
        active_schema_fingerprint(&database).await,
        fingerprint,
        "committed schema-test state carries the rehearsed fingerprint"
    );
    assert_generated_text_collation(&database).await;
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn successor_rehearses_over_an_archived_writable_reference() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v0.51.0-reference-predecessor/package");
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let prior_source = std::fs::read(root.join("source/registry.yaml")).unwrap();
    let mut successor: Value = serde_json::from_slice(&prior_source).unwrap();
    // Use the current authoring version to isolate reference authority diagnostics.
    successor["apiVersion"] = json!(AUTHORING_API_VERSION);
    let ungranted_source = serde_json::to_vec(&successor).unwrap();
    let ungranted_project =
        parse_project_json(&ungranted_source).expect("ungranted successor source parses");
    for profile in [CompileProfile::Authoring, CompileProfile::Production] {
        let failure = compile_project(&ungranted_project, &[], profile)
            .expect_err("current authoring requires target authority");
        let errors = failure
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<Vec<_>>();
        assert_eq!(errors, ["breg.access.reference-target-ungranted"]);
    }
    assert_eq!(
        load_package(&root, &context).err(),
        Some(PackageError::Derivation)
    );

    assert_eq!(
        load_predecessor_rehearsal_baseline(&root, &context).err(),
        Some(PackageError::PredecessorAlphaFormat)
    );
    // Keep the historical writable reference model to exercise its changed
    // authorization rules behind a v1 envelope eligible for rehearsal.
    let fixture = tempfile::tempdir().unwrap();
    let mut envelope: Value =
        serde_json::from_slice(&fs::read(root.join("package.json")).unwrap()).unwrap();
    envelope["manifest"]["compiler"]["release"] = json!(env!("CARGO_PKG_VERSION"));
    for file in envelope["manifest"]["files"].as_array_mut().unwrap() {
        let relative = file["path"].as_str().unwrap();
        let destination = fixture.path().join(relative);
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        if relative == "source/registry.yaml" {
            fs::write(destination, &ungranted_source).unwrap();
            file["sha256"] = json!(format!(
                "sha256:{}",
                hex::encode(Sha256::digest(&ungranted_source))
            ));
            file["size"] = json!(ungranted_source.len());
        } else {
            fs::copy(root.join(relative), destination).unwrap();
        }
    }
    fs::write(
        fixture.path().join("package.json"),
        canonicalize_json(&envelope).unwrap(),
    )
    .unwrap();
    write_sum_file(
        fixture.path(),
        None,
        &PackageLimits {
            max_files: 1024,
            max_file_bytes: 16 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
            max_depth: 16,
            max_path_bytes: 512,
        },
        "test package",
    )
    .unwrap();
    let (prior, predecessor) = load_predecessor_rehearsal_baseline(fixture.path(), &context)
        .expect("the verified writable reference package projects its archived model");

    successor["package"]["sourceRevision"] = json!(SOURCE_REVISION);
    successor["accessProfiles"]["editor"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType": "category",
            "operations": ["reference"],
            "rowBoundaries": "unrestricted"
        }));
    let successor_source = serde_json::to_vec(&successor).unwrap();
    let project = parse_project_json(&successor_source).expect("successor source parses");
    let registry = compile_project(&project, &[], CompileProfile::Production)
        .expect("the successor declares explicit target authority");
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    let fingerprint = rehearse_schema_fingerprint_with_connection_config_for_test(
        &runtime_config(&database, ENVIRONMENT, INSTANCE),
        &registry,
        &database.migration_config,
    )
    .await
    .expect("the successor schema measures on the disposable database");
    let candidate = prepare_package(PackageBuildRequest {
        from_package_digest: Some(prior.package_digest().to_owned()),
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint: fingerprint,
        project: PackageSourceFile {
            path: "source/registry.json".to_owned(),
            bytes: successor_source,
        },
        modules: vec![],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: std::fs::read(root.join("tests/journeys.yaml")).unwrap(),
        },
        migration_plan: PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(prior.migration_baseline().clone()),
        },
    })
    .expect("the current compiler prepares the successor against the verified baseline");
    let outcome = rehearse_successor_migration(
        &database.migration_config,
        &database.migration_role,
        &database.runtime_role,
        SuccessorMigrationRehearsal {
            predecessor: &predecessor,
            predecessor_schema_fingerprint: prior.schema_fingerprint(),
            candidate: &candidate,
        },
    )
    .await;
    assert!(managed_schemas_empty_by_restrict(&database).await);
    database.cleanup().await;
    outcome.expect("successor rehearsal reaches the candidate's measured fingerprint");

    let build = tempfile::tempdir().unwrap();
    let package = build.path().join("package");
    candidate.publish_to_directory(&package).unwrap();
    load_package(&package, &context)
        .expect("the explicitly authorized successor verifies strictly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_schema_matches_install_over_v051_review_ask_files() {
    let registry = compiled_registry(SOURCE_REVISION);
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    let config = runtime_config(&database, ENVIRONMENT, INSTANCE);
    let fresh = rehearse_schema_fingerprint_with_connection_config_for_test(
        &config,
        &registry,
        &database.migration_config,
    )
    .await
    .expect("fresh schema rehearsal succeeds");

    let (mut migration, migration_task) = database.connect_migration().await;
    let transaction = migration.transaction().await.unwrap();
    transaction
        .batch_execute(include_str!("fixtures/v0.51.0-review-ask-files.sql"))
        .await
        .expect("v0.51.0 review ask-files schema installs");
    let ask_files_oid =
        "SELECT 'registry_internal.registry_proposal_review_ask_files'::regclass::oid";
    let predecessor_table: u32 = transaction
        .query_one(ask_files_oid, &[])
        .await
        .unwrap()
        .get(0);

    install_compiled_schema(&transaction, &registry, &database.runtime_role)
        .await
        .expect("current installer succeeds over the retained v0.51.0 review ask-files schema");
    let upgraded = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(&registry),
    )
    .await
    .expect("upgraded managed catalog verifies");
    let upgraded_table: u32 = transaction
        .query_one(ask_files_oid, &[])
        .await
        .unwrap()
        .get(0);

    transaction.rollback().await.unwrap();
    drop(migration);
    migration_task.abort();
    database.cleanup().await;

    assert_eq!(
        upgraded_table, predecessor_table,
        "the ask-files table is retained"
    );
    assert_eq!(upgraded, fresh, "fresh and upgraded managed catalogs agree");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn catalog_verification_refuses_non_portable_text_collation() {
    let registry = compiled_registry(SOURCE_REVISION);
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    let config = runtime_config(&database, ENVIRONMENT, INSTANCE);
    let fingerprint = rehearse_schema_fingerprint_with_connection_config_for_test(
        &config,
        &registry,
        &database.migration_config,
    )
    .await
    .expect("schema fingerprint rehearsal succeeds");
    let package = prepared_package(&fingerprint);
    prepare_schema_test_database_with_connection_configs_for_test(
        &config,
        &package,
        &database.migration_config,
        &database.runtime_config,
    )
    .await
    .expect("schema-test preparation succeeds");
    let state = database
        .admin
        .query_one(
            "SELECT package_id, database_id, active_package_digest,
                    active_activation_id::text, schema_fingerprint
               FROM registry_internal.registry_state
              WHERE singleton",
            &[],
        )
        .await
        .expect("active registry state is readable");
    let expected = ExpectedRegistryIdentity {
        package_id: state.get(0),
        database_id: state.get(1),
        package_digest: state.get(2),
        activation_id: state.get(3),
        schema_fingerprint: state.get(4),
    };
    let entity = &registry.entities()["case"];
    database
        .admin
        .batch_execute(&format!(
            "ALTER TABLE registry_data.\"{}\"
                 ALTER COLUMN active_package_revision TYPE text COLLATE \"C\"",
            entity.physical_table,
        ))
        .await
        .expect("test can introduce a non-portable collation");
    let (migration, migration_task) = database.connect_migration().await;
    assert!(
        verify_catalog_identity_for_catalog(
            &migration,
            &expected,
            &ExpectedManagedCatalog::compiled(&registry),
            &database.migration_role,
            &database.runtime_role,
        )
        .await
        .is_err(),
        "catalog verification refuses a text column outside pg_catalog.pg_c_utf8"
    );
    drop(migration);
    migration_task.abort();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activation_refuses_a_non_utf8_database_with_fresh_install_recovery() {
    let registry = compiled_registry(SOURCE_REVISION);
    let database = TestDatabase::create_with_encoding(1, "SQL_ASCII").await;
    let (migration, migration_task) = database.connect_migration().await;
    database.provision_policy_roles(&registry).await;
    let refusal = install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect_err("a non-UTF8 database is not an activation target");
    assert!(matches!(
        refusal,
        PostgresKernelError::Configuration(message)
            if message.contains("server_encoding must be UTF8")
                && message.contains("fresh UTF8 database")
                && message.contains("CREATE DATABASE <name> ENCODING 'UTF8' TEMPLATE template0")
    ));
    drop(migration);
    migration_task.abort();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fingerprint_refuses_an_unvalidated_not_null_constraint() {
    let registry = compiled_registry(SOURCE_REVISION);
    let database = TestDatabase::create(1).await;
    let (migration, migration_task) = database.connect_migration().await;
    let server_version_num: i32 = migration
        .query_one("SELECT current_setting('server_version_num')::integer", &[])
        .await
        .expect("the PostgreSQL server version is readable")
        .get(0);
    if server_version_num < 180_000 {
        assert!(
            (170_000..180_000).contains(&server_version_num),
            "the compatibility lane uses PostgreSQL 17: {server_version_num}"
        );
        drop(migration);
        migration_task.abort();
        database.cleanup().await;
        return;
    }
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("the compiled schema installs before the catalog is tampered");
    let entity = &registry.entities()["case"];
    let code = &entity.fields["code"];
    migration
        .batch_execute(&format!(
            "ALTER TABLE registry_data.\"{}\"
                 ADD CONSTRAINT breg_unvalidated_not_null
                 NOT NULL \"{}\" NOT VALID",
            entity.physical_table, code.physical_name,
        ))
        .await
        .expect("PostgreSQL 18 accepts an unvalidated NOT NULL constraint");
    let refusal = managed_schema_fingerprint(
        &migration,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(&registry),
    )
    .await
    .expect_err("an unvalidated NOT NULL constraint is never excluded from the fingerprint");
    assert!(matches!(
        refusal,
        PostgresKernelError::CatalogInvariant(message)
            if message.contains("NOT NULL constraint is not validated")
                && message.contains("validate it before applying")
    ));
    drop(migration);
    migration_task.abort();
    database.cleanup().await;
}

async fn assert_generated_text_collation(database: &TestDatabase) {
    let database_collation: String = database
        .admin
        .query_one(
            "SELECT datcollate FROM pg_catalog.pg_database WHERE datname = current_database()",
            &[],
        )
        .await
        .expect("database collation is readable")
        .get(0);
    assert!(
        !matches!(database_collation.as_str(), "C" | "POSIX"),
        "the proof database uses a locale default: {database_collation}"
    );
    let row = database
        .admin
        .query_one(
            "SELECT count(*)::bigint,
                    count(*) FILTER (
                        WHERE cn.nspname = 'pg_catalog' AND coll.collname = 'pg_c_utf8'
                    )::bigint
               FROM pg_catalog.pg_attribute a
               JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
               JOIN pg_catalog.pg_collation coll ON coll.oid = a.attcollation
               JOIN pg_catalog.pg_namespace cn ON cn.oid = coll.collnamespace
              WHERE n.nspname = 'registry_data'
                AND c.relkind = 'r'
                AND a.attnum > 0
                AND NOT a.attisdropped",
            &[],
        )
        .await
        .expect("generated text collations are readable");
    let collatable = row.get::<_, i64>(0);
    assert!(collatable > 0, "fixture installs collatable columns");
    assert_eq!(
        row.get::<_, i64>(1),
        collatable,
        "every generated collatable column uses pg_catalog.pg_c_utf8"
    );
    let row = database
        .admin
        .query_one(
            "SELECT count(*)::bigint,
                    count(*) FILTER (
                        WHERE cn.nspname = 'pg_catalog' AND coll.collname = 'pg_c_utf8'
                    )::bigint
               FROM pg_catalog.pg_index i
               JOIN pg_catalog.pg_class c ON c.oid = i.indrelid
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
               CROSS JOIN LATERAL unnest(i.indcollation::oid[]) AS index_collation(oid)
               JOIN pg_catalog.pg_collation coll ON coll.oid = index_collation.oid
               JOIN pg_catalog.pg_namespace cn ON cn.oid = coll.collnamespace
              WHERE n.nspname = 'registry_data'",
            &[],
        )
        .await
        .expect("generated index collations are readable");
    let collatable_indexes = row.get::<_, i64>(0);
    assert!(collatable_indexes > 0, "fixture installs a text index");
    assert_eq!(
        row.get::<_, i64>(1),
        collatable_indexes,
        "generated text indexes inherit pg_catalog.pg_c_utf8 under a locale database default"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rehearsal_and_schema_test_prepare_refuse_dirty_text_search_configuration() {
    let registry = compiled_registry(SOURCE_REVISION);
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute(
            "CREATE TEXT SEARCH CONFIGURATION registry_data.dirty_canary
                 ( COPY = pg_catalog.simple )",
        )
        .await
        .expect("test can create a dirty managed text search configuration");
    let config = runtime_config(&database, ENVIRONMENT, INSTANCE);

    assert_eq!(
        rehearse_schema_fingerprint_with_connection_config_for_test(
            &config,
            &registry,
            &database.migration_config,
        )
        .await
        .err(),
        Some(StartupError::SchemaTestSetupRefused(
            "schema-test database is not clean"
        ))
    );
    assert!(
        registry_state_table(&database).await.is_none(),
        "dirty-database refusal happens before the installer creates managed state"
    );
    assert!(
        text_search_configuration_exists(&database).await,
        "rehearsal refusal preserves the dirty managed text search configuration"
    );
    assert!(
        !managed_schemas_empty_by_restrict(&database).await,
        "dirty-database refusal does not erase the polluted managed schema"
    );

    let package =
        prepared_package("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(
        prepare_schema_test_database_with_connection_configs_for_test(
            &config,
            &package,
            &database.migration_config,
            &database.runtime_config,
        )
        .await
        .err(),
        Some(StartupError::SchemaTestSetupRefused(
            "schema-test database is not clean"
        ))
    );
    assert!(
        text_search_configuration_exists(&database).await,
        "schema-test preparation also preserves the dirty managed text search configuration"
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rehearsal_refuses_migration_connection_using_the_runtime_role() {
    let registry = compiled_registry(SOURCE_REVISION);
    let database = TestDatabase::create(1).await;
    let config = runtime_config(&database, ENVIRONMENT, INSTANCE);

    assert_eq!(
        rehearse_schema_fingerprint_with_connection_config_for_test(
            &config,
            &registry,
            &database.runtime_config,
        )
        .await
        .err(),
        Some(StartupError::SchemaTestSetupRefused(
            "migration connection uses the wrong role"
        ))
    );
    assert!(
        managed_schemas_empty_by_restrict(&database).await,
        "wrong migration role is refused before any managed schema dependency is installed"
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rehearsal_and_prepare_refuse_a_migration_role_with_database_create() {
    let registry = compiled_registry(SOURCE_REVISION);
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute(&format!(
            "DO $$ BEGIN EXECUTE format('GRANT CREATE ON DATABASE %I TO \"{}\"', current_database()); END $$",
            database.migration_role.as_str()
        ))
        .await
        .expect("test can grant database CREATE to the migration role");
    let config = runtime_config(&database, ENVIRONMENT, INSTANCE);
    let refusal = Some(StartupError::SchemaTestSetupRefused(
        "migration role has database-level administrative authority",
    ));

    assert_eq!(
        rehearse_schema_fingerprint_with_connection_config_for_test(
            &config,
            &registry,
            &database.migration_config,
        )
        .await
        .err(),
        refusal
    );
    let package =
        prepared_package("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(
        prepare_schema_test_database_with_connection_configs_for_test(
            &config,
            &package,
            &database.migration_config,
            &database.runtime_config,
        )
        .await
        .err(),
        refusal
    );
    assert!(
        managed_schemas_empty_by_restrict(&database).await,
        "the migration-role refusal happens before any managed schema dependency is installed"
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prepare_refuses_a_single_role_runtime_connection_naming_the_role_invariant() {
    let registry = compiled_registry(SOURCE_REVISION);
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    let config = runtime_config(&database, ENVIRONMENT, INSTANCE);
    let fingerprint = rehearse_schema_fingerprint_with_connection_config_for_test(
        &config,
        &registry,
        &database.migration_config,
    )
    .await
    .expect("schema fingerprint rehearsal succeeds");
    let package = prepared_package(&fingerprint);

    assert_eq!(
        prepare_schema_test_database_with_connection_configs_for_test(
            &config,
            &package,
            &database.migration_config,
            &database.migration_config,
        )
        .await
        .err(),
        Some(StartupError::SchemaTestSetupRefused(
            "schema-test runtime connection uses unexpected authority"
        ))
    );
    assert!(
        managed_schemas_empty_by_restrict(&database).await,
        "a single-role setup is refused before any managed schema is written"
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn injected_rehearsal_seam_does_not_read_runtime_database_secret() {
    let registry = compiled_registry(SOURCE_REVISION);
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    let config = runtime_config(&database, ENVIRONMENT, INSTANCE);

    rehearse_schema_fingerprint_with_connection_config_for_test(
        &config,
        &registry,
        &database.migration_config,
    )
    .await
    .expect("injected migration rehearsal does not require the runtime database secret");
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rehearsal_binding_is_refused_before_database_secret_resolution() {
    // A rehearsal needs a production candidate. An authoring compile carries
    // no package identity, so it is refused before any database secret.
    let project = parse_project_json(&project_bytes(SOURCE_REVISION)).unwrap();
    let mut authoring = project.clone();
    authoring.package = None;
    let registry = compile_project(&authoring, &[], CompileProfile::Authoring)
        .expect("authoring project compiles");
    let config = runtime_config_with_roles(
        ENVIRONMENT,
        INSTANCE,
        "registry_migration",
        "registry_runtime",
    );

    assert_eq!(
        rehearse_schema_fingerprint(&config, &registry).await.err(),
        Some(StartupError::PackageRefused(PackageError::Binding)),
        "the candidate binding is checked before missing database secrets can be resolved"
    );
}

async fn active_schema_fingerprint(database: &TestDatabase) -> String {
    database
        .admin
        .query_one(
            "SELECT schema_fingerprint FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("active schema fingerprint can be inspected")
        .get(0)
}

async fn registry_state_table(database: &TestDatabase) -> Option<String> {
    database
        .admin
        .query_one(
            "SELECT to_regclass('registry_internal.registry_state')::text",
            &[],
        )
        .await
        .expect("registry_state table presence can be inspected")
        .get(0)
}

async fn text_search_configuration_exists(database: &TestDatabase) -> bool {
    database
        .admin
        .query_one(
            "SELECT EXISTS (
                 SELECT 1
                   FROM pg_catalog.pg_ts_config c
                   JOIN pg_catalog.pg_namespace n ON n.oid = c.cfgnamespace
                  WHERE n.nspname = 'registry_data'
                    AND c.cfgname = 'dirty_canary'
             )",
            &[],
        )
        .await
        .expect("managed text search configuration can be inspected")
        .get(0)
}

async fn managed_schemas_empty_by_restrict(database: &TestDatabase) -> bool {
    database
        .admin
        .batch_execute("BEGIN")
        .await
        .expect("empty-schema probe transaction starts");
    let empty = database
        .admin
        .batch_execute("DROP SCHEMA registry_internal RESTRICT; DROP SCHEMA registry_data RESTRICT")
        .await
        .is_ok();
    database
        .admin
        .batch_execute("ROLLBACK")
        .await
        .expect("empty-schema probe transaction rolls back");
    empty
}

fn runtime_config(database: &TestDatabase, environment: &str, instance_id: &str) -> RuntimeConfig {
    runtime_config_with_roles(
        environment,
        instance_id,
        database.migration_role.as_str(),
        database.runtime_role.as_str(),
    )
}

fn runtime_config_with_roles(
    environment: &str,
    instance_id: &str,
    migration_role: &str,
    runtime_role: &str,
) -> RuntimeConfig {
    parse_runtime_config(
        &format!(
            r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: 127.0.0.1:8080
  tlsTermination: loopback-plaintext
identity:
  environment: {environment}
  instanceId: {instance_id}
  databaseId: {DATABASE}
secretProviders:
  environment: {{}}
database:
  runtimeUrlRef: secret:env/BREG_REHEARSAL_RUNTIME_URL
  migrationUrlRef: secret:env/BREG_REHEARSAL_MIGRATION_URL
  pool:
    maximumConnections: 2
    waitTimeoutMilliseconds: 1000
    createTimeoutMilliseconds: 1000
    recycleTimeoutMilliseconds: 1000
  roles:
    migration: {migration_role}
    runtime: {runtime_role}
package:
  root: /tmp/breg-rehearsal-package
authentication:
  oidc:
    issuers:
      primary:
        issuer: https://issuer.example
        audience: urn:breg:rehearsal
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: [registry-client]
        maximumTokenLifetimeSeconds: 300
        leewayMilliseconds: 60000
        jwksCache:
          cacheTtlSeconds: 600
          negativeCacheTtlSeconds: 60
          refreshCooldownSeconds: 30
          maximumDocumentBytes: 65536
          attemptTimeoutMilliseconds: 5000
          outageToleranceSeconds: 900
  authorityClaims:
    principal: registry_principal
    purpose: registry_purpose
audit:
  hashKeyRef: secret:env/BREG_REHEARSAL_AUDIT_KEY
  path: /tmp/breg-rehearsal-audit/audit.jsonl
  retentionDays: 90
cursor:
  secretRef: secret:env/BREG_REHEARSAL_CURSOR_KEY
  maximumAgeSeconds: 300
destinations:
  hooks: {{}}
operationalTimeouts:
  httpRequestMilliseconds: 10000
  shutdownGraceMilliseconds: 30000
  recordLockMilliseconds: 5000
  migrationLockMilliseconds: 30000
  migrationStatementMilliseconds: 60000
"#
        ),
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    )
    .expect("test runtime config parses")
}

fn prepared_package(schema_fingerprint: &str) -> PreparedPackage {
    prepared_package_with_source(schema_fingerprint, project_bytes(SOURCE_REVISION))
}

fn prepared_package_with_source(schema_fingerprint: &str, project: Vec<u8>) -> PreparedPackage {
    prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint: schema_fingerprint.to_owned(),
        project: PackageSourceFile {
            path: "source/registry.json".to_owned(),
            bytes: project,
        },
        modules: vec![],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: FIXTURE_JOURNEYS.to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .expect("prepared package builds around rehearsed fingerprint")
}

fn compiled_registry(source_revision: &str) -> CompiledRegistry {
    let project = project_bytes(source_revision);
    let parsed = parse_project_json(&project).expect("production project parses");
    compile_project(&parsed, &[], CompileProfile::Production).expect("production project compiles")
}

fn project_bytes(source_revision: &str) -> Vec<u8> {
    let project = format!(
        r#"{{"datasets":{{"test-dataset": {{}}}},
  "apiVersion": "id.registrystack.org/formats/breg/project/v1",
  "kind": "BRegProject",
  "project": {{"id": "rehearsal-registry", "version": "1", "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"}},
  "package": {{
    "sourceRevision": "{source_revision}"
  }},
  "manifestProjection": {{
    "accessProfile": "reader",
    "classificationCeiling": "internal",
    "catalog": {{
      "baseUrl": "https://rehearsal.example.test",
      "title": "Rehearsal Registry",
      "publisher": {{"id": "rehearsal-authority", "name": "Rehearsal Publisher"}}
    }},
    "authorities": [{{"id": "rehearsal-authority", "name": "Rehearsal Publisher"}}],
    "publicServices": [{{"id": "rehearsal-service", "title": "Rehearsal Registry", "competentAuthority": "rehearsal-authority"}}],
    "datasets": [{{
      "id": "test-dataset", "title": "Rehearsal Dataset",
      "owner": "Rehearsal Publisher", "status": "active"
    }}],
    "dataServices": [{{
      "id": "rehearsal-data-service", "title": "Rehearsal Registry",
      "endpointUrl": "https://rehearsal.example.test",
      "servesDatasets": ["test-dataset"]
    }}],
    "distributions": []
  }},
  "recordTypes": {{"case":{{
    "primaryDataset": "test-dataset",
    "route": "cases",
    "mutationMode": "create-only",
    "fields": [{{
      "id": "code",
      "type": "string",
      "maximumLength": 32,
      "classification": "internal"
    }}],
    "indexes": [{{"id": "by-code", "fields": ["code"]}}]
  }}}},
  "accessProfiles": {{"reader":{{
    "principalClaim": "principal",
    "requiredScopes": "unrestricted",
    "permissions": {{"records": [{{
      "rowBoundaries": "unrestricted", "recordType": "case",
      "operations": ["get", "list"],
      "readableFields": ["code"]
    }}]}}
  }}}}
}}"#
    );
    project.into_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_native_pattern_reports_authored_field_and_rolls_back_empty_schema_rehearsal() {
    let database = TestDatabase::create(1).await;
    let config = runtime_config(&database, ENVIRONMENT, INSTANCE);
    let mut project = parse_project_json(&project_bytes(SOURCE_REVISION)).unwrap();
    project.entities[0].fields[0].pattern = Some("[private-expression-canary".to_owned());
    let registry = compile_project(&project, &[], CompileProfile::Production)
        .expect("offline authoring does not emulate PostgreSQL regex syntax");
    database.provision_policy_roles(&registry).await;
    let error = rehearse_schema_fingerprint_with_connection_config_for_test(
        &config,
        &registry,
        &database.migration_config,
    )
    .await
    .expect_err("empty-table native syntax is validated by PostgreSQL");
    assert_eq!(
        error,
        StartupError::FieldPatternSyntax {
            entity_id: "case".to_owned(),
            field_id: "code".to_owned()
        }
    );
    assert!(!format!("{error:?}").contains("private-expression-canary"));
    assert!(!format!("{error:?}").contains("registry_data"));
    assert!(managed_schemas_empty_by_restrict(&database).await);
    assert!(registry_state_table(&database).await.is_none());
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_schema_test_installs_exactly_one_validated_native_pattern_constraint() {
    let database = TestDatabase::create(1).await;
    let config = runtime_config(&database, ENVIRONMENT, INSTANCE);
    let mut project: serde_json::Value =
        serde_json::from_slice(&project_bytes(SOURCE_REVISION)).unwrap();
    project["recordTypes"]["case"]["fields"][0]["pattern"] = serde_json::json!("^[A-Z]+$");
    let project = serde_json::to_vec(&project).unwrap();
    let registry = compile_project(
        &parse_project_json(&project).unwrap(),
        &[],
        CompileProfile::Production,
    )
    .unwrap();
    database.provision_policy_roles(&registry).await;
    let fingerprint = rehearse_schema_fingerprint_with_connection_config_for_test(
        &config,
        &registry,
        &database.migration_config,
    )
    .await
    .unwrap();
    let package = prepared_package_with_source(&fingerprint, project);
    prepare_schema_test_database_with_connection_configs_for_test(
        &config,
        &package,
        &database.migration_config,
        &database.runtime_config,
    )
    .await
    .unwrap();

    let constraints = database
        .admin
        .query(
            "SELECT conname, contype::text, convalidated, pg_catalog.pg_get_constraintdef(oid)
         FROM pg_catalog.pg_constraint
         WHERE connamespace = 'registry_data'::regnamespace AND conname LIKE 'breg_pattern_%'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        constraints.len(),
        1,
        "fresh installation creates exactly the compiled pattern inventory"
    );
    let constraint = &constraints[0];
    assert_eq!(
        constraint.get::<_, String>(0),
        registry.physical_names().entities["case"].constraints["pattern:code"]
    );
    assert_eq!(constraint.get::<_, String>(1), "c");
    assert!(
        constraint.get::<_, bool>(2),
        "the CHECK validates all existing rows"
    );
    let definition: String = constraint.get(3);
    assert!(definition.contains(&registry.entities()["case"].fields["code"].physical_name));
    assert!(definition.contains(" ~ "));
    assert!(definition.contains("^[A-Z]+$"));
    assert_eq!(active_schema_fingerprint(&database).await, fingerprint);
    database.cleanup().await;
}
