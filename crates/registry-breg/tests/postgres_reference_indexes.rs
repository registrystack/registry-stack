// SPDX-License-Identifier: Apache-2.0

//! Compiler-owned reference indexes on real PostgreSQL: the catalog carries
//! them after activation, catalog verification refuses a database without
//! them, a successor package adds them to a database activated without them,
//! and a reference filter reaches them. A successor adds a compiler-owned
//! row-boundary index the same way, and activation refuses to start when an
//! object outside the registry schemas depends on what it drops.

#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use postgres_harness::TestDatabase;
use registry_breg::api::{
    router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture, VerifiedRequestClaims,
};
use registry_breg::compiler::{compile_project, module_digest, CompileProfile};
use registry_breg::contract::{parse_module_yaml, parse_project_yaml};
use registry_breg::cursor::CursorCodec;
use registry_breg::migration::{
    apply_verified_package, plan_verified_package, ActivationDeployment, ApplyPrecondition,
    ApplyRoles, ApplyTimeouts, ApplyVerifiedPackageRequest, MigrationError,
};
use registry_breg::package::{
    compiled_registry_change_set_from_baseline, load_package, prepare_package,
    CompiledRegistryChangeClass, CompiledRegistryChangeCode, CompiledRegistryMigrationBaseline,
    PackageBuildRequest, PackageLoadContext, PackageMigrationPlanInput, PackageModuleSource,
    PackageSourceFile, VerifiedPackage,
};
use registry_breg::postgres::{
    install_compiled_schema, managed_schema_fingerprint, rehearse_successor_migration,
    verify_catalog_identity_for_catalog, ExpectedManagedCatalog, ExpectedRegistryIdentity,
    PostgresKernelError, PostgresRecordReadService, RegistryLockKey, SuccessorMigrationRehearsal,
};
use registry_breg::startup::{prepare_startup, StartupError};
use registry_breg::CompiledRegistry;
use registry_platform_audit::AuditProfile;
use serde_json::Value;
use tower::Service as _;
use zeroize::Zeroizing;

const INSTANCE: &str = "reference-index-instance";
const DATABASE: &str = "reference-index-database";
const SOURCE_REVISION: &str = "reference-index-source-revision";
const FIXTURE_JOURNEYS: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: asset-list
    steps:
      - id: list-assets
        entity: asset
        accessProfile: reader
        claims: {principal: package-reader}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#;
const RARE_SITE: &str = "00000000-0000-4000-8000-000000000999";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activation_installs_reference_indexes_and_verification_refuses_their_absence() {
    let database = TestDatabase::create(2).await;
    let registry = compile_registry();
    let fingerprint = rehearsed_fingerprint(&database, &registry).await;
    let package = publish_and_load(
        prepare_package(build_request(
            None,
            &fingerprint,
            PackageMigrationPlanInput::InitialCompiledDdl,
        ))
        .expect("initial package prepares"),
        local_context(),
    );
    let active = apply(
        &database,
        &package.verified,
        ApplyPrecondition::InitialActivation,
    )
    .await
    .expect("initial package activates");

    let site_index = reference_index_name(&registry, "site");
    assert_eq!(
        index_definitions(&database)
            .await
            .get(&site_index)
            .map(String::as_str),
        Some(
            format!(
                "CREATE INDEX {site_index} ON registry_data.{} USING btree ({})",
                registry.entities()["asset"].physical_table,
                registry.entities()["asset"].fields["site"].physical_name
            )
            .as_str()
        ),
        "the reference column carries a plain btree index after activation"
    );
    assert!(
        !registry.physical_names().entities["asset"]
            .indexes
            .contains_key("reference:owner"),
        "the authored index leading with owner replaces its reference index"
    );
    let authored = &registry.physical_names().entities["asset"].indexes["by-owner"];
    assert_eq!(
        index_definitions(&database)
            .await
            .keys()
            .filter(|name| name.starts_with("breg_ri_"))
            .collect::<Vec<_>>(),
        vec![&site_index],
        "only the uncovered reference column gains a compiler-owned index"
    );
    assert!(index_definitions(&database).await.contains_key(authored));

    let catalog = ExpectedManagedCatalog::compiled(&registry);
    let (migration, task) = database.connect_migration().await;
    verify_catalog_identity_for_catalog(
        &migration,
        &active,
        &catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the activated catalog verifies");
    database
        .admin
        .batch_execute(&format!("DROP INDEX registry_data.\"{site_index}\""))
        .await
        .expect("test administrator drops the reference index");
    let missing_index_fingerprint =
        managed_schema_fingerprint(&migration, &database.runtime_role, &catalog)
            .await
            .expect("the catalog without the reference index fingerprints");
    assert_ne!(missing_index_fingerprint, active.schema_fingerprint);
    let refusal = verify_catalog_identity_for_catalog(
        &migration,
        &active,
        &catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect_err("verification refuses the missing reference index");
    assert!(
        matches!(
            &refusal,
            PostgresKernelError::SchemaFingerprintMismatch { declared, measured }
                if declared == &active.schema_fingerprint && measured == &missing_index_fingerprint
        ),
        "the missing reference index must report both exact fingerprints: {refusal:?}"
    );
    assert_eq!(
        startup(&database, &package).await.err(),
        Some(StartupError::DatabaseCatalogDrift {
            objects: vec![format!("registry_data.{site_index}")],
        }),
        "startup refuses a catalog missing a compiled reference index"
    );
    let recreate = registry
        .ddl()
        .statements
        .iter()
        .find(|statement| statement.id == "entity.asset.index.reference:site")
        .expect("the compiled index statement exists");
    migration
        .batch_execute(&recreate.sql)
        .await
        .expect("the compiled statement recreates the index");
    verify_catalog_identity_for_catalog(
        &migration,
        &active,
        &catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("recreating the exact compiled index restores the catalog");
    task.abort();
    startup(&database, &package)
        .await
        .expect("startup accepts the restored catalog");
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_successor_adds_reference_indexes_to_a_database_activated_without_them() {
    successor_adds_compiler_owned_index(
        "reference:",
        "reference:site",
        &[
            "entity.asset.index.by-owner.drop",
            "registry.read-views.drop",
            "entity.asset.index.by-owner",
            "entity.asset.index.reference:site",
            "entity.asset.source-view",
            "entity.site.source-view",
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_successor_adds_row_boundary_indexes_to_a_database_activated_without_them() {
    successor_adds_compiler_owned_index(
        "row-boundary:",
        "row-boundary:code",
        &[
            "entity.asset.index.by-owner.drop",
            "registry.read-views.drop",
            "entity.asset.index.by-owner",
            "entity.asset.index.row-boundary:code",
            "entity.asset.source-view",
            "entity.site.source-view",
        ],
    )
    .await;
}

/// An engine that did not emit the compiler-owned indexes under `prefix`
/// activated the database: a successor package adds the `member` index as a
/// compatible addition, without reviewed SQL.
async fn successor_adds_compiler_owned_index(
    prefix: &str,
    member: &str,
    expected_statements: &[&str],
) {
    let ReleaseUpgrade {
        database,
        active,
        successor,
        fingerprint,
        index,
        ..
    } = ReleaseUpgrade::prepare(prefix, member).await;
    assert_eq!(
        successor
            .verified
            .manifest()
            .migration_plan
            .statements
            .iter()
            .map(|statement| statement.id.as_str())
            .collect::<Vec<_>>(),
        expected_statements,
        "the baseline states a script this compiler does not generate for its \
         model, so the plan also refreshes the authored index and source views"
    );
    let upgraded = apply(
        &database,
        &successor.verified,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the successor activates on the index-free database");
    assert_eq!(upgraded.schema_fingerprint, fingerprint);
    assert!(index_definitions(&database).await.contains_key(&index));
    startup(&database, &successor)
        .await
        .expect("startup accepts the upgraded catalog");
    database.cleanup().await;
}

/// A database an engine without the compiler-owned indexes activated, and the
/// successor package this engine builds for it.
struct ReleaseUpgrade {
    database: TestDatabase,
    registry: CompiledRegistry,
    active: ExpectedRegistryIdentity,
    successor: PublishedPackage,
    fingerprint: String,
    index: String,
}

impl ReleaseUpgrade {
    async fn prepare(prefix: &str, member: &str) -> Self {
        let database = TestDatabase::create(2).await;
        let registry = compile_registry();
        let fingerprint = rehearsed_fingerprint(&database, &registry).await;
        let initial = publish_and_load(
            prepare_package(build_request(
                None,
                &fingerprint,
                PackageMigrationPlanInput::InitialCompiledDdl,
            ))
            .expect("initial package prepares"),
            local_context(),
        );
        let mut active = apply(
            &database,
            &initial.verified,
            ApplyPrecondition::InitialActivation,
        )
        .await
        .expect("initial package activates");

        // The index is absent and the recorded fingerprint describes that catalog.
        let index = registry.physical_names().entities["asset"].indexes[member].clone();
        database
            .admin
            .batch_execute(&format!("DROP INDEX registry_data.\"{index}\""))
            .await
            .expect("test administrator removes the compiler-owned index");
        let (migration, task) = database.connect_migration().await;
        let prior_fingerprint = managed_schema_fingerprint(
            &migration,
            &database.runtime_role,
            &ExpectedManagedCatalog::compiled(&registry),
        )
        .await
        .expect("the index-free catalog is fingerprinted");
        task.abort();
        assert_ne!(prior_fingerprint, fingerprint);
        database
            .admin
            .execute(
                "UPDATE registry_internal.registry_state SET schema_fingerprint = $1",
                &[&prior_fingerprint],
            )
            .await
            .expect("test administrator records the prior engine's fingerprint");
        active.schema_fingerprint = prior_fingerprint.clone();

        // The predecessor baseline an older package yields carries no such index
        // members, so the successor plan adds them as ordinary indexes.
        let mut baseline =
            CompiledRegistryMigrationBaseline::from_compiled(&active.package_digest, &registry);
        for entity in baseline.entities.values_mut() {
            entity.indexes.retain(|id, _| !id.starts_with(prefix));
        }
        for names in baseline.physical_names.entities.values_mut() {
            names.indexes.retain(|id, _| !id.starts_with(prefix));
        }
        let successor_registry = compile_registry();
        let change_set = compiled_registry_change_set_from_baseline(
            &baseline,
            &successor_registry,
            &active.package_digest,
        );
        assert_eq!(
            change_set
                .changes
                .iter()
                .map(|change| (change.class, change.code))
                .collect::<Vec<_>>(),
            vec![(
                CompiledRegistryChangeClass::CompatibleAdditive,
                CompiledRegistryChangeCode::IndexAdded
            )]
        );
        let successor = publish_and_load(
            prepare_package(build_request(
                Some(&active.package_digest),
                &fingerprint,
                PackageMigrationPlanInput::SuccessorFromBaseline {
                    prior_baseline: Box::new(baseline),
                },
            ))
            .expect("successor package prepares without reviewed SQL"),
            local_context(),
        );
        Self {
            database,
            registry,
            active,
            successor,
            fingerprint,
            index,
        }
    }
}

/// PostgreSQL refuses to drop an object another one depends on, and by then
/// the registry is in maintenance. Plan and apply name an operator's own
/// objects first, and change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activation_names_the_outside_objects_that_depend_on_what_it_drops() {
    let ReleaseUpgrade {
        database,
        registry,
        active,
        successor,
        ..
    } = ReleaseUpgrade::prepare("reference:", "reference:site").await;
    let asset = &registry.entities()["asset"];
    let view = format!("registry_source.\"{}\"", asset.source_relation.sql_name);
    let table = format!("registry_data.\"{}\"", asset.physical_table);
    database
        .admin
        .batch_execute(&format!(
            "CREATE SCHEMA reporting;
             CREATE VIEW reporting.assets AS SELECT * FROM {view};
             CREATE VIEW reporting.asset_count AS SELECT count(*) FROM reporting.assets;
             CREATE MATERIALIZED VIEW reporting.asset_copy AS SELECT * FROM {view};
             CREATE FUNCTION reporting.first_asset() RETURNS {view} LANGUAGE sql
               BEGIN ATOMIC SELECT * FROM {view} LIMIT 1; END;
             CREATE TABLE reporting.requests (id integer);
             CREATE RULE count_assets AS ON INSERT TO reporting.requests
               DO ALSO SELECT count(*) FROM {view};
             CREATE VIEW reporting.stored_rows AS SELECT record_id FROM {table}"
        ))
        .await
        .expect("an administrator builds reports on the registry schemas");
    let expected = MigrationError::DependentObjects {
        objects: [
            "function reporting.first_asset()",
            "materialized view reporting.asset_copy",
            "rule count_assets on reporting.requests",
            "view reporting.asset_count",
            "view reporting.assets",
        ]
        .map(str::to_owned)
        .to_vec(),
        total: 5,
    };
    let state = || async {
        database
            .admin
            .query_one(
                "SELECT jsonb_build_array(
                   (SELECT to_jsonb(s) FROM registry_internal.registry_state s),
                   (SELECT count(*) FROM registry_internal.registry_migrations),
                   (SELECT jsonb_agg(viewname ORDER BY viewname) FROM pg_catalog.pg_views
                     WHERE schemaname IN ('registry_source', 'reporting')))",
                &[],
            )
            .await
            .expect("the registry state reads")
            .get::<_, Value>(0)
    };
    let before = state().await;
    assert_eq!(before[0]["maintenance_status"], "ready");
    let planned = plan_verified_package(ApplyVerifiedPackageRequest::plan(
        &database.migration_config,
        &successor.verified,
        ActivationDeployment::new("local", INSTANCE, DATABASE),
        ApplyPrecondition::Successor { current: &active },
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(60))
            .expect("test timeouts are bounded"),
    ))
    .await;
    assert_eq!(planned.err().as_ref(), Some(&expected));
    let applied = apply(
        &database,
        &successor.verified,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_eq!(applied.err().as_ref(), Some(&expected));
    assert_eq!(state().await, before, "a refusal changes nothing");

    // A long list is cut, and the count still tells how many there are.
    let more = (0..30)
        .map(|number| format!("CREATE VIEW reporting.extra_{number:02} AS SELECT * FROM {view};"))
        .collect::<String>();
    database.admin.batch_execute(&more).await.unwrap();
    let refused = apply(
        &database,
        &successor.verified,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect_err("every dependent object is counted");
    let MigrationError::DependentObjects { objects, total } = &refused else {
        panic!("unexpected refusal: {refused:?}");
    };
    assert_eq!((objects.len(), *total), (20, 35));
    assert!(refused.to_string().ends_with("and 15 more"), "{refused}");

    // The operator removes the reports. The view on a table this activation
    // keeps stays, and is no obstacle.
    let drops = (0..30)
        .map(|number| format!("DROP VIEW reporting.extra_{number:02};"))
        .collect::<String>();
    database
        .admin
        .batch_execute(&format!(
            "{drops} DROP RULE count_assets ON reporting.requests;
             DROP FUNCTION reporting.first_asset();
             DROP MATERIALIZED VIEW reporting.asset_copy;
             DROP VIEW reporting.asset_count, reporting.assets"
        ))
        .await
        .expect("the administrator drops the reports");
    // A grant to another role is not supported either: the runtime refuses to
    // start with it, and a rebuilt view does not carry it over.
    let grants = || async {
        database
            .admin
            .query_one(
                "SELECT count(*) FROM information_schema.role_table_grants
                  WHERE table_schema = 'registry_source' AND grantee = 'pg_monitor'",
                &[],
            )
            .await
            .expect("the grants read")
            .get::<_, i64>(0)
    };
    apply(
        &database,
        &successor.verified,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the successor activates once nothing depends on the views");
    startup(&database, &successor)
        .await
        .expect("startup accepts the activated catalog");
    database
        .admin
        .batch_execute(&format!("GRANT SELECT ON {view} TO pg_monitor"))
        .await
        .expect("an administrator grants a reporting role");
    assert_eq!(grants().await, 1);
    assert_eq!(
        startup(&database, &successor).await.err(),
        Some(StartupError::DatabaseUnready)
    );
    database.cleanup().await;
}

/// The rehearsal installs the predecessor the successor plan was computed
/// from. A predecessor signed by an engine that did not index reference
/// columns recompiles with them under this one, so installing the recompiled
/// schema would already hold the index the plan adds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rehearsal_installs_a_predecessor_baseline_without_reference_indexes() {
    let database = TestDatabase::create(2).await;
    let _unused_harness_configs = (&database.runtime_config, &database.tls_runtime_config);
    let registry = compile_registry();
    let fingerprint = rehearsed_fingerprint(&database, &registry).await;
    let initial = prepare_package(build_request(
        None,
        &fingerprint,
        PackageMigrationPlanInput::InitialCompiledDdl,
    ))
    .expect("initial package prepares");
    let prior_revision = initial
        .package_digest()
        .expect("initial package digest derives");

    // The fingerprint an engine without reference indexes signed.
    let site_index = reference_index_name(&registry, "site");
    database.provision_policy_roles(&registry).await;
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("fingerprint transaction starts");
    install_compiled_schema(&transaction, &registry, &database.runtime_role)
        .await
        .expect("schema installs");
    transaction
        .batch_execute(&format!("DROP INDEX registry_data.\"{site_index}\""))
        .await
        .expect("the reference index is removed");
    let prior_fingerprint = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(&registry),
    )
    .await
    .expect("the index-free catalog is fingerprinted");
    transaction
        .rollback()
        .await
        .expect("fingerprint rehearsal rolls back");
    task.abort();

    let mut baseline = CompiledRegistryMigrationBaseline::from_compiled(&prior_revision, &registry);
    for entity in baseline.entities.values_mut() {
        entity
            .indexes
            .retain(|member, _| !member.starts_with("reference:"));
    }
    for names in baseline.physical_names.entities.values_mut() {
        names
            .indexes
            .retain(|member, _| !member.starts_with("reference:"));
    }
    let successor = prepare_package(build_request(
        Some(&prior_revision),
        &fingerprint,
        PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(baseline),
        },
    ))
    .expect("successor package prepares without reviewed SQL");

    let outcome = rehearse_successor_migration(
        &database.migration_config,
        &database.migration_role,
        &database.runtime_role,
        SuccessorMigrationRehearsal {
            predecessor: &registry,
            predecessor_schema_fingerprint: &prior_fingerprint,
            candidate: &successor,
        },
    )
    .await
    .expect("the successor rehearses over the index-free predecessor");
    assert_eq!(
        outcome.baseline_fingerprint_drift, None,
        "the installed predecessor measures to the fingerprint it was signed with"
    );
    assert!(
        !index_definitions(&database).await.contains_key(&site_index),
        "the rehearsal rolls back"
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_selective_reference_filter_uses_the_reference_index() {
    let database = TestDatabase::create(2).await;
    let registry = Arc::new(compile_registry());
    let fingerprint = rehearsed_fingerprint(&database, &registry).await;
    let package = publish_and_load(
        prepare_package(build_request(
            None,
            &fingerprint,
            PackageMigrationPlanInput::InitialCompiledDdl,
        ))
        .expect("initial package prepares"),
        local_context(),
    );
    let active = apply(
        &database,
        &package.verified,
        ApplyPrecondition::InitialActivation,
    )
    .await
    .expect("initial package activates");
    seed_skewed_assets(&database, &registry, &active).await;

    let pool = database.runtime_config.build_pool().expect("bounded pool");
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x41; 32]), Duration::from_secs(300))
            .expect("test cursor key"),
    );
    let plans = Arc::new(Mutex::new(Vec::new()));
    let service = PostgresRecordReadService::new(
        pool.clone(),
        registry.clone(),
        active.clone(),
        RegistryLockKey::derive(&active.package_id)
            .expect("bounded lock key")
            .for_posture(package.verified.posture()),
        Duration::from_secs(2),
        registry_breg::audit::test_support::capturing(
            AuditProfile::production_from_secret_bytes(vec![0x42; 32].into()).expect("keyed audit"),
        )
        .0,
        cursors.clone(),
    )
    .with_query_plan_for_test(plans.clone());
    let app = router(Arc::new(HttpService::new(
        registry.clone(),
        ReadRuntimeIdentity {
            package_revision: active.activation_id.clone(),
            schema_fingerprint: active.schema_fingerprint.clone(),
        },
        Arc::new(service),
        Arc::new(AlwaysReady),
        cursors,
    )));

    let (status, body) = send(
        &app,
        &format!("/v1/records/assets?accessProfile=reader&$filter=site%20eq%20'{RARE_SITE}'"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().map(Vec::len), Some(5), "{body}");
    let site_index = reference_index_name(&registry, "site");
    let nodes = std::mem::take(&mut *plans.lock().expect("plan lock"));
    assert!(
        nodes
            .iter()
            .any(|node| node["indexName"].as_str() == Some(site_index.as_str())),
        "the generated list SQL reaches the reference index: {nodes:?}"
    );
    drop(app);
    drop(pool);
    database.cleanup().await;
}

struct PublishedPackage {
    _root: tempfile::TempDir,
    root: PathBuf,
    verified: VerifiedPackage,
}

fn publish_and_load(
    prepared: registry_breg::package::PreparedPackage,
    context: PackageLoadContext,
) -> PublishedPackage {
    let root = tempfile::Builder::new()
        .prefix("registry-reference-index-package-")
        .tempdir_in(
            std::env::temp_dir()
                .canonicalize()
                .expect("canonical temporary root"),
        )
        .expect("package temporary directory creates");
    let package = root.path().join("package");
    prepared
        .publish_to_directory(&package)
        .expect("package publishes");
    let verified = load_package(&package, &context).expect("published package loads");
    PublishedPackage {
        _root: root,
        root: package,
        verified,
    }
}

fn compile_registry() -> CompiledRegistry {
    let module = parse_module_yaml(MODULE).expect("test module parses");
    let project =
        parse_project_yaml(&project_bytes(&module_digest(&module))).expect("test project parses");
    compile_project(&project, &[module], CompileProfile::Production)
        .expect("test Registry compiles")
}

const MODULE: &[u8] = br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{
  "site": {"primaryDataset":"reference-index-registry","route":"sites","mutationMode":"mutable","classification":"internal",
   "fields":[{"id":"name","type":"string","maximumLength":40,"required":true,"classification":"internal"}]},
  "asset": {"primaryDataset":"reference-index-registry","route":"assets","mutationMode":"mutable","classification":"internal",
   "fields":[{"id":"site","type":"reference","target":"site","required":true,"classification":"internal"},
             {"id":"owner","type":"reference","target":"site","classification":"internal"},
             {"id":"code","type":"string","maximumLength":16,"required":true,"classification":"internal"}],
   "indexes":[{"id":"by-owner","fields":["owner","code"]}],
   "accessProfiles":{"reader": {"requiredScopes":"unrestricted","rowBoundaries":"unrestricted","principalClaim":"principal","operations":["get","list"],
     "readableFields":["site","owner","code"],"filterableFields":["site"]},
    "regional": {"requiredScopes":"unrestricted","rowBoundaries":[{"field":"code","claim":"code","operator":"equals"}],"principalClaim":"principal","operations":["get","list"],
     "readableFields":["site","code"]}}}}}"#;

fn project_bytes(digest: &str) -> Vec<u8> {
    format!(
        r#"{{"datasets":{{"reference-index-registry": {{}}}},"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject","project":{{"id":"reference-index-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://reference-index.example.test"}},"package":{{"sourceRevision":"{SOURCE_REVISION}"}},"manifestProjection":{{"accessProfile":"reader","classificationCeiling":"internal","catalog":{{"baseUrl":"https://reference-index.example.test","title":"Reference Index Registry","publisher":{{"id":"reference-index-registry-authority","name":"Reference Index Publisher"}}}},"authorities":[{{"id":"reference-index-registry-authority","name":"Reference Index Publisher"}}],"publicServices":[{{"id":"reference-index-registry-service","title":"Reference Index Registry","competentAuthority":"reference-index-registry-authority"}}],"datasets":[{{"id":"reference-index-registry","title":"Reference Index Dataset","owner":"Reference Index Publisher","status":"active"}}],"dataServices":[{{"id":"reference-index-registry-data-service","title":"Reference Index Registry","endpointUrl":"https://reference-index.example.test","servesDatasets":["reference-index-registry"]}}]}},"modules":{{"core":{{"version":"1","digest":"{digest}"}}}}}}"#
    )
    .into_bytes()
}

fn build_request(
    prior_revision: Option<&str>,
    schema_fingerprint: &str,
    migration_plan: PackageMigrationPlanInput,
) -> PackageBuildRequest {
    let module = parse_module_yaml(MODULE).expect("package module parses");
    PackageBuildRequest {
        from_package_digest: prior_revision.map(str::to_owned),
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint: schema_fingerprint.to_owned(),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: project_bytes(&module_digest(&module)),
        },
        modules: vec![PackageModuleSource {
            id: "core".to_owned(),
            path: "source/modules/core/module.yaml".to_owned(),
            bytes: MODULE.to_vec(),
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: FIXTURE_JOURNEYS.to_vec(),
        },
        migration_plan,
    }
}

fn local_context() -> PackageLoadContext {
    PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    }
}

async fn rehearsed_fingerprint(database: &TestDatabase, registry: &CompiledRegistry) -> String {
    database.provision_policy_roles(registry).await;
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("fingerprint transaction starts");
    install_compiled_schema(&transaction, registry, &database.runtime_role)
        .await
        .expect("schema rehearses");
    let fingerprint = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(registry),
    )
    .await
    .expect("fingerprint computes");
    transaction
        .rollback()
        .await
        .expect("fingerprint rehearsal rolls back");
    task.abort();
    fingerprint
}

async fn apply(
    database: &TestDatabase,
    package: &VerifiedPackage,
    precondition: ApplyPrecondition<'_>,
) -> registry_breg::migration::Result<ExpectedRegistryIdentity> {
    database.provision_policy_roles(package.registry()).await;
    apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        package,
        ActivationDeployment::new("local", INSTANCE, DATABASE),
        precondition,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(60))
            .expect("test timeouts are bounded"),
        database.activation_audit(),
    ))
    .await
}

async fn startup(database: &TestDatabase, package: &PublishedPackage) -> Result<(), StartupError> {
    let pool = database
        .runtime_config
        .build_pool()
        .expect("runtime pool builds");
    let mut runtime = pool.get_for_test().await.expect("runtime connects");
    prepare_startup(
        &package.root,
        &local_context(),
        DATABASE,
        &mut runtime,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .map(|_| ())
}

fn reference_index_name(registry: &CompiledRegistry, field: &str) -> String {
    registry.physical_names().entities["asset"].indexes[&format!("reference:{field}")].clone()
}

async fn index_definitions(database: &TestDatabase) -> BTreeMap<String, String> {
    database
        .admin
        .query(
            "SELECT indexname::text, indexdef FROM pg_catalog.pg_indexes
             WHERE schemaname = 'registry_data'",
            &[],
        )
        .await
        .expect("index catalog reads")
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

/// Twenty common sites share four thousand assets; one rare site owns five,
/// so an equality filter on the rare site is selective enough to prefer the
/// reference index over a sequential scan.
async fn seed_skewed_assets(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    active: &ExpectedRegistryIdentity,
) {
    let site = &registry.entities()["site"];
    let asset = &registry.entities()["asset"];
    let site_table = &site.physical_table;
    let site_name = &site.fields["name"].physical_name;
    let asset_table = &asset.physical_table;
    let asset_site = &asset.fields["site"].physical_name;
    let asset_code = &asset.fields["code"].physical_name;
    let revision = &active.activation_id;
    // The superuser session bypasses row security for bulk synthetic rows.
    database
        .admin
        .batch_execute(&format!(
            "SET registry.active_package_revision = '{revision}';
             INSERT INTO registry_data.\"{site_table}\" (record_id, \"{site_name}\")
             SELECT ('00000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid, 'site-' || n
             FROM generate_series(1, 20) AS n;
             INSERT INTO registry_data.\"{site_table}\" (record_id, \"{site_name}\")
             VALUES ('{RARE_SITE}', 'rare');
             INSERT INTO registry_data.\"{asset_table}\" (record_id, \"{asset_site}\", \"{asset_code}\")
             SELECT gen_random_uuid(),
                    ('00000000-0000-4000-8000-' || lpad((1 + n % 20)::text, 12, '0'))::uuid,
                    'common-' || n
             FROM generate_series(1, 4000) AS n;
             INSERT INTO registry_data.\"{asset_table}\" (record_id, \"{asset_site}\", \"{asset_code}\")
             SELECT gen_random_uuid(), '{RARE_SITE}', 'rare-' || n FROM generate_series(1, 5) AS n;
             RESET registry.active_package_revision;
             ANALYZE registry_data.\"{site_table}\";
             ANALYZE registry_data.\"{asset_table}\";"
        ))
        .await
        .expect("skewed synthetic assets seed");
}

async fn send(app: &axum::Router, uri: &str) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .expect("bounded synthetic request");
    request.extensions_mut().insert(
        VerifiedRequestClaims::authenticated(
            "principal",
            "test-principal",
            BTreeSet::new(),
            None,
            BTreeMap::new(),
        )
        .expect("verified request claims"),
    );
    let response = app.clone().call(request).await.expect("router response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("bounded body");
    (
        status,
        serde_json::from_slice(&bytes).expect("JSON response"),
    )
}

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}
