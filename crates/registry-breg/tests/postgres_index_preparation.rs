// SPDX-License-Identifier: Apache-2.0

#![cfg(all(feature = "postgres-test", feature = "tooling", unix))]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use postgres_harness::TestDatabase;
use registry_breg::compiler::{compile_project, module_digest, CompileProfile};
use registry_breg::contract::{parse_module_yaml, parse_project_yaml};
use registry_breg::generated_ddl::{DdlStatement, DdlStatementKind};
use registry_breg::migration::{
    apply_verified_package, plan_verified_package, ActivationDeployment, ApplyPrecondition,
    ApplyRoles, ApplyTimeouts, ApplyVerifiedPackageRequest, IndexPreparationEvent,
    IndexPreparationStatus, MigrationError, ReviewedMigrationFaultPoint,
};
use registry_breg::migration_plan::{
    MigrationRehearsalReceipt, ReviewedChangeCover, ReviewedMigrationDescriptor,
    ReviewedMigrationFile, ReviewedMigrationRecovery, ReviewedMigrationSource,
};
use registry_breg::package::{
    compiled_registry_change_set, load_package, prepare_package, CompiledRegistryChangeClass,
    PackageBuildRequest, PackageLoadContext, PackageMigrationPlanInput, PackageModuleSource,
    PackageSourceFile, VerifiedPackage,
};
use registry_breg::postgres::{
    index_preparation_lock_key_for_test, managed_schema_fingerprint,
    prepare_successor_indexes_for_test, verify_catalog_identity_for_catalog,
    ExpectedManagedCatalog, ExpectedRegistryIdentity, PostgresKernelError,
};
use registry_breg::CompiledRegistry;
use registry_platform_canonical_json::canonicalize_json;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const ENVIRONMENT: &str = "local";
const INSTANCE: &str = "idx-prep-instance";
const DATABASE: &str = "idx-prep-database";
const SOURCE_REVISION: &str = "idx-prep-source";
const APPLY_STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
const FIXTURE_JOURNEYS: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: item-list
    steps:
      - id: list-items
        recordType: item
        accessProfile: reader
        claims: {principal: item-reader}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#;

#[derive(Clone, Copy)]
enum Variant {
    Base,
    /// Adds a non-unique index on `code`.
    CodeIndex,
    /// Adds a unique index on `code` (used to trigger duplicate failure).
    CodeUnique,
    /// Adds a different index on `code` (used to trigger abandoned/mismatch).
    LabelIndex,
    /// Adds an immediate Action so `registry_immediate_action_results_target_idx` is needed.
    WithImmediateAction,
    /// Adds the immediate Action and the non-unique index on `code`.
    WithImmediateActionAndCodeIndex,
    /// Adds the non-unique index on `code` and a rule that needs a `label`
    /// beside the code `NEEDS-LABEL`.
    CodeIndexAndLabelRule,
}

impl Variant {
    fn adds_action(self) -> bool {
        matches!(
            self,
            Self::WithImmediateAction | Self::WithImmediateActionAndCodeIndex
        )
    }
}

fn project_bytes_for(variant: Variant, digest: &str) -> Vec<u8> {
    let mut project = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "idx-prep-registry",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://idx-prep.example.test"
        },
        "package": {"sourceRevision": SOURCE_REVISION},
        "manifestProjection": {
            "accessProfile": "reader",
            "classificationCeiling": "internal",
            "catalog": {
                "baseUrl": "https://idx-prep.example.test",
                "title": "Index Prep Registry",
                "publisher": {"id": "idx-prep-authority", "name": "Index Prep Publisher"}
            },
            "authorities": [{"id": "idx-prep-authority", "name": "Index Prep Publisher"}],
            "publicServices": [{
                "id": "idx-prep-service",
                "title": "Index Prep Registry",
                "competentAuthority": "idx-prep-authority"
            }],
            "datasets": [{
                "id": "idx-prep-dataset",
                "title": "Index Prep Dataset",
                "owner": "Index Prep Publisher",
                "status": "active"
            }],
            "dataServices": [{
                "id": "idx-prep-data-service",
                "title": "Index Prep Registry",
                "endpointUrl": "https://idx-prep.example.test",
                "servesDatasets": ["idx-prep-dataset"]
            }]
        },
        "datasets": {"idx-prep-dataset": {}},
        "modules": {"core": {"version": "1", "digest": digest}}
    });
    if variant.adds_action() {
        project["accessProfiles"] = json!({
            "reader": {
                "requiredScopes": ["registry:read"],
                "principalClaim": "principal",
                "permissions": {
                    "records": [{
                        "recordType": "item",
                        "operations": ["get", "list", "create", "patch"],
                        "readableFields": ["code", "label"],
                        "writableFields": ["code", "label"],
                        "rowBoundaries": "unrestricted"
                    }],
                    "actions": [{
                        "action": "touch-item",
                        "operations": ["invoke"],
                        "results": ["update-label"],
                        "targets": [{
                            "recordType": "item",
                            "rowBoundaries": "unrestricted"
                        }]
                    }]
                }
            }
        });
    }
    project.to_string().into_bytes()
}

fn module_bytes(variant: Variant) -> Vec<u8> {
    let mut entity = json!({
        "primaryDataset": "idx-prep-dataset",
        "route": "items",
        "mutationMode": "mutable",
        "fields": [
            {
                "id": "code",
                "type": "string",
                "maximumLength": 64,
                "required": true,
                "classification": "internal"
            },
            {
                "id": "label",
                "type": "string",
                "maximumLength": 64,
                "required": false,
                "classification": "internal"
            }
        ],
        "accessProfiles": {
            "reader": {
                "requiredScopes": ["registry:read"],
                "principalClaim": "principal",
                "operations": ["get", "list", "create", "patch"],
                "readableFields": ["code", "label"],
                "writableFields": ["code", "label"],
                "rowBoundaries": "unrestricted"
            }
        }
    });
    match variant {
        Variant::Base | Variant::WithImmediateAction => {}
        Variant::CodeIndexAndLabelRule => {
            entity["indexes"] = json!([{"id": "by-code", "fields": ["code"]}]);
            entity["fields"][1]["requiredWhen"] = json!({"field": "code", "equals": "NEEDS-LABEL"});
        }
        Variant::CodeIndex | Variant::WithImmediateActionAndCodeIndex => {
            entity["indexes"] = json!([{"id": "by-code", "fields": ["code"]}]);
        }
        Variant::CodeUnique => {
            entity["constraints"] = json!([{
                "id": "unique-code",
                "type": "unique",
                "fields": ["code"],
                "activeOnly": true
            }]);
        }
        Variant::LabelIndex => {
            entity["indexes"] = json!([{"id": "by-label", "fields": ["label"]}]);
        }
    }

    let mut module = json!({
        "apiVersion": "id.registrystack.org/formats/breg/module/v1",
        "kind": "BRegModule",
        "id": "core",
        "version": "1",
        "recordTypes": {"item": entity}
    });
    if variant.adds_action() {
        module["actions"] = json!({
            "touch-item": {
                "execution": {"mode": "immediate"},
                "inputs": [
                    {
                        "id": "target",
                        "apiName": "target",
                        "type": "reference",
                        "target": "item",
                        "required": true,
                        "classification": "internal"
                    },
                    {
                        "id": "label",
                        "apiName": "label",
                        "type": "string",
                        "maximumLength": 64,
                        "required": true,
                        "classification": "internal"
                    }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "update-label",
                        "target": {"fromInput": "target"},
                        "operation": "patch",
                        "set": {"label": {"fromInput": "label"}}
                    }]
                }
            }
        });
        module["recordTypes"]["item"]
            .as_object_mut()
            .unwrap()
            .remove("accessProfiles");
    }
    serde_json::to_vec(&module).expect("module JSON serializes")
}

fn compile_variant(variant: Variant) -> CompiledRegistry {
    let mb = module_bytes(variant);
    let module = parse_module_yaml(&mb).expect("test module parses");
    let pb = project_bytes_for(variant, &module_digest(&module));
    let project = parse_project_yaml(&pb).expect("test project parses");
    compile_project(&project, &[module], CompileProfile::Production)
        .expect("test Registry compiles")
}

async fn measure_fingerprint(registry: &CompiledRegistry) -> String {
    let temp = TestDatabase::create(1).await;
    let (client, task) = temp.connect_migration().await;
    temp.provision_policy_roles(registry).await;
    registry_breg::postgres::install_compiled_schema(&client, registry, &temp.runtime_role)
        .await
        .expect("schema installs");
    let catalog = ExpectedManagedCatalog::compiled(registry);
    let fp = managed_schema_fingerprint(&client, &temp.runtime_role, &catalog)
        .await
        .expect("fingerprint measures");
    drop(client);
    task.abort();
    temp.cleanup().await;
    fp
}

fn build_package(
    variant: Variant,
    prior: Option<(&CompiledRegistry, &str)>,
    fingerprint: &str,
) -> VerifiedPackage {
    let mb = module_bytes(variant);
    let module = parse_module_yaml(&mb).expect("module parses");
    let (from_digest, plan_input) = match prior {
        None => (None, PackageMigrationPlanInput::InitialCompiledDdl),
        Some((prior_reg, prior_digest)) => (
            Some(prior_digest.to_owned()),
            PackageMigrationPlanInput::Successor {
                prior_registry: Box::new(prior_reg.clone()),
            },
        ),
    };
    let prepared = prepare_package(PackageBuildRequest {
        from_package_digest: from_digest,
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint: fingerprint.to_owned(),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: project_bytes_for(variant, &module_digest(&module)),
        },
        modules: vec![PackageModuleSource {
            id: "core".to_owned(),
            path: "source/modules/core/module.yaml".to_owned(),
            bytes: mb,
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: FIXTURE_JOURNEYS.to_vec(),
        },
        migration_plan: plan_input,
    })
    .expect("package prepares");
    let temp = tempfile::Builder::new()
        .prefix("breg-idx-prep-")
        .tempdir_in(
            std::env::temp_dir()
                .canonicalize()
                .expect("canonical temp dir"),
        )
        .expect("tempdir creates");
    let dir = temp.path().join("pkg");
    prepared.publish_to_directory(&dir).expect("publishes");
    load_package(
        &dir,
        &PackageLoadContext {
            posture: registry_platform_config::Posture::Development,
        },
    )
    .expect("loads")
}

async fn apply_pkg(
    database: &TestDatabase,
    package: &VerifiedPackage,
    precondition: ApplyPrecondition<'_>,
) -> Result<ExpectedRegistryIdentity, MigrationError> {
    let audit = database.activation_audit();
    database.provision_policy_roles(package.registry()).await;
    apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        package,
        ActivationDeployment::new(ENVIRONMENT, INSTANCE, DATABASE),
        precondition,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(Duration::from_secs(10), APPLY_STATEMENT_TIMEOUT).expect("timeouts"),
        audit,
    ))
    .await
}

async fn apply_pkg_with_observer(
    database: &TestDatabase,
    package: &VerifiedPackage,
    precondition: ApplyPrecondition<'_>,
    observer: Arc<dyn Fn(IndexPreparationEvent) + Send + Sync>,
) -> Result<ExpectedRegistryIdentity, MigrationError> {
    let audit = database.activation_audit();
    database.provision_policy_roles(package.registry()).await;
    apply_verified_package(
        ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            package,
            ActivationDeployment::new(ENVIRONMENT, INSTANCE, DATABASE),
            precondition,
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            ApplyTimeouts::new(Duration::from_secs(10), APPLY_STATEMENT_TIMEOUT).expect("timeouts"),
            audit,
        )
        .with_index_preparation_observer(observer),
    )
    .await
}

async fn plan_pkg(
    database: &TestDatabase,
    package: &VerifiedPackage,
    precondition: ApplyPrecondition<'_>,
) -> Result<registry_breg::migration::ActivationPlan, MigrationError> {
    plan_verified_package(ApplyVerifiedPackageRequest::plan(
        &database.migration_config,
        package,
        ActivationDeployment::new(ENVIRONMENT, INSTANCE, DATABASE),
        precondition,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(Duration::from_secs(10), APPLY_STATEMENT_TIMEOUT).expect("timeouts"),
    ))
    .await
}

async fn insert_item(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    activation_id: &str,
    code: &str,
) -> Uuid {
    let table = &registry.entities()["item"].physical_table;
    let code_col = &registry.entities()["item"].fields["code"].physical_name;
    let id = Uuid::new_v4();
    database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{code_col}\")
                 VALUES ($1, 1, 'active', $2, $3)"
            ),
            &[&id, &activation_id, &code],
        )
        .await
        .expect("item inserts");
    id
}

async fn index_validity(client: &tokio_postgres::Client, name: &str) -> Option<(bool, bool, bool)> {
    client
        .query_opt(
            "SELECT x.indisvalid, x.indisready, x.indislive
             FROM pg_catalog.pg_index x
             JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid
             WHERE i.relname = $1",
            &[&name],
        )
        .await
        .expect("index catalog query succeeds")
        .map(|row| (row.get(0), row.get(1), row.get(2)))
}

async fn recorded_indexes(client: &tokio_postgres::Client) -> Vec<String> {
    client
        .query(
            "SELECT index_name FROM registry_internal.registry_prepared_indexes ORDER BY 1",
            &[],
        )
        .await
        .expect("ledger reads")
        .into_iter()
        .map(|row| row.get(0))
        .collect()
}

async fn maintenance_status(database: &TestDatabase) -> String {
    database
        .admin
        .query_one(
            "SELECT maintenance_status FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("state reads")
        .get(0)
}

/// Opens a snapshot on `table` that keeps a concurrent build waiting until the
/// returned client ends its transaction.
async fn hold_snapshot(
    database: &TestDatabase,
    table: &str,
) -> (tokio_postgres::Client, tokio::task::JoinHandle<()>) {
    let (holder, task) = database.connect_admin().await;
    holder
        .batch_execute(&format!(
            "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM registry_data.\"{table}\";"
        ))
        .await
        .expect("holder opens snapshot");
    (holder, task)
}

/// Waits until the concurrent build on `table` waits for older snapshots, and
/// returns the building backend.
async fn wait_for_waiting_build(client: &tokio_postgres::Client, table: &str) -> i32 {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(row) = client
                .query_opt(
                    "SELECT p.pid
                     FROM pg_catalog.pg_stat_progress_create_index p
                     JOIN pg_catalog.pg_class t ON t.oid = p.relid
                     WHERE t.relname = $1 AND p.phase LIKE 'waiting for%'",
                    &[&table],
                )
                .await
                .expect("progress query succeeds")
            {
                break row.get(0);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("concurrent build entered its waiting phase")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_index_refused_by_active_and_successor_catalog_checks() {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");

    let table = base.entities()["item"].physical_table.clone();
    let code_col = base.entities()["item"].fields["code"].physical_name.clone();
    let (mig, task) = database.connect_migration().await;
    // Insert duplicate rows so CREATE UNIQUE INDEX CONCURRENTLY leaves an invalid index.
    let id1 = Uuid::new_v4();
    let id2 = Uuid::new_v4();
    for id in [id1, id2] {
        database
            .admin
            .execute(
                &format!(
                    "INSERT INTO registry_data.\"{table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{code_col}\")
                     VALUES ($1, 1, 'active', $2, 'DUP')"
                ),
                &[&id, &active.activation_id],
            )
            .await
            .expect("duplicate row inserts");
    }
    let bad_index = "item_invalid_unique_idx";
    let err = mig
        .batch_execute(&format!(
            "CREATE UNIQUE INDEX CONCURRENTLY {bad_index} ON registry_data.\"{table}\" (\"{code_col}\")"
        ))
        .await
        .expect_err("duplicate unique concurrent build fails");
    assert_eq!(err.code().map(|c| c.code()), Some("23505"));

    let valid: bool = mig
        .query_one(
            "SELECT x.indisvalid FROM pg_catalog.pg_index x
             JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid
             WHERE i.relname = $1",
            &[&bad_index],
        )
        .await
        .expect("invalid index exists in catalog")
        .get(0);
    assert!(!valid, "PostgreSQL left the index invalid");

    let expected_catalog = ExpectedManagedCatalog::compiled(&base);
    let active_err = verify_catalog_identity_for_catalog(
        &mig,
        &active,
        &expected_catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect_err("active catalog check must refuse invalid index");
    let msg = active_err.to_string();
    assert!(
        msg.contains(bad_index) && msg.contains("invalid"),
        "expected invalid index error naming {bad_index}, got: {msg}"
    );
    let next = compile_variant(Variant::CodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let plan_err = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect_err("plan reports the invalid index apply would refuse");
    assert!(
        matches!(&plan_err, MigrationError::IndexInvalid { index, .. } if index.ends_with(bad_index)),
        "expected IndexInvalid naming {bad_index}, got: {plan_err:?}"
    );
    let succ_err = apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect_err("successor activation must refuse invalid index");
    let succ_msg = succ_err.to_string();
    assert!(
        succ_msg.contains(bad_index),
        "expected successor error naming {bad_index}, got: {succ_msg}"
    );
    assert_eq!(
        maintenance_status(&database).await,
        "ready",
        "a healthy registry never enters maintenance over an unrelated index"
    );
    let built = next.physical_names().entities["item"].indexes["by-code"].clone();
    assert_eq!(
        index_validity(&mig, &built).await,
        None,
        "the refusal precedes every build"
    );

    // The refusal names a statement, and following it lets apply through.
    let (_, repair) = succ_msg
        .split_once("run `")
        .expect("the refusal names a repair");
    let repair = repair.trim_end_matches('`');
    assert!(repair.starts_with("DROP INDEX CONCURRENTLY "), "{repair}");
    mig.batch_execute(repair)
        .await
        .expect("the named repair runs as the migration role");
    task.abort();
    apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("apply succeeds after the named repair");

    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_concurrent_unique_index_build_is_dropped_and_recovers_on_next_apply() {
    let database = Arc::new(TestDatabase::create(2).await);
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");

    insert_item(&database, &base, &active.activation_id, "DUP").await;

    let next = compile_variant(Variant::CodeUnique);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeUnique,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let unique_idx = next.physical_names().entities["item"].constraints["unique-code"].clone();

    // Apply counts the repeated codes before it builds, so this one arrives
    // between the count and the build.
    let failed_events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&failed_events);
    let writer = Arc::clone(&database);
    let (registry, activation_id) = (base.clone(), active.activation_id.clone());
    let err = apply_pkg_with_observer(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
        Arc::new(move |ev| {
            if matches!(ev, IndexPreparationEvent::Building { .. }) {
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(insert_item(
                        &writer,
                        &registry,
                        &activation_id,
                        "DUP",
                    ))
                });
            }
            captured.lock().unwrap().push(ev);
        }),
    )
    .await
    .expect_err("duplicate unique index build must fail before activation");
    let failed_events = failed_events.lock().unwrap().clone();
    assert!(failed_events.iter().any(|ev| matches!(
        ev,
        IndexPreparationEvent::Building { index_name, unique: true, .. }
            if index_name.contains(&unique_idx)
    )));
    assert!(failed_events.iter().any(|ev| matches!(
        ev,
        IndexPreparationEvent::DroppedFailedUnique { index_name }
            if index_name.contains(&unique_idx)
    )));
    match err {
        MigrationError::IndexPreparationFailed {
            index,
            failure,
            refuses_duplicates,
        } => {
            assert!(!refuses_duplicates, "the unfinished index is gone");
            assert!(
                index.contains(&unique_idx),
                "expected {unique_idx} in {index}"
            );
            assert_eq!(failure.sqlstate.as_deref(), Some("23505"));
        }
        other => panic!("expected IndexPreparationFailed naming {unique_idx}, got: {other:?}"),
    }

    let (mig, task) = database.connect_migration().await;
    let status: String = mig
        .query_one(
            "SELECT maintenance_status FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("state reads")
        .get(0);
    assert_eq!(
        status, "ready",
        "database must not enter maintenance on build failure"
    );
    assert_eq!(index_validity(&mig, &unique_idx).await, None);
    assert_eq!(recorded_indexes(&mig).await, Vec::<String>::new());
    // The active package allows repeated codes, so it takes another one.
    let kept = insert_item(&database, &base, &active.activation_id, "DUP").await;
    let refused = refused_before_any_build(&database, &next_pkg, &active, &unique_idx).await;
    assert!(
        matches!(&refused, MigrationError::ConstraintViolations(violations)
            if violations[0].violating_rows == Some(3)),
        "{refused:?}"
    );

    // Remove the duplicates and retry apply; it builds the index again.
    let table = &base.entities()["item"].physical_table;
    database
        .admin
        .execute(
            &format!("DELETE FROM registry_data.\"{table}\" WHERE record_id <> $1"),
            &[&kept],
        )
        .await
        .expect("duplicate deletes");

    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let next_active = apply_pkg_with_observer(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
        Arc::new(move |ev| captured.lock().unwrap().push(ev)),
    )
    .await
    .expect("retry after clearing duplicates succeeds");

    let recorded = events.lock().unwrap().clone();
    assert!(recorded.iter().any(|ev| matches!(
        ev,
        IndexPreparationEvent::Built { index_name } if index_name.contains(&unique_idx)
    )));
    assert_eq!(
        index_validity(&mig, &unique_idx).await,
        Some((true, true, true))
    );
    verify_catalog_identity_for_catalog(
        &mig,
        &next_active,
        &ExpectedManagedCatalog::compiled(&next),
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("catalog verifies after rebuild");

    task.abort();
    Arc::into_inner(database)
        .expect("no observer still holds the database")
        .cleanup()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_concurrent_index_build_leaves_invalid_and_recovers_on_next_apply() {
    let database = TestDatabase::create(4).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");
    insert_item(&database, &base, &active.activation_id, "ROW1").await;

    let next = compile_variant(Variant::CodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let idx_name = next.physical_names().entities["item"].indexes["by-code"].clone();
    let table = base.entities()["item"].physical_table.clone();

    // Hold an older snapshot so CREATE INDEX CONCURRENTLY waits before finishing.
    let (holder, holder_task) = database.connect_admin().await;
    holder
        .batch_execute(&format!(
            "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM registry_data.\"{table}\";"
        ))
        .await
        .expect("holder opens snapshot");

    let mig_cfg = database.migration_config.clone();
    let mig_role = database.migration_role.clone();
    let rt_role = database.runtime_role.clone();
    let audit = database.activation_audit();
    let next_pkg_clone = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let active_clone = active.clone();
    let apply_handle = tokio::spawn(async move {
        apply_verified_package(ApplyVerifiedPackageRequest::new(
            &mig_cfg,
            &next_pkg_clone,
            ActivationDeployment::new(ENVIRONMENT, INSTANCE, DATABASE),
            ApplyPrecondition::Successor {
                current: &active_clone,
            },
            ApplyRoles::new(&mig_role, &rt_role),
            ApplyTimeouts::new(Duration::from_secs(10), APPLY_STATEMENT_TIMEOUT).expect("timeouts"),
            audit,
        ))
        .await
    });

    // Wait until pg_stat_progress_create_index shows the concurrent build waiting.
    let (inspector, inspector_task) = database.connect_admin().await;
    let build_pid = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(row) = inspector
                .query_opt(
                    "SELECT p.pid, p.phase
                     FROM pg_catalog.pg_stat_progress_create_index p
                     JOIN pg_catalog.pg_class t ON t.oid = p.relid
                     WHERE t.relname = $1",
                    &[&table],
                )
                .await
                .expect("progress query succeeds")
            {
                let pid: i32 = row.get(0);
                let phase: String = row.get(1);
                if phase.starts_with("waiting for") {
                    break pid;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("concurrent build entered waiting phase");

    inspector
        .execute("SELECT pg_catalog.pg_cancel_backend($1)", &[&build_pid])
        .await
        .expect("cancel signal sent");

    let err = apply_handle
        .await
        .expect("apply task joins")
        .expect_err("cancelled build must fail");
    assert!(
        matches!(&err, MigrationError::IndexPreparationFailed { index, .. } if index.contains(&idx_name)),
        "expected IndexPreparationFailed naming {idx_name}, got: {err:?}"
    );

    holder
        .batch_execute("ROLLBACK")
        .await
        .expect("holder releases");
    holder_task.abort();

    // Index was left invalid; database remained ready (not in maintenance).
    let status: String = inspector
        .query_one(
            "SELECT maintenance_status FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("state reads")
        .get(0);
    assert_eq!(status, "ready");
    let Some((valid, _, live)) = index_validity(&inspector, &idx_name).await else {
        panic!("expected invalid index {idx_name} to exist after cancellation");
    };
    assert!(
        !valid && live,
        "expected invalid live index {idx_name} after cancellation"
    );
    inspector_task.abort();

    // Retry apply: drops invalid index and rebuilds cleanly.
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    apply_pkg_with_observer(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
        Arc::new(move |ev| captured.lock().unwrap().push(ev)),
    )
    .await
    .expect("next apply recovers cancelled build");
    let recorded = events.lock().unwrap().clone();
    assert!(recorded.iter().any(|ev| matches!(
        ev,
        IndexPreparationEvent::DroppingInvalid { index_name } if index_name.contains(&idx_name)
    )));
    database.cleanup().await;
}

/// PostgreSQL does not notice that its client went away while it builds an
/// index, so a killed `bregctl apply` leaves a build that runs to its end with
/// nobody to record it. The registry keeps serving, a second apply is refused
/// while the build runs, and the next one uses the finished index.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_whose_client_was_killed_is_adopted_by_next_apply() {
    let database = TestDatabase::create(4).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");
    insert_item(&database, &base, &active.activation_id, "ROW1").await;

    let next = compile_variant(Variant::CodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let idx_name = next.physical_names().entities["item"].indexes["by-code"].clone();
    let table = base.entities()["item"].physical_table.clone();
    let base_catalog = ExpectedManagedCatalog::compiled(&base);

    let (holder, holder_task) = hold_snapshot(&database, &table).await;
    let build_pid = {
        let apply = apply_pkg(
            &database,
            &next_pkg,
            ApplyPrecondition::Successor { current: &active },
        );
        tokio::pin!(apply);
        // Leaving this block drops the apply and closes its connection
        // without a cancel request, as a killed process does.
        tokio::select! {
            result = &mut apply => panic!("apply passed the open snapshot: {result:?}"),
            pid = wait_for_waiting_build(&database.admin, &table) => pid,
        }
    };
    let backend_runs = || async {
        database
            .admin
            .query_opt(
                "SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid = $1",
                &[&build_pid],
            )
            .await
            .expect("activity reads")
            .is_some()
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        backend_runs().await,
        "PostgreSQL keeps building after its client closed the connection"
    );

    let (mig, task) = database.connect_migration().await;
    verify_catalog_identity_for_catalog(
        &mig,
        &active,
        &base_catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the active package verifies during the orphaned build");
    let concurrent = apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect_err("a second apply does not touch a running build");
    assert!(
        matches!(concurrent, MigrationError::PreparationInProgress),
        "{concurrent:?}"
    );

    holder.batch_execute("ROLLBACK").await.unwrap();
    holder_task.abort();
    tokio::time::timeout(Duration::from_secs(20), async {
        while backend_runs().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the orphaned build ends");
    assert_eq!(
        index_validity(&mig, &idx_name).await,
        Some((true, true, true)),
        "the orphaned build finished"
    );
    let state: String = mig
        .query_one(
            "SELECT state FROM registry_internal.registry_prepared_indexes",
            &[],
        )
        .await
        .expect("ledger reads")
        .get(0);
    assert_eq!(state, "building", "nobody recorded that it finished");
    verify_catalog_identity_for_catalog(
        &mig,
        &active,
        &base_catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the active package verifies beside the unrecorded index");

    let plan = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("plan accepts the finished build");
    assert!(plan.prepared_indexes.iter().any(|entry| {
        entry.index_name.ends_with(&idx_name) && entry.status == IndexPreparationStatus::Prepared
    }));
    let next_active = apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the next apply adopts the finished build");
    verify_catalog_identity_for_catalog(
        &mig,
        &next_active,
        &ExpectedManagedCatalog::compiled(&next),
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the successor catalog verifies");
    task.abort();
    database.cleanup().await;
}

/// An unfinished build of another package's statement is BReg's own index
/// under a name the successor needs, so apply drops it and builds its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unfinished_build_of_another_statement_is_rebuilt() {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");
    let next = compile_variant(Variant::CodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let idx_name = next.physical_names().entities["item"].indexes["by-code"].clone();
    let table = next.entities()["item"].physical_table.clone();
    let label = next.entities()["item"].fields["label"]
        .physical_name
        .clone();
    let (mig, task) = database.connect_migration().await;
    mig.batch_execute(&format!(
        "CREATE INDEX \"{idx_name}\" ON registry_data.\"{table}\" (\"{label}\");
         INSERT INTO registry_internal.registry_prepared_indexes
             (index_name, table_name, package_digest, statement_sha256, state)
         VALUES ('registry_data.{idx_name}', 'registry_data.{table}', 'sha256:earlier', 'sha256:earlier', 'building')"
    ))
    .await
    .expect("an earlier package's unrecorded build installs");

    let next_active = apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("apply rebuilds the index with its own statement");
    verify_catalog_identity_for_catalog(
        &mig,
        &next_active,
        &ExpectedManagedCatalog::compiled(&next),
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the successor catalog verifies");
    task.abort();
    database.cleanup().await;
}

/// The lock timeout bounds how long a build queues behind a schema change. It
/// does not end a build that waits for an older snapshot after it has read the
/// whole table.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_outlasts_a_snapshot_held_longer_than_the_lock_timeout() {
    const LOCK_TIMEOUT: Duration = Duration::from_secs(1);
    let database = TestDatabase::create(4).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");
    insert_item(&database, &base, &active.activation_id, "ROW1").await;
    let next = compile_variant(Variant::CodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let idx_name = next.physical_names().entities["item"].indexes["by-code"].clone();
    let table = base.entities()["item"].physical_table.clone();
    let prepare = || {
        prepare_successor_indexes_for_test(
            &database.migration_config,
            &next,
            next_pkg.package_digest(),
            &next_pkg.manifest().migration_plan.statements,
            &database.migration_role,
            LOCK_TIMEOUT,
            None,
        )
    };

    // A schema change holding the table lock still ends the wait in time.
    let (blocker, blocker_task) = database.connect_admin().await;
    blocker
        .batch_execute(&format!(
            "BEGIN; LOCK TABLE registry_data.\"{table}\" IN ACCESS EXCLUSIVE MODE"
        ))
        .await
        .expect("blocker locks the table");
    tokio::time::timeout(LOCK_TIMEOUT * 8, prepare())
        .await
        .expect("the wait for the table lock is bounded")
        .expect_err("the locked table refuses the build");
    blocker.batch_execute("ROLLBACK").await.unwrap();
    blocker_task.abort();

    let (holder, holder_task) = hold_snapshot(&database, &table).await;
    let mut build = Box::pin(prepare());
    let held = tokio::time::timeout(LOCK_TIMEOUT * 3, &mut build).await;
    assert!(
        held.is_err(),
        "the build waits for the snapshot past the lock timeout, got {held:?}"
    );
    holder.batch_execute("ROLLBACK").await.unwrap();
    holder_task.abort();
    tokio::time::timeout(Duration::from_secs(20), build)
        .await
        .expect("the build ends once the snapshot does")
        .expect("the build succeeds");
    assert_eq!(
        index_validity(&database.admin, &idx_name).await,
        Some((true, true, true))
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prepared_index_accepted_by_active_and_successor_catalog_checks() {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");

    let next = compile_variant(Variant::CodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let idx_name = next.physical_names().entities["item"].indexes["by-code"].clone();

    prepare_successor_indexes_for_test(
        &database.migration_config,
        &next,
        next_pkg.package_digest(),
        &next_pkg.manifest().migration_plan.statements,
        &database.migration_role,
        Duration::from_secs(10),
        None,
    )
    .await
    .expect("preparation succeeds");

    let (mig, task) = database.connect_migration().await;
    // Active package catalog check MUST accept the prepared index while old package serves.
    verify_catalog_identity_for_catalog(
        &mig,
        &active,
        &ExpectedManagedCatalog::compiled(&base),
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("active catalog check accepts recorded prepared index");

    // Successor activation reuses it, deletes the ledger row, and matches successor fingerprint.
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let next_active = apply_pkg_with_observer(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
        Arc::new(move |ev| captured.lock().unwrap().push(ev)),
    )
    .await
    .expect("successor activation adopts prepared index");

    assert!(events.lock().unwrap().iter().any(|ev| matches!(
        ev,
        IndexPreparationEvent::ReusingPrepared { index_name } if index_name.contains(&idx_name)
    )));
    let remaining: i64 = mig
        .query_one(
            "SELECT count(*)::bigint FROM registry_internal.registry_prepared_indexes",
            &[],
        )
        .await
        .expect("ledger counts")
        .get(0);
    assert_eq!(remaining, 0, "adopted prepared index rows must be deleted");
    verify_catalog_identity_for_catalog(
        &mig,
        &next_active,
        &ExpectedManagedCatalog::compiled(&next),
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("successor catalog check passes");

    task.abort();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prepared_index_with_different_definition_refused() {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");

    let next = compile_variant(Variant::CodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let table = next.entities()["item"].physical_table.clone();
    let label_col = next.entities()["item"].fields["label"]
        .physical_name
        .clone();
    let idx_name = next.physical_names().entities["item"].indexes["by-code"].clone();
    let qualified = format!("registry_data.{idx_name}");

    let (mig, task) = database.connect_migration().await;
    // Build an index with the SAME name on `label` instead of `code`.
    mig.batch_execute(&format!(
        "CREATE INDEX CONCURRENTLY \"{idx_name}\" ON registry_data.\"{table}\" (\"{label_col}\")"
    ))
    .await
    .expect("wrong-definition index builds");
    let def: String = mig
        .query_one(
            "WITH d AS MATERIALIZED (SELECT pg_catalog.set_config('search_path', 'pg_catalog', true))
             SELECT pg_catalog.pg_get_indexdef(i.oid, 0, false)
             FROM d CROSS JOIN pg_catalog.pg_class i
             JOIN pg_catalog.pg_namespace n ON n.oid = i.relnamespace
             WHERE n.nspname = 'registry_data' AND i.relname = $1",
            &[&idx_name],
        )
        .await
        .expect("indexdef reads")
        .get(0);
    mig.execute(
        "INSERT INTO registry_internal.registry_prepared_indexes
             (index_name, table_name, package_digest, statement_sha256, definition, state)
         VALUES ($1, $2, $3, 'sha256:0000000000000000000000000000000000000000000000000000000000000000', $4, 'prepared')",
        &[&qualified, &format!("registry_data.{table}"), &next_pkg.package_digest(), &def],
    )
    .await
    .expect("ledger row inserts");

    let plan_err = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect_err("plan must refuse mismatched prepared index");
    assert!(
        matches!(&plan_err, MigrationError::PreparedIndexMismatch { index } if index == &qualified),
        "expected PreparedIndexMismatch for {qualified}, got: {plan_err:?}"
    );
    let apply_err = apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect_err("apply must refuse mismatched prepared index");
    assert!(
        matches!(&apply_err, MigrationError::PreparedIndexMismatch { index } if index == &qualified),
        "expected PreparedIndexMismatch for {qualified}, got: {apply_err:?}"
    );

    // Tamper the recorded definition and verify the active catalog check also refuses it.
    mig.execute(
        "UPDATE registry_internal.registry_prepared_indexes SET definition = 'CREATE INDEX tampered' WHERE index_name = $1",
        &[&qualified],
    )
    .await
    .expect("tamper updates");
    let active_err = verify_catalog_identity_for_catalog(
        &mig,
        &active,
        &ExpectedManagedCatalog::compiled(&base),
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect_err("active catalog check must refuse tampered definition");
    assert!(active_err.to_string().contains(&qualified));

    // Dropping the index, as the refusal advises, is enough to go on.
    mig.batch_execute(&format!("DROP INDEX CONCURRENTLY {qualified}"))
        .await
        .expect("the advised statement runs as the migration role");
    apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("apply builds the declared index after the drop");

    task.abort();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abandoned_prepared_index_dropped_by_next_apply() {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");

    let abandoned_reg = compile_variant(Variant::CodeIndex);
    let abandoned_fp = measure_fingerprint(&abandoned_reg).await;
    let abandoned_pkg = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &abandoned_fp,
    );
    let abandoned_idx = abandoned_reg.physical_names().entities["item"].indexes["by-code"].clone();

    prepare_successor_indexes_for_test(
        &database.migration_config,
        &abandoned_reg,
        abandoned_pkg.package_digest(),
        &abandoned_pkg.manifest().migration_plan.statements,
        &database.migration_role,
        Duration::from_secs(10),
        None,
    )
    .await
    .expect("abandoned preparation succeeds");

    let other = compile_variant(Variant::LabelIndex);
    let other_fp = measure_fingerprint(&other).await;
    let other_pkg = build_package(
        Variant::LabelIndex,
        Some((&base, &active.package_digest)),
        &other_fp,
    );
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    apply_pkg_with_observer(
        &database,
        &other_pkg,
        ApplyPrecondition::Successor { current: &active },
        Arc::new(move |ev| captured.lock().unwrap().push(ev)),
    )
    .await
    .expect("other successor drops abandoned index and activates");

    assert!(events.lock().unwrap().iter().any(|ev| matches!(
        ev,
        IndexPreparationEvent::DroppedAbandoned { index_name } if index_name.contains(&abandoned_idx)
    )));
    let (mig, task) = database.connect_migration().await;
    assert_eq!(index_validity(&mig, &abandoned_idx).await, None);
    let remaining: i64 = mig
        .query_one(
            "SELECT count(*)::bigint FROM registry_internal.registry_prepared_indexes",
            &[],
        )
        .await
        .expect("ledger count")
        .get(0);
    assert_eq!(remaining, 0);
    task.abort();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_reads_and_writes_proceed_during_index_build() {
    let database = TestDatabase::create(4).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");
    for i in 0..20 {
        insert_item(&database, &base, &active.activation_id, &format!("C{i}")).await;
    }

    let next = compile_variant(Variant::CodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let table = base.entities()["item"].physical_table.clone();

    let (holder, holder_task) = database.connect_admin().await;
    holder
        .batch_execute(&format!(
            "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM registry_data.\"{table}\";"
        ))
        .await
        .expect("holder opens snapshot");

    let mig_cfg = database.migration_config.clone();
    let mig_role = database.migration_role.clone();
    let rt_role = database.runtime_role.clone();
    let audit = database.activation_audit();
    let next_pkg_clone = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let active_clone = active.clone();
    let apply_handle = tokio::spawn(async move {
        let res = apply_verified_package(ApplyVerifiedPackageRequest::new(
            &mig_cfg,
            &next_pkg_clone,
            ActivationDeployment::new(ENVIRONMENT, INSTANCE, DATABASE),
            ApplyPrecondition::Successor {
                current: &active_clone,
            },
            ApplyRoles::new(&mig_role, &rt_role),
            ApplyTimeouts::new(Duration::from_secs(10), APPLY_STATEMENT_TIMEOUT).expect("timeouts"),
            audit,
        ))
        .await;
        (res, Instant::now())
    });

    // Wait for concurrent index build to start waiting (before exclusive activation lock).
    let (observer, observer_task) = database.connect_admin().await;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(row) = observer
                .query_opt(
                    "SELECT p.phase
                     FROM pg_catalog.pg_stat_progress_create_index p
                     JOIN pg_catalog.pg_class t ON t.oid = p.relid
                     WHERE t.relname = $1",
                    &[&table],
                )
                .await
                .expect("progress query")
            {
                let phase: String = row.get(0);
                if phase.starts_with("waiting for") {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("build entered waiting phase");

    // Reads and writes MUST succeed while the build is in progress, BEFORE activation completes.
    let count: i64 = observer
        .query_one(
            &format!("SELECT count(*)::bigint FROM registry_data.\"{table}\""),
            &[],
        )
        .await
        .expect("concurrent read succeeds during index build")
        .get(0);
    assert_eq!(count, 20);
    let _inserted = insert_item(&database, &base, &active.activation_id, "DURING_BUILD").await;
    let rw_finished_at = Instant::now();

    // Now release the older snapshot so the build and activation complete.
    holder
        .batch_execute("ROLLBACK")
        .await
        .expect("holder releases");
    holder_task.abort();
    observer_task.abort();

    let (apply_res, apply_finished_at) = apply_handle.await.expect("apply joins");
    apply_res.expect("apply succeeds");
    assert!(
        rw_finished_at <= apply_finished_at,
        "concurrent read/write completed before activation finished"
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_preparation_lock_refused_with_in_progress() {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");

    let next = compile_variant(Variant::CodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );

    let (locker, locker_task) = database.connect_migration().await;
    let key = index_preparation_lock_key_for_test(next.registry_id()).expect("prep key derives");
    let got: bool = locker
        .query_one("SELECT pg_catalog.pg_try_advisory_lock($1)", &[&key])
        .await
        .expect("lock acquires")
        .get(0);
    assert!(got);

    let err = apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect_err("second preparation must fail immediately");
    assert_eq!(err, MigrationError::PreparationInProgress);

    locker
        .query_one("SELECT pg_catalog.pg_advisory_unlock($1)", &[&key])
        .await
        .expect("lock releases");
    locker_task.abort();

    apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("apply succeeds after lock released");
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plan_reports_prepared_index_states_and_keeps_unattended_rule() {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");

    let next = compile_variant(Variant::CodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let idx_name = next.physical_names().entities["item"].indexes["by-code"].clone();
    let qualified = format!("registry_data.{idx_name}");

    // 1. to build + unattended rule still requires a person.
    let plan = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("plan succeeds");
    let entry = plan
        .prepared_indexes
        .iter()
        .find(|e| e.index_name == qualified)
        .expect("plan lists added index");
    assert_eq!(entry.status, IndexPreparationStatus::ToBuild);
    assert!(!entry.refuses_duplicates_before_activation);
    assert!(
        !registry_breg::unattended::unattended_reasons(&plan, &next_pkg, None).is_empty(),
        "adding an index must still require a person"
    );

    // 2. prepared
    prepare_successor_indexes_for_test(
        &database.migration_config,
        &next,
        next_pkg.package_digest(),
        &next_pkg.manifest().migration_plan.statements,
        &database.migration_role,
        Duration::from_secs(10),
        None,
    )
    .await
    .expect("preparation succeeds");
    let plan2 = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("plan2 succeeds");
    assert_eq!(
        plan2
            .prepared_indexes
            .iter()
            .find(|e| e.index_name == qualified)
            .expect("entry present")
            .status,
        IndexPreparationStatus::Prepared
    );

    // 3. invalid, will rebuild
    let (mig, task) = database.connect_migration().await;
    mig.batch_execute(&format!(
        "DROP INDEX registry_data.\"{idx_name}\";
         DELETE FROM registry_internal.registry_prepared_indexes WHERE index_name = '{qualified}';"
    ))
    .await
    .expect("drops prepared index");
    let table = next.entities()["item"].physical_table.clone();
    let code_col = next.entities()["item"].fields["code"].physical_name.clone();
    insert_item(&database, &base, &active.activation_id, "D").await;
    insert_item(&database, &base, &active.activation_id, "D").await;
    let _ = mig
        .batch_execute(&format!(
            "CREATE UNIQUE INDEX CONCURRENTLY \"{idx_name}\" ON registry_data.\"{table}\" (\"{code_col}\")"
        ))
        .await
        .expect_err("creates invalid index");
    let plan3 = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("plan3 succeeds");
    assert_eq!(
        plan3
            .prepared_indexes
            .iter()
            .find(|e| e.index_name == qualified)
            .expect("entry present")
            .status,
        IndexPreparationStatus::InvalidWillRebuild
    );

    // 4. in activation when ledger table is absent.
    mig.batch_execute(&format!(
        "DROP INDEX registry_data.\"{idx_name}\";
         DROP TABLE registry_internal.registry_prepared_indexes;"
    ))
    .await
    .expect("simulates pre-ledger database");
    let plan4 = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("plan4 succeeds");
    let in_act = plan4
        .prepared_indexes
        .iter()
        .find(|e| e.index_name == qualified)
        .expect("entry present");
    assert_eq!(in_act.status, IndexPreparationStatus::InActivation);
    assert!(in_act.reason.as_deref().unwrap_or("").contains("ledger"));

    task.abort();
    database.cleanup().await;
}

fn canonical(value: &impl Serialize) -> Vec<u8> {
    canonicalize_json(&serde_json::to_value(value).expect("test value serializes"))
        .expect("test value canonicalizes")
}

fn sha256_digest(bytes: &[u8]) -> String {
    let mut result = String::from("sha256:");
    for byte in Sha256::digest(bytes) {
        use std::fmt::Write as _;
        write!(&mut result, "{byte:02x}").expect("writing to String cannot fail");
    }
    result
}

fn build_reviewed_package(
    variant: Variant,
    current: &ExpectedRegistryIdentity,
    previous: &CompiledRegistry,
    candidate: &CompiledRegistry,
    final_fingerprint: &str,
    requires_backup: bool,
) -> VerifiedPackage {
    let change_set = compiled_registry_change_set(previous, candidate, &current.package_digest);
    let mut covers = change_set
        .changes
        .iter()
        .filter(|change| change.class != CompiledRegistryChangeClass::CompatibleAdditive)
        .map(ReviewedChangeCover::from)
        .collect::<Vec<_>>();
    covers.sort();
    let base = "modules/core/migrations/add-immediate-action";
    let descriptor = ReviewedMigrationDescriptor {
        id: "add-immediate-action".to_owned(),
        change_class: CompiledRegistryChangeClass::AccessOrDisclosureChange,
        covers,
        open_work: Vec::new(),
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        history: None,
        lock_timeout_ms: 10_000,
        statement_timeout_ms: 60_000,
        steps: Vec::new(),
        pre_assertions: Vec::new(),
        post_assertions: Vec::new(),
        rehearsal_receipt_path: format!("{base}/rehearsal.json"),
        backup_binding_path: requires_backup.then(|| format!("{base}/backup.json")),
    };
    let descriptor_bytes = canonical(&descriptor);
    let receipt = MigrationRehearsalReceipt {
        prior_package_digest: current.package_digest.clone(),
        prior_schema_fingerprint: current.schema_fingerprint.clone(),
        plan_sha256: sha256_digest(&descriptor_bytes),
        sql_sha256: Vec::new(),
        assertion_sha256: Vec::new(),
        fixture_inventory: Vec::new(),
        postgres_major: 17,
        row_assertions: Vec::new(),
        final_schema_fingerprint: final_fingerprint.to_owned(),
    };
    let migration = ReviewedMigrationSource {
        module_id: "core".to_owned(),
        descriptor: ReviewedMigrationFile {
            path: format!("{base}/descriptor.json"),
            bytes: descriptor_bytes,
        },
        files: vec![ReviewedMigrationFile {
            path: descriptor.rehearsal_receipt_path,
            bytes: canonical(&receipt),
        }],
    };
    let mb = module_bytes(variant);
    let module = parse_module_yaml(&mb).expect("test module parses");
    let prepared = prepare_package(PackageBuildRequest {
        from_package_digest: Some(current.package_digest.clone()),
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint: final_fingerprint.to_owned(),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: project_bytes_for(variant, &module_digest(&module)),
        },
        modules: vec![PackageModuleSource {
            id: "core".to_owned(),
            path: "source/modules/core/module.yaml".to_owned(),
            bytes: mb,
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: FIXTURE_JOURNEYS.to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::ReviewedSuccessor {
            prior_registry: Box::new(previous.clone()),
            prior_schema_fingerprint: current.schema_fingerprint.clone(),
            migrations: vec![migration],
        },
    })
    .expect("reviewed package prepares");
    let temp = tempfile::Builder::new()
        .prefix("breg-idx-prep-")
        .tempdir_in(
            std::env::temp_dir()
                .canonicalize()
                .expect("canonical temp dir"),
        )
        .expect("tempdir creates");
    let dir = temp.path().join("pkg");
    prepared.publish_to_directory(&dir).expect("publishes");
    load_package(
        &dir,
        &PackageLoadContext {
            posture: registry_platform_config::Posture::Development,
        },
    )
    .expect("loads")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn internal_store_index_prepared_and_adopted() {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");

    let next = compile_variant(Variant::WithImmediateAction);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_reviewed_package(
        Variant::WithImmediateAction,
        &active,
        &base,
        &next,
        &next_fp,
        false,
    );
    let internal_idx = "registry_internal.registry_immediate_action_results_target_idx";
    // The first Action adds an Action role for the profile that invokes it.
    database.provision_policy_roles(next_pkg.registry()).await;

    let plan = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("plan succeeds");
    let entry = plan
        .prepared_indexes
        .iter()
        .find(|e| e.index_name == internal_idx)
        .expect("internal index is planned");
    assert_eq!(entry.status, IndexPreparationStatus::ToBuild);

    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let next_active = apply_pkg_with_observer(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
        Arc::new(move |ev| captured.lock().unwrap().push(ev)),
    )
    .await
    .expect("successor with internal index applies");
    assert!(events.lock().unwrap().iter().any(|ev| matches!(
        ev,
        IndexPreparationEvent::Built { index_name } if index_name == internal_idx
    )));

    let (mig, task) = database.connect_migration().await;
    assert_eq!(
        index_validity(&mig, "registry_immediate_action_results_target_idx").await,
        Some((true, true, true))
    );
    let remaining: i64 = mig
        .query_one(
            "SELECT count(*)::bigint FROM registry_internal.registry_prepared_indexes",
            &[],
        )
        .await
        .expect("ledger counts")
        .get(0);
    assert_eq!(remaining, 0);
    verify_catalog_identity_for_catalog(
        &mig,
        &next_active,
        &ExpectedManagedCatalog::compiled(&next),
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("catalog verifies");
    task.abort();
    database.cleanup().await;
}

const QUEUE_INDEX: &str = "registry_webhook_delivery_state_queue_idx";

/// A registry with the ledger of prepared indexes but the delivery tables of
/// an earlier release, and a successor that raises them.
async fn registry_with_earlier_delivery_tables() -> (
    TestDatabase,
    ExpectedRegistryIdentity,
    CompiledRegistry,
    VerifiedPackage,
) {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let mut active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");
    database.reinstall_earlier_delivery_tables().await;
    let (mig, task) = database.connect_migration().await;
    active.schema_fingerprint = managed_schema_fingerprint(
        &mig,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(&base),
    )
    .await
    .expect("the earlier catalog fingerprints");
    assert_ne!(active.schema_fingerprint, base_fp);
    mig.execute(
        "UPDATE registry_internal.registry_state SET schema_fingerprint = $1 WHERE singleton",
        &[&active.schema_fingerprint],
    )
    .await
    .expect("fixture records the earlier active fingerprint");
    drop(mig);
    task.abort();

    let next = compile_variant(Variant::CodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    database.provision_policy_roles(next_pkg.registry()).await;
    (database, active, next, next_pkg)
}

/// A registry can have the ledger of prepared indexes and still lack the queue
/// index of the delivery tables. Preparation then builds that index, and the
/// activation takes it over instead of leaving its ledger row behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delivery_queue_index_is_prepared_and_adopted_with_the_raised_attempt_limits() {
    let (database, active, next, next_pkg) = registry_with_earlier_delivery_tables().await;
    let queue_idx = format!("registry_internal.{QUEUE_INDEX}");
    let plan = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("plan succeeds");
    assert_eq!(
        plan.prepared_indexes
            .iter()
            .find(|entry| entry.index_name == queue_idx)
            .expect("the queue index is planned")
            .status,
        IndexPreparationStatus::ToBuild
    );

    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let next_active = apply_pkg_with_observer(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
        Arc::new(move |event| captured.lock().unwrap().push(event)),
    )
    .await
    .expect("the successor activates over the prepared queue index");
    assert!(events.lock().unwrap().iter().any(|event| matches!(
        event,
        IndexPreparationEvent::Built { index_name } if *index_name == queue_idx
    )));
    let (mig, task) = database.connect_migration().await;
    assert_eq!(recorded_indexes(&mig).await, Vec::<String>::new());
    verify_catalog_identity_for_catalog(
        &mig,
        &next_active,
        &ExpectedManagedCatalog::compiled(&next),
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the activated catalog is the one a fresh database gets");
    task.abort();
    database.cleanup().await;
}

/// A queue index whose build stopped halfway stays invalid beside its
/// unfinished ledger row. The registry still serves, and the next apply
/// rebuilds the index before it activates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_delivery_queue_index_of_a_stopped_build_is_rebuilt_by_next_apply() {
    let (database, active, next, next_pkg) = registry_with_earlier_delivery_tables().await;
    let queue_idx = format!("registry_internal.{QUEUE_INDEX}");
    prepare_successor_indexes_for_test(
        &database.migration_config,
        &next,
        next_pkg.package_digest(),
        &[],
        &database.migration_role,
        Duration::from_secs(10),
        None,
    )
    .await
    .expect("preparation builds the queue index");
    let (mig, task) = database.connect_migration().await;
    assert_eq!(recorded_indexes(&mig).await, vec![queue_idx.clone()]);
    database
        .admin
        .batch_execute(&format!(
            "UPDATE registry_internal.registry_prepared_indexes
                SET state = 'building', definition = NULL
              WHERE index_name = '{queue_idx}';
             SET allow_system_table_mods = on;
             UPDATE pg_catalog.pg_index SET indisvalid = false
              WHERE indexrelid = '{queue_idx}'::regclass;"
        ))
        .await
        .expect("the build looks as if it stopped halfway");

    let plan = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the active package verifies beside the unfinished build");
    assert_eq!(
        plan.prepared_indexes
            .iter()
            .find(|entry| entry.index_name == queue_idx)
            .expect("the queue index is planned")
            .status,
        IndexPreparationStatus::InvalidWillRebuild
    );

    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let next_active = apply_pkg_with_observer(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
        Arc::new(move |event| captured.lock().unwrap().push(event)),
    )
    .await
    .expect("the successor activates over the rebuilt queue index");
    let events = events.lock().unwrap().clone();
    assert!(events.iter().any(|event| matches!(
        event,
        IndexPreparationEvent::DroppingInvalid { index_name } if *index_name == queue_idx
    )));
    assert!(events.iter().any(|event| matches!(
        event,
        IndexPreparationEvent::Built { index_name } if *index_name == queue_idx
    )));
    assert_eq!(
        index_validity(&mig, QUEUE_INDEX).await,
        Some((true, true, true))
    );
    assert_eq!(recorded_indexes(&mig).await, Vec::<String>::new());
    verify_catalog_identity_for_catalog(
        &mig,
        &next_active,
        &ExpectedManagedCatalog::compiled(&next),
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the activated catalog is the one a fresh database gets");
    task.abort();
    database.cleanup().await;
}

/// A populated registry under the base package, and a reviewed successor that
/// adds an index on the existing `item` table.
async fn reviewed_index_successor(
    requires_backup: bool,
) -> (
    TestDatabase,
    ExpectedRegistryIdentity,
    CompiledRegistry,
    VerifiedPackage,
) {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");
    for code in ["A", "B", "C"] {
        insert_item(&database, &base, &active.activation_id, code).await;
    }
    let next = compile_variant(Variant::WithImmediateActionAndCodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_reviewed_package(
        Variant::WithImmediateActionAndCodeIndex,
        &active,
        &base,
        &next,
        &next_fp,
        requires_backup,
    );
    (database, active, next, next_pkg)
}

async fn assert_active_with_index(
    database: &TestDatabase,
    next: &CompiledRegistry,
    next_active: &ExpectedRegistryIdentity,
) {
    let (mig, task) = database.connect_migration().await;
    let index = &next.physical_names().entities["item"].indexes["by-code"];
    assert_eq!(index_validity(&mig, index).await, Some((true, true, true)));
    assert_eq!(recorded_indexes(&mig).await, Vec::<String>::new());
    assert_eq!(maintenance_status(database).await, "ready");
    let unfinished: i64 = database
        .admin
        .query_one(
            "SELECT count(*)::bigint FROM registry_internal.registry_migration_steps
             WHERE outcome <> 'completed'",
            &[],
        )
        .await
        .expect("steps count")
        .get(0);
    assert_eq!(unfinished, 0, "every step of the reviewed plan completed");
    verify_catalog_identity_for_catalog(
        &mig,
        next_active,
        &ExpectedManagedCatalog::compiled(next),
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the successor catalog verifies");
    task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reviewed_successor_adopts_an_index_on_a_populated_table() {
    let (database, active, next, next_pkg) = reviewed_index_successor(false).await;
    let next_active = apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the reviewed successor activates");
    assert_active_with_index(&database, &next, &next_active).await;
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reviewed_successor_stopped_after_the_adoption_resumes() {
    let (database, active, next, next_pkg) = reviewed_index_successor(false).await;
    apply_verified_package(
        ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            &next_pkg,
            ActivationDeployment::new(ENVIRONMENT, INSTANCE, DATABASE),
            ApplyPrecondition::Successor { current: &active },
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            ApplyTimeouts::new(Duration::from_secs(10), APPLY_STATEMENT_TIMEOUT).expect("timeouts"),
            database.activation_audit(),
        )
        .with_fault_for_test(ReviewedMigrationFaultPoint::BeforeActivation),
    )
    .await
    .expect_err("the apply stops before it activates");
    let (mig, task) = database.connect_migration().await;
    assert_eq!(
        recorded_indexes(&mig).await,
        Vec::<String>::new(),
        "the adoption committed with its step"
    );
    task.abort();

    let next_active = apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the same package resumes and activates");
    assert_active_with_index(&database, &next, &next_active).await;
    database.cleanup().await;
}

/// Applies a package activation must refuse, and asserts that the refusal
/// came before any index was built.
async fn refused_before_any_build(
    database: &TestDatabase,
    package: &VerifiedPackage,
    active: &ExpectedRegistryIdentity,
    index: &str,
) -> MigrationError {
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let refused = apply_pkg_with_observer(
        database,
        package,
        ApplyPrecondition::Successor { current: active },
        Arc::new(move |ev| captured.lock().unwrap().push(ev)),
    )
    .await
    .expect_err("the package is refused");
    assert_eq!(*events.lock().unwrap(), Vec::new());
    let (mig, task) = database.connect_migration().await;
    assert_eq!(index_validity(&mig, index).await, None);
    assert_eq!(recorded_indexes(&mig).await, Vec::<String>::new());
    task.abort();
    assert_eq!(maintenance_status(database).await, "ready");
    refused
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_backup_is_refused_before_an_index_is_built() {
    let (database, active, next, next_pkg) = reviewed_index_successor(true).await;
    let index = next.physical_names().entities["item"].indexes["by-code"].clone();
    let refused = refused_before_any_build(&database, &next_pkg, &active, &index).await;
    assert_eq!(refused, MigrationError::BackupEvidence);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_that_break_a_new_rule_are_refused_before_an_index_is_built() {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");
    insert_item(&database, &base, &active.activation_id, "NEEDS-LABEL").await;
    let next = compile_variant(Variant::CodeIndexAndLabelRule);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeIndexAndLabelRule,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let index = next.physical_names().entities["item"].indexes["by-code"].clone();
    let refused = refused_before_any_build(&database, &next_pkg, &active, &index).await;
    assert!(
        matches!(refused, MigrationError::FieldRuleViolations(_)),
        "{refused:?}"
    );

    let table = &base.entities()["item"].physical_table;
    let label = &base.entities()["item"].fields["label"].physical_name;
    database
        .admin
        .batch_execute(&format!(
            "UPDATE registry_data.\"{table}\" SET \"{label}\" = 'given'"
        ))
        .await
        .expect("the record gains its label");
    apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the package applies once the records follow the rule");
    database.cleanup().await;
}

/// A cancelled unique build whose index cannot be dropped in time is named as
/// an index that still refuses repeated values, and the named statement ends
/// that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unique_index_left_by_a_cancelled_build_is_named_until_it_is_dropped() {
    const LOCK_TIMEOUT: Duration = Duration::from_secs(1);
    let database = TestDatabase::create(4).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");
    insert_item(&database, &base, &active.activation_id, "ONCE").await;
    let next = compile_variant(Variant::CodeUnique);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeUnique,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let table = base.entities()["item"].physical_table.clone();
    let name = next.physical_names().entities["item"].constraints["unique-code"].clone();
    let qualified = format!("registry_data.{name}");
    let plan = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("plan succeeds");
    assert!(
        plan.prepared_indexes
            .iter()
            .find(|entry| entry.index_name == qualified)
            .expect("plan lists the unique index")
            .refuses_duplicates_before_activation
    );

    let (holder, holder_task) = hold_snapshot(&database, &table).await;
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let build = prepare_successor_indexes_for_test(
        &database.migration_config,
        &next,
        next_pkg.package_digest(),
        &next_pkg.manifest().migration_plan.statements,
        &database.migration_role,
        LOCK_TIMEOUT,
        Some(Arc::new(move |ev| captured.lock().unwrap().push(ev))),
    );
    let cancel = async {
        // The last wait of the build, when PostgreSQL enforces the index.
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let cancelled = database
                    .admin
                    .query_opt(
                        "SELECT pg_catalog.pg_cancel_backend(p.pid)
                         FROM pg_catalog.pg_stat_progress_create_index p
                         JOIN pg_catalog.pg_class t ON t.oid = p.relid
                         WHERE t.relname = $1 AND p.phase = 'waiting for old snapshots'",
                        &[&table],
                    )
                    .await
                    .expect("progress query succeeds");
                if cancelled.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("the build reached its last wait");
    };
    let (built, ()) = tokio::join!(build, cancel);
    let PostgresKernelError::IndexPreparationFailed {
        index,
        refuses_duplicates,
        ..
    } = built.expect_err("the cancelled build fails")
    else {
        panic!("the refusal names the index");
    };
    assert_eq!(index, qualified);
    assert!(refuses_duplicates);
    assert!(events.lock().unwrap().iter().any(|ev| matches!(
        ev,
        IndexPreparationEvent::LeftFailedUnique { index_name } if *index_name == qualified
    )));
    let insert = |code: &'static str| {
        let sql = format!(
            "INSERT INTO registry_data.\"{table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{}\")
             VALUES ($1, 1, 'active', $2, $3)",
            base.entities()["item"].fields["code"].physical_name
        );
        let database = &database;
        let activation = active.activation_id.clone();
        async move {
            database
                .admin
                .execute(&sql, &[&Uuid::new_v4(), &activation, &code])
                .await
        }
    };
    let refused = insert("ONCE").await.expect_err("the index still refuses");
    assert_eq!(refused.code().map(|code| code.code()), Some("23505"));

    holder.batch_execute("ROLLBACK").await.unwrap();
    holder_task.abort();
    let (mig, task) = database.connect_migration().await;
    mig.batch_execute(&registry_breg::postgres::drop_index_statement(&index))
        .await
        .expect("the named statement runs as the migration role");
    insert("ONCE")
        .await
        .expect("the active package takes repeated codes again");
    verify_catalog_identity_for_catalog(
        &mig,
        &active,
        &ExpectedManagedCatalog::compiled(&base),
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the active catalog verifies after the drop");
    task.abort();
    database.cleanup().await;
}

/// An invalid index the active package owns is rebuilt for that package. Its
/// ledger row goes with the rebuild, so the active catalog verifies even when
/// the apply is refused later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rebuilt_index_of_the_active_package_leaves_no_ledger_row() {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::WithImmediateAction);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::WithImmediateAction, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");
    let internal = "registry_immediate_action_results_target_idx";
    database
        .admin
        .batch_execute(&format!(
            "SET allow_system_table_mods = on;
             UPDATE pg_catalog.pg_index SET indisvalid = false
             WHERE indexrelid = 'registry_internal.{internal}'::regclass;"
        ))
        .await
        .expect("the index becomes invalid, as a failed reindex leaves it");
    let (mig, task) = database.connect_migration().await;
    let catalog = ExpectedManagedCatalog::compiled(&base);
    verify_catalog_identity_for_catalog(
        &mig,
        &active,
        &catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect_err("the active catalog refuses its invalid index");

    let next = compile_variant(Variant::WithImmediateActionAndCodeIndex);
    let by_code = next.physical_names().entities["item"].indexes["by-code"].clone();
    prepare_successor_indexes_for_test(
        &database.migration_config,
        &next,
        "sha256:successor",
        &next.ddl().statements,
        &database.migration_role,
        Duration::from_secs(10),
        None,
    )
    .await
    .expect("preparation succeeds");
    assert_eq!(
        index_validity(&mig, internal).await,
        Some((true, true, true))
    );
    assert_eq!(
        recorded_indexes(&mig).await,
        vec![format!("registry_data.{by_code}")],
        "only the index the successor adds stays recorded"
    );
    verify_catalog_identity_for_catalog(
        &mig,
        &active,
        &catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the active catalog verifies after the rebuild");
    task.abort();
    database.cleanup().await;
}

/// An activation that drops an index name before it creates it would drop a
/// prepared index too, so the index is built inside that activation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn index_the_activation_drops_first_is_not_prepared() {
    let database = TestDatabase::create(2).await;
    let base = compile_variant(Variant::Base);
    let base_fp = measure_fingerprint(&base).await;
    let base_pkg = build_package(Variant::Base, None, &base_fp);
    let active = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial activation succeeds");
    let next = compile_variant(Variant::CodeIndex);
    let next_fp = measure_fingerprint(&next).await;
    let next_pkg = build_package(
        Variant::CodeIndex,
        Some((&base, &active.package_digest)),
        &next_fp,
    );
    let index = next.physical_names().entities["item"].indexes["by-code"].clone();
    let mut statements = next_pkg.manifest().migration_plan.statements.clone();
    statements.insert(
        0,
        DdlStatement {
            id: "entity.item.index.by-code.drop".to_owned(),
            kind: DdlStatementKind::Index,
            sql: format!("DROP INDEX IF EXISTS registry_data.\"{index}\""),
        },
    );
    prepare_successor_indexes_for_test(
        &database.migration_config,
        &next,
        next_pkg.package_digest(),
        &statements,
        &database.migration_role,
        Duration::from_secs(10),
        None,
    )
    .await
    .expect("preparation succeeds");
    assert_eq!(index_validity(&database.admin, &index).await, None);
    assert_eq!(
        recorded_indexes(&database.admin).await,
        Vec::<String>::new()
    );
    database.cleanup().await;
}
