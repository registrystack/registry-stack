// SPDX-License-Identifier: Apache-2.0
//! Native successor activation for Proposal compatibility tests.
#[path = "sealed_release.rs"]
#[allow(dead_code)]
mod sealed_release;

use super::client_http::ClientFixture;
use super::postgres_harness::TestDatabase;
use registry_breg::api::VerifiedRequestClaims;
use registry_breg::migration::{
    apply_verified_package, ActivationDeployment, ApplyPrecondition, ApplyRoles, ApplyTimeouts,
    ApplyVerifiedPackageRequest,
};
use registry_breg::model::CompiledActionInventory;
use registry_breg::package::{
    load_package, load_predecessor_package, prepare_package_with_project_assets,
    CompiledRegistryMigrationBaseline, PackageBuildRequest, PackageLoadContext,
    PackageMigrationPlanInput, PackageSourceFile, PreparedPackage, VerifiedPredecessorPackage,
};
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema,
    managed_schema_fingerprint, reconcile_compiled_runtime_acl_for_test, ExpectedManagedCatalog,
    ExpectedRegistryIdentity, RegistryStateTestIdentity,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::Duration;

fn canonical(value: &impl serde::Serialize) -> Vec<u8> {
    registry_platform_canonical_json::canonicalize_json(&serde_json::to_value(value).unwrap())
        .unwrap()
}
fn digest(bytes: &[u8]) -> String {
    format!(
        "sha256:{}",
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

/// The project bytes a package captures and their Production compilation.
fn production_source(
    source: &Value,
) -> (
    Vec<u8>,
    Vec<PackageSourceFile>,
    registry_breg::CompiledRegistry,
) {
    let mut source = source.clone();
    let assets = take_assets(&mut source);
    source["package"] = serde_json::json!({"sourceRevision":"0".repeat(40)});
    let source_bytes = serde_json::to_vec(&source).unwrap();
    let project =
        registry_breg::contract::parse_project_json(&source_bytes).expect("package source parses");
    let compiled = registry_breg::compiler::compile_project_with_assets(
        &project,
        &[],
        &assets
            .iter()
            .map(|asset| registry_breg::contract::ModuleAssetSource {
                module: None,
                path: asset.path.clone(),
                bytes: asset.bytes.clone(),
            })
            .collect::<Vec<_>>(),
        registry_breg::compiler::CompileProfile::Production,
    )
    .expect("package source satisfies production package requirements");
    (source_bytes, assets, compiled)
}

/// The fixture member that holds the assets of a source, as text by path: the
/// scripts and Evidence contracts it names. [`production_source`] moves them
/// into the package.
const ASSETS: &str = "x-fixture-assets";

/// Take the assets out of `source`.
fn take_assets(source: &mut Value) -> Vec<PackageSourceFile> {
    let assets = source
        .as_object_mut()
        .and_then(|members| members.remove(ASSETS))
        .unwrap_or_default();
    assets
        .as_object()
        .into_iter()
        .flatten()
        .map(|(path, asset)| PackageSourceFile {
            path: path.clone(),
            bytes: asset.as_str().expect("an asset is text").into(),
        })
        .collect()
}

fn fixture_journeys() -> PackageSourceFile {
    let journeys = serde_json::json!({"apiVersion":"id.registrystack.org/formats/breg/journeys/v1","kind":"BRegJourneys",
        "journeys":[{"id":"list-targets","steps":[{"id":"list","recordType":"target","accessProfile":"clerk",
            "claims":{"principal":"fixture","scopes":["proposal:manage"],"purpose":"registry-administration","directClaims":{"jurisdiction":"zone-a"}},
            "request":{"type":"list"},"expect":{"outcome":"success","status":200,"count":0}}]}]});
    PackageSourceFile {
        path: "tests/journeys.yaml".into(),
        bytes: serde_json::to_vec(&journeys).unwrap(),
    }
}

/// The fixture member a test adds to a successor source to state the
/// reviewed migration's `openWork`; [`prepare`] moves it into the descriptor.
const OPEN_WORK: &str = "x-fixture-open-work";

/// The fixture member a test adds to a successor source to give its reviewed
/// migrations bounded SQL updates, each of one field whose API name the
/// successor changes: `[{"recordType": ..., "field": ..., "sql": ...}]`.
/// [`prepare`] moves each into a reviewed migration of its own, so a Record
/// type has at most one and they are given in the order of the Record type ids.
const MIGRATION_SQL: &str = "x-fixture-migration-sql";

/// `source` whose reviewed migration runs `sql`, which updates `field` of
/// `record_type` in at most one row; the successor must change that field's
/// API name.
pub fn migrating(source: &Value, record_type: &str, field: &str, sql: &str) -> Value {
    let mut source = source.clone();
    let step = serde_json::json!({"recordType": record_type, "field": field, "sql": sql});
    match source.get_mut(MIGRATION_SQL).and_then(Value::as_array_mut) {
        Some(steps) => steps.push(step),
        None => source[MIGRATION_SQL] = serde_json::json!([step]),
    }
    source
}

/// `source` with the reviewed migration stating `mode` (`continue` or
/// `resubmit`) for the open Proposals on `action`.
pub fn stating(source: &Value, action: &str, mode: &str) -> Value {
    let mut source = source.clone();
    let statement = serde_json::json!({"action": action, "mode": mode});
    match source.get_mut(OPEN_WORK).and_then(Value::as_array_mut) {
        Some(statements) => statements.push(statement),
        None => source[OPEN_WORK] = serde_json::json!([statement]),
    }
    source
}

/// Prepare a successor whose manifest carries `prior` as its predecessor
/// baseline.
fn prepare(
    prior: &CompiledRegistryMigrationBaseline,
    current: &ExpectedRegistryIdentity,
    source: &Value,
    fingerprint: &str,
) -> PreparedPackage {
    let mut source = source.clone();
    let open_work: Vec<registry_breg::migration_plan::OpenWorkStatement> = source
        .as_object_mut()
        .and_then(|members| members.remove(OPEN_WORK))
        .map(|statements| serde_json::from_value(statements).expect("open work statements"))
        .unwrap_or_default();
    let migration_sql = source
        .as_object_mut()
        .and_then(|members| members.remove(MIGRATION_SQL));
    let source = &source;
    let (source_bytes, assets, compiled) = production_source(source);
    let changes = registry_breg::package::compiled_registry_change_set_from_baseline(
        prior,
        &compiled,
        &current.package_digest,
    );
    let migration_plan = if changes.migration_plan.is_some() && migration_sql.is_none() {
        assert!(
            open_work.is_empty(),
            "this fixture states openWork only in a reviewed migration"
        );
        PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(prior.clone()),
        }
    } else {
        use registry_breg::migration_plan::ReviewedChangeCover;
        assert!(
            changes.changes.iter().all(|change| {
                change.class
                == registry_breg::package::CompiledRegistryChangeClass::CompatibleAdditive
                || matches!(
                    change.target.kind,
                    registry_breg::package::CompiledRegistryChangeTargetKind::Action
                        | registry_breg::package::CompiledRegistryChangeTargetKind::Event
                        | registry_breg::package::CompiledRegistryChangeTargetKind::AccessProfile
                )
                || (migration_sql.is_some()
                    && change.code
                        == registry_breg::package::CompiledRegistryChangeCode::FieldApiNameChanged)
            }),
            "this native fixture reviews only Action metadata, hooks, access profiles and the field its update rewrites: {:?}",
            changes.changes
        );
        let (field_covers, action_covers): (Vec<_>, Vec<_>) = changes
            .changes
            .iter()
            .filter(|change| {
                change.class
                    != registry_breg::package::CompiledRegistryChangeClass::CompatibleAdditive
            })
            .map(ReviewedChangeCover::from)
            .partition(|cover| {
                cover.target.kind == registry_breg::package::CompiledRegistryChangeTargetKind::Field
            });
        let mut migrations = vec![];
        if !action_covers.is_empty() {
            migrations.push(reviewed_migration(
                "action-contract",
                action_covers,
                open_work,
                None,
                &compiled,
                current,
                fingerprint,
            ));
        }
        for step in migration_sql
            .iter()
            .flat_map(|steps| steps.as_array().unwrap())
        {
            let record_type = step["recordType"].as_str().unwrap();
            migrations.push(reviewed_migration(
                &format!("records-{record_type}"),
                field_covers
                    .iter()
                    .filter(|cover| cover.target.record_type_id.as_deref() == Some(record_type))
                    .cloned()
                    .collect(),
                vec![],
                Some(step),
                &compiled,
                current,
                fingerprint,
            ));
        }
        PackageMigrationPlanInput::ReviewedSuccessorFromBaseline {
            prior_baseline: Box::new(prior.clone()),
            prior_schema_fingerprint: current.schema_fingerprint.clone(),
            migrations,
        }
    };
    prepare_package_with_project_assets(
        PackageBuildRequest {
            from_package_digest: Some(current.package_digest.clone()),
            compiler_source_revision: "0".repeat(40),
            schema_fingerprint: fingerprint.into(),
            project: PackageSourceFile {
                path: "source/registry.yaml".into(),
                bytes: source_bytes,
            },
            modules: vec![],
            fixture_journeys: fixture_journeys(),
            migration_plan,
        },
        assets,
    )
    .expect("canonical successor package prepares")
}

/// One reviewed migration of the native fixture covering `covers`, with the
/// bounded field update `step` (`{"recordType", "field", "sql"}`) when given.
fn reviewed_migration(
    id: &str,
    covers: Vec<registry_breg::migration_plan::ReviewedChangeCover>,
    open_work: Vec<registry_breg::migration_plan::OpenWorkStatement>,
    step: Option<&Value>,
    compiled: &registry_breg::CompiledRegistry,
    current: &ExpectedRegistryIdentity,
    fingerprint: &str,
) -> registry_breg::migration_plan::ReviewedMigrationSource {
    use registry_breg::migration_plan::{
        AffectedRowBounds, ArtifactDigestBinding, MigrationRehearsalReceipt, RehearsalFixture,
        RehearsalRowAssertion, ReviewedMigrationDescriptor, ReviewedMigrationFile,
        ReviewedMigrationObject, ReviewedMigrationObjectKind, ReviewedMigrationRecovery,
        ReviewedMigrationSource, ReviewedMigrationStepDescriptor,
    };
    let base = format!("modules/core/migrations/{id}");
    let mut steps = vec![];
    let mut sql_sha256 = vec![];
    let mut fixture_inventory = vec![];
    let mut row_assertions = vec![];
    let mut files = vec![];
    if let Some(step) = step {
        let record_type = step["recordType"].as_str().unwrap();
        let field = step["field"].as_str().unwrap();
        let sql = step["sql"].as_str().unwrap();
        let entity = &compiled.entities()[record_type];
        let path = format!("{base}/steps/{id}.sql");
        steps.push(ReviewedMigrationStepDescriptor::TransactionalSql {
            id: id.into(),
            sql_path: path.clone(),
            objects: vec![ReviewedMigrationObject {
                schema: "registry_data".into(),
                table: entity.physical_table.clone(),
                entity_id: record_type.into(),
                kind: ReviewedMigrationObjectKind::Field,
                member_id: Some(field.into()),
                physical_name: entity.fields[field].physical_name.clone(),
            }],
            affected_rows: Some(AffectedRowBounds { min: 0, max: 1 }),
        });
        sql_sha256.push(ArtifactDigestBinding {
            path: path.clone(),
            sha256: digest(sql.as_bytes()),
        });
        files.push(ReviewedMigrationFile {
            path,
            bytes: sql.as_bytes().to_vec(),
        });
        row_assertions.push(RehearsalRowAssertion {
            step_id: id.into(),
            affected_rows: 1,
        });
        let fixture = format!("{{\"canary\":\"{id}\"}}\n").into_bytes();
        let fixture_path = format!("{base}/fixtures/{id}.jsonl");
        fixture_inventory.push(RehearsalFixture {
            id: id.into(),
            path: fixture_path.clone(),
            sha256: digest(&fixture),
            row_count: 1,
        });
        files.push(ReviewedMigrationFile {
            path: fixture_path,
            bytes: fixture,
        });
    }
    let descriptor = ReviewedMigrationDescriptor {
        id: id.into(),
        change_class: registry_breg::package::CompiledRegistryChangeClass::AccessOrDisclosureChange,
        covers,
        open_work,
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        lock_timeout_ms: 2000,
        statement_timeout_ms: 10000,
        steps,
        pre_assertions: vec![],
        post_assertions: vec![],
        rehearsal_receipt_path: format!("{base}/rehearsal.json"),
        backup_binding_path: None,
        history: None,
    };
    let receipt = MigrationRehearsalReceipt {
        prior_package_digest: current.package_digest.clone(),
        prior_schema_fingerprint: current.schema_fingerprint.clone(),
        plan_sha256: registry_breg::migration_plan::rehearsed_plan_digest(
            serde_json::to_value(&descriptor).unwrap(),
        )
        .unwrap(),
        sql_sha256,
        assertion_sha256: vec![],
        fixture_inventory,
        postgres_major: 17,
        row_assertions,
        final_schema_fingerprint: fingerprint.into(),
    };
    files.push(ReviewedMigrationFile {
        path: descriptor.rehearsal_receipt_path.clone(),
        bytes: canonical(&receipt),
    });
    ReviewedMigrationSource {
        module_id: "core".into(),
        descriptor: ReviewedMigrationFile {
            path: format!("{base}/descriptor.json"),
            bytes: canonical(&descriptor),
        },
        files,
    }
}

/// A package published to a directory that lives as long as this value, so
/// a later activation can read it as the verified predecessor archive, as
/// `bregctl apply` reads the active package.
pub struct PublishedPackage {
    directory: tempfile::TempDir,
}

impl PublishedPackage {
    fn new() -> Self {
        Self {
            directory: tempfile::Builder::new()
                .prefix("breg-proposal-activation-")
                .tempdir()
                .unwrap(),
        }
    }

    fn root(&self) -> PathBuf {
        // The package writer refuses symlinked ancestors such as macOS /var.
        self.directory
            .path()
            .canonicalize()
            .unwrap()
            .join("package")
    }

    /// The published package, verified as the one to activate.
    pub fn verified(&self) -> registry_breg::package::VerifiedPackage {
        load_package(
            &self.root(),
            &PackageLoadContext {
                posture: registry_platform_config::Posture::Production,
            },
        )
        .unwrap()
    }

    /// The published package, verified as the predecessor archive.
    pub fn predecessor(&self) -> VerifiedPredecessorPackage {
        load_predecessor_package(
            &self.root(),
            &PackageLoadContext {
                posture: registry_platform_config::Posture::Production,
            },
        )
        .expect("the published package verifies as a predecessor archive")
    }

    /// Rewrite the sealed Action inventory, in both files that carry it, and
    /// seal the package again. The package seals what it is given, so this
    /// stands in for an earlier release that stored other values.
    fn revise_actions(&self, revise: impl FnOnce(&mut CompiledActionInventory)) {
        use registry_platform_canonical_json::canonicalize_json;
        let root = self.root();
        let inventory_path = "inventories/actions.json";
        let model_path = "effective-model.json";
        let mut inventory: CompiledActionInventory =
            serde_json::from_slice(&std::fs::read(root.join(inventory_path)).unwrap()).unwrap();
        revise(&mut inventory);
        let inventory = serde_json::to_value(&inventory).unwrap();
        let mut model: Value =
            serde_json::from_slice(&std::fs::read(root.join(model_path)).unwrap()).unwrap();
        model["actionInventory"] = inventory.clone();
        self.reseal(|manifest| {
            for (path, value) in [(inventory_path, &inventory), (model_path, &model)] {
                let bytes = canonicalize_json(value).unwrap();
                std::fs::write(root.join(path), &bytes).unwrap();
                let entry = manifest["files"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|entry| entry["path"] == path)
                    .expect("the manifest lists the rewritten file");
                entry["sha256"] = serde_json::json!(digest(&bytes));
                entry["size"] = serde_json::json!(bytes.len());
            }
        });
    }

    /// Restate the package as `release` would have sealed it.
    pub fn record_release(&self, release: &str) {
        self.reseal(|manifest| sealed_release::record_release(manifest, release));
    }

    /// Rewrite the manifest, and close the package again.
    fn reseal(&self, rewrite: impl FnOnce(&mut Value)) {
        use registry_platform_canonical_json::canonicalize_json;
        use registry_platform_config::package::{write_sum_file, PackageLimits, SUM_FILE};
        let root = self.root();
        let manifest_path = root.join("package.json");
        let mut envelope: Value =
            serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        rewrite(&mut envelope["manifest"]);
        std::fs::write(&manifest_path, canonicalize_json(&envelope).unwrap()).unwrap();
        std::fs::remove_file(root.join(SUM_FILE)).unwrap();
        write_sum_file(
            &root,
            None,
            &PackageLimits {
                max_files: 1_026,
                max_file_bytes: 16 * 1024 * 1024,
                max_total_bytes: 64 * 1024 * 1024,
                max_depth: 16,
                max_path_bytes: 512,
            },
            "test package",
        )
        .expect("the rewritten package is closed");
    }
}

/// A revision string an earlier release stored for the named Actions.
pub struct Earlier<'a> {
    pub revision: &'a str,
    pub actions: &'a [&'a str],
}

/// An earlier release whose engine had another schema: `undo` takes away what
/// this release adds to it.
#[derive(Clone, Copy)]
pub struct EarlierSchema<'a> {
    pub release: &'a str,
    pub undo: &'a str,
}

/// Serve `source` over a database whose active package is a real published
/// package, so successor activation can verify it as the predecessor
/// archive. With `earlier`, the package seals and the runtime serves the
/// named Actions under that revision string, standing in for an earlier
/// release that computed their revisions differently. `configure` adds the
/// rest of the mutation setup.
pub async fn start_over_published_package(
    source: &Value,
    claims: VerifiedRequestClaims,
    configure: impl FnOnce(
        registry_breg::postgres::PostgresRecordMutationService,
    ) -> registry_breg::postgres::PostgresRecordMutationService,
    earlier: Option<Earlier<'_>>,
) -> (ClientFixture, PublishedPackage) {
    start_over_package_of_schema(source, claims, configure, earlier, None).await
}

/// [`start_over_published_package`] with a package that the release of `schema`
/// sealed, over the schema that release installed.
pub async fn start_over_package_of_schema(
    source: &Value,
    claims: VerifiedRequestClaims,
    configure: impl FnOnce(
        registry_breg::postgres::PostgresRecordMutationService,
    ) -> registry_breg::postgres::PostgresRecordMutationService,
    earlier: Option<Earlier<'_>>,
    schema: Option<EarlierSchema<'_>>,
) -> (ClientFixture, PublishedPackage) {
    let (source_bytes, assets, registry) = production_source(source);
    // Grants and row policies name the Action revision too, so the runtime
    // and its catalog carry the earlier string wherever the model names it.
    let mut served = serde_json::to_string(&registry).unwrap();
    if let Some(earlier) = &earlier {
        for action in &registry.actions().actions {
            if earlier.actions.contains(&action.id.as_str()) {
                served = served.replace(&action.definition_revision, earlier.revision);
            }
        }
    }
    let served: registry_breg::CompiledRegistry = serde_json::from_str(&served).unwrap();
    let database = TestDatabase::create(8).await;
    let (migration, task) = database.connect_migration().await;
    database.provision_policy_roles(&served).await;
    install_compiled_schema(&migration, &served, &database.runtime_role)
        .await
        .unwrap();
    if let Some(schema) = &schema {
        migration.batch_execute(schema.undo).await.unwrap();
    }
    let fingerprint = managed_schema_fingerprint(
        &migration,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(&served),
    )
    .await
    .unwrap();
    let prepared = prepare_package_with_project_assets(
        PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: "0".repeat(40),
            schema_fingerprint: fingerprint,
            project: PackageSourceFile {
                path: "source/registry.yaml".into(),
                bytes: source_bytes,
            },
            modules: vec![],
            fixture_journeys: fixture_journeys(),
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        },
        assets,
    )
    .expect("canonical initial package prepares");
    let published = PublishedPackage::new();
    prepared.publish_to_directory(&published.root()).unwrap();
    if let Some(earlier) = &earlier {
        published.revise_actions(|inventory| {
            for action in &mut inventory.actions {
                if earlier.actions.contains(&action.id.as_str()) {
                    action.definition_revision = earlier.revision.to_owned();
                }
            }
        });
    }
    // The release also decides the generated files, and so the revision.
    let served = match &schema {
        Some(schema) => {
            published.record_release(schema.release);
            published.verified().registry().clone()
        }
        None => served,
    };
    let archive = published.predecessor();
    // A label that is a digest names that package digest.
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &served,
        RegistryStateTestIdentity {
            package_id: served.registry_id(),
            database_id: "client-capability-database",
            label: archive.package_digest(),
        },
    )
    .await
    .unwrap();
    assert_eq!(identity.package_digest, archive.package_digest());
    assert_eq!(identity.schema_fingerprint, archive.schema_fingerprint());
    // An apply records the register revision it serves.
    migration
        .execute(
            "UPDATE registry_internal.registry_migrations SET registry_revision = $1
              WHERE activation_id = $2::text::uuid",
            &[&served.revision(), &identity.activation_id],
        )
        .await
        .unwrap();
    drop(migration);
    task.abort();
    let fixture =
        ClientFixture::from_activated_with_mutations(database, served, identity, claims, configure)
            .await;
    (fixture, published)
}

pub async fn activate_successor(
    fixture: &ClientFixture,
    source: &Value,
) -> (registry_breg::CompiledRegistry, ExpectedRegistryIdentity) {
    let (package, active) =
        activate_unverified(fixture, &fixture.registry, &fixture.identity, source).await;
    (package.registry().clone(), active)
}

/// Activate a successor with the active package's verified archive, as
/// `bregctl apply` passes it. The candidate names the archive's model as its
/// predecessor baseline. Only a verified predecessor lets activation treat an
/// Action as unchanged.
pub async fn activate_successor_over_verified_predecessor(
    fixture: &ClientFixture,
    prior: &registry_breg::CompiledRegistry,
    current: &ExpectedRegistryIdentity,
    predecessor: &VerifiedPredecessorPackage,
    source: &Value,
) -> (
    registry_breg::package::VerifiedPackage,
    ExpectedRegistryIdentity,
) {
    let (package, active, _) = activate(
        fixture,
        prior,
        current,
        predecessor.migration_baseline(),
        source,
        Predecessor::Verified(predecessor),
    )
    .await;
    (package, active)
}

/// Activate a successor over the active package's verified archive, and keep
/// the successor's published directory so the next activation can verify it.
pub async fn activate_published_over_verified_predecessor(
    fixture: &ClientFixture,
    prior: &registry_breg::CompiledRegistry,
    current: &ExpectedRegistryIdentity,
    predecessor: &VerifiedPredecessorPackage,
    source: &Value,
) -> (
    registry_breg::package::VerifiedPackage,
    ExpectedRegistryIdentity,
    PublishedPackage,
) {
    activate(
        fixture,
        prior,
        current,
        predecessor.migration_baseline(),
        source,
        Predecessor::Verified(predecessor),
    )
    .await
}

/// Activate a successor whose own manifest names `baseline` as its
/// predecessor model, with no verified archive. With `bind`, the request
/// also binds `baseline` through `with_predecessor_migration_baseline`.
pub async fn activate_successor_claiming_baseline(
    fixture: &ClientFixture,
    prior: &registry_breg::CompiledRegistry,
    current: &ExpectedRegistryIdentity,
    baseline: &CompiledRegistryMigrationBaseline,
    source: &Value,
    bind: bool,
) -> ExpectedRegistryIdentity {
    activate(
        fixture,
        prior,
        current,
        baseline,
        source,
        if bind {
            Predecessor::Builder(baseline)
        } else {
            Predecessor::None
        },
    )
    .await
    .1
}

/// Activate a successor without a predecessor, and keep its published
/// directory so the next activation can verify it as the archive.
pub async fn activate_published(
    fixture: &ClientFixture,
    prior: &registry_breg::CompiledRegistry,
    current: &ExpectedRegistryIdentity,
    source: &Value,
) -> (
    registry_breg::package::VerifiedPackage,
    ExpectedRegistryIdentity,
    PublishedPackage,
) {
    let baseline = CompiledRegistryMigrationBaseline::from_compiled(&current.package_digest, prior);
    activate(
        fixture,
        prior,
        current,
        &baseline,
        source,
        Predecessor::None,
    )
    .await
}

/// Activate the active package again, as a role repair does: the same
/// package under a new activation identity, with no predecessor supplied.
/// The repair restores a runtime read grant this helper removes first.
pub async fn reactivate_for_role_change(
    fixture: &ClientFixture,
    package: &registry_breg::package::VerifiedPackage,
    current: &ExpectedRegistryIdentity,
) -> ExpectedRegistryIdentity {
    change_roles(fixture, package, current, 0)
        .await
        .expect("a role change activates the active package again")
}

/// [`reactivate_for_role_change`], accepting `accepted` blocks of open work.
pub async fn change_roles(
    fixture: &ClientFixture,
    package: &registry_breg::package::VerifiedPackage,
    current: &ExpectedRegistryIdentity,
    accepted: u64,
) -> Result<ExpectedRegistryIdentity, registry_breg::migration::MigrationError> {
    fixture
        .database
        .admin
        .batch_execute(&format!(
            "REVOKE SELECT ON registry_internal.registry_proposal_activation_compatibility FROM \"{}\"",
            fixture.database.runtime_role.as_str()
        ))
        .await
        .unwrap();
    fixture
        .database
        .provision_policy_roles(package.registry())
        .await;
    apply_active(fixture, package, current, accepted).await
}

/// Give one installed row policy another marker and activate the active
/// package again, which installs the computed policy.
pub async fn repair_row_policy(
    fixture: &ClientFixture,
    package: &registry_breg::package::VerifiedPackage,
    current: &ExpectedRegistryIdentity,
) -> ExpectedRegistryIdentity {
    fixture
        .database
        .outdate_a_row_policy(package.registry())
        .await;
    let repaired = apply_active(fixture, package, current, 0)
        .await
        .expect("the active package installs its row policies again");
    assert_ne!(repaired.activation_id, current.activation_id);
    repaired
}

async fn apply_active(
    fixture: &ClientFixture,
    package: &registry_breg::package::VerifiedPackage,
    current: &ExpectedRegistryIdentity,
    accepted: u64,
) -> Result<ExpectedRegistryIdentity, registry_breg::migration::MigrationError> {
    apply_verified_package(
        ApplyVerifiedPackageRequest::new(
            &fixture.database.migration_config,
            package,
            ActivationDeployment::new("local", "proposal-role-change", &current.database_id),
            ApplyPrecondition::RoleChange { current },
            ApplyRoles::new(
                &fixture.database.migration_role,
                &fixture.database.runtime_role,
            ),
            ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(60)).unwrap(),
            fixture.database.activation_audit(),
        )
        .with_accepted_blocks(accepted),
    )
    .await
}

/// Activate a successor with no verified predecessor: activation carries no
/// submission frozen under a changed Action.
pub async fn activate_unverified(
    fixture: &ClientFixture,
    prior: &registry_breg::CompiledRegistry,
    current: &ExpectedRegistryIdentity,
    source: &Value,
) -> (
    registry_breg::package::VerifiedPackage,
    ExpectedRegistryIdentity,
) {
    let baseline = CompiledRegistryMigrationBaseline::from_compiled(&current.package_digest, prior);
    let (package, active, _) = activate(
        fixture,
        prior,
        current,
        &baseline,
        source,
        Predecessor::None,
    )
    .await;
    (package, active)
}

/// Apply an already published successor over the active package's verified
/// archive and answer the refusal when there is one.
pub async fn apply(
    fixture: &ClientFixture,
    current: &ExpectedRegistryIdentity,
    archive: &PublishedPackage,
    successor: &registry_breg::package::VerifiedPackage,
) -> Result<ExpectedRegistryIdentity, registry_breg::migration::MigrationError> {
    let predecessor = archive.predecessor();
    apply_verified_package(
        ApplyVerifiedPackageRequest::new(
            &fixture.database.migration_config,
            successor,
            ActivationDeployment::new("local", "proposal-activation-test", &current.database_id),
            ApplyPrecondition::Successor { current },
            ApplyRoles::new(
                &fixture.database.migration_role,
                &fixture.database.runtime_role,
            ),
            ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(60)).unwrap(),
            fixture.database.activation_audit(),
        )
        .with_accepted_blocks(u64::MAX)
        .with_verified_predecessor(&predecessor),
    )
    .await
}

/// What the activation request binds as the active package's model.
enum Predecessor<'a> {
    None,
    Verified(&'a VerifiedPredecessorPackage),
    Builder(&'a CompiledRegistryMigrationBaseline),
}

async fn activate(
    fixture: &ClientFixture,
    prior: &registry_breg::CompiledRegistry,
    current: &ExpectedRegistryIdentity,
    baseline: &CompiledRegistryMigrationBaseline,
    source: &Value,
    predecessor: Predecessor<'_>,
) -> (
    registry_breg::package::VerifiedPackage,
    ExpectedRegistryIdentity,
    PublishedPackage,
) {
    let (package, published) = publish_successor(fixture, prior, current, baseline, source).await;
    let request = ApplyVerifiedPackageRequest::new(
        &fixture.database.migration_config,
        &package,
        ActivationDeployment::new("local", "proposal-activation-test", &current.database_id),
        ApplyPrecondition::Successor { current },
        ApplyRoles::new(
            &fixture.database.migration_role,
            &fixture.database.runtime_role,
        ),
        ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(60)).unwrap(),
        fixture.database.activation_audit(),
    )
    .with_accepted_blocks(u64::MAX);
    let request = match predecessor {
        Predecessor::None => request,
        Predecessor::Verified(archive) => request.with_verified_predecessor(archive),
        Predecessor::Builder(baseline) => request.with_predecessor_migration_baseline(baseline),
    };
    fixture
        .database
        .provision_policy_roles(package.registry())
        .await;
    let active = apply_verified_package(request)
        .await
        .expect("verified successor activates through the real ledger/catalog gate");
    (package, active, published)
}

/// Publish and rederive the genuine candidate without activating it.
pub async fn verified_successor(
    fixture: &ClientFixture,
    prior: &registry_breg::CompiledRegistry,
    current: &ExpectedRegistryIdentity,
    source: &Value,
) -> registry_breg::package::VerifiedPackage {
    let baseline = CompiledRegistryMigrationBaseline::from_compiled(&current.package_digest, prior);
    publish_successor(fixture, prior, current, &baseline, source)
        .await
        .0
}

/// Publish and rederive the genuine candidate, whose manifest names
/// `baseline` as its predecessor model, without activating it. The
/// directory lives as long as the returned `PublishedPackage`.
pub async fn publish_successor(
    fixture: &ClientFixture,
    prior: &registry_breg::CompiledRegistry,
    current: &ExpectedRegistryIdentity,
    baseline: &CompiledRegistryMigrationBaseline,
    source: &Value,
) -> (registry_breg::package::VerifiedPackage, PublishedPackage) {
    publish_successor_of_schema(fixture, prior, current, baseline, source, None).await
}

/// [`publish_successor`] of a package that the release of `schema` sealed.
pub async fn publish_successor_of_schema(
    fixture: &ClientFixture,
    prior: &registry_breg::CompiledRegistry,
    current: &ExpectedRegistryIdentity,
    baseline: &CompiledRegistryMigrationBaseline,
    source: &Value,
    schema: Option<EarlierSchema<'_>>,
) -> (registry_breg::package::VerifiedPackage, PublishedPackage) {
    // Rehearse only compiler-owned successor SQL in a transaction that rolls
    // back. The actual activation below uses a published, rederived package.
    let candidate = prepare(baseline, current, source, &current.schema_fingerprint);
    fixture
        .database
        .provision_policy_roles(candidate.registry())
        .await;
    let (mut migration, task) = fixture.database.connect_migration().await;
    let tx = migration.transaction().await.unwrap();
    // The activation executor rebuilds compiler-owned views around successor
    // SQL. Rehearse that same ordering when additive fields change a view.
    for view in &prior.ddl().views {
        tx.batch_execute(&format!(
            "DROP VIEW \"{}\".\"{}\" RESTRICT",
            view.schema, view.name
        ))
        .await
        .unwrap();
    }
    for statement in &candidate.manifest().migration_plan.statements {
        if statement.kind != registry_breg::generated_ddl::DdlStatementKind::View {
            tx.batch_execute(&statement.sql)
                .await
                .expect("compiler successor DDL rehearses");
        }
    }
    for statement in candidate
        .registry()
        .ddl()
        .statements
        .iter()
        .filter(|statement| statement.kind == registry_breg::generated_ddl::DdlStatementKind::View)
    {
        tx.batch_execute(&statement.sql).await.unwrap();
    }
    // An activation installs what a register of an earlier release lacks.
    registry_breg::mutation::install_mutation_schema(&tx, &fixture.database.runtime_role)
        .await
        .unwrap();
    reconcile_compiled_runtime_acl_for_test(
        &tx,
        candidate.registry(),
        &fixture.database.runtime_role,
    )
    .await
    .unwrap();
    if let Some(schema) = &schema {
        tx.batch_execute(schema.undo).await.unwrap();
    }
    let fingerprint = managed_schema_fingerprint(
        &tx,
        &fixture.database.runtime_role,
        &ExpectedManagedCatalog::compiled(candidate.registry()),
    )
    .await
    .unwrap();
    tx.rollback().await.unwrap();
    drop(migration);
    task.abort();
    let candidate = prepare(baseline, current, source, &fingerprint);
    let published = PublishedPackage::new();
    candidate.publish_to_directory(&published.root()).unwrap();
    if let Some(schema) = &schema {
        published.record_release(schema.release);
    }
    (published.verified(), published)
}
